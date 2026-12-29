package tunnel

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fatedier/frp/client"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	cliplugin "github.com/fatedier/frp/pkg/plugin/client"
	netpkg "github.com/fatedier/frp/pkg/util/net"
	fmux "github.com/fatedier/yamux"

	"linkport/internal/contract"
)

const (
	httpGzipPluginName       = "linkport_http_gzip"
	internalCompressedHeader = "X-LinkPort-Compressed"
	proxyErrorHeader         = "X-LinkPort-Proxy-Error"
	proxyErrorCapability     = "lp_proxy_err"
	minGzipBytes             = 1024
	httpPublisherPoolCount   = 6
	clientMuxWriteTimeout    = 30 * time.Second
	clientMuxMaxStreamWindow = 512 * 1024
)

var gzipWriterPool = sync.Pool{
	New: func() any {
		w, err := gzip.NewWriterLevel(io.Discard, gzip.DefaultCompression)
		if err != nil {
			return gzip.NewWriter(io.Discard)
		}
		return w
	},
}

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

type pooledBytes struct{}

func (pooledBytes) Get() []byte  { return *copyBufPool.Get().(*[]byte) }
func (pooledBytes) Put(b []byte) { copyBufPool.Put(&b) }

type httpGzipPluginOptions struct {
	Type      string `json:"type"`
	LocalPort int    `json:"-"`
}

func (o *httpGzipPluginOptions) Complete() {}

func (o *httpGzipPluginOptions) Clone() v1.ClientPluginOptions {
	if o == nil {
		return nil
	}
	cp := *o
	return &cp
}

type memListener struct {
	mu     sync.Mutex
	closed bool
	conns  chan net.Conn
	done   chan struct{}
}

func newMemListener() *memListener {
	return &memListener{
		conns: make(chan net.Conn, 128),
		done:  make(chan struct{}),
	}
}

func (l *memListener) Put(c net.Conn) error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return net.ErrClosed
	}
	select {
	case l.conns <- c:
		l.mu.Unlock()
		return nil
	default:
		l.mu.Unlock()
		return errors.New("http gzip plugin queue full")
	}
}

func (l *memListener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	default:
	}
	select {
	case <-l.done:
		return nil, net.ErrClosed
	case c := <-l.conns:
		return c, nil
	}
}

func (l *memListener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	close(l.done)
	l.mu.Unlock()
	for {
		select {
		case c := <-l.conns:
			_ = c.Close()
		default:
			return nil
		}
	}
}

func (l *memListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
}

type httpGzipPlugin struct {
	ln        *memListener
	srv       *http.Server
	transport *http.Transport
	once      sync.Once
}

func init() {
	cliplugin.Register(httpGzipPluginName, newHTTPGzipPlugin)
}

func newHTTPGzipPlugin(_ cliplugin.PluginContext, options v1.ClientPluginOptions) (cliplugin.Plugin, error) {
	opts, ok := options.(*httpGzipPluginOptions)
	if !ok || opts == nil || opts.LocalPort < 1 || opts.LocalPort > 65535 {
		return nil, errors.New("invalid loopback http gzip plugin options")
	}
	targetAddr := fmt.Sprintf("127.0.0.1:%d", opts.LocalPort)
	targetURL := &url.URL{Scheme: "http", Host: targetAddr}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		DisableCompression:    true,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       60 * time.Second,
		ResponseHeaderTimeout: 120 * time.Second,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", targetAddr)
		},
	}
	rp := &httputil.ReverseProxy{
		Transport:     tr,
		FlushInterval: -1,
		BufferPool:    pooledBytes{},
		ErrorLog:      stdlog.New(io.Discard, "", 0),
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(targetURL)
			// Keep the Host already decided by frps (either rewritten 127.0.0.1:port
			// when RewriteLocal is enabled, or the original public host).
			p.Out.Host = p.In.Host
			for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
				if vals := p.In.Header.Values(h); len(vals) > 0 {
					p.Out.Header[h] = append([]string(nil), vals...)
				}
			}
		},
		ModifyResponse: func(res *http.Response) error {
			// This path also covers non-GET requests and upgrade responses,
			// which bypass the gzip writer.
			stripInternalHeaders(res)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) || r.Context().Err() != nil {
				return
			}
			// A synthetic fallback never needs compression. Bypass the writer
			// that strips application markers; old Portals still get plain text.
			if gw, ok := w.(*gzipResponseWriter); ok {
				w = gw.ResponseWriter
			}
			w.Header().Set(proxyErrorHeader, contract.CodeTargetUnreachable)
			http.Error(w, "本机服务暂时不可达，请确认目标端口已启动", http.StatusBadGateway)
		},
	}
	handler := wrapGzipHandler(rp)
	ln := newMemListener()
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 60 * time.Second,
		ErrorLog:          stdlog.New(io.Discard, "", 0),
	}
	p := &httpGzipPlugin{ln: ln, srv: srv, transport: tr}
	go func() {
		_ = srv.Serve(ln)
	}()
	return p, nil
}

func (p *httpGzipPlugin) Name() string {
	return httpGzipPluginName
}

func (p *httpGzipPlugin) Handle(_ context.Context, connInfo *cliplugin.ConnectionInfo) {
	if connInfo == nil || connInfo.Conn == nil {
		return
	}
	wrapConn := netpkg.WrapReadWriteCloserToConn(connInfo.Conn, connInfo.UnderlyingConn)
	if err := p.ln.Put(wrapConn); err != nil {
		_ = wrapConn.Close()
	}
}

func (p *httpGzipPlugin) Close() error {
	var err error
	p.once.Do(func() {
		err = p.srv.Close()
		_ = p.ln.Close()
		p.transport.CloseIdleConnections()
	})
	return err
}

// ReverseProxy forwards 1xx headers before ModifyResponse runs. Preserve
// ResponseController access to the underlying flusher and WebSocket hijacker.
type interimHeaderFilter struct{ http.ResponseWriter }

func (w interimHeaderFilter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w interimHeaderFilter) WriteHeader(code int) {
	if code < 200 {
		deleteInternalHeaders(w.Header())
	}
	w.ResponseWriter.WriteHeader(code)
}

func deleteInternalHeaders(h http.Header) {
	h.Del(proxyErrorHeader)
	h.Del(internalCompressedHeader)
}

// A chunked body can populate Trailer only when it reaches EOF. Remove both
// internal fields before ReverseProxy copies either the headers or trailers.
func stripInternalHeaders(res *http.Response) {
	deleteInternalHeaders(res.Header)
	deleteInternalHeaders(res.Trailer)
	if res.StatusCode != http.StatusSwitchingProtocols && res.Body != nil && (len(res.TransferEncoding) > 0 || res.Trailer != nil) {
		res.Body = &filteredTrailers{ReadCloser: res.Body, res: res}
	}
}

type filteredTrailers struct {
	io.ReadCloser
	res *http.Response
}

func (b *filteredTrailers) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		deleteInternalHeaders(b.res.Trailer)
	}
	return n, err
}

func wrapGzipHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || IsWebSocketUpgrade(r) {
			next.ServeHTTP(interimHeaderFilter{w}, r)
			return
		}
		gw := &gzipResponseWriter{
			ResponseWriter: w,
			acceptsGzip:    acceptsGzip(r.Header.Values("Accept-Encoding")),
		}
		completed := false
		defer func() {
			gw.finish(completed)
		}()
		next.ServeHTTP(gw, r)
		completed = true
	})
}

type gzipResponseWriter struct {
	http.ResponseWriter
	acceptsGzip bool
	wroteHeader bool
	gz          *gzip.Writer
}

func (w *gzipResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	// Strip both internal fields from all application responses, including 1xx.
	h := w.Header()
	deleteInternalHeaders(h)
	if code >= 100 && code <= 199 {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	w.wroteHeader = true
	if code == http.StatusOK && isCompressibleResponseMIME(h.Get("Content-Type")) {
		appendVary(h, "Accept-Encoding")
		if w.acceptsGzip && shouldGzipResponse(h) {
			h.Del("Content-Length")
			h.Del("Content-MD5")
			h.Set("Content-Encoding", "gzip")
			h.Set(internalCompressedHeader, "1")
			if etag := strings.TrimSpace(h.Get("ETag")); etag != "" && !strings.HasPrefix(etag, "W/") {
				h.Set("ETag", "W/"+etag)
			}
			gz := gzipWriterPool.Get().(*gzip.Writer)
			gz.Reset(w.ResponseWriter)
			w.gz = gz
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *gzipResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.gz != nil {
		return w.gz.Write(p)
	}
	return w.ResponseWriter.Write(p)
}

func (w *gzipResponseWriter) Flush() {
	if w.gz != nil {
		_ = w.gz.Flush()
	}
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (w *gzipResponseWriter) finish(completed bool) {
	if w.gz == nil {
		return
	}
	if completed {
		_ = w.gz.Close()
	}
	w.gz.Reset(io.Discard)
	gzipWriterPool.Put(w.gz)
	w.gz = nil
}

func isCompressibleResponseMIME(rawCT string) bool {
	mt, _, err := mime.ParseMediaType(rawCT)
	if err != nil {
		return false
	}
	switch strings.ToLower(mt) {
	case "text/javascript", "application/javascript", "application/x-javascript",
		"text/css", "image/svg+xml", "application/wasm",
		"application/json", "application/manifest+json",
		"text/html", "text/plain", "application/xml", "text/xml":
		return true
	default:
		return false
	}
}

func shouldGzipResponse(h http.Header) bool {
	if enc := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding"))); enc != "" && enc != "identity" {
		return false
	}
	if h.Get("Content-Range") != "" || h.Get("Upgrade") != "" {
		return false
	}
	cc := h.Values("Cache-Control")
	if hasHeaderToken(cc, "no-transform") {
		return false
	}
	mt, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil {
		return false
	}
	contentLen := int64(-1)
	if rawLen := strings.TrimSpace(h.Get("Content-Length")); rawLen != "" {
		n, err := strconv.ParseInt(rawLen, 10, 64)
		if err != nil {
			return false
		}
		contentLen = n
	}
	if contentLen >= 0 && contentLen < minGzipBytes {
		return false
	}
	switch strings.ToLower(mt) {
	case "text/javascript", "application/javascript", "application/x-javascript",
		"text/css", "image/svg+xml", "application/wasm":
		return true
	case "application/json", "application/manifest+json",
		"text/html", "text/plain", "application/xml", "text/xml":
		// Skip when upstream explicitly marks the dynamic response no-store
		// (e.g. sensitive secrets / BREACH-sensitive documents), and only
		// compress known-length bodies so chunked streams flush immediately.
		if hasHeaderToken(cc, "no-store") {
			return false
		}
		return contentLen >= minGzipBytes
	default:
		return false
	}
}

// tunedMuxConnector reuses frp's official TLS/WebSocket/proxy dialer while
// configuring yamux with a wider write timeout (30s vs default 10s) and a
// smaller per-stream receive window to reduce write timeouts and bufferbloat
// on slow, high-latency uplinks (e.g. Cloudflare-proxied wss).
type tunedMuxConnector struct {
	raw    client.Connector
	cfg    *fmux.Config
	mu     sync.Mutex
	sess   *fmux.Session
	closed bool
}

func newTunedMuxConnector(ctx context.Context, cfg *v1.ClientCommonConfig) client.Connector {
	rawCfg := *cfg
	rawCfg.Transport.TCPMux = boolPtr(false)
	fmuxCfg := fmux.DefaultConfig()
	if cfg.Transport.TCPMuxKeepaliveInterval > 0 {
		fmuxCfg.KeepAliveInterval = time.Duration(cfg.Transport.TCPMuxKeepaliveInterval) * time.Second
	}
	fmuxCfg.ConnectionWriteTimeout = clientMuxWriteTimeout
	fmuxCfg.MaxStreamWindowSize = clientMuxMaxStreamWindow
	fmuxCfg.LogOutput = io.Discard
	return &tunedMuxConnector{
		raw: client.NewConnector(ctx, &rawCfg),
		cfg: fmuxCfg,
	}
}

func (c *tunedMuxConnector) Open() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errors.New("connector closed")
	}
	c.mu.Unlock()

	if err := c.raw.Open(); err != nil {
		return err
	}
	conn, err := c.raw.Connect()
	if err != nil {
		return err
	}
	sess, err := fmux.Client(conn, c.cfg.Clone())
	if err != nil {
		_ = conn.Close()
		return err
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = sess.Close()
		return errors.New("connector closed")
	}
	prev := c.sess
	c.sess = sess
	c.mu.Unlock()
	if prev != nil {
		_ = prev.Close()
	}
	return nil
}

func (c *tunedMuxConnector) Connect() (net.Conn, error) {
	c.mu.Lock()
	sess := c.sess
	c.mu.Unlock()
	if sess == nil {
		return nil, errors.New("mux session is not open")
	}
	return sess.OpenStream()
}

func (c *tunedMuxConnector) Close() error {
	c.mu.Lock()
	c.closed = true
	sess := c.sess
	c.sess = nil
	c.mu.Unlock()
	if sess != nil {
		_ = sess.Close()
	}
	return c.raw.Close()
}
