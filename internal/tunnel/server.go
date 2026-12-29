// Package tunnel embeds official frps and frpc services for LinkPort.
package tunnel

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	plugin "github.com/fatedier/frp/pkg/plugin/server"
	"github.com/fatedier/frp/server"

	"linkport/internal/contract"
	"linkport/internal/web/notice"
)

// Authorizer validates dynamic frpc sessions, proxy registrations, and STCP
// data connections against LinkPort's live control-plane state.
type Authorizer interface {
	AuthorizeLogin(user, token, clientAddr string) (ownerKey string, ok bool, reason string)
	AuthorizeNewProxy(user, token, proxyName, proxyType string, customDomains []string, hostRewrite, sk string, allowUsers []string, clientAddr string, supportsProxyError bool) (ok bool, reason string)
	OnCloseProxy(user, token, proxyName, clientAddr string)
	AuthorizePing(user, token string) (ok bool, reason string)
	AuthorizeWorkConn(user, token string) (ok bool, reason string)
	AuthorizeUserConn(proxyType, proxyName, remoteAddr string) (ok bool, reason string)
}

// VhostOptions configures a single authenticated subdomain HTTP/WS/SSE proxy pass.
type VhostOptions struct {
	PublicBase      string
	TrustProxyError bool
	PublicScheme    string
	Domain          string
	StripCookieName string
	ReservedCookies []string
	RewriteLocal    bool
	LocalPort       int
}

type Server struct {
	auth         Authorizer
	frp          *server.Service
	pluginServer *http.Server
	pluginLn     net.Listener
	bindAddr     string
	vhostAddr    string
	controlProxy *httputil.ReverseProxy
	vhostProxy   *httputil.ReverseProxy
	htmlSem      chan struct{}

	mu         sync.Mutex
	conns      map[string]net.Conn            // connTag -> conn
	keyToAddrs map[string]map[string]struct{} // ownerKey -> set of connTags
	addrToKey  map[string]string              // connTag -> ownerKey

	healthy  atomic.Bool
	stopping atomic.Bool
	cancel   context.CancelFunc
	done     chan struct{}
}

type connTagKey struct{}

type vhostMetaKey struct{}

type vhostMeta struct {
	publicBase      string
	trustProxyError bool
	publicOrigin    string
	publicScheme    string
	domain          string
	reqOrigin       string
	rewriteLocal    bool
	localPort       int
	reservedCookies []string
	isHTMLProbe     bool
	htmlSem         chan struct{}
}

const (
	maxRewriteHTML       = 2 << 20
	maxConcurrentHTMLRwt = 4
)

type chainedReadCloser struct {
	io.Reader
	io.Closer
}

type releaseOnCloseReadCloser struct {
	io.ReadCloser
	release func()
	once    sync.Once
}

func (r *releaseOnCloseReadCloser) done() {
	if r.release != nil {
		r.once.Do(r.release)
	}
}

func (r *releaseOnCloseReadCloser) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if err != nil {
		r.done()
	}
	return n, err
}

func (r *releaseOnCloseReadCloser) Close() error {
	err := r.ReadCloser.Close()
	r.done()
	return err
}

type trackedConn struct {
	net.Conn
	tag   string
	owner *Server
	once  sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		c.owner.untrackConn(c.tag)
	})
	return c.Conn.Close()
}

func freeLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

// StartServer boots an embedded frps instance bound strictly to loopback ports
// and wires it to the provided dynamic Authorizer via frp's HTTP plugin interface.
func StartServer(auth Authorizer) (*Server, error) {
	if auth == nil {
		return nil, errors.New("tunnel authorizer required")
	}

	s := &Server{
		auth:       auth,
		htmlSem:    make(chan struct{}, maxConcurrentHTMLRwt),
		conns:      make(map[string]net.Conn),
		keyToAddrs: make(map[string]map[string]struct{}),
		addrToKey:  make(map[string]string),
		done:       make(chan struct{}),
	}

	pluginLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen frp plugin: %w", err)
	}
	s.pluginLn = pluginLn
	s.pluginServer = &http.Server{
		Handler:           http.HandlerFunc(s.handlePlugin),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}
	go func() {
		_ = s.pluginServer.Serve(pluginLn)
	}()

	var (
		svc       *server.Service
		bindPort  int
		vhostPort int
		lastErr   error
	)
	for attempt := 0; attempt < 10; attempt++ {
		bindPort, err = freeLoopbackPort()
		if err != nil {
			lastErr = err
			break
		}
		vhostPort, err = freeLoopbackPort()
		if err != nil {
			lastErr = err
			break
		}
		if vhostPort == bindPort {
			continue
		}
		cfg := &v1.ServerConfig{
			BindAddr:         "127.0.0.1",
			BindPort:         bindPort,
			VhostHTTPPort:    vhostPort,
			VhostHTTPTimeout: 120,
			UserConnTimeout:  30,
			Log: v1.LogConfig{
				To:    "console",
				Level: "warn",
			},
			Transport: v1.ServerTransportConfig{
				TCPMux:                  boolPtr(true),
				TCPMuxKeepaliveInterval: 40,
				MaxPoolCount:            16,
				// Follow frp v0.72.1 TCPMux default: disable app-layer Ping timeout
				// because frpc sets HeartbeatInterval=-1 under TCPMux and uses yamux
				// keepalive (40s) instead.
				HeartbeatTimeout: -1,
			},
			HTTPPlugins: []v1.HTTPPluginOptions{
				{
					Name: "linkport-control",
					Addr: pluginLn.Addr().String(),
					Path: "/authorize",
					Ops: []string{
						plugin.OpLogin,
						plugin.OpNewProxy,
						plugin.OpCloseProxy,
						plugin.OpPing,
						plugin.OpNewWorkConn,
						plugin.OpNewUserConn,
					},
				},
			},
		}
		if err := cfg.Complete(); err != nil {
			lastErr = err
			break
		}
		svc, err = server.NewService(cfg)
		if err == nil {
			break
		}
		lastErr = err
	}
	if svc == nil {
		_ = s.pluginServer.Close()
		return nil, fmt.Errorf("start embedded frps: %w", lastErr)
	}

	s.frp = svc
	s.bindAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(bindPort))
	s.vhostAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(vhostPort))

	// Control proxy forwards /~!frp WebSocket connections to embedded frps.
	// golang.org/x/net/websocket reports the Origin header as RemoteAddr(),
	// so stamping a unique Origin tag per dialed control connection lets OpLogin
	// and OpNewUserConn bind ClientAddress/RemoteAddr deterministically to the
	// exact TCP socket for per-connection STCP verification and instant kick.
	bindTarget := &url.URL{Scheme: "http", Host: s.bindAddr}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 25 * time.Second}
	s.controlProxy = &httputil.ReverseProxy{
		FlushInterval: -1,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				raw, err := dialer.DialContext(ctx, "tcp4", s.bindAddr)
				if err != nil {
					return nil, err
				}
				tag, _ := ctx.Value(connTagKey{}).(string)
				if tag == "" {
					tag = raw.LocalAddr().String()
				}
				return s.trackConn(tag, raw), nil
			},
		},
		Rewrite: func(p *httputil.ProxyRequest) {
			var b [8]byte
			_, _ = rand.Read(b[:])
			tag := "http://lp-conn-" + hex.EncodeToString(b[:]) + ".invalid"
			p.Out = p.Out.WithContext(context.WithValue(p.Out.Context(), connTagKey{}, tag))
			p.SetURL(bindTarget)
			p.Out.Host = p.In.Host
			p.Out.Header.Set("Origin", tag)
			p.Out.Header.Del("X-Relay-Public-Host")
			p.Out.Header.Del("X-Relay-Edge-Key")
		},
	}

	// Vhost proxy forwards authenticated HTTP/WS/SSE requests to frps vhostHTTPPort.
	vhostTarget := &url.URL{Scheme: "http", Host: s.vhostAddr}
	s.vhostProxy = &httputil.ReverseProxy{
		FlushInterval: -1,
		Transport: &http.Transport{
			ResponseHeaderTimeout: 120 * time.Second,
			IdleConnTimeout:       60 * time.Second,
			MaxIdleConnsPerHost:   32,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 25 * time.Second}).DialContext(ctx, "tcp4", s.vhostAddr)
			},
		},
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(vhostTarget)
			p.Out.Host = p.In.Host
			p.SetXForwarded()
			meta, hasMeta := p.In.Context().Value(vhostMetaKey{}).(vhostMeta)
			if hasMeta && meta.publicScheme != "" {
				// Always assert the configured public scheme rather than trusting arbitrary input headers.
				p.Out.Header.Set("X-Forwarded-Proto", meta.publicScheme)
			} else if p.In.TLS != nil {
				p.Out.Header.Set("X-Forwarded-Proto", "https")
			}
			p.Out.Header.Set("X-Forwarded-Host", p.In.Host)
			p.Out.Header.Del("X-Relay-Public-Host")
			p.Out.Header.Del("X-Relay-Edge-Key")

			// Conditionally rewrite Origin to loopback ONLY after gateway source checks
			// passed and ONLY when the incoming Origin actually matched publicOrigin.
			if hasMeta && meta.rewriteLocal && meta.localPort > 0 && meta.reqOrigin != "" && strings.EqualFold(meta.reqOrigin, meta.publicOrigin) {
				p.Out.Header.Set("Origin", fmt.Sprintf("http://127.0.0.1:%d", meta.localPort))
			}

			if hasMeta && meta.isHTMLProbe {
				if p.Out.Header.Get("Range") == "" {
					// Request gzip only so HTML still travels compressed across the tunnel
					// while remaining decodable by modifyVhostResponse (never br/zstd).
					if acceptsGzip(p.In.Header.Values("Accept-Encoding")) {
						p.Out.Header.Set("Accept-Encoding", "gzip")
					} else {
						p.Out.Header.Del("Accept-Encoding")
					}
				}
				if inm := p.Out.Header.Get("If-None-Match"); inm != "" {
					if cleaned, tagged := stripETagTag(inm); tagged {
						p.Out.Header.Set("If-None-Match", cleaned)
					} else {
						p.Out.Header.Del("If-None-Match")
						p.Out.Header.Del("If-Modified-Since")
					}
				}
			}
		},
		ModifyResponse: modifyVhostResponse,
		ErrorHandler:   vhostError,
	}

	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	go func() {
		defer close(s.done)
		svc.Run(ctx)
	}()

	// Wait until embedded frps control, vhost, and plugin listeners are all accepting.
	ready := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s.probeOnce() {
			ready = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		_ = s.Close()
		return nil, errors.New("embedded frps listeners failed to start within 5s")
	}
	s.healthy.Store(true)
	go s.monitorHealth(ctx)
	return s, nil
}

func (s *Server) probeOnce() bool {
	if s.stopping.Load() {
		return false
	}
	c1, e1 := net.DialTimeout("tcp4", s.bindAddr, 250*time.Millisecond)
	if e1 != nil {
		return false
	}
	_ = c1.Close()

	c2, e2 := net.DialTimeout("tcp4", s.vhostAddr, 250*time.Millisecond)
	if e2 != nil {
		return false
	}
	_ = c2.Close()

	resp, err := (&http.Client{Timeout: 300 * time.Millisecond}).Get("http://" + s.pluginLn.Addr().String() + "/_internal/healthz")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (s *Server) monitorHealth(ctx context.Context) {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			s.healthy.Store(false)
			return
		case <-s.done:
			s.healthy.Store(false)
			return
		case <-ticker.C:
			// Check vhost + plugin health without opening spurious half-open connections
			// against frps control bindPort on every external /healthz request.
			ok := !s.stopping.Load()
			if ok {
				if c, err := net.DialTimeout("tcp4", s.vhostAddr, 300*time.Millisecond); err != nil {
					ok = false
				} else {
					_ = c.Close()
				}
			}
			if ok {
				resp, err := (&http.Client{Timeout: 300 * time.Millisecond}).Get("http://" + s.pluginLn.Addr().String() + "/_internal/healthz")
				if err != nil || resp.StatusCode != http.StatusOK {
					ok = false
				}
				if resp != nil {
					_ = resp.Body.Close()
				}
			}
			s.healthy.Store(ok)
		}
	}
}

func (s *Server) trackConn(tag string, raw net.Conn) net.Conn {
	tc := &trackedConn{Conn: raw, tag: tag, owner: s}
	s.mu.Lock()
	s.conns[tag] = tc
	s.mu.Unlock()
	return tc
}

// bindConn enforces a strict 1:1 immutable ownership binding for each tracked
// control WebSocket transport. It fails if clientAddr is unknown or already
// bound to a different ownerKey.
func (s *Server) bindConn(ownerKey, clientAddr string) bool {
	if ownerKey == "" || clientAddr == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.conns[clientAddr]; !ok {
		return false
	}
	if prev := s.addrToKey[clientAddr]; prev != "" && prev != ownerKey {
		return false
	}
	set := s.keyToAddrs[ownerKey]
	if set == nil {
		set = make(map[string]struct{})
		s.keyToAddrs[ownerKey] = set
	}
	set[clientAddr] = struct{}{}
	s.addrToKey[clientAddr] = ownerKey
	return true
}

// OwnerForConn returns the authenticated ownerKey bound to a tracked gateway
// connection tag (used by OpNewUserConn for per-connection STCP verification).
func (s *Server) OwnerForConn(clientAddr string) (string, bool) {
	if clientAddr == "" {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, alive := s.conns[clientAddr]; !alive {
		return "", false
	}
	key, ok := s.addrToKey[clientAddr]
	return key, ok && key != ""
}

func (s *Server) untrackConn(addr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.conns, addr)
	if key, ok := s.addrToKey[addr]; ok {
		delete(s.addrToKey, addr)
		if set := s.keyToAddrs[key]; set != nil {
			delete(set, addr)
			if len(set) == 0 {
				delete(s.keyToAddrs, key)
			}
		}
	}
}

// Disconnect immediately severs every underlying frpc WebSocket connection
// associated with ownerKey (e.g., a revoked service lease or visitor grant).
func (s *Server) Disconnect(ownerKey string) {
	s.mu.Lock()
	addrs := s.keyToAddrs[ownerKey]
	var toClose []net.Conn
	for addr := range addrs {
		if c := s.conns[addr]; c != nil {
			toClose = append(toClose, c)
		}
	}
	s.mu.Unlock()
	for _, c := range toClose {
		_ = c.Close()
	}
}

// ServeControl proxies frpc WebSocket control upgrades (/~!frp).
func (s *Server) ServeControl(w http.ResponseWriter, r *http.Request) {
	s.controlProxy.ServeHTTP(w, r)
}

// ServeVhost proxies an already-authenticated HTTP/WS/SSE request to the target
// custom domain registered on embedded frps, stripping the gateway auth cookie.
func (s *Server) ServeVhost(w http.ResponseWriter, r *http.Request, opts VhostOptions) {
	scheme := opts.PublicScheme
	if scheme == "" {
		scheme = "https"
	}
	meta := vhostMeta{
		publicBase:      opts.PublicBase,
		trustProxyError: opts.TrustProxyError,
		publicOrigin:    scheme + "://" + opts.Domain,
		publicScheme:    scheme,
		domain:          opts.Domain,
		reqOrigin:       strings.TrimSpace(r.Header.Get("Origin")),
		rewriteLocal:    opts.RewriteLocal,
		localPort:       opts.LocalPort,
		reservedCookies: opts.ReservedCookies,
		isHTMLProbe: r.Method == http.MethodGet &&
			!IsWebSocketUpgrade(r) &&
			strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html"),
		htmlSem: s.htmlSem,
	}
	clone := r.Clone(context.WithValue(r.Context(), vhostMetaKey{}, meta))
	clone.Host = opts.Domain
	if opts.StripCookieName != "" {
		stripCookie(clone.Header, opts.StripCookieName)
	}
	for _, reserved := range opts.ReservedCookies {
		if reserved != "" && reserved != opts.StripCookieName {
			stripCookie(clone.Header, reserved)
		}
	}
	s.vhostProxy.ServeHTTP(interimHeaderFilter{w}, clone)
}

func vhostError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, context.Canceled) || r.Context().Err() != nil {
		return
	}
	meta, _ := r.Context().Value(vhostMetaKey{}).(vhostMeta)
	p := notice.Problem{Status: http.StatusBadGateway, Code: contract.CodeTunnelProxyError, Title: "隧道连接异常", Message: "请求未能通过隧道，请稍后重试或联系服务提供者检查连接。"}
	p.Write(w, r, meta.publicBase)
}

func modifyVhostResponse(res *http.Response) error {
	meta, ok := res.Request.Context().Value(vhostMetaKey{}).(vhostMeta)
	// Older publishers did not strip application-supplied error markers.
	// Consume the marker only on a capable lease, but never forward it.
	unreachable := meta.trustProxyError && res.StatusCode == http.StatusBadGateway && res.Header.Get(proxyErrorHeader) == contract.CodeTargetUnreachable
	internalCompressed := res.Header.Get(internalCompressedHeader) == "1"
	stripInternalHeaders(res)
	if unreachable {
		if res.Body != nil {
			_ = res.Body.Close()
		}
		p := notice.Problem{Status: http.StatusBadGateway, Code: contract.CodeTargetUnreachable, Title: "暂时无法连接本机应用", Message: "隧道已连接，请确认提供服务的电脑上已启动目标应用，然后重试。"}
		header, body := p.Render(res.Request, meta.publicBase)
		res.Header, res.Trailer, res.TransferEncoding = header, nil, nil
		res.Uncompressed = false
		res.ContentLength, _ = strconv.ParseInt(header.Get("Content-Length"), 10, 64) // HEAD has no body.
		res.Body = io.NopCloser(bytes.NewReader(body))
		return nil
	}
	if !ok {
		return nil
	}

	// 1. Capture internal compression marker and upstream cache directives BEFORE
	// enforcing private cache policy, and protect authenticated private subdomain
	// responses from shared CDN caches and upstream Clear-Site-Data / reserved cookie tampering.
	origCC := res.Header.Values("Cache-Control")
	hasNoTransform := hasHeaderToken(origCC, "no-transform")
	hasNoStore := hasHeaderToken(origCC, "no-store")
	if res.StatusCode != http.StatusSwitchingProtocols {
		if canPrivateRevalidate(res, hasNoStore) {
			cc := "private, no-cache"
			if hasNoTransform {
				cc += ", no-transform"
			}
			setPrivateCacheControl(res.Header, cc)
			appendVary(res.Header, "Cookie")
		} else if hasNoTransform {
			setPrivateCacheControl(res.Header, "private, no-store, no-transform")
		} else {
			forcePrivateNoStore(res.Header)
		}
	}
	sanitizeSubdomainSetCookies(res.Header, meta.domain, meta.reservedCookies)

	// 2. Reconcile CORS response headers when loopback Origin rewriting was active
	// (including backward compatibility for older frpc clients) or when same-origin
	// crossorigin="use-credentials" sent Origin: https://<subdomain>.
	acao := strings.TrimSpace(res.Header.Get("Access-Control-Allow-Origin"))
	sameOriginReq := meta.reqOrigin != "" && strings.EqualFold(meta.reqOrigin, meta.publicOrigin)
	if isLoopbackOrigin(acao) {
		if sameOriginReq {
			res.Header.Set("Access-Control-Allow-Origin", meta.publicOrigin)
			res.Header.Set("Access-Control-Allow-Credentials", "true")
			appendVary(res.Header, "Origin")
		} else {
			res.Header.Del("Access-Control-Allow-Origin")
			res.Header.Del("Access-Control-Allow-Credentials")
		}
	} else if sameOriginReq && (acao == "" || acao == "*" || strings.EqualFold(acao, meta.publicOrigin)) {
		res.Header.Set("Access-Control-Allow-Origin", meta.publicOrigin)
		res.Header.Set("Access-Control-Allow-Credentials", "true")
		appendVary(res.Header, "Origin")
	}

	// 3. Rewrite absolute loopback redirect Location headers back to the public
	// subdomain when RewriteLocal compatibility mode is enabled.
	if meta.rewriteLocal {
		if loc := res.Header.Get("Location"); loc != "" {
			if fixed, changed := rewriteLoopbackLocation(loc, meta.publicOrigin); changed {
				res.Header.Set("Location", fixed)
			}
		}
	}

	// 4. For 304 Not Modified on HTML probes, keep ETag tagged consistently.
	if res.StatusCode == http.StatusNotModified && meta.isHTMLProbe {
		if etag := res.Header.Get("ETag"); etag != "" {
			res.Header.Set("ETag", tagETag(etag))
		}
		return nil
	}

	// 5. For full 200 OK HTML documents (never 206 Partial Content / Content-Range
	// / no-transform), upgrade same-origin CORS/module tags to
	// crossorigin="use-credentials" so Safari/iOS WebKit sends __Host-lp-app.
	if res.Request.Method != http.MethodGet || res.StatusCode != http.StatusOK {
		return nil
	}
	if res.Header.Get("Content-Range") != "" || hasNoTransform {
		return nil
	}
	mediaType, params, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(mediaType, "text/html") {
		return nil
	}
	if cs := strings.ToLower(strings.TrimSpace(params["charset"])); cs != "" && cs != "utf-8" && cs != "utf8" && cs != "us-ascii" && cs != "iso-8859-1" {
		return nil
	}
	enc := strings.ToLower(strings.TrimSpace(res.Header.Get("Content-Encoding")))
	if enc != "" && enc != "identity" && enc != "gzip" {
		return nil
	}
	if res.ContentLength > maxRewriteHTML {
		return nil
	}
	// Bypass unknown-length streaming HTML (uncompressed, explicit identity, or
	// upstream-streaming gzip SSR) so first-byte flushing is never stalled waiting
	// for EOF. Known-length HTML compressed by our own http_gzip plugin carries
	// internalCompressedHeader (stripped above) and remains eligible for rewriting.
	if res.ContentLength < 0 && !(enc == "gzip" && internalCompressed) {
		return nil
	}

	// Non-blocking concurrency budget acquired BEFORE buffering body to protect
	// small containers (256 MiB) from HTML burst OOM. Ownership is transferred to
	// releaseOnCloseReadCloser on return so the slot is held until the downstream
	// reader finishes reading or closes the buffered response body.
	var (
		semOnce     sync.Once
		releaseSem  func()
		transferred bool
	)
	if meta.htmlSem != nil {
		select {
		case meta.htmlSem <- struct{}{}:
			releaseSem = func() {
				semOnce.Do(func() { <-meta.htmlSem })
			}
			defer func() {
				if !transferred {
					releaseSem()
				}
			}()
		default:
			return nil
		}
	}
	wrapBody := func(rc io.ReadCloser) io.ReadCloser {
		if releaseSem == nil {
			return rc
		}
		transferred = true
		return &releaseOnCloseReadCloser{ReadCloser: rc, release: releaseSem}
	}

	origBody := res.Body
	prefix, err := io.ReadAll(io.LimitReader(origBody, maxRewriteHTML+1))
	if err != nil {
		return err
	}
	if len(prefix) > maxRewriteHTML {
		res.Body = wrapBody(&chainedReadCloser{
			Reader: io.MultiReader(bytes.NewReader(prefix), origBody),
			Closer: origBody,
		})
		return nil
	}
	_ = origBody.Close()

	rawHTML := prefix
	decompressed := false
	if enc == "gzip" {
		gz, err := gzip.NewReader(bytes.NewReader(prefix))
		if err != nil {
			res.Body = wrapBody(io.NopCloser(bytes.NewReader(prefix)))
			return nil
		}
		plain, err := io.ReadAll(io.LimitReader(gz, maxRewriteHTML+1))
		_ = gz.Close()
		if err != nil || len(plain) > maxRewriteHTML {
			res.Body = wrapBody(io.NopCloser(bytes.NewReader(prefix)))
			return nil
		}
		rawHTML = plain
		decompressed = true
	}

	rewritten, changed := rewriteHTMLCredentials(rawHTML, meta.publicScheme, meta.domain)
	if etag := res.Header.Get("ETag"); etag != "" {
		res.Header.Set("ETag", tagETag(etag))
	}
	if changed || decompressed {
		res.Body = wrapBody(io.NopCloser(bytes.NewReader(rewritten)))
		res.ContentLength = int64(len(rewritten))
		res.Header.Set("Content-Length", strconv.Itoa(len(rewritten)))
		res.Header.Del("Content-Encoding")
		res.Header.Del("Transfer-Encoding")
		res.Header.Del("Content-MD5")
		return nil
	}
	res.Body = wrapBody(io.NopCloser(bytes.NewReader(prefix)))
	return nil
}

// Healthy reports cached readiness of embedded frps and its plugin server.
func (s *Server) Healthy() bool {
	return !s.stopping.Load() && s.healthy.Load()
}

func (s *Server) Close() error {
	s.stopping.Store(true)
	s.healthy.Store(false)
	if s.cancel != nil {
		s.cancel()
	}
	s.mu.Lock()
	all := make([]net.Conn, 0, len(s.conns))
	for _, c := range s.conns {
		all = append(all, c)
	}
	s.mu.Unlock()
	for _, c := range all {
		_ = c.Close()
	}
	if s.frp != nil {
		_ = s.frp.Close()
	}
	select {
	case <-s.done:
	case <-time.After(2 * time.Second):
	}
	if s.pluginServer != nil {
		_ = s.pluginServer.Close()
	}
	return nil
}

func (s *Server) handlePlugin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/_internal/healthz" {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
		return
	}
	if r.Method != http.MethodPost || r.URL.Path != "/authorize" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	var req struct {
		Op      string          `json:"op"`
		Content json.RawMessage `json:"content"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writePluginResp(w, false, "invalid plugin request")
		return
	}
	switch req.Op {
	case plugin.OpLogin:
		var c plugin.LoginContent
		if json.Unmarshal(req.Content, &c) != nil {
			writePluginResp(w, false, "invalid login payload")
			return
		}
		ownerKey, ok, reason := s.auth.AuthorizeLogin(c.User, c.Metas["token"], c.ClientAddress)
		if !ok {
			writePluginResp(w, false, reason)
			return
		}
		if !s.bindConn(ownerKey, c.ClientAddress) {
			writePluginResp(w, false, "untracked or conflicting control connection")
			return
		}
		// Inject a server-owned per-connection identifier into Login Metas so
		// subsequent NewProxy/CloseProxy callbacks distinguish distinct physical
		// connections even when frpc reuses RunID across internal reconnects.
		if c.Metas == nil {
			c.Metas = map[string]string{}
		}
		c.Metas["lp_conn_id"] = c.ClientAddress
		writePluginRespModified(w, c)
	case plugin.OpNewProxy:
		var c plugin.NewProxyContent
		if json.Unmarshal(req.Content, &c) != nil {
			writePluginResp(w, false, "invalid proxy payload")
			return
		}
		connID := c.User.Metas["lp_conn_id"]
		if connID == "" {
			connID = c.User.RunID
		}
		ok, reason := s.auth.AuthorizeNewProxy(
			c.User.User,
			c.User.Metas["token"],
			c.ProxyName,
			c.ProxyType,
			c.CustomDomains,
			c.HostHeaderRewrite,
			c.Sk,
			c.AllowUsers,
			connID,
			c.User.Metas[proxyErrorCapability] == "1",
		)
		writePluginResp(w, ok, reason)
	case plugin.OpCloseProxy:
		var c plugin.CloseProxyContent
		if json.Unmarshal(req.Content, &c) == nil {
			connID := c.User.Metas["lp_conn_id"]
			if connID == "" {
				connID = c.User.RunID
			}
			s.auth.OnCloseProxy(c.User.User, c.User.Metas["token"], c.ProxyName, connID)
		}
		writePluginResp(w, true, "")
	case plugin.OpPing:
		var c plugin.PingContent
		if json.Unmarshal(req.Content, &c) != nil {
			writePluginResp(w, false, "invalid ping payload")
			return
		}
		ok, reason := s.auth.AuthorizePing(c.User.User, c.User.Metas["token"])
		writePluginResp(w, ok, reason)
	case plugin.OpNewWorkConn:
		var c plugin.NewWorkConnContent
		if json.Unmarshal(req.Content, &c) != nil {
			writePluginResp(w, false, "invalid work conn payload")
			return
		}
		ok, reason := s.auth.AuthorizeWorkConn(c.User.User, c.User.Metas["token"])
		writePluginResp(w, ok, reason)
	case plugin.OpNewUserConn:
		var c plugin.NewUserConnContent
		if json.Unmarshal(req.Content, &c) != nil {
			writePluginResp(w, false, "invalid user conn payload")
			return
		}
		ok, reason := s.auth.AuthorizeUserConn(c.ProxyType, c.ProxyName, c.RemoteAddr)
		writePluginResp(w, ok, reason)
	default:
		writePluginResp(w, false, "unsupported operation")
	}
}

func writePluginResp(w http.ResponseWriter, ok bool, reason string) {
	if !ok {
		if reason == "" {
			reason = "unauthorized"
		}
		_ = json.NewEncoder(w).Encode(plugin.Response{Reject: true, RejectReason: reason})
		return
	}
	_ = json.NewEncoder(w).Encode(plugin.Response{Unchange: true})
}

func writePluginRespModified(w http.ResponseWriter, content any) {
	_ = json.NewEncoder(w).Encode(plugin.Response{Reject: false, Unchange: false, Content: content})
}

// stripCookie removes only the named gateway cookie from Cookie headers while
// preserving every application cookie untouched.
func stripCookie(h http.Header, name string) {
	values := h.Values("Cookie")
	if len(values) == 0 {
		return
	}
	h.Del("Cookie")
	prefix := name + "="
	var kept []string
	for _, raw := range values {
		for _, part := range strings.Split(raw, ";") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" || strings.HasPrefix(trimmed, prefix) {
				continue
			}
			kept = append(kept, trimmed)
		}
	}
	if len(kept) > 0 {
		h.Set("Cookie", strings.Join(kept, "; "))
	}
}

func boolPtr(v bool) *bool { return &v }
