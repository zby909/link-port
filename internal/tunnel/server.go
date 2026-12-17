// Package tunnel embeds official frps and frpc services for LinkPort 3.0.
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
	"time"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	plugin "github.com/fatedier/frp/pkg/plugin/server"
	"github.com/fatedier/frp/server"
)

// Authorizer validates dynamic frpc sessions and proxy registrations against
// LinkPort's live control-plane state.
type Authorizer interface {
	AuthorizeLogin(user, token, clientAddr string) (ownerKey string, ok bool, reason string)
	AuthorizeNewProxy(user, token, proxyName, proxyType string, customDomains []string, secretKey string, allowUsers []string) (ok bool, reason string)
	OnCloseProxy(user, token, proxyName string)
	AuthorizePing(user, token string) (ok bool, reason string)
	AuthorizeWorkConn(user, token string) (ok bool, reason string)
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

	mu         sync.Mutex
	conns      map[string]net.Conn            // localAddr ("127.0.0.1:port") -> conn
	keyToAddrs map[string]map[string]struct{} // ownerKey -> set of localAddrs
	addrToKey  map[string]string              // localAddr -> ownerKey

	cancel context.CancelFunc
	done   chan struct{}
}

type connTagKey struct{}

type vhostMetaKey struct{}

type vhostMeta struct {
	publicOrigin string
	domain       string
	reqOrigin    string
	isHTMLProbe  bool
}

const maxRewriteHTML = 2 << 20

type chainedReadCloser struct {
	io.Reader
	io.Closer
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

func StartServer(auth Authorizer) (*Server, error) {
	if auth == nil {
		return nil, errors.New("authorizer is required")
	}
	pluginLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen frp plugin: %w", err)
	}
	s := &Server{
		auth:       auth,
		pluginLn:   pluginLn,
		conns:      make(map[string]net.Conn),
		keyToAddrs: make(map[string]map[string]struct{}),
		addrToKey:  make(map[string]string),
		done:       make(chan struct{}),
	}
	s.pluginServer = &http.Server{
		Handler:           http.HandlerFunc(s.handlePlugin),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = s.pluginServer.Serve(pluginLn) }()

	var svc *server.Service
	var bindPort, vhostPort int
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		bindPort, err = freeLoopbackPort()
		if err != nil {
			lastErr = err
			continue
		}
		vhostPort, err = freeLoopbackPort()
		if err != nil || vhostPort == bindPort {
			lastErr = err
			continue
		}
		cfg := &v1.ServerConfig{
			BindAddr:         "127.0.0.1",
			BindPort:         bindPort,
			ProxyBindAddr:    "127.0.0.1",
			VhostHTTPPort:    vhostPort,
			VhostHTTPTimeout: 120,
			Log: v1.LogConfig{
				To:    "console",
				Level: "warn",
			},
			Transport: v1.ServerTransportConfig{
				TCPMux:                  boolPtr(true),
				TCPMuxKeepaliveInterval: 25,
				MaxPoolCount:            16,
				HeartbeatTimeout:        90,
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
	// bind ClientAddress deterministically to the exact TCP socket for instant kick.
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
			if proto := p.In.Header.Get("X-Forwarded-Proto"); proto != "" {
				p.Out.Header.Set("X-Forwarded-Proto", proto)
			} else if p.In.TLS != nil {
				p.Out.Header.Set("X-Forwarded-Proto", "https")
			}
			p.Out.Header.Set("X-Forwarded-Host", p.In.Host)
			p.Out.Header.Del("X-Relay-Public-Host")
			p.Out.Header.Del("X-Relay-Edge-Key")
			if meta, ok := p.In.Context().Value(vhostMetaKey{}).(vhostMeta); ok && meta.isHTMLProbe {
				// Let Go's Transport negotiate gzip transparently so ModifyResponse
				// receives decoded HTML without unknown encodings like br/zstd.
				if p.Out.Header.Get("Range") == "" {
					p.Out.Header.Del("Accept-Encoding")
				}
				if inm := p.Out.Header.Get("If-None-Match"); inm != "" {
					if cleaned, tagged := stripETagTag(inm); tagged {
						p.Out.Header.Set("If-None-Match", cleaned)
					} else {
						// Invalidate pre-fix cached HTML that lacked crossorigin="use-credentials".
						p.Out.Header.Del("If-None-Match")
						p.Out.Header.Del("If-Modified-Since")
					}
				}
			}
		},
		ModifyResponse: modifyVhostResponse,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "本机服务暂时不可达，请确认目标端口已启动", http.StatusBadGateway)
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	go func() {
		defer close(s.done)
		svc.Run(ctx)
	}()

	// Wait briefly until frps vhost and control ports accept connections.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c1, e1 := net.DialTimeout("tcp4", s.bindAddr, 200*time.Millisecond)
		c2, e2 := net.DialTimeout("tcp4", s.vhostAddr, 200*time.Millisecond)
		if e1 == nil {
			_ = c1.Close()
		}
		if e2 == nil {
			_ = c2.Close()
		}
		if e1 == nil && e2 == nil {
			return s, nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return s, nil
}

func (s *Server) trackConn(tag string, raw net.Conn) net.Conn {
	tc := &trackedConn{Conn: raw, tag: tag, owner: s}
	s.mu.Lock()
	s.conns[tag] = tc
	s.mu.Unlock()
	return tc
}

func (s *Server) bindConn(ownerKey, clientAddr string) {
	if ownerKey == "" || clientAddr == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.conns[clientAddr]; !ok {
		return
	}
	if prev := s.addrToKey[clientAddr]; prev != "" && prev != ownerKey {
		if set := s.keyToAddrs[prev]; set != nil {
			delete(set, clientAddr)
			if len(set) == 0 {
				delete(s.keyToAddrs, prev)
			}
		}
	}
	set := s.keyToAddrs[ownerKey]
	if set == nil {
		set = make(map[string]struct{})
		s.keyToAddrs[ownerKey] = set
	}
	set[clientAddr] = struct{}{}
	s.addrToKey[clientAddr] = ownerKey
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
func (s *Server) ServeVhost(w http.ResponseWriter, r *http.Request, publicScheme, domain, stripCookieName string) {
	if publicScheme == "" {
		publicScheme = "https"
	}
	meta := vhostMeta{
		publicOrigin: publicScheme + "://" + domain,
		domain:       domain,
		reqOrigin:    strings.TrimSpace(r.Header.Get("Origin")),
		isHTMLProbe: r.Method == http.MethodGet &&
			!strings.EqualFold(r.Header.Get("Upgrade"), "websocket") &&
			strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html"),
	}
	clone := r.Clone(context.WithValue(r.Context(), vhostMetaKey{}, meta))
	clone.Host = domain
	if stripCookieName != "" {
		stripCookie(clone.Header, stripCookieName)
	}
	s.vhostProxy.ServeHTTP(w, clone)
}

func modifyVhostResponse(res *http.Response) error {
	meta, ok := res.Request.Context().Value(vhostMetaKey{}).(vhostMeta)
	if !ok {
		return nil
	}

	// 1. Reconcile CORS response headers when frpc rewrote Origin to loopback
	// (e.g. http://127.0.0.1:4318) or when same-origin crossorigin="use-credentials"
	// sends Origin: https://<subdomain>.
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

	// 2. Rewrite absolute loopback redirect Location headers back to the public subdomain.
	if loc := res.Header.Get("Location"); loc != "" {
		if fixed, changed := rewriteLoopbackLocation(loc, meta.publicOrigin); changed {
			res.Header.Set("Location", fixed)
		}
	}

	// 3. For 304 Not Modified on HTML probes, keep ETag tagged consistently.
	if res.StatusCode == http.StatusNotModified && meta.isHTMLProbe {
		if etag := res.Header.Get("ETag"); etag != "" {
			res.Header.Set("ETag", tagETag(etag))
		}
		return nil
	}

	// 4. For HTML documents, upgrade same-origin CORS/module tags to
	// crossorigin="use-credentials" so Safari/iOS WebKit sends __Host-lp-app.
	if res.Request.Method != http.MethodGet || res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(mediaType, "text/html") {
		return nil
	}
	enc := strings.ToLower(strings.TrimSpace(res.Header.Get("Content-Encoding")))
	if enc != "" && enc != "identity" && enc != "gzip" {
		return nil
	}

	origBody := res.Body
	prefix, err := io.ReadAll(io.LimitReader(origBody, maxRewriteHTML+1))
	if err != nil {
		return err
	}
	if len(prefix) > maxRewriteHTML {
		res.Body = &chainedReadCloser{
			Reader: io.MultiReader(bytes.NewReader(prefix), origBody),
			Closer: origBody,
		}
		return nil
	}
	_ = origBody.Close()

	rawHTML := prefix
	decompressed := false
	if enc == "gzip" {
		gz, err := gzip.NewReader(bytes.NewReader(prefix))
		if err != nil {
			res.Body = io.NopCloser(bytes.NewReader(prefix))
			return nil
		}
		plain, err := io.ReadAll(io.LimitReader(gz, maxRewriteHTML+1))
		_ = gz.Close()
		if err != nil || len(plain) > maxRewriteHTML {
			res.Body = io.NopCloser(bytes.NewReader(prefix))
			return nil
		}
		rawHTML = plain
		decompressed = true
	}

	rewritten, changed := rewriteHTMLCredentials(rawHTML, meta.domain)
	if etag := res.Header.Get("ETag"); etag != "" {
		res.Header.Set("ETag", tagETag(etag))
	}
	if changed || decompressed {
		res.Body = io.NopCloser(bytes.NewReader(rewritten))
		res.ContentLength = int64(len(rewritten))
		res.Header.Set("Content-Length", strconv.Itoa(len(rewritten)))
		res.Header.Del("Content-Encoding")
		res.Header.Del("Transfer-Encoding")
		return nil
	}
	res.Body = io.NopCloser(bytes.NewReader(prefix))
	return nil
}

// Healthy verifies embedded frps listeners are responsive.
func (s *Server) Healthy() bool {
	c, err := net.DialTimeout("tcp4", s.vhostAddr, 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func (s *Server) Close() error {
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
		s.bindConn(ownerKey, c.ClientAddress)
		writePluginResp(w, true, "")
	case plugin.OpNewProxy:
		var c plugin.NewProxyContent
		if json.Unmarshal(req.Content, &c) != nil {
			writePluginResp(w, false, "invalid proxy payload")
			return
		}
		ok, reason := s.auth.AuthorizeNewProxy(
			c.User.User,
			c.User.Metas["token"],
			c.ProxyName,
			c.ProxyType,
			c.CustomDomains,
			c.Sk,
			c.AllowUsers,
		)
		writePluginResp(w, ok, reason)
	case plugin.OpCloseProxy:
		var c plugin.CloseProxyContent
		if json.Unmarshal(req.Content, &c) == nil {
			s.auth.OnCloseProxy(c.User.User, c.User.Metas["token"], c.ProxyName)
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
