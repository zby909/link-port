package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	cliplugin "github.com/fatedier/frp/pkg/plugin/client"

	"linkport/internal/contract"
	"linkport/internal/web/notice"
)

type fallbackBody struct {
	io.Reader
	closed bool
}

func (b *fallbackBody) Close() error { b.closed = true; return nil }

func TestProxyErrorNoticeAndHeaderIsolation(t *testing.T) {
	for _, accept := range []string{"text/html", "application/json", "text/event-stream"} {
		r := httptest.NewRequest("GET", "https://app.example.test/retry", nil)
		r = r.WithContext(context.WithValue(r.Context(), vhostMetaKey{}, vhostMeta{publicBase: "https://portal.example.test", localPort: 44881, trustProxyError: true}))
		r.Header.Set("Accept", accept)
		body := &fallbackBody{Reader: strings.NewReader("sensitive fallback 127.0.0.1:44881")}
		res := &http.Response{Request: r, StatusCode: 502, Header: make(http.Header), Body: body, Trailer: make(http.Header), TransferEncoding: []string{"chunked"}}
		res.Header.Set(proxyErrorHeader, contract.CodeTargetUnreachable)
		res.Header.Set("ETag", "invalid")
		res.Header.Set("Content-Encoding", "gzip")
		res.Header.Set("Set-Cookie", "stale=1")
		res.Header.Set("Content-Length", "7")
		if err := modifyVhostResponse(res); err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if err != nil || !body.closed || len(res.TransferEncoding) != 0 || res.Trailer != nil || int64(len(b)) != res.ContentLength {
			t.Fatal("stale body or length")
		}
		for _, name := range []string{proxyErrorHeader, "Content-Encoding", "ETag", "Set-Cookie"} {
			if res.Header.Get(name) != "" {
				t.Errorf("leaked %s", name)
			}
		}
		w := httptest.NewRecorder()
		vhostError(w, r, errors.New("connect to private-host:44881 failed"))
		if w.Code != 502 {
			t.Fatalf("unexpected proxy failure %d", w.Code)
		}
		check := func(h http.Header, text, title, code string) {
			t.Helper()
			if h.Get("Cache-Control") != "private, no-store" || strings.Contains(text, "44881") || strings.Contains(text, "private-host") || strings.Contains(text, "127.0.0.1") {
				t.Fatalf("unsafe error %s", text)
			}
			if accept == "text/html" {
				if h.Get("Content-Security-Policy") != notice.CSP || !strings.Contains(text, title) || !strings.Contains(text, "https://portal.example.test/") {
					t.Fatalf("bad notice %s", text)
				}
			} else if !strings.Contains(text, `"code":"`+code+`"`) {
				t.Fatalf("bad error %s", text)
			}
		}
		check(res.Header, string(b), "暂时无法连接本机应用", contract.CodeTargetUnreachable)
		check(w.Header(), w.Body.String(), "隧道连接异常", contract.CodeTunnelProxyError)
	}
}

func TestLegacyPublisherProxyErrorIsUntrusted(t *testing.T) {
	for _, tc := range []struct {
		trust  bool
		status int
		marker string
	}{
		{false, 502, contract.CodeTargetUnreachable},
		{true, 503, contract.CodeTargetUnreachable},
		{true, 502, "unexpected"},
	} {
		r := httptest.NewRequest("GET", "https://app.example.test/", nil)
		r.Header.Set("Accept", "text/html")
		r = r.WithContext(context.WithValue(r.Context(), vhostMetaKey{}, vhostMeta{trustProxyError: tc.trust}))
		body := &fallbackBody{Reader: strings.NewReader("application response")}
		res := &http.Response{Request: r, StatusCode: tc.status, Body: body, Header: make(http.Header)}
		res.Header.Set(proxyErrorHeader, tc.marker)
		res.Header.Set(internalCompressedHeader, "1")
		res.Header.Set("ETag", `"original"`)
		if err := modifyVhostResponse(res); err != nil {
			t.Fatal(err)
		}
		if body.closed || res.Body != body || res.StatusCode != tc.status || res.Header.Get("ETag") != `"original"` || res.Header.Get("Content-Security-Policy") != "" || res.Header.Get(proxyErrorHeader) != "" || res.Header.Get(internalCompressedHeader) != "" {
			t.Fatalf("modified untrusted response for %+v: %v", tc, res.Header)
		}
		_ = res.Body.Close()
	}
}

type lateTrailerBody struct {
	io.Reader
	res *http.Response
}

func (b lateTrailerBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if err == io.EOF {
		b.res.Trailer.Set(internalCompressedHeader, "1")
		b.res.Trailer.Set(proxyErrorHeader, contract.CodeTargetUnreachable)
		b.res.Trailer.Set("X-App-Trailer", "ok")
	}
	return n, err
}

func TestVhostStripsInternalTrailers(t *testing.T) {
	r := httptest.NewRequest("GET", "https://site.example.test/", nil)
	r = r.WithContext(context.WithValue(r.Context(), vhostMetaKey{}, vhostMeta{trustProxyError: true}))
	res := &http.Response{Request: r, StatusCode: 200, Header: make(http.Header), Trailer: make(http.Header), TransferEncoding: []string{"chunked"}}
	res.Body = io.NopCloser(lateTrailerBody{strings.NewReader("data"), res})
	for _, h := range []http.Header{res.Header, res.Trailer} {
		h.Set(internalCompressedHeader, "1")
		h.Set(proxyErrorHeader, contract.CodeTargetUnreachable)
	}
	if err := modifyVhostResponse(res); err != nil {
		t.Fatal(err)
	}
	for _, h := range []http.Header{res.Header, res.Trailer} {
		if len(h.Values(internalCompressedHeader))+len(h.Values(proxyErrorHeader)) != 0 {
			t.Fatalf("leaked initial marker %v", h)
		}
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil || string(b) != "data" || len(res.Trailer) != 1 || res.Trailer.Get("X-App-Trailer") != "ok" {
		t.Fatalf("bad trailers %v", res.Trailer)
	}
}

func TestApplicationCannotMarkProxyErrors(t *testing.T) {
	for _, code := range []int{103, 200, 502, 503} {
		w := httptest.NewRecorder()
		gw := &gzipResponseWriter{ResponseWriter: w}
		gw.Header().Set(proxyErrorHeader, contract.CodeTargetUnreachable)
		gw.WriteHeader(code)
		if w.Result().Header.Get(proxyErrorHeader) != "" {
			t.Fatal("gzip writer preserved internal marker")
		}
	}
}

// Capture informational responses separately, as the real net/http server does.
type hintsRecorder struct {
	*httptest.ResponseRecorder
	early http.Header
}

func (w *hintsRecorder) WriteHeader(code int) {
	if code == http.StatusEarlyHints {
		w.early = w.Header().Clone()
		return
	}
	w.ResponseRecorder.WriteHeader(code)
}

func TestDesktopProxyMarkerAndFallback(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(proxyErrorHeader, contract.CodeTargetUnreachable)
		w.Header().Set(internalCompressedHeader, "1")
		w.Header().Set("Link", "</app.css>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Add("Trailer", proxyErrorHeader)
		w.Header().Add("Trailer", internalCompressedHeader)
		w.Header().Add("Trailer", "X-App-Trailer")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, "app error")
		w.Header().Set(proxyErrorHeader, contract.CodeTargetUnreachable)
		w.Header().Set(internalCompressedHeader, "1")
		w.Header().Set("X-App-Trailer", "ok")
	}))
	defer app.Close()
	var pc cliplugin.PluginContext
	plugin, err := newHTTPGzipPlugin(pc, &httpGzipPluginOptions{LocalPort: app.Listener.Addr().(*net.TCPAddr).Port})
	if err != nil {
		t.Fatal(err)
	}
	defer plugin.Close()
	p := plugin.(*httpGzipPlugin)
	for _, method := range []string{"GET", "POST"} {
		r := httptest.NewRequest(method, "http://site.example.test/", nil)
		w := &hintsRecorder{ResponseRecorder: httptest.NewRecorder()}
		p.srv.Handler.ServeHTTP(w, r)
		res := w.Result()
		for _, h := range []http.Header{w.early, res.Header, res.Trailer} {
			if h.Get(internalCompressedHeader) != "" || h.Get(proxyErrorHeader) != "" {
				t.Fatalf("%s leaked %v", method, h)
			}
		}
		if w.early.Get("Link") == "" || res.Trailer.Get("X-App-Trailer") != "ok" || w.Code != 502 || w.Body.String() != "app error" {
			t.Fatalf("%s proxy headers: hints %v, response %v, trailers %v, body %q", method, w.early, res.Header, res.Trailer, w.Body.String())
		}
	}
	// Test exactly what an older Portal receives from the Desktop plugin.
	p.transport.CloseIdleConnections()
	p.transport.DialContext = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("dial tcp 127.0.0.1:44881: sensitive")
	}
	for _, method := range []string{"GET", "POST"} {
		r := httptest.NewRequest(method, "http://site.example.test/", nil)
		r.Header.Set("Accept-Encoding", "gzip")
		w := httptest.NewRecorder()
		p.srv.Handler.ServeHTTP(w, r)
		if w.Code != 502 || w.Header().Get(proxyErrorHeader) != contract.CodeTargetUnreachable || w.Header().Get("Content-Encoding") != "" || w.Body.String() != "本机服务暂时不可达，请确认目标端口已启动\n" {
			t.Fatalf("%s fallback: %d %v %q", method, w.Code, w.Header(), w.Body.String())
		}
	}
}
