package tunnel

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	v1 "github.com/fatedier/frp/pkg/config/v1"
)

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom") }
func (errReader) Close() error             { return nil }

func TestHTMLStreamingBypassAndSemRelease(t *testing.T) {
	sem := make(chan struct{}, 1)
	makeReq := func() *http.Request {
		r := httptest.NewRequest("GET", "https://lp-u-app.example.test/", nil)
		return r.WithContext(context.WithValue(r.Context(), vhostMetaKey{}, vhostMeta{
			publicOrigin: "https://lp-u-app.example.test",
			publicScheme: "https",
			domain:       "lp-u-app.example.test",
			htmlSem:      sem,
		}))
	}

	// 1. Unknown-length streaming HTML (uncompressed, identity, upstream gzip) must bypass buffering!
	for _, tc := range []struct {
		name string
		enc  string
	}{
		{"plain", ""},
		{"identity", "identity"},
		{"upstream-gzip", "gzip"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pr, pw := io.Pipe()
			defer pw.Close()
			res := &http.Response{
				StatusCode:    200,
				ContentLength: -1,
				Header:        http.Header{"Content-Type": {"text/html; charset=utf-8"}},
				Body:          pr,
				Request:       makeReq(),
			}
			if tc.enc != "" {
				res.Header.Set("Content-Encoding", tc.enc)
			}
			if err := modifyVhostResponse(res); err != nil {
				t.Fatalf("modifyVhostResponse error: %v", err)
			}
			if res.Body != pr {
				t.Fatal("streaming HTML response body was buffered instead of bypassed")
			}
			if len(sem) != 0 {
				t.Fatal("htmlSem should not be acquired when bypassing streaming HTML")
			}
		})
	}

	// 2. Known-length HTML gzipped by our own plugin (marked with internalCompressedHeader)
	// IS decoded, rewritten, strips internalCompressedHeader, and holds htmlSem until closed!
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte(`<!doctype html><script type="module" src="/app.js"></script>`))
	_ = gw.Close()

	hdr := http.Header{}
	hdr.Set("Content-Type", "text/html")
	hdr.Set("Content-Encoding", "gzip")
	hdr.Set(internalCompressedHeader, "1")
	res := &http.Response{
		StatusCode:    200,
		ContentLength: -1,
		Header:        hdr,
		Body:          io.NopCloser(bytes.NewReader(gzBuf.Bytes())),
		Request:       makeReq(),
	}
	if err := modifyVhostResponse(res); err != nil {
		t.Fatalf("modifyVhostResponse error: %v", err)
	}
	if res.Header.Get(internalCompressedHeader) != "" {
		t.Fatal("internal compressed header leaked to client")
	}
	if len(sem) != 1 {
		t.Fatalf("expected htmlSem held until body is drained/closed, len=%d", len(sem))
	}
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `crossorigin="use-credentials"`) {
		t.Fatalf("expected rewritten script tag, got %q", string(body))
	}
	if len(sem) != 0 {
		t.Fatalf("expected htmlSem released on EOF, len=%d", len(sem))
	}

	// 3. Upstream read error releases htmlSem immediately.
	resErr := &http.Response{
		StatusCode:    200,
		ContentLength: 32,
		Header:        http.Header{"Content-Type": {"text/html"}},
		Body:          errReader{},
		Request:       makeReq(),
	}
	if err := modifyVhostResponse(resErr); err == nil {
		t.Fatal("expected read error")
	}
	if len(sem) != 0 {
		t.Fatalf("htmlSem leaked after read error: len=%d", len(sem))
	}
}

func TestStaticCacheVaryNoTransformAndGzipNoStore(t *testing.T) {
	req := httptest.NewRequest("GET", "https://lp-u-app.example.test/app.js", nil)
	req = req.WithContext(context.WithValue(req.Context(), vhostMetaKey{}, vhostMeta{
		publicOrigin: "https://lp-u-app.example.test",
		publicScheme: "https",
		domain:       "lp-u-app.example.test",
	}))
	hdr := http.Header{}
	hdr.Set("Content-Type", "text/javascript")
	hdr.Set("ETag", `"1"`)
	hdr.Set("Cache-Control", "public, no-transform")
	res := &http.Response{
		StatusCode: 200,
		Header:     hdr,
		Body:       io.NopCloser(strings.NewReader("x")),
		Request:    req,
	}
	if err := modifyVhostResponse(res); err != nil {
		t.Fatal(err)
	}
	if got := res.Header.Get("Cache-Control"); got != "private, no-cache, no-transform" {
		t.Fatalf("unexpected Cache-Control: %q", got)
	}
	if !hasHeaderToken(res.Header.Values("Vary"), "cookie") {
		t.Fatalf("expected Vary: Cookie, got %v", res.Header.Values("Vary"))
	}

	// wrapGzipHandler sets Vary: Accept-Encoding even without gzip request, and
	// skips gzip when upstream sends Cache-Control: no-store on JSON.
	big := strings.Repeat(`{"secret":"value"},`, 200)
	h := wrapGzipHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(big)))
		w.Header().Set(internalCompressedHeader, "1") // spoof attempt must be stripped
		if r.URL.Path == "/secret" {
			w.Header().Set("Cache-Control", "no-store")
		}
		_, _ = io.WriteString(w, big)
	}))

	recNoAE := httptest.NewRecorder()
	h.ServeHTTP(recNoAE, httptest.NewRequest("GET", "http://127.0.0.1/pub", nil))
	if recNoAE.Header().Get("Content-Encoding") != "" {
		t.Fatal("should not gzip without Accept-Encoding: gzip")
	}
	if !hasHeaderToken(recNoAE.Header().Values("Vary"), "accept-encoding") {
		t.Fatalf("expected Vary: Accept-Encoding even when uncompressed, got %v", recNoAE.Header().Values("Vary"))
	}
	if recNoAE.Header().Get(internalCompressedHeader) != "" {
		t.Fatal("spoofed internal compressed header was not stripped")
	}

	reqSecret := httptest.NewRequest("GET", "http://127.0.0.1/secret", nil)
	reqSecret.Header.Set("Accept-Encoding", "gzip")
	recSecret := httptest.NewRecorder()
	h.ServeHTTP(recSecret, reqSecret)
	if recSecret.Header().Get("Content-Encoding") != "" {
		t.Fatal("must not gzip JSON with upstream Cache-Control: no-store")
	}
}

func TestTunedMuxConnectorOpenAfterClose(t *testing.T) {
	cfg := &v1.ClientCommonConfig{ServerAddr: "127.0.0.1", ServerPort: 7000}
	if err := cfg.Complete(); err != nil {
		t.Fatal(err)
	}
	c := newTunedMuxConnector(context.Background(), cfg)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.Open(); err == nil {
		t.Fatal("expected error calling Open after Close")
	}
}
