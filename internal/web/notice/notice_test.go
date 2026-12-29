package notice

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestNavigation(t *testing.T) {
	for _, tc := range []struct {
		method, accept, mode, dest, xhr, upgrade string
		want                                     bool
	}{
		{"GET", "", "", "", "", "", false}, {"GET", "*/*", "", "", "", "", false},
		{"GET", "*/*", "navigate", "document", "", "", true}, {"GET", "", "navigate", "", "", "", true},
		{"GET", "text/HTML, application/json", "", "", "", "", true}, {"GET", "text/html;q=0, application/json", "", "", "", "", false},
		{"GET", "text/html;charset=utf-8; Q=0.0", "navigate", "document", "", "", false},
		{"GET", "text/html;q=0.8,application/xhtml+xml,*/*;q=0.2", "", "", "", "", true},
		{"GET", "text/html", "cors", "", "", "", false}, {"GET", "text/html", "navigate", "iframe", "", "", false},
		{"GET", "text/html", "navigate", "document", "xmlhttprequest", "", false},
		{"GET", "text/html", "navigate", "document", "", "websocket", false},
		{"GET", "application/json; charset=utf-8", "navigate", "document", "", "", false},
		{"GET", "text/event-stream", "navigate", "", "", "", false}, {"GET", "image/svg+xml", "", "image", "", "", false},
		{"POST", "text/html", "navigate", "document", "", "", false}, {"HEAD", "text/html", "navigate", "document", "", "", false},
	} {
		r := httptest.NewRequest(tc.method, "https://service.example.test/", nil)
		for k, v := range map[string]string{"Accept": tc.accept, "Sec-Fetch-Mode": tc.mode, "Sec-Fetch-Dest": tc.dest, "X-Requested-With": tc.xhr, "Upgrade": tc.upgrade} {
			if v != "" {
				r.Header.Set(k, v)
			}
		}
		if got := IsBrowserNavigation(r); got != tc.want {
			t.Errorf("%+v classified as %v", tc, got)
		}
	}
}

func TestNoticeResponse(t *testing.T) {
	const policy = "default-src 'none'; style-src 'self'; img-src 'none'; script-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	for _, status := range []int{401, 403, 404, 429, 502, 503} {
		for _, accept := range []string{"text/html", "application/json"} {
			r := httptest.NewRequest("GET", "https://service.example.test/path?ticket=hidden", nil)
			r.Header.Set("Accept", accept)
			w := httptest.NewRecorder()
			p := Problem{Status: status, Code: "TEST", Title: `<script>test</script>`, Message: `<b>hello & "</b>`}
			p.Write(w, r, "https://portal.example.test")
			h, body := w.Header(), w.Body.String()
			if w.Code != status || h.Get("Cache-Control") != "private, no-store" || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "no-referrer" {
				t.Fatalf("bad headers %d %v", w.Code, h)
			}
			if strings.Contains(body, "hidden") || regexp.MustCompile(`(?i)<(?:style|script|b)\b|\s(?:style|on\w+)\s*=`).MatchString(body) {
				t.Fatalf("unsafe notice %s", body)
			}
			if accept == "text/html" {
				if h.Get("Content-Security-Policy") != policy || !strings.Contains(body, `<link rel="stylesheet" href="/__linkport_notice.css">`) || !strings.Contains(body, `href="https://portal.example.test/"`) || !strings.Contains(body, "&lt;script&gt;") {
					t.Fatalf("bad HTML %v %s", h, body)
				}
				if strings.Contains(body, `href="/path">重新尝试`) != (status == 429 || status == 502 || status == 503) {
					t.Errorf("retry status %d", status)
				}
			} else {
				var d map[string]string
				if !strings.HasPrefix(h.Get("Content-Type"), accept) || json.Unmarshal(w.Body.Bytes(), &d) != nil || d["error"] != p.Message || d["code"] != p.Code || len(d) != 2 {
					t.Fatalf("bad JSON %s", body)
				}
			}
		}
	}
}

func TestSafeRetryAndStylesheet(t *testing.T) {
	for _, bad := range []string{"", "//evil.test", "/\\evil.test", "javascript:alert(1)", "https://evil.test/", "/%2Fevil.test", "/%5cevil.test", "/a%0db", "/\t/evil.test"} {
		if got := SafeNextPath(bad); got != "/" {
			t.Errorf("accepted %q", bad)
		}
	}
	if got := SafeNextPath("/dashboard?q=1&x=2"); got != "/dashboard?q=1&x=2" {
		t.Fatalf("unsafe change to SSO path %q", got)
	}
	p := Problem{Status: 429}
	for _, path := range []string{"//evil.test/", "/%2fevil.test/", "/folder/..//evil.test", "/__linkport_auth?ticket=secret"} {
		r := httptest.NewRequest("GET", "https://app.example.test"+path, nil)
		r.Header.Set("Accept", "text/html")
		_, body := p.Render(r, "javascript:alert(1)")
		if !strings.Contains(string(body), `href="/">重新尝试`) || strings.Contains(string(body), "javascript:") || strings.Contains(string(body), "secret") {
			t.Errorf("unsafe links %s", body)
		}
	}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		w := httptest.NewRecorder()
		ServeCSS(w, httptest.NewRequest(method, Stylesheet, nil))
		if w.Code != 200 || (w.Body.Len() == 0) != (method == http.MethodHead) || w.Header().Get("Cache-Control") != "public, max-age=3600" || w.Header().Get("Content-Type") != "text/css; charset=utf-8" {
			t.Fatalf("invalid CSS %s: %v", method, w.Header())
		}
	}
}
