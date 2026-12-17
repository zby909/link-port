package tunnel

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRewriteHTMLCredentialsViteDocument(t *testing.T) {
	const input = `<!doctype html>
<html lang="zh-CN">
  <head>
    <meta charset="UTF-8" />
    <script>
      (function () {
        var x = 1 < 2 && 3 > 2;
        if (x) document.documentElement.classList.add('dark');
      })();
    </script>
    <link rel="preconnect" href="https://fonts.googleapis.com" />
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
    <script type="module" crossorigin src="/assets/index-Br8NOrdq.js"></script>
    <link rel="modulepreload" crossorigin href="/assets/vendor-react-C_JW_Gx2.js">
    <link rel="stylesheet" crossorigin href="/assets/index-CFbO9NnB.css">
    <script type="module" src="/src/main.tsx"></script>
    <link rel="manifest" href="/manifest.webmanifest">
    <script type="module" crossorigin src="http://lp-user-codeup-auto.zby909.top/wrong-scheme.js"></script>
    <script type="module" crossorigin src="https://lp-user-codeup-auto.zby909.top:8443/wrong-port.js"></script>
    <script src="/legacy.js"></script>
    <link rel="icon" href="/favicon.ico">
  </head>
  <body><div id="root"></div></body>
</html>`

	out, changed := rewriteHTMLCredentials([]byte(input), "https", "lp-user-codeup-auto.zby909.top")
	if !changed {
		t.Fatal("expected HTML to be rewritten")
	}
	got := string(out)

	// External & mismatched scheme/port tags must remain untouched.
	for _, untouched := range []string{
		`<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />`,
		`<script type="module" crossorigin src="http://lp-user-codeup-auto.zby909.top/wrong-scheme.js">`,
		`<script type="module" crossorigin src="https://lp-user-codeup-auto.zby909.top:8443/wrong-port.js">`,
		`<script src="/legacy.js"></script>`,
		`<link rel="icon" href="/favicon.ico">`,
	} {
		if !strings.Contains(got, untouched) {
			t.Fatalf("tag should not have been modified (%q):\n%s", untouched, got)
		}
	}
	if !strings.Contains(got, `var x = 1 < 2 && 3 > 2;`) {
		t.Fatalf("inline script was corrupted:\n%s", got)
	}
	for _, want := range []string{
		`<script type="module" crossorigin="use-credentials" src="/assets/index-Br8NOrdq.js">`,
		`<link rel="modulepreload" crossorigin="use-credentials" href="/assets/vendor-react-C_JW_Gx2.js">`,
		`<link rel="stylesheet" crossorigin="use-credentials" href="/assets/index-CFbO9NnB.css">`,
		`<script type="module" src="/src/main.tsx" crossorigin="use-credentials">`,
		`<link rel="manifest" href="/manifest.webmanifest" crossorigin="use-credentials">`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing expected rewritten tag %q in:\n%s", want, got)
		}
	}
}

func TestRewriteHTMLRespectsExternalBaseHref(t *testing.T) {
	const input = `<!doctype html><html><head><base href="https://cdn.example.net/app/"><script type="module" crossorigin src="main.js"></script></head><body></body></html>`
	out, changed := rewriteHTMLCredentials([]byte(input), "https", "lp-user-app.zby909.top")
	if changed || string(out) != input {
		t.Fatalf("relative ref resolved against external <base href> should not be rewritten: %s", string(out))
	}
}

func TestSanitizeSubdomainSetCookiesAndUpgrades(t *testing.T) {
	h := http.Header{}
	h.Add("Set-Cookie", "app_sid=ok123; Path=/; HttpOnly")
	h.Add("Set-Cookie", "__Host-lp-app=evil; Path=/; Secure")
	h.Add("Set-Cookie", "__Host-linkport=evil2; Path=/; Secure")
	h.Add("Set-Cookie", "parent=bad; Domain=.zby909.top; Path=/")
	h.Add("Set-Cookie", "other=bad; Domain=lp-other.zby909.top; Path=/")
	h.Add("Set-Cookie", "same=good; Domain=lp-u-app.zby909.top; Path=/; SameSite=Lax")

	sanitizeSubdomainSetCookies(h, "lp-u-app.zby909.top", []string{"__Host-linkport", "__Host-lp-app"})
	got := h.Values("Set-Cookie")
	if len(got) != 2 {
		t.Fatalf("expected 2 safe cookies, got %v", got)
	}
	if !strings.HasPrefix(got[0], "app_sid=ok123") || !strings.HasPrefix(got[1], "same=good") || strings.Contains(strings.ToLower(got[1]), "domain=") {
		t.Fatalf("unexpected sanitized cookies: %v", got)
	}

	reqWS := httptest.NewRequest("GET", "https://lp-u-app.zby909.top/ws", nil)
	reqWS.Header.Set("Connection", "keep-alive, Upgrade")
	reqWS.Header.Set("Upgrade", "WebSocket")
	if !IsWebSocketUpgrade(reqWS) || HasUnsupportedUpgrade(reqWS) {
		t.Fatal("expected valid WebSocket upgrade detection")
	}
	reqH2C := httptest.NewRequest("GET", "https://lp-u-app.zby909.top/", nil)
	reqH2C.Header.Set("Connection", "Upgrade")
	reqH2C.Header.Set("Upgrade", "h2c")
	if IsWebSocketUpgrade(reqH2C) || !HasUnsupportedUpgrade(reqH2C) {
		t.Fatal("expected h2c upgrade to be flagged as unsupported")
	}
}

func TestRewriteHelpers(t *testing.T) {
	if !isLoopbackOrigin("http://127.0.0.1:4318") || !isLoopbackOrigin("http://localhost:5173") || !isLoopbackOrigin("http://[::1]:4318") {
		t.Fatal("expected loopback origins to match")
	}
	if isLoopbackOrigin("*") || isLoopbackOrigin("https://example.com") || isLoopbackOrigin("") {
		t.Fatal("unexpected non-loopback origin matched")
	}

	loc, ok := rewriteLoopbackLocation("http://127.0.0.1:4318/login?next=%2F", "https://lp-u-app.zby909.top")
	if !ok || loc != "https://lp-u-app.zby909.top/login?next=%2F" {
		t.Fatalf("unexpected rewritten location: %v %q", ok, loc)
	}
	if _, ok := rewriteLoopbackLocation("https://github.com/login", "https://lp-u-app.zby909.top"); ok {
		t.Fatal("external redirect should not be rewritten")
	}

	tagged := tagETag(`W/"63d-1a281b6707a"`)
	if tagged != `W/"63d-1a281b6707a-lpcred1"` {
		t.Fatalf("unexpected tagged ETag: %s", tagged)
	}
	cleaned, ok := stripETagTag(tagged)
	if !ok || cleaned != `W/"63d-1a281b6707a"` {
		t.Fatalf("unexpected stripped ETag: %v %s", ok, cleaned)
	}
	if _, ok := stripETagTag(`W/"63d-1a281b6707a"`); ok {
		t.Fatal("untagged ETag should not report tagged=true")
	}
}
