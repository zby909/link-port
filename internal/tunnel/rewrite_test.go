package tunnel

import (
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
    <script src="/legacy.js"></script>
    <link rel="icon" href="/favicon.ico">
  </head>
  <body><div id="root"></div></body>
</html>`

	out, changed := rewriteHTMLCredentials([]byte(input), "lp-user-codeup-auto.zby909.top")
	if !changed {
		t.Fatal("expected HTML to be rewritten")
	}
	got := string(out)

	// External preconnect must remain untouched (no use-credentials on third-party origin).
	if !strings.Contains(got, `<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />`) {
		t.Fatalf("external crossorigin tag was unexpectedly modified:\n%s", got)
	}
	// Inline script with < and && must remain byte-for-byte intact.
	if !strings.Contains(got, `var x = 1 < 2 && 3 > 2;`) {
		t.Fatalf("inline script was corrupted:\n%s", got)
	}
	// Vite same-origin module / modulepreload / stylesheet / dev module / manifest must use credentials.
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
	// Classic script and icon link stay untouched.
	if !strings.Contains(got, `<script src="/legacy.js"></script>`) {
		t.Fatalf("classic script was unexpectedly modified:\n%s", got)
	}
	if !strings.Contains(got, `<link rel="icon" href="/favicon.ico">`) {
		t.Fatalf("icon link was unexpectedly modified:\n%s", got)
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
