package web

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"linkport/internal/contract"
)

func TestRenderedAssetsVersionCSPAndDOMIntegrity(t *testing.T) {
	h := Handler(http.NotFoundHandler())

	fetch := func(method, path string) (int, http.Header, string) {
		t.Helper()
		req := httptest.NewRequest(method, "http://127.0.0.1"+path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Header(), rec.Body.String()
	}

	code, hdr, htmlBody := fetch("GET", "/")
	if code != http.StatusOK {
		t.Fatalf("GET / = %d", code)
	}
	if !strings.Contains(htmlBody, contract.Version) || strings.Contains(htmlBody, "{{VERSION}}") {
		t.Fatalf("index.html version injection mismatch")
	}
	csp := hdr.Get("Content-Security-Policy")
	if strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("CSP must not contain unsafe-inline: %q", csp)
	}
	if headCode, _, _ := fetch("HEAD", "/"); headCode != http.StatusOK {
		t.Fatalf("HEAD / = %d", headCode)
	}

	jsCode, _, jsBody := fetch("GET", "/app.js")
	if jsCode != http.StatusOK {
		t.Fatalf("GET /app.js = %d", jsCode)
	}
	if !strings.Contains(jsBody, contract.Version) || strings.Contains(jsBody, "{{VERSION}}") {
		t.Fatalf("app.js version injection mismatch")
	}

	// Ensure no inline style=, inline event handlers, or innerHTML assignments.
	if regexp.MustCompile(`(?i)\bstyle\s*=`).MatchString(htmlBody) {
		t.Fatal("index.html contains inline style= attribute")
	}
	if regexp.MustCompile(`(?i)\son[a-z]+\s*=`).MatchString(htmlBody) {
		t.Fatal("index.html contains inline on*= event handler")
	}
	if strings.Contains(jsBody, "innerHTML") || strings.Contains(jsBody, "outerHTML") {
		t.Fatal("app.js must not use innerHTML/outerHTML")
	}

	// Verify every $("...") DOM ID lookup in app.js exists in index.html.
	idRe := regexp.MustCompile(`\bid="([^"]+)"`)
	ids := map[string]bool{}
	for _, m := range idRe.FindAllStringSubmatch(htmlBody, -1) {
		ids[m[1]] = true
	}
	refRe := regexp.MustCompile(`\$\("([^"]+)"\)`)
	for _, m := range refRe.FindAllStringSubmatch(jsBody, -1) {
		if !ids[m[1]] {
			t.Errorf("app.js references missing DOM id %q", m[1])
		}
	}
	pwdTargetRe := regexp.MustCompile(`data-pwd-target="([^"]+)"`)
	pwdTargets := pwdTargetRe.FindAllStringSubmatch(htmlBody, -1)
	if len(pwdTargets) == 0 {
		t.Fatal("expected password visibility toggle controls in index.html")
	}
	for _, m := range pwdTargets {
		if !ids[m[1]] {
			t.Errorf("index.html data-pwd-target references missing DOM id %q", m[1])
		}
	}
}
