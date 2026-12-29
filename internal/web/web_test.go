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
	if !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "style-src 'self'") || strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("expected strict console CSP, got %q", csp)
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

	qrCode, qrHeaders, qrBody := fetch("GET", "/qr.js")
	qrScript := strings.Index(htmlBody, `<script defer src="/qr.js"></script>`)
	appScript := strings.Index(htmlBody, `<script defer src="/app.js"></script>`)
	if qrCode != 200 || !strings.Contains(qrHeaders.Get("Content-Type"), "javascript") || qrHeaders.Get("Content-Security-Policy") != csp || qrScript < 0 || appScript <= qrScript {
		t.Fatalf("QR script missing, out of order or unsafe: %d %v", qrCode, qrHeaders)
	}
	if !strings.Contains(qrBody, "createElementNS") || !strings.Contains(qrBody, "http://www.w3.org/2000/svg") || strings.Contains(qrBody, "fetch(") {
		t.Fatal("QR must be generated locally with SVG DOM APIs")
	}
	jsBody += "\n" + qrBody
	if regexp.MustCompile(`(?i)\.setAttribute\(\s*["'](?:style|on\w+)["']|\.style\s*[.=]`).MatchString(jsBody) {
		t.Fatal("unsafe dynamic styles or event attributes")
	}

	// Ensure no inline style=, inline event handlers, or innerHTML assignments.
	if regexp.MustCompile(`(?i)\bstyle\s*=`).MatchString(htmlBody) {
		t.Fatal("index.html contains inline style= attribute")
	}
	if regexp.MustCompile(`(?i)\son[a-z]+\s*=`).MatchString(htmlBody) {
		t.Fatal("index.html contains inline on*= event handler")
	}
	if strings.Contains(jsBody, "innerHTML") || strings.Contains(jsBody, "outerHTML") {
		t.Fatal("console scripts must not use innerHTML/outerHTML")
	}

	dialog := regexp.MustCompile(`(?s)<dialog\b[^>]*\bid="dialog"[^>]*>(.*?)</dialog>`).FindString(htmlBody)
	qrPanel := regexp.MustCompile(`(?s)<section\b[^>]*\bid="qrView"[^>]*\bhidden[^>]*>.*?</section>`).FindString(dialog)
	for _, id := range []string{"qrView", "qrBox", "qrTitle", "qrUrl", "copyQrUrl"} {
		attr := `id="` + id + `"`
		if !strings.Contains(qrPanel, attr) || strings.Count(htmlBody, attr) != 1 {
			t.Errorf("missing or duplicated QR element %s", id)
		}
	}
	if !strings.Contains(qrPanel, "扫码访问时仍需登录有权限的 LinkPort 账号") {
		t.Fatal("missing QR login notice")
	}
	panel := regexp.MustCompile(`(?s)<section\b[^>]*\bid="diagnoseView"[^>]*\bhidden[^>]*>.*?</section>`).FindString(dialog)
	for _, id := range []string{"diagnoseView", "diagnoseResult", "diagnoseRetry", "diagnoseCopy"} {
		attr := `id="` + id + `"`
		if !strings.Contains(panel, attr) || strings.Count(htmlBody, attr) != 1 {
			t.Errorf("expected exactly one #%s inside the hidden diagnostic panel", id)
		}
	}
	for _, label := range []string{"重新检测", "复制诊断摘要"} {
		if !strings.Contains(panel, label) {
			t.Errorf("missing diagnostic action %s", label)
		}
	}
	if regexp.MustCompile(`(?i)<style\b|<script\b[^>]*>\s*[^<\s]`).MatchString(htmlBody) {
		t.Fatal("inline scripts or styles bypass the external asset policy")
	}
	cssCode, _, css := fetch("GET", "/style.css")
	if cssCode != http.StatusOK || !strings.Contains(css, "#diagnoseView") || !strings.Contains(css, "#diagnoseResult") || !strings.Contains(css, "#qrBox svg") || !strings.Contains(css, "#qrView") {
		t.Fatal("missing diagnostic or QR panel stylesheet")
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
