package tunnel

import (
	"bytes"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"

	"golang.org/x/net/html"
)

const htmlETagSuffix = "-lpcred1"

// rewriteHTMLCredentials upgrades same-origin <script> and <link> elements that
// use CORS/module fetches to crossorigin="use-credentials".
//
// External URLs (e.g. fonts.gstatic.com, CDNs) are left strictly untouched.
// Respects <base href="..."> and compares full scheme + host + port origin.
func rewriteHTMLCredentials(body []byte, publicScheme, domain string) ([]byte, bool) {
	if publicScheme == "" {
		publicScheme = "https"
	}
	pageOrigin, err := url.Parse(publicScheme + "://" + domain + "/")
	if err != nil || pageOrigin.Hostname() == "" {
		return body, false
	}
	baseURL := pageOrigin
	baseSeen := false

	z := html.NewTokenizer(bytes.NewReader(body))
	var out bytes.Buffer
	out.Grow(len(body) + 128)
	changed := false

	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			if z.Err() != io.EOF {
				return body, false
			}
			break
		}
		raw := append([]byte(nil), z.Raw()...)
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			out.Write(raw)
			continue
		}
		tok := z.Token()
		if tok.Data == "base" && !baseSeen {
			for _, a := range tok.Attr {
				if a.Namespace == "" && a.Key == "href" {
					if resolved, ok := resolveRef(pageOrigin, a.Val); ok {
						baseURL = resolved
						baseSeen = true
					}
					break
				}
			}
			out.Write(raw)
			continue
		}
		if tok.Data != "script" && tok.Data != "link" {
			out.Write(raw)
			continue
		}
		if updateTagCredentials(&tok, pageOrigin, baseURL) {
			out.WriteString(tok.String())
			changed = true
		} else {
			out.Write(raw)
		}
	}
	if !changed {
		return body, false
	}
	return out.Bytes(), true
}

func resolveRef(base *url.URL, rawRef string) (*url.URL, bool) {
	ref := strings.TrimSpace(rawRef)
	if ref == "" || strings.HasPrefix(ref, "#") {
		return nil, false
	}
	u, err := url.Parse(ref)
	if err != nil {
		return nil, false
	}
	if u.Scheme != "" && !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return nil, false
	}
	resolved := base.ResolveReference(u)
	if resolved == nil || (!strings.EqualFold(resolved.Scheme, "http") && !strings.EqualFold(resolved.Scheme, "https")) {
		return nil, false
	}
	return resolved, true
}

func normalizedPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func sameURLOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		normalizedPort(a) == normalizedPort(b)
}

func updateTagCredentials(tok *html.Token, pageOrigin, baseURL *url.URL) bool {
	var (
		refAttr  string
		typeVal  string
		relVal   string
		crossIdx = -1
		crossVal string
	)
	for i, a := range tok.Attr {
		if a.Namespace != "" {
			continue
		}
		switch a.Key {
		case "src":
			if tok.Data == "script" {
				refAttr = a.Val
			}
		case "href":
			if tok.Data == "link" {
				refAttr = a.Val
			}
		case "type":
			typeVal = a.Val
		case "rel":
			relVal = a.Val
		case "crossorigin":
			crossIdx = i
			crossVal = a.Val
		}
	}
	resolved, ok := resolveRef(baseURL, refAttr)
	if !ok || !sameURLOrigin(resolved, pageOrigin) {
		return false
	}

	needsCreds := false
	if crossIdx >= 0 {
		v := strings.ToLower(strings.TrimSpace(crossVal))
		if v == "" || v == "anonymous" {
			needsCreds = true
		}
	} else if tok.Data == "script" {
		if strings.EqualFold(strings.TrimSpace(typeVal), "module") {
			needsCreds = true
		}
	} else if tok.Data == "link" {
		for _, field := range strings.Fields(strings.ToLower(relVal)) {
			if field == "modulepreload" || field == "manifest" {
				needsCreds = true
				break
			}
		}
	}
	if !needsCreds {
		return false
	}
	if crossIdx >= 0 {
		tok.Attr[crossIdx].Val = "use-credentials"
	} else {
		tok.Attr = append(tok.Attr, html.Attribute{Key: "crossorigin", Val: "use-credentials"})
	}
	return true
}

func isLoopbackOrigin(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "*" || raw == "null" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	return isLoopbackHost(u.Hostname())
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func rewriteLoopbackLocation(loc, publicOrigin string) (string, bool) {
	loc = strings.TrimSpace(loc)
	if loc == "" || publicOrigin == "" {
		return loc, false
	}
	u, err := url.Parse(loc)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !isLoopbackHost(u.Hostname()) {
		return loc, false
	}
	pub, err := url.Parse(publicOrigin)
	if err != nil || pub.Scheme == "" || pub.Host == "" {
		return loc, false
	}
	u.Scheme = pub.Scheme
	u.Host = pub.Host
	return u.String(), true
}

func tagETag(etag string) string {
	etag = strings.TrimSpace(etag)
	if etag == "" || !strings.HasSuffix(etag, `"`) || strings.Contains(etag, htmlETagSuffix+`"`) {
		return etag
	}
	return etag[:len(etag)-1] + htmlETagSuffix + `"`
}

func stripETagTag(inm string) (string, bool) {
	if !strings.Contains(inm, htmlETagSuffix+`"`) {
		return "", false
	}
	return strings.ReplaceAll(inm, htmlETagSuffix+`"`, `"`), true
}

func appendVary(h http.Header, token string) {
	for _, existing := range h.Values("Vary") {
		for _, part := range strings.Split(existing, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return
			}
		}
	}
	h.Add("Vary", token)
}

func hasHeaderToken(values []string, want string) bool {
	for _, line := range values {
		for _, tok := range strings.Split(line, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), want) {
				return true
			}
		}
	}
	return false
}

// IsWebSocketUpgrade reports whether r is a well-formed HTTP/1.1 WebSocket upgrade request.
func IsWebSocketUpgrade(r *http.Request) bool {
	if r == nil || r.Method != http.MethodGet {
		return false
	}
	return hasHeaderToken(r.Header.Values("Connection"), "upgrade") &&
		hasHeaderToken(r.Header.Values("Upgrade"), "websocket")
}

// HasUnsupportedUpgrade reports whether r attempts a non-WebSocket protocol upgrade.
func HasUnsupportedUpgrade(r *http.Request) bool {
	if r == nil {
		return false
	}
	upgrades := r.Header.Values("Upgrade")
	if len(upgrades) == 0 {
		return false
	}
	return !IsWebSocketUpgrade(r)
}

// acceptsGzip reports whether any Accept-Encoding header permits gzip (q > 0).
func acceptsGzip(values []string) bool {
	for _, line := range values {
		for _, part := range strings.Split(line, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			enc, params, hasParams := strings.Cut(part, ";")
			if !strings.EqualFold(strings.TrimSpace(enc), "gzip") {
				continue
			}
			if !hasParams {
				return true
			}
			q := 1.0
			valid := true
			for _, kv := range strings.Split(params, ";") {
				k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
				if !ok || !strings.EqualFold(strings.TrimSpace(k), "q") {
					continue
				}
				parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
				if err != nil {
					valid = false
					break
				}
				q = parsed
			}
			if valid && q > 0 {
				return true
			}
		}
	}
	return false
}

// forcePrivateNoStore ensures authenticated private subdomain responses are never
// cached by shared CDNs/proxies (e.g. Cloudflare) and cannot clear unrelated state.
func forcePrivateNoStore(h http.Header) {
	setPrivateCacheControl(h, "private, no-store")
}

func setPrivateCacheControl(h http.Header, value string) {
	h.Set("Cache-Control", value)
	h.Del("Pragma")
	h.Del("Expires")
	h.Del("Surrogate-Control")
	h.Del("CDN-Cache-Control")
	h.Del("Cloudflare-CDN-Cache-Control")
	h.Del("Clear-Site-Data")
}

// canPrivateRevalidate reports whether an authenticated static asset response
// may use "private, no-cache" instead of "private, no-store". Shared CDNs remain
// forbidden from caching it, and browsers must still revalidate through LinkPort's
// auth check on every load so logged-out/revoked users receive 401 instead of 304.
func canPrivateRevalidate(res *http.Response, upstreamNoStore bool) bool {
	if res == nil || res.Request == nil || upstreamNoStore {
		return false
	}
	if res.Request.Method != http.MethodGet && res.Request.Method != http.MethodHead {
		return false
	}
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusNotModified {
		return false
	}
	if len(res.Header.Values("Set-Cookie")) > 0 {
		return false
	}
	if strings.TrimSpace(res.Header.Get("ETag")) == "" && strings.TrimSpace(res.Header.Get("Last-Modified")) == "" {
		return false
	}
	ct := strings.TrimSpace(res.Header.Get("Content-Type"))
	if ct != "" {
		mt, _, err := mime.ParseMediaType(ct)
		if err != nil {
			return false
		}
		return isStaticAssetMediaType(mt)
	}
	// Some servers omit Content-Type on 304 Not Modified responses.
	if res.StatusCode == http.StatusNotModified {
		return isStaticAssetExt(path.Ext(res.Request.URL.Path))
	}
	return false
}

func isStaticAssetMediaType(mt string) bool {
	mt = strings.ToLower(strings.TrimSpace(mt))
	switch mt {
	case "text/javascript", "application/javascript", "application/x-javascript",
		"text/css", "application/wasm",
		"application/font-woff", "application/font-woff2":
		return true
	}
	return strings.HasPrefix(mt, "font/") || strings.HasPrefix(mt, "image/")
}

func isStaticAssetExt(ext string) bool {
	switch strings.ToLower(ext) {
	case ".js", ".mjs", ".cjs", ".css", ".wasm",
		".woff", ".woff2", ".ttf", ".otf",
		".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".ico":
		return true
	}
	return false
}

// sanitizeSubdomainSetCookies prevents an upstream app from overwriting reserved
// LinkPort auth cookies or scoping cookies to a parent/other domain.
func sanitizeSubdomainSetCookies(h http.Header, domain string, reserved []string) {
	rawHeaders := h.Values("Set-Cookie")
	if len(rawHeaders) == 0 {
		return
	}
	h.Del("Set-Cookie")
	domain = strings.ToLower(strings.TrimSpace(domain))
	for _, raw := range rawHeaders {
		if sanitized, ok := sanitizeOneSetCookie(raw, domain, reserved); ok {
			h.Add("Set-Cookie", sanitized)
		}
	}
}

func sanitizeOneSetCookie(raw, domain string, reserved []string) (string, bool) {
	parts := strings.Split(raw, ";")
	if len(parts) == 0 {
		return "", false
	}
	nameVal := strings.TrimSpace(parts[0])
	eq := strings.IndexByte(nameVal, '=')
	if eq <= 0 {
		return "", false
	}
	name := strings.TrimSpace(nameVal[:eq])
	for _, r := range reserved {
		if strings.EqualFold(name, r) {
			return "", false
		}
	}
	kept := make([]string, 0, len(parts))
	kept = append(kept, nameVal)
	for _, attr := range parts[1:] {
		trimmed := strings.TrimSpace(attr)
		if trimmed == "" {
			continue
		}
		k, v, hasEq := strings.Cut(trimmed, "=")
		if hasEq && strings.EqualFold(strings.TrimSpace(k), "domain") {
			cookieDomain := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(v), "."))
			if cookieDomain == "" || cookieDomain != domain {
				// Reject cross-subdomain / parent-domain cookie scoping.
				return "", false
			}
			// Drop redundant exact-host Domain= so cookie stays strictly Host-only.
			continue
		}
		kept = append(kept, trimmed)
	}
	return strings.Join(kept, "; "), true
}
