package tunnel

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

const htmlETagSuffix = "-lpcred1"

// rewriteHTMLCredentials upgrades same-origin <script> and <link> elements that
// use CORS/module fetches to crossorigin="use-credentials".
//
// Why: Vite and other modern bundlers emit bare `crossorigin` (= anonymous) on
// `<script type="module">`, `<link rel="modulepreload">`, and `<link rel="stylesheet">`.
// WebKit/Safari (iOS Safari, iOS Chrome, iOS WeChat — WebKit Bug #171566) and
// Vite's modulepreload polyfill omit cookies on `crossorigin="anonymous"`, causing
// LinkPort's `__Host-lp-app` cookie auth to reject the JS/CSS bundle with 401 and
// produce a blank white screen on mobile while desktop Chrome succeeds.
//
// External URLs (e.g. fonts.gstatic.com, CDNs) are left strictly untouched.
func rewriteHTMLCredentials(body []byte, domain string) ([]byte, bool) {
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
		if tok.Data != "script" && tok.Data != "link" {
			out.Write(raw)
			continue
		}
		if updateTagCredentials(&tok, domain) {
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

func updateTagCredentials(tok *html.Token, domain string) bool {
	var (
		refAttr       string
		typeVal       string
		relVal        string
		crossIdx      = -1
		crossVal      string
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
	if !isSameOriginRef(refAttr, domain) {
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

func isSameOriginRef(rawRef, domain string) bool {
	ref := strings.TrimSpace(rawRef)
	if ref == "" || strings.HasPrefix(ref, "#") {
		return false
	}
	if strings.HasPrefix(ref, "//") {
		u, err := url.Parse("https:" + ref)
		return err == nil && domain != "" && strings.EqualFold(u.Hostname(), domain)
	}
	u, err := url.Parse(ref)
	if err != nil {
		return false
	}
	if u.Scheme != "" {
		if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
			return false
		}
		return domain != "" && strings.EqualFold(u.Hostname(), domain)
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
