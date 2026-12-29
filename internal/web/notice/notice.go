// Package notice renders only LinkPort's own gateway responses.
package notice

import (
	"encoding/json"
	"fmt"
	"html"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const Stylesheet = "/__linkport_notice.css"
const CSP = "default-src 'none'; style-src 'self'; img-src 'none'; script-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

const css = `:root{color-scheme:light;font:16px/1.65 system-ui,"PingFang SC","Microsoft YaHei",sans-serif;color:#172e27;background:#f7f8f3}
*{box-sizing:border-box}body{margin:0;min-height:100vh;min-height:100svh;display:grid;place-items:center;padding:20px}
main{width:min(100%,32rem);padding:clamp(22px,6vw,38px);border:1px solid #d8ded6;border-radius:20px;background:white;box-shadow:0 16px 46px #104e420b}
header{display:flex;align-items:center;justify-content:space-between;gap:12px;color:#104e42;font-weight:750}
span{border-radius:20px;background:#edf4ec;padding:3px 12px;font:600 13px/1.8 monospace}
h1{font-size:clamp(1.35rem,5vw,1.65rem);line-height:1.35;margin:26px 0 10px}p{color:#52665f;margin:0 0 28px}
nav{display:flex;flex-wrap:wrap;gap:10px}a{display:block;border:1px solid #104e42;color:#104e42;padding:10px 16px;text-align:center;text-decoration:none;border-radius:10px;font-size:.95rem;font-weight:600}
a:first-child{background:#104e42;color:white}a:focus-visible{outline:3px solid #75b443;outline-offset:3px}@media(max-width:440px){a{width:100%}}`

func commonHeaders(h http.Header) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
}

func ServeCSS(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	commonHeaders(h)
	h.Set("Content-Type", "text/css; charset=utf-8")
	h.Set("Cache-Control", "public, max-age=3600")
	h.Set("Content-Length", strconv.Itoa(len(css)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(css))
	}
}

// Browser HTML is opt-in. Bare GETs and */* (notably curl) are API requests.
func IsBrowserNavigation(r *http.Request) bool {
	if r.Method != http.MethodGet || len(r.Header.Values("Upgrade")) != 0 {
		return false
	}
	mode := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")))
	dest := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest")))
	if (mode != "" && mode != "navigate") || (dest != "" && dest != "document") ||
		strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Requested-With")), "XMLHttpRequest") {
		return false
	}
	var htmlOK, api, htmlRefused bool
	for _, line := range r.Header.Values("Accept") {
		for _, entry := range strings.Split(line, ",") {
			media, params, err := mime.ParseMediaType(entry)
			if err != nil {
				continue
			}
			if raw, ok := params["q"]; ok {
				if q, err := strconv.ParseFloat(raw, 64); err != nil || !(q > 0 && q <= 1) {
					htmlRefused = htmlRefused || media == "text/html"
					continue
				}
			}
			switch media {
			case "text/html":
				htmlOK = true
			case "application/json", "text/event-stream":
				api = true
			}
		}
	}
	return htmlOK || (mode == "navigate" && !api && !htmlRefused)
}

// SafeNextPath accepts an origin-relative request target. Check the decoded
// path as well, including escaped slashes, backslashes and control characters.
func SafeNextPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "/") || strings.ContainsAny(raw, "\\\r\n\t\x00") {
		return "/"
	}
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.IsAbs() || u.Host != "" || strings.HasPrefix(u.Path, "//") || strings.ContainsAny(u.Path, "\\\r\n\t\x00") {
		return "/"
	}
	return raw
}

// Retry the public path only. Never embed callback tickets or query values
// supplied by applications in a gateway error page.
func (p Problem) retryPath(r *http.Request) string {
	if p.RetryPath != "" {
		return SafeNextPath(p.RetryPath)
	}
	if r.URL.Path == "/__linkport_auth" || strings.Contains(r.URL.Path, "//") {
		return "/"
	}
	return SafeNextPath(r.URL.EscapedPath())
}

func consoleURL(base string) string {
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return "/"
	}
	return u.Scheme + "://" + u.Host + "/"
}

type Problem struct {
	Status               int
	Code, Title, Message string
	// RetryPath overrides the default query-free retry URL for the SSO bridge.
	RetryPath string
}

// Render returns a fresh header set to allow safe replacement of an internal
// proxy fallback without inheriting any representation or caching metadata.
func (p Problem) Render(r *http.Request, publicBase string) (http.Header, []byte) {
	h := make(http.Header)
	commonHeaders(h)
	h.Set("Cache-Control", "private, no-store")
	var body []byte
	if IsBrowserNavigation(r) {
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Content-Security-Policy", CSP)
		retry := ""
		switch p.Status {
		case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable:
			retry = `<a href="` + html.EscapeString(p.retryPath(r)) + `">重新尝试</a>`
		}
		body = []byte(fmt.Sprintf(`<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>%[1]s · LinkPort</title><link rel="stylesheet" href="`+Stylesheet+`">
</head><body><main>
<header>LinkPort<span>HTTP %[2]d</span></header>
<h1>%[1]s</h1><p>%[3]s</p>
<nav>%[4]s<a href="%[5]s">前往 LinkPort 控制台</a></nav>
</main></body></html>`, html.EscapeString(p.Title), p.Status, html.EscapeString(p.Message), retry, html.EscapeString(consoleURL(publicBase))))
	} else {
		h.Set("Content-Type", "application/json; charset=utf-8")
		body, _ = json.Marshal(struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}{p.Message, p.Code})
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		body = nil
	}
	return h, body
}

func (p Problem) Write(w http.ResponseWriter, r *http.Request, publicBase string) {
	h, body := p.Render(r, publicBase)
	for k, v := range h {
		w.Header()[k] = v
	}
	w.WriteHeader(p.Status)
	if len(body) > 0 {
		_, _ = w.Write(body)
	}
}
