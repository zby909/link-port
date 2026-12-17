package control

import (
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"linkport/internal/contract"
)

const (
	relayHostHeader = "X-Relay-Public-Host"
	relayEdgeHeader = "X-Relay-Edge-Key"
	authCallback    = "/__linkport_auth"
	authLogoutPath  = "/__linkport_logout"
)

func hostWithoutPort(raw string) string {
	raw = strings.TrimSpace(raw)
	if h, _, err := net.SplitHostPort(raw); err == nil {
		return strings.ToLower(strings.Trim(h, "[]"))
	}
	return strings.ToLower(strings.Trim(raw, "[]"))
}

func safeNextPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.ContainsAny(raw, "\\\r\n\x00") {
		return "/"
	}
	return raw
}

func isBrowserNavigation(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return false
	}
	mode := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")))
	if mode == "navigate" {
		return true
	}
	if mode != "" && mode != "navigate" {
		return false
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(accept, "text/html") || accept == "" || accept == "*/*"
}

func (s *Server) resolveRequestHost(r *http.Request) (host string, fromRelay bool, ok bool) {
	rawHost := hostWithoutPort(r.Host)
	relayHost := strings.ToLower(strings.TrimSpace(r.Header.Get(relayHostHeader)))
	relayKey := r.Header.Get(relayEdgeHeader)
	if relayHost != "" || relayKey != "" {
		if s.edgeKey == "" || !equal(s.edgeKey, relayKey) || !contract.ValidDomain(relayHost) || relayHost == s.publicHost {
			return "", false, false
		}
		return relayHost, true, true
	}
	return rawHost, false, true
}

func (s *Server) isTunnelHost(host string) bool {
	if host == "" || host == s.publicHost {
		return false
	}
	return s.domainBase != "" && strings.HasSuffix(host, "."+s.domainBase)
}

func (s *Server) canAccessServiceLocked(user string, svc contract.Service) bool {
	if user == "" || user == "admin" {
		return false
	}
	if svc.Owner == user {
		return true
	}
	if svc.Shared {
		acct, ok := s.db.Accounts[user]
		return ok && acct.Profile.Expires == 0
	}
	return false
}

func (s *Server) findHTTPServiceByDomainLocked(domain string) (contract.Service, bool) {
	for _, svc := range s.db.Services {
		if svc.EffectiveProtocol() != contract.ProtocolHTTP {
			continue
		}
		acct := s.db.Accounts[svc.Owner]
		if acct.Profile.Handle != "" && s.domainFor(acct.Profile.Handle, svc.Alias) == domain {
			return svc, true
		}
	}
	return contract.Service{}, false
}

// Entries wraps the console HTTP handler to dispatch:
// 1. Health checks (/healthz)
// 2. Embedded frps WebSocket control upgrades (/~!frp)
// 3. Independent tunnel subdomains with forced SSO authentication
// 4. Portal SSO bridge (/auth/bridge) and authenticated client downloads (/downloads/)
func (s *Server) Entries(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		effectiveHost, fromRelay, ok := s.resolveRequestHost(r)
		if !ok {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		// Health check on the portal host or any non-tunnel probe host
		// (e.g., Docker bridge IP, loopback, container hostname).
		if r.URL.Path == "/healthz" && !fromRelay && !s.isTunnelHost(effectiveHost) {
			w.Header().Set("Content-Type", "application/json")
			s.mu.Lock()
			t := s.tunnel
			s.mu.Unlock()
			if t != nil && !t.Healthy() {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"status":"starting","app":"LinkPort","version":"3.0"}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"ok","app":"LinkPort","version":"3.0"}`))
			return
		}

		// Embedded frps WebSocket tunnel entry on the portal host.
		if !fromRelay && effectiveHost == s.publicHost && r.URL.Path == "/~!frp" && r.Method == http.MethodGet && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			s.mu.Lock()
			t := s.tunnel
			s.mu.Unlock()
			if t == nil {
				http.Error(w, "tunnel engine unavailable", http.StatusServiceUnavailable)
				return
			}
			t.ServeControl(w, r)
			return
		}

		// Independent tunnel subdomain traffic (native Host from upgraded StackNest OR CF Worker).
		if fromRelay || (effectiveHost != s.publicHost && effectiveHost != "127.0.0.1" && effectiveHost != "localhost" && effectiveHost != "::1") {
			s.serveSubdomain(w, r, effectiveHost)
			return
		}

		// Portal-side SSO bridge for independent tunnel subdomains.
		if r.URL.Path == "/auth/bridge" && r.Method == http.MethodGet {
			s.serveAuthBridge(w, r)
			return
		}

		// Authenticated desktop binary downloads.
		if strings.HasPrefix(r.URL.Path, "/downloads/") {
			s.serveDownloads(w, r)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) serveAuthBridge(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	targetHost := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("host")))
	nextPath := safeNextPath(r.URL.Query().Get("next"))
	now := time.Now().Unix()

	var sid string
	if c, err := r.Cookie(cookieName); err == nil {
		sid = digest(c.Value)
	}

	s.mu.Lock()
	keys := s.cleanLocked(now)
	svc, found := s.findHTTPServiceByDomainLocked(targetHost)
	sess, loggedIn := s.sessions[sid]
	if !found {
		s.mu.Unlock()
		s.disconnectKeys(keys)
		writeNoticePage(w, http.StatusNotFound, "服务不存在", "未找到该独立域名对应的隧道服务。", s.publicBase+"/")
		return
	}
	if !loggedIn {
		s.mu.Unlock()
		s.disconnectKeys(keys)
		dest := "/?auth_host=" + url.QueryEscape(targetHost) + "&auth_next=" + url.QueryEscape(nextPath)
		http.Redirect(w, r, dest, http.StatusFound)
		return
	}
	if !s.canAccessServiceLocked(sess.User, svc) {
		s.mu.Unlock()
		s.disconnectKeys(keys)
		writeNoticePage(w, http.StatusForbidden, "无权访问此服务", "当前账号（"+sess.User+"）无权访问该隧道。请返回控制台切换为服务所属成员账号。", s.publicBase+"/")
		return
	}
	rawTicket := random(24)
	s.tickets[digest(rawTicket)] = ssoTicket{
		MainSID:   sid,
		User:      sess.User,
		ServiceID: svc.ID,
		Domain:    targetHost,
		Next:      nextPath,
		Until:     now + 30,
	}
	s.mu.Unlock()
	s.disconnectKeys(keys)

	cb := s.publicScheme + "://" + targetHost + authCallback + "?ticket=" + url.QueryEscape(rawTicket) + "&next=" + url.QueryEscape(nextPath)
	http.Redirect(w, r, cb, http.StatusFound)
}

func (s *Server) serveSubdomain(w http.ResponseWriter, r *http.Request, domain string) {
	now := time.Now().Unix()
	if r.URL.Path == authLogoutPath {
		w.Header().Set("Cache-Control", "no-store")
		if c, err := r.Cookie(appCookieName); err == nil {
			s.mu.Lock()
			delete(s.appSessions, digest(c.Value))
			s.mu.Unlock()
		}
		s.setAppCookie(w, "", -1)
		http.Redirect(w, r, s.publicBase+"/", http.StatusFound)
		return
	}

	if r.URL.Path == authCallback && r.Method == http.MethodGet {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		rawTicket := strings.TrimSpace(r.URL.Query().Get("ticket"))
		nextPath := safeNextPath(r.URL.Query().Get("next"))
		tkHash := digest(rawTicket)

		s.mu.Lock()
		keys := s.cleanLocked(now)
		tk, ok := s.tickets[tkHash]
		if ok {
			delete(s.tickets, tkHash)
		}
		svc, found := s.findHTTPServiceByDomainLocked(domain)
		sess, sessOK := s.sessions[tk.MainSID]
		if !ok || !found || !sessOK || tk.Domain != domain || tk.ServiceID != svc.ID || now >= tk.Until || !s.canAccessServiceLocked(sess.User, svc) {
			s.mu.Unlock()
			s.disconnectKeys(keys)
			bridge := s.publicBase + "/auth/bridge?host=" + url.QueryEscape(domain) + "&next=" + url.QueryEscape(nextPath)
			http.Redirect(w, r, bridge, http.StatusFound)
			return
		}
		appToken := random(32)
		s.appSessions[digest(appToken)] = appSession{
			User:      sess.User,
			MainSID:   tk.MainSID,
			ServiceID: svc.ID,
			Domain:    domain,
			Until:     sess.Until,
		}
		maxAge := int(sess.Until - now)
		if maxAge < 60 {
			maxAge = 60
		}
		s.mu.Unlock()
		s.disconnectKeys(keys)

		s.setAppCookie(w, appToken, maxAge)
		http.Redirect(w, r, safeNextPath(tk.Next), http.StatusFound)
		return
	}

	var appHash string
	if c, err := r.Cookie(appCookieName); err == nil {
		appHash = digest(c.Value)
	}

	s.mu.Lock()
	keys := s.cleanLocked(now)
	svc, found := s.findHTTPServiceByDomainLocked(domain)
	if !found {
		s.mu.Unlock()
		s.disconnectKeys(keys)
		writeNoticePage(w, http.StatusNotFound, "域名未绑定服务", "该独立域名当前没有对应的 LinkPort 服务。", s.publicBase+"/")
		return
	}
	as, authed := s.appSessions[appHash]
	if authed {
		sess, sessOK := s.sessions[as.MainSID]
		if !sessOK || as.Domain != domain || as.ServiceID != svc.ID || !s.canAccessServiceLocked(sess.User, svc) {
			delete(s.appSessions, appHash)
			authed = false
		}
	}
	l := s.leases[svc.ID]
	t := s.tunnel
	s.mu.Unlock()
	s.disconnectKeys(keys)

	if !authed {
		w.Header().Set("Cache-Control", "no-store")
		if isBrowserNavigation(r) {
			bridge := s.publicBase + "/auth/bridge?host=" + url.QueryEscape(domain) + "&next=" + url.QueryEscape(r.URL.RequestURI())
			http.Redirect(w, r, bridge, http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"访问会话已过期，请刷新页面重新登录 LinkPort"}`))
		return
	}

	if l.Token == "" || !l.Online || t == nil {
		w.Header().Set("Cache-Control", "no-store")
		if isBrowserNavigation(r) {
			writeNoticePage(w, http.StatusServiceUnavailable, svc.Alias+" 当前离线", "请在提供服务的电脑运行 LinkPort 桌面端并开启该服务，然后刷新此页面。", s.publicBase+"/")
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"目标服务当前离线"}`))
		return
	}

	t.ServeVhost(w, r, s.publicScheme, domain, appCookieName)
}

func (s *Server) serveDownloads(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.NotFound(w, r)
		return
	}
	filename := strings.TrimPrefix(r.URL.Path, "/downloads/")
	switch filename {
	case "LinkPort-windows-amd64.zip", "LinkPort-linux-amd64.zip", "LinkPort-darwin-arm64.zip":
	default:
		http.NotFound(w, r)
		return
	}
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		http.Error(w, "请登录 LinkPort 后下载", http.StatusUnauthorized)
		return
	}
	s.mu.Lock()
	keys := s.cleanLocked(time.Now().Unix())
	_, valid := s.sessions[digest(cookie.Value)]
	s.mu.Unlock()
	s.disconnectKeys(keys)
	if !valid {
		http.Error(w, "请登录 LinkPort 后下载", http.StatusUnauthorized)
		return
	}
	base := os.Getenv("LINKPORT_DOWNLOADS")
	if base == "" {
		base = "/downloads"
	}
	fullPath := filepath.Join(base, filename)
	if _, err := os.Stat(fullPath); err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Disposition", "attachment; filename="+filename)
	w.Header().Set("Content-Type", "application/zip")
	http.ServeFile(w, r, fullPath)
}

func writeNoticePage(w http.ResponseWriter, code int, title, body, backURL string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(code)
	fmt.Fprintf(w, `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>%s · LinkPort</title><style>body{font:15px/1.7 "PingFang SC","Microsoft YaHei",sans-serif;background:#f7f8f3;color:#172e27;margin:0;padding:12vh 20px}main{max-width:460px;margin:0 auto;background:#fff;border:1px solid #d8ded6;border-radius:16px;padding:32px}h1{margin:0 0 12px;font-size:22px;color:#104e42}p{margin:0 0 22px;color:#52665f}a{display:inline-block;background:#104e42;color:#fff;text-decoration:none;padding:10px 18px;border-radius:8px;font-weight:600}</style></head><body><main><h1>%s</h1><p>%s</p><a href="%s">前往 LinkPort 控制台</a></main></body></html>`,
		html.EscapeString(title), html.EscapeString(title), html.EscapeString(body), html.EscapeString(backURL))
}
