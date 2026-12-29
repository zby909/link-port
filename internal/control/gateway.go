package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"linkport/internal/contract"
	"linkport/internal/tunnel"
	"linkport/internal/web/notice"
)

const (
	relayHostHeader = "X-Relay-Public-Host"
	relayEdgeHeader = "X-Relay-Edge-Key"
	authCallback    = "/__linkport_auth"
	authLogoutPath  = "/__linkport_logout"
	maxSSOTickets   = 512
	maxAppSessions  = 2048
	maxActiveReqs   = 2048
)

var reservedGatewayCookies = []string{cookieName, appCookieName}

func hostWithoutPort(raw string) string {
	raw = strings.TrimSpace(raw)
	if h, _, err := net.SplitHostPort(raw); err == nil {
		return strings.ToLower(strings.Trim(h, "[]"))
	}
	return strings.ToLower(strings.Trim(raw, "[]"))
}

func safeNextPath(raw string) string { return notice.SafeNextPath(raw) }

func isBrowserNavigation(r *http.Request) bool { return notice.IsBrowserNavigation(r) }

func (s *Server) gatewayError(w http.ResponseWriter, r *http.Request, status int, code, title, message string) {
	p := notice.Problem{Status: status, Code: code, Title: title, Message: message}
	p.Write(w, r, s.publicBase)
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
	acct, ok := s.db.Accounts[user]
	if !ok || acct.Profile.Expires != 0 {
		return false
	}
	if svc.Owner == user {
		return true
	}
	return svc.Shared
}

func (s *Server) findHTTPServiceByDomainLocked(domain string) (contract.Service, bool) {
	if id, ok := s.domainIndex[domain]; ok {
		if svc, exists := s.db.Services[id]; exists && svc.EffectiveProtocol() == contract.ProtocolHTTP {
			return svc, true
		}
	}
	return contract.Service{}, false
}

// validateSubdomainOrigin enforces gateway-level CSRF & WebSocket Origin checks
// BEFORE requests are forwarded to local apps (especially critical when RewriteLocal
// rewrites Host/Origin to 127.0.0.1).
func validateSubdomainOrigin(r *http.Request, publicOrigin string) (bool, string) {
	if tunnel.HasUnsupportedUpgrade(r) {
		return false, "不支持的协议升级请求"
	}
	isWS := tunnel.IsWebSocketUpgrade(r)
	isMutating := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
	if !isWS && !isMutating {
		return true, ""
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 {
		return false, "非法的重复 Origin 请求头"
	}
	origin := ""
	if len(origins) == 1 {
		origin = strings.TrimSpace(origins[0])
	}
	sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if sfs != "" && sfs != "same-origin" {
		return false, "禁止跨站或跨子域请求"
	}
	if isWS {
		// Cookie-authenticated WebSocket upgrades must present exact same Origin.
		if origin == "" || !strings.EqualFold(origin, publicOrigin) {
			return false, "禁止跨来源或缺失 Origin 的 WebSocket 连接"
		}
		return true, ""
	}
	if origin != "" {
		if !strings.EqualFold(origin, publicOrigin) {
			return false, "禁止跨来源写操作请求"
		}
		return true, ""
	}
	// When Origin is absent on a Cookie-authenticated mutating request, require
	// positive same-origin proof via Sec-Fetch-Site or Referer.
	if sfs == "same-origin" {
		return true, ""
	}
	if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		if u, err := url.Parse(ref); err == nil && u.Scheme != "" && u.Host != "" {
			if strings.EqualFold(u.Scheme+"://"+u.Host, publicOrigin) {
				return true, ""
			}
		}
	}
	return false, "缺少同源来源证明，已拒绝写操作请求"
}

// Entries wraps the console HTTP handler to dispatch:
// 1. Health checks (/healthz)
// 2. Embedded frps WebSocket control upgrades (/~!frp)
// 3. Independent tunnel subdomains with forced SSO authentication & source checks
// 4. Portal SSO bridge (/auth/bridge) and authenticated client downloads (/downloads/)
func (s *Server) Entries(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		effectiveHost, fromRelay, ok := s.resolveRequestHost(r)
		if !ok {
			s.gatewayError(w, r, http.StatusForbidden, "FORBIDDEN", "无法访问", "请求来源未通过验证。")
			return
		}
		if r.URL.Path == notice.Stylesheet && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			notice.ServeCSS(w, r)
			return
		}

		// Health check on the portal host or any non-tunnel probe host
		// (e.g., Docker bridge IP, loopback, container hostname).
		if r.URL.Path == "/healthz" && !fromRelay && !s.isTunnelHost(effectiveHost) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			s.mu.Lock()
			t := s.tunnel
			shuttingDown := s.shuttingDown
			s.mu.Unlock()
			if shuttingDown || t == nil || !t.Healthy() {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"status":"starting","app":"LinkPort","version":"` + contract.Version + `"}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"ok","app":"LinkPort","version":"` + contract.Version + `"}`))
			return
		}

		// Embedded frps WebSocket tunnel entry on the portal host.
		if !fromRelay && effectiveHost == s.publicHost && r.URL.Path == "/~!frp" && tunnel.IsWebSocketUpgrade(r) {
			s.mu.Lock()
			t := s.tunnel
			shuttingDown := s.shuttingDown
			s.mu.Unlock()
			if shuttingDown || t == nil {
				s.gatewayError(w, r, http.StatusServiceUnavailable, contract.CodeTargetOffline, "服务当前离线", "隧道服务尚未就绪，请稍后重试。")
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
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	targetHost := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("host")))
	nextPath := safeNextPath(r.URL.Query().Get("next"))
	now := time.Now().Unix()

	var sid string
	if c, err := r.Cookie(cookieName); err == nil {
		sid = digest(c.Value)
	}

	s.mu.Lock()
	svc, found := s.findHTTPServiceByDomainLocked(targetHost)
	sess, loggedIn := s.sessions[sid]
	if loggedIn && (now >= sess.Until || sess.Kind != contract.SessionInteractive) {
		loggedIn = false
	}
	if !found {
		s.mu.Unlock()
		s.gatewayError(w, r, http.StatusNotFound, contract.CodeServiceDeleted, "服务不存在", "未找到该独立域名对应的隧道服务。")
		return
	}
	if !loggedIn {
		s.mu.Unlock()
		dest := "/?auth_host=" + url.QueryEscape(targetHost) + "&auth_next=" + url.QueryEscape(nextPath)
		http.Redirect(w, r, dest, http.StatusFound)
		return
	}
	if !s.canAccessServiceLocked(sess.User, svc) {
		s.mu.Unlock()
		s.gatewayError(w, r, http.StatusForbidden, "FORBIDDEN", "无权访问此服务", "当前账号无权访问该隧道，请切换到有权限的成员账号。")
		return
	}
	if len(s.tickets) >= maxSSOTickets {
		s.pruneExpiredTicketsLocked(now)
	}
	if len(s.tickets) >= maxSSOTickets {
		s.mu.Unlock()
		// The verified service domain is enough to restart SSO. Do not echo
		// the original next path or other query values in the error page.
		p := notice.Problem{
			Status: http.StatusTooManyRequests, Code: contract.CodeRateLimited,
			Title: "登录繁忙", Message: "当前授权票据过多，请稍后重试。",
			RetryPath: "/auth/bridge?host=" + url.QueryEscape(targetHost),
		}
		p.Write(w, r, s.publicBase)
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
	publicScheme := s.publicScheme
	s.mu.Unlock()

	cb := publicScheme + "://" + targetHost + authCallback + "?ticket=" + url.QueryEscape(rawTicket) + "&next=" + url.QueryEscape(nextPath)
	http.Redirect(w, r, cb, http.StatusFound)
}

func (s *Server) serveSubdomain(w http.ResponseWriter, r *http.Request, domain string) {
	now := time.Now().Unix()
	publicOrigin := s.publicScheme + "://" + domain

	if r.URL.Path == authLogoutPath {
		w.Header().Set("Cache-Control", "private, no-store")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			s.gatewayError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "请求方式不支持", "请从控制台退出登录。")
			return
		}
		if ok, reason := validateSubdomainOrigin(r, publicOrigin); !ok {
			s.gatewayError(w, r, http.StatusForbidden, "FORBIDDEN", "请求来源被拒绝", reason)
			return
		}
		var cancels []context.CancelFunc
		if c, err := r.Cookie(appCookieName); err == nil {
			appHash := digest(c.Value)
			s.mu.Lock()
			cancels = s.invalidateAppSessionLocked(appHash)
			s.mu.Unlock()
		}
		cancelAll(cancels)
		s.setAppCookie(w, "", -1)
		http.Redirect(w, r, s.publicBase+"/", http.StatusFound)
		return
	}

	if r.URL.Path == authCallback && r.Method == http.MethodGet {
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		rawTicket := strings.TrimSpace(r.URL.Query().Get("ticket"))
		nextPath := safeNextPath(r.URL.Query().Get("next"))
		tkHash := digest(rawTicket)

		s.mu.Lock()
		tk, ok := s.tickets[tkHash]
		if ok {
			delete(s.tickets, tkHash)
		}
		svc, found := s.findHTTPServiceByDomainLocked(domain)
		sess, sessOK := s.sessions[tk.MainSID]
		if !ok || !found || !sessOK || now >= sess.Until || sess.Kind != contract.SessionInteractive || tk.Domain != domain || tk.ServiceID != svc.ID || now >= tk.Until || !s.canAccessServiceLocked(sess.User, svc) {
			s.mu.Unlock()
			bridge := s.publicBase + "/auth/bridge?host=" + url.QueryEscape(domain) + "&next=" + url.QueryEscape(nextPath)
			http.Redirect(w, r, bridge, http.StatusFound)
			return
		}
		var pruneCancels []context.CancelFunc
		if len(s.appSessions) >= maxAppSessions {
			pruneCancels = s.pruneExpiredAppSessionsLocked(now)
		}
		if len(s.appSessions) >= maxAppSessions {
			s.mu.Unlock()
			cancelAll(pruneCancels)
			s.gatewayError(w, r, http.StatusTooManyRequests, contract.CodeRateLimited, "会话已满", "当前活跃应用会话过多，请稍后重试。")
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
		cancelAll(pruneCancels)

		s.setAppCookie(w, appToken, maxAge)
		http.Redirect(w, r, safeNextPath(tk.Next), http.StatusFound)
		return
	}

	var appHash string
	if c, err := r.Cookie(appCookieName); err == nil {
		appHash = digest(c.Value)
	}

	// Atomically verify auth, source policy, and lease status, and register the
	// active request cancellation handle inside the SAME critical section so a
	// concurrent revoke/logout/stop can never miss an in-flight WebSocket/SSE.
	var (
		reqCtx      context.Context
		cancel      context.CancelFunc
		dropCancels []context.CancelFunc
		reqID       uint64
		registered  bool
		svc         contract.Service
		l           lease
		t           *tunnel.Server
		publicBase  string
		pubScheme   string
		authed      bool
		found       bool
		tooManyReqs bool
	)

	s.mu.Lock()
	publicBase = s.publicBase
	pubScheme = s.publicScheme
	svc, found = s.findHTTPServiceByDomainLocked(domain)
	if found {
		as, ok := s.appSessions[appHash]
		var deadlineUnix int64
		if ok && now < as.Until {
			sess, sessOK := s.sessions[as.MainSID]
			if sessOK && now < sess.Until && as.Domain == domain && as.ServiceID == svc.ID && s.canAccessServiceLocked(sess.User, svc) {
				authed = true
				deadlineUnix = as.Until
				if sess.Until < deadlineUnix {
					deadlineUnix = sess.Until
				}
			} else {
				dropCancels = s.invalidateAppSessionLocked(appHash)
			}
		} else if ok {
			dropCancels = s.invalidateAppSessionLocked(appHash)
		}
		if authed {
			l = s.leases[svc.ID]
			t = s.tunnel
			if l.Token != "" && l.Online && s.leaseAliveLocked(l, now) && t != nil && svc.StopReason == "" {
				if len(s.activeReqs) >= maxActiveReqs {
					tooManyReqs = true
				} else {
					reqCtx, cancel = context.WithDeadline(r.Context(), time.Unix(deadlineUnix, 0))
					s.nextReqID++
					reqID = s.nextReqID
					s.activeReqs[reqID] = activeRequest{
						Cancel:    cancel,
						MainSID:   as.MainSID,
						AppSID:    appHash,
						User:      as.User,
						ServiceID: svc.ID,
						LeaseID:   l.ID,
					}
					registered = true
				}
			}
		}
	}
	s.mu.Unlock()
	cancelAll(dropCancels)

	if registered {
		defer func() {
			s.unregisterRequest(reqID)
			cancel()
		}()
	}

	if !found {
		s.gatewayError(w, r, http.StatusNotFound, contract.CodeServiceDeleted, "域名未绑定服务", "该独立域名当前没有对应的 LinkPort 服务。")
		return
	}

	if !authed {
		w.Header().Set("Cache-Control", "private, no-store")
		if isBrowserNavigation(r) {
			bridge := publicBase + "/auth/bridge?host=" + url.QueryEscape(domain) + "&next=" + url.QueryEscape(r.URL.RequestURI())
			http.Redirect(w, r, bridge, http.StatusFound)
			return
		}
		s.gatewayError(w, r, http.StatusUnauthorized, contract.CodeSessionExpired, "访问会话已过期", "访问会话已过期，请刷新页面重新登录 LinkPort")
		return
	}

	if ok, reason := validateSubdomainOrigin(r, publicOrigin); !ok {
		s.gatewayError(w, r, http.StatusForbidden, "FORBIDDEN", "请求来源被拒绝", reason)
		return
	}

	if tooManyReqs {
		s.gatewayError(w, r, http.StatusTooManyRequests, contract.CodeRateLimited, "连接繁忙", "当前并发连接过多，请稍后重试。")
		return
	}

	if !registered {
		s.gatewayError(w, r, http.StatusServiceUnavailable, contract.CodeTargetOffline, "服务当前离线", "请在提供服务的电脑上打开 LinkPort 并启动发布，然后重试。")
		return
	}

	t.ServeVhost(w, r.WithContext(reqCtx), tunnel.VhostOptions{
		PublicBase:      publicBase,
		TrustProxyError: l.SupportsProxyError,
		PublicScheme:    pubScheme,
		Domain:          domain,
		StripCookieName: appCookieName,
		ReservedCookies: reservedGatewayCookies,
		RewriteLocal:    svc.RewriteLocal,
		LocalPort:       svc.Port,
	})
}

var knownDownloadAssets = []struct {
	platform string
	file     string
	binary   string
}{
	{platform: "windows-amd64", file: "LinkPort-windows-amd64.zip", binary: "LinkPort-windows-amd64.exe"},
	{platform: "linux-amd64", file: "LinkPort-linux-amd64.zip", binary: "LinkPort-linux-amd64"},
	{platform: "darwin-arm64", file: "LinkPort-darwin-arm64.zip", binary: "LinkPort-darwin-arm64"},
	{platform: "darwin-amd64", file: "LinkPort-darwin-amd64.zip", binary: "LinkPort-darwin-amd64"},
}

type cachedAssetDigest struct {
	size    int64
	modTime int64
	sha256  string
}

var (
	assetDigestMu    sync.Mutex
	assetDigestCache = map[string]cachedAssetDigest{}
)

func (s *Server) serveDownloads(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.NotFound(w, r)
		return
	}
	filename := strings.TrimPrefix(r.URL.Path, "/downloads/")
	isManifest := filename == "manifest.json"
	if !isManifest {
		allowed := false
		for _, a := range knownDownloadAssets {
			if a.file == filename {
				allowed = true
				break
			}
		}
		if !allowed {
			http.NotFound(w, r)
			return
		}
	}
	writeDownloadAuthErr := func(code, msg string) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		if r.Method != http.MethodHead {
			_, _ = fmt.Fprintf(w, `{"error":%q,"code":%q}`, msg, code)
		}
	}
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		writeDownloadAuthErr(contract.CodeSessionExpired, "请登录 LinkPort 后下载")
		return
	}
	sid := digest(cookie.Value)
	now := time.Now().Unix()
	var (
		authErrCode string
		authErrMsg  string
		dropKeys    []string
		dropCancels []context.CancelFunc
	)
	s.mu.Lock()
	sess, ok := s.sessions[sid]
	if !ok || now >= sess.Until {
		if ok {
			dropKeys, dropCancels = s.invalidateSessionLocked(sid, true)
		}
		authErrCode, authErrMsg = contract.CodeSessionExpired, "请登录 LinkPort 后下载"
	} else if sess.User != "admin" {
		// Note: "admin" is a virtual account verified by LINKPORT_ADMIN_SHA256
		// and does not reside in s.db.Accounts.
		acct, exists := s.db.Accounts[sess.User]
		if !exists || acct.Profile.Expires != 0 {
			dropKeys, dropCancels = s.invalidateSessionLocked(sid, true)
			authErrCode, authErrMsg = contract.CodeMemberRevoked, "成员账号已失效"
		} else if sess.DeviceID != "" && !s.deviceAliveLocked(sess.DeviceID, sess.AuthEpoch, sess.User, now) {
			dropKeys, dropCancels = s.invalidateSessionLocked(sid, true)
			authErrCode, authErrMsg = contract.CodeDeviceRevoked, "设备授权已失效，请重新登录"
		}
	}
	s.mu.Unlock()
	cancelAll(dropCancels)
	s.disconnectKeys(dropKeys)
	if authErrCode != "" {
		writeDownloadAuthErr(authErrCode, authErrMsg)
		return
	}
	overrideDir := strings.TrimSpace(os.Getenv("LINKPORT_DOWNLOADS"))
	base := overrideDir
	if base == "" {
		base = "/downloads"
	}
	if isManifest {
		manifest, err := loadOrBuildManifest(base, overrideDir != "")
		if err != nil {
			http.Error(w, "更新清单不可用或与服务端版本不匹配", http.StatusInternalServerError)
			return
		}
		body, err := json.Marshal(manifest)
		if err != nil {
			http.Error(w, "failed to encode manifest", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = w.Write(body)
		return
	}
	fullPath := filepath.Join(base, filename)
	f, err := os.Open(fullPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Disposition", "attachment; filename="+filename)
	w.Header().Set("Content-Type", "application/zip")
	http.ServeContent(w, r, filename, info.ModTime(), f)
}

func loadOrBuildManifest(base string, allowDynamicFallback bool) (contract.UpdateManifest, error) {
	manifestPath := filepath.Join(base, "manifest.json")
	if info, err := os.Stat(manifestPath); err == nil {
		if !info.Mode().IsRegular() || info.Size() > 64<<10 {
			return contract.UpdateManifest{}, fmt.Errorf("invalid manifest file")
		}
		raw, err := os.ReadFile(manifestPath)
		if err != nil {
			return contract.UpdateManifest{}, err
		}
		var m contract.UpdateManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			return contract.UpdateManifest{}, err
		}
		if m.Version != contract.Version {
			return contract.UpdateManifest{}, fmt.Errorf("manifest version %q != %q", m.Version, contract.Version)
		}
		if m.Assets == nil {
			m.Assets = map[string]contract.UpdateAsset{}
		}
		if err := validateStaticManifestAssets(m.Assets); err != nil {
			return contract.UpdateManifest{}, err
		}
		return m, nil
	} else if !os.IsNotExist(err) || !allowDynamicFallback {
		return contract.UpdateManifest{}, err
	}

	manifest := contract.UpdateManifest{
		Version: contract.Version,
		Assets:  map[string]contract.UpdateAsset{},
	}
	for _, a := range knownDownloadAssets {
		fullPath := filepath.Join(base, a.file)
		sum, size, err := fileSHA256Cached(fullPath)
		if err != nil {
			continue
		}
		manifest.Assets[a.platform] = contract.UpdateAsset{
			File:   a.file,
			Binary: a.binary,
			SHA256: sum,
			Size:   size,
		}
	}
	return manifest, nil
}

func validateStaticManifestAssets(assets map[string]contract.UpdateAsset) error {
	known := make(map[string]struct{ file, binary string }, len(knownDownloadAssets))
	for _, a := range knownDownloadAssets {
		known[a.platform] = struct{ file, binary string }{a.file, a.binary}
	}
	for plat, asset := range assets {
		want, ok := known[plat]
		if !ok || asset.File != want.file || asset.Binary != want.binary || asset.Size <= 0 {
			return fmt.Errorf("invalid manifest asset for %s", plat)
		}
		raw, err := hex.DecodeString(asset.SHA256)
		if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != asset.SHA256 {
			return fmt.Errorf("invalid manifest sha256 for %s", plat)
		}
	}
	return nil
}

func fileSHA256Cached(fullPath string) (string, int64, error) {
	info, err := os.Stat(fullPath)
	if err != nil || !info.Mode().IsRegular() {
		return "", 0, os.ErrNotExist
	}
	size := info.Size()
	modTime := info.ModTime().UnixNano()

	assetDigestMu.Lock()
	if cached, ok := assetDigestCache[fullPath]; ok && cached.size == size && cached.modTime == modTime {
		assetDigestMu.Unlock()
		return cached.sha256, size, nil
	}
	assetDigestMu.Unlock()

	f, err := os.Open(fullPath)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", 0, err
	}
	sum := hex.EncodeToString(h.Sum(nil))

	assetDigestMu.Lock()
	assetDigestCache[fullPath] = cachedAssetDigest{size: size, modTime: modTime, sha256: sum}
	assetDigestMu.Unlock()
	return sum, size, nil
}
