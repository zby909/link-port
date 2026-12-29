package control

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"linkport/internal/contract"
	"linkport/internal/tunnel"
	"linkport/internal/web/notice"
)

// TestEndToEndFRPHTTPAndTCP exercises the real embedded frps + frpc data plane:
//  1. Native Host dynamic subdomain routing (as provided by upgraded StackNest)
//  2. Mandatory SSO login bridge -> per-subdomain __Host-lp-app cookie -> cookie stripping
//  3. Full-stack HTTP methods (GET/PUT/DELETE/POST), strict CSRF/WebSocket Origin guard
//     BEFORE reaching localApp, Cache-Control: private, no-store, Set-Cookie sanitization,
//     206 HTML passthrough, and streaming SSE instant cancellation on revoke
//  4. Shared pure TCP (STCP over WebSocket) via linkport_loopback Visitor Plugin:
//     multi-member isolation (revoking Bob severs Bob immediately without touching Alice),
//     fixed-port bind conflict error, and admin stop severing Alice's open TCP socket
func TestEndToEndFRPHTTPAndTCP(t *testing.T) {
	const adminKey = "super-secret-admin-key-987654321"
	const memberPass = "member-password-123456"

	gate, err := New(filepath.Join(t.TempDir(), "state.json"), digest(adminKey))
	if err != nil {
		t.Fatal(err)
	}
	if err := gate.StartTunnel(); err != nil {
		t.Fatal(err)
	}
	defer gate.Close()

	// Start the public portal HTTP server on loopback AFTER ConfigureTestHTTP
	// so portal config fields strictly happen-before any concurrent handler reads.
	portalSrv := httptest.NewUnstartedServer(gate.Entries(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			gate.ServeHTTP(w, r)
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte("portal-ui"))
	})))
	portalURL := "http://" + portalSrv.Listener.Addr().String()
	if err := gate.ConfigureTestHTTP(portalURL, "example.test", "lp-"); err != nil {
		t.Fatal(err)
	}
	portalSrv.Start()
	defer portalSrv.Close()

	// Helper to invoke portal JSON APIs with per-user cookies.
	userCookies := map[string]*http.Cookie{}
	apiCall := func(user, action string, in contract.Input, want int, out any) {
		t.Helper()
		b, _ := json.Marshal(in)
		req, _ := http.NewRequest("POST", portalURL+"/api/"+action, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-LinkPort", "1")
		if c := userCookies[user]; c != nil {
			req.AddCookie(c)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		if res.StatusCode != want {
			t.Fatalf("%s %s -> %d (want %d): %s", user, action, res.StatusCode, want, string(body))
		}
		for _, c := range res.Cookies() {
			if c.Name == cookieName {
				userCookies[user] = c
			}
		}
		if out != nil {
			if err := json.Unmarshal(body, out); err != nil {
				t.Fatalf("unmarshal %s: %v (%s)", action, err, string(body))
			}
		}
	}

	// 1. Admin logs in and invites alice & bob.
	apiCall("admin", "login", contract.Input{Name: "admin", Password: adminKey}, 200, nil)
	var inv struct{ Code, Handle string }
	apiCall("admin", "invite", contract.Input{Name: "alice@co.test", Handle: "alice", AllowAllPorts: true}, 200, &inv)
	apiCall("alice", "login", contract.Input{Name: "alice@co.test", Password: memberPass, Code: inv.Code}, 200, nil)
	apiCall("admin", "invite", contract.Input{Name: "bob@co.test", Handle: "bob", AllowAllPorts: true}, 200, &inv)
	apiCall("bob", "login", contract.Input{Name: "bob@co.test", Password: memberPass, Code: inv.Code}, 200, nil)

	// 2. Start a local "codeup-auto"-like HTTP server enforcing strict loopback Host & Origin + streaming SSE.
	var localPort int
	var mutationHits atomic.Int64
	localApp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wantHost := fmt.Sprintf("127.0.0.1:%d", localPort)
		if r.Host != wantHost {
			http.Error(w, "bad host: "+r.Host, http.StatusForbidden)
			return
		}
		if strings.Contains(r.Header.Get("Cookie"), appCookieName) {
			http.Error(w, "gateway cookie leaked!", http.StatusInternalServerError)
			return
		}
		if r.Method != "GET" {
			mutationHits.Add(1)
			wantOrigin := "http://" + wantHost
			if r.Header.Get("Origin") != wantOrigin {
				http.Error(w, "bad origin: "+r.Header.Get("Origin"), http.StatusForbidden)
				return
			}
		}
		if reqOrigin := r.Header.Get("Origin"); reqOrigin == "http://"+wantHost {
			w.Header().Set("Access-Control-Allow-Origin", reqOrigin)
			w.Header().Set("Vary", "Origin")
		}
		switch r.URL.Path {
		case "/custom-502", "/custom-503":
			w.Header().Set("X-LinkPort-Proxy-Error", contract.CodeTargetUnreachable)
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'self'")
			w.Header().Set("ETag", `"custom-error"`)
			code, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/custom-"))
			w.WriteHeader(code)
			_, _ = io.WriteString(w, "application error "+r.URL.Path)
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "public, max-age=3600")
			w.Header().Set("ETag", `W/"demo-1"`)
			w.Header().Add("Set-Cookie", "app_sid=biz-123; Domain=example.test; Path=/")
			w.Header().Add("Set-Cookie", appCookieName+"=spoofed; Path=/")
			_, _ = io.WriteString(w, `<!doctype html><html><head>`+
				`<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />`+
				`<script type="module" crossorigin src="/assets/app.js"></script>`+
				`<link rel="stylesheet" crossorigin href="/assets/app.css">`+
				`</head><body><div id="root"></div></body></html>`)
		case "/partial":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = io.WriteString(w, `<script type="module" crossorigin src="/assets/app.js"></script>`)
		case "/assets/app.js":
			const assetETag = `W/"app-js-1"`
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			w.Header().Set("ETag", assetETag)
			w.Header().Set("Cache-Control", "public, max-age=0")
			if r.Header.Get("If-None-Match") == assetETag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			body := strings.Repeat("export const codeupAuto = 'hello-world-bundle';\n", 1500)
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			_, _ = io.WriteString(w, body)
		case "/api/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher := w.(http.Flusher)
			fmt.Fprint(w, "event: tick\ndata: hello-sse\n\n")
			flusher.Flush()
			// Hold open until gateway cancels the request context!
			<-r.Context().Done()
		default:
			appCookie := ""
			if c, err := r.Cookie("app_sid"); err == nil {
				appCookie = c.Value
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"method":    r.Method,
				"path":      r.URL.Path,
				"appCookie": appCookie,
			})
		}
	}))
	defer localApp.Close()
	localPort = localApp.Listener.Addr().(*net.TCPAddr).Port

	// 3. Alice creates & claims the Web service, then starts real embedded frpc publisher.
	var webSvc contract.Service
	apiCall("alice", "create", contract.Input{Alias: "codeup", Protocol: "http", Port: localPort}, 200, &webSvc)
	if webSvc.Domain != "lp-alice-codeup.example.test" {
		t.Fatalf("unexpected domain %s", webSvc.Domain)
	}
	var webGrant contract.Grant
	apiCall("alice", "claim", contract.Input{ID: webSvc.ID, Port: localPort, ControlRevision: webSvc.ControlRevision}, 200, &webGrant)

	webPub, err := tunnel.StartPublisher(tunnel.PublishOptions{
		PortalURL:    portalURL,
		ServiceID:    webSvc.ID,
		FRPUser:      webGrant.FRPUser,
		FRPToken:     webGrant.FRPToken,
		ProxyName:    webGrant.ProxyName,
		Protocol:     "http",
		LocalPort:    localPort,
		Domain:       webGrant.Domain,
		RewriteLocal: true,
	})
	if err != nil {
		t.Fatalf("start web publisher: %v", err)
	}
	defer webPub.Stop()

	noRedirect := &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	for _, host := range []string{"", webSvc.Domain, "unused.example.test"} {
		for _, method := range []string{"GET", "HEAD"} {
			r, _ := http.NewRequest(method, portalURL+notice.Stylesheet, nil)
			if host != "" {
				r.Host = host
			}
			res, err := noRedirect.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(res.Body)
			res.Body.Close()
			h := res.Header
			if err != nil || res.StatusCode != 200 || h.Get("Content-Type") != "text/css; charset=utf-8" || h.Get("Cache-Control") != "public, max-age=3600" || h.Get("Referrer-Policy") != "no-referrer" || h.Get("X-Content-Type-Options") != "nosniff" || (len(body) > 0) != (method == "GET") || len(res.Cookies()) != 0 {
				t.Fatalf("CSS %s host=%q status=%d headers=%v", method, host, res.StatusCode, h)
			}
		}
	}
	checkNotice := func(host, path string, cookie *http.Cookie, status int, title, code string) {
		t.Helper()
		for _, accept := range []string{"text/html", "application/json"} {
			r, _ := http.NewRequest("GET", portalURL+path, nil)
			if host != "" {
				r.Host = host
			}
			if cookie != nil {
				r.AddCookie(cookie)
			}
			r.Header.Set("Accept", accept)
			res, err := noRedirect.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(res.Body)
			res.Body.Close()
			text, h := string(body), res.Header
			if err != nil || res.StatusCode != status || !strings.HasPrefix(h.Get("Content-Type"), accept) || h.Get("Cache-Control") != "private, no-store" || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "no-referrer" || h.Get("X-LinkPort-Proxy-Error") != "" {
				t.Fatalf("want %d %s, got %d %v %s", status, accept, res.StatusCode, h, text)
			}
			// The loopback Portal URL is our public console in this test.
			clean := strings.ReplaceAll(text, portalURL, "PUBLIC")
			for _, bad := range []string{"<style", "style=", "<script", "127.0.0.1", "connectex", "dial tcp", "connection refused", "@co.test", "sensitivequery"} {
				if strings.Contains(strings.ToLower(clean), bad) {
					t.Fatalf("unsafe notice contains %q", bad)
				}
			}
			if accept == "text/html" {
				if h.Get("Content-Security-Policy") != notice.CSP || !strings.Contains(text, title) || !strings.Contains(text, notice.Stylesheet) || !strings.Contains(text, `href="`+portalURL+`/"`) {
					t.Fatalf("invalid gateway notice %s", text)
				}
			} else {
				var d struct{ Code, Error string }
				if json.Unmarshal(body, &d) != nil || d.Code != code || d.Error == "" {
					t.Fatalf("invalid error %s", text)
				}
			}
		}
	}
	checkNotice("unused.example.test", "/", nil, 404, "域名未绑定服务", contract.CodeServiceDeleted)

	// 4a. Unauthenticated browser request to subdomain must redirect to /auth/bridge.
	req, _ := http.NewRequest("GET", portalURL+"/dashboard", nil)
	req.Host = webSvc.Domain
	req.Header.Set("Accept", "text/html")
	res, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 302 || !strings.Contains(res.Header.Get("Location"), "/auth/bridge") {
		t.Fatalf("expected SSO redirect, got %d %s", res.StatusCode, res.Header.Get("Location"))
	}

	// 4b. Unauthenticated API call returns 401 (not redirect).
	reqAPI, _ := http.NewRequest("PUT", portalURL+"/api/settings", strings.NewReader("{}"))
	reqAPI.Host = webSvc.Domain
	resAPI, err := noRedirect.Do(reqAPI)
	if err != nil {
		t.Fatal(err)
	}
	resAPI.Body.Close()
	if resAPI.StatusCode != 401 {
		t.Fatalf("expected 401 for unauthenticated PUT, got %d", resAPI.StatusCode)
	}

	// 4c. Bob (logged in, not owner) is forbidden at /auth/bridge.
	bridgeURL := portalURL + "/auth/bridge?host=" + url.QueryEscape(webSvc.Domain) + "&next=%2Fapi%2Fcheck"
	reqBob, _ := http.NewRequest("GET", bridgeURL, nil)
	reqBob.AddCookie(userCookies["bob"])
	resBob, err := noRedirect.Do(reqBob)
	if err != nil {
		t.Fatal(err)
	}
	resBob.Body.Close()
	if resBob.StatusCode != 403 {
		t.Fatalf("expected 403 for bob on alice's private service, got %d", resBob.StatusCode)
	}

	// 4d. Alice completes SSO bridge -> receives one-time ticket -> exchanges for __Host-lp-app cookie.
	reqAliceBridge, _ := http.NewRequest("GET", bridgeURL, nil)
	reqAliceBridge.AddCookie(userCookies["alice"])
	resBridge, err := noRedirect.Do(reqAliceBridge)
	if err != nil {
		t.Fatal(err)
	}
	resBridge.Body.Close()
	if resBridge.StatusCode != 302 {
		t.Fatalf("expected 302 from bridge, got %d", resBridge.StatusCode)
	}
	cbLoc, err := url.Parse(resBridge.Header.Get("Location"))
	if err != nil || cbLoc.Path != authCallback {
		t.Fatalf("unexpected callback url: %s", resBridge.Header.Get("Location"))
	}
	reqCB, _ := http.NewRequest("GET", portalURL+cbLoc.RequestURI(), nil)
	reqCB.Host = webSvc.Domain
	resCB, err := noRedirect.Do(reqCB)
	if err != nil {
		t.Fatal(err)
	}
	resCB.Body.Close()
	if resCB.StatusCode != 302 || resCB.Header.Get("Location") != "/api/check" {
		t.Fatalf("callback failed: %d %s", resCB.StatusCode, resCB.Header.Get("Location"))
	}
	var appCookie *http.Cookie
	for _, c := range resCB.Cookies() {
		if c.Name == appCookieName {
			appCookie = c
		}
	}
	if appCookie == nil {
		t.Fatal("missing subdomain auth cookie")
	}

	checkNotice("", strings.TrimPrefix(bridgeURL, portalURL), userCookies["bob"], 403, "无权访问此服务", "FORBIDDEN")
	for _, status := range []int{502, 503} {
		for _, accept := range []string{"text/html", "application/json"} {
			path := "/custom-" + strconv.Itoa(status)
			r, _ := http.NewRequest("GET", portalURL+path, nil)
			r.Host = webSvc.Domain
			r.Header.Set("Accept", accept)
			r.AddCookie(appCookie)
			res, err := noRedirect.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(res.Body)
			res.Body.Close()
			if err != nil || res.StatusCode != status || string(b) != "application error "+path || res.Header.Get("X-LinkPort-Proxy-Error") != "" || res.Header.Get("Content-Security-Policy") != "default-src 'self'" || res.Header.Get("ETag") != `"custom-error"` {
				t.Fatalf("altered application response: %d %v %s", res.StatusCode, res.Header, b)
			}
		}
	}

	// Keep the port reserved while obtaining the SSO cookie. Close it only
	// after the real frpc has published, before its first HTTP request.
	reserved, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer reserved.Close()
	var missing contract.Service
	apiCall("alice", "create", contract.Input{Alias: "unreachable", Protocol: "http", Port: reserved.Addr().(*net.TCPAddr).Port}, 200, &missing)
	var grant contract.Grant
	apiCall("alice", "claim", contract.Input{ID: missing.ID, Port: missing.Port, ControlRevision: missing.ControlRevision}, 200, &grant)
	pub, err := tunnel.StartPublisher(tunnel.PublishOptions{PortalURL: portalURL, ServiceID: missing.ID, FRPUser: grant.FRPUser, FRPToken: grant.FRPToken, ProxyName: grant.ProxyName, Protocol: "http", LocalPort: missing.Port, Domain: grant.Domain})
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Stop()
	bridge, _ := http.NewRequest("GET", portalURL+"/auth/bridge?host="+missing.Domain, nil)
	bridge.AddCookie(userCookies["alice"])
	redirect, err := noRedirect.Do(bridge)
	if err != nil {
		t.Fatal(err)
	}
	redirect.Body.Close()
	callback, err := redirect.Location()
	if err != nil {
		t.Fatal(err)
	}
	cb, _ := http.NewRequest("GET", portalURL+callback.RequestURI(), nil)
	cb.Host = missing.Domain
	session, err := noRedirect.Do(cb)
	if err != nil {
		t.Fatal(err)
	}
	session.Body.Close()
	if session.StatusCode != 302 || len(session.Cookies()) != 1 || session.Cookies()[0].Name != appCookieName {
		t.Fatal("failed to authorize second Web service")
	}
	_ = reserved.Close()
	checkNotice(missing.Domain, "/check?ticket=sensitivequery", session.Cookies()[0], 502, "暂时无法连接本机应用", contract.CodeTargetUnreachable)
	if !pub.Status().Online {
		t.Fatal("missing local target brought down the tunnel")
	}

	// 4e. Test GET, PUT, DELETE, POST through real FRP tunnel with conditional gateway Origin rewrite!
	publicOrigin := "http://" + webSvc.Domain
	for _, method := range []string{"GET", "PUT", "DELETE", "POST"} {
		r, _ := http.NewRequest(method, portalURL+"/api/items/1", strings.NewReader(`{"x":1}`))
		r.Host = webSvc.Domain
		r.Header.Set("Origin", publicOrigin)
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(appCookie)
		r.AddCookie(&http.Cookie{Name: "app_sid", Value: "biz-123"})
		resp, err := noRedirect.Do(r)
		if err != nil {
			t.Fatalf("%s through tunnel failed: %v", method, err)
		}
		var out map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		if resp.StatusCode != 200 || out["method"] != method || out["appCookie"] != "biz-123" {
			t.Fatalf("%s mismatch: status=%d body=%+v", method, resp.StatusCode, out)
		}
		if gotACAO := resp.Header.Get("Access-Control-Allow-Origin"); gotACAO != publicOrigin {
			t.Fatalf("%s ACAO mismatch: got %q want %q", method, gotACAO, publicOrigin)
		}
		if gotACAC := resp.Header.Get("Access-Control-Allow-Credentials"); gotACAC != "true" {
			t.Fatalf("%s ACAC mismatch: got %q want true", method, gotACAC)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "private, no-store" {
			t.Fatalf("%s expected Cache-Control private, no-store, got %q", method, cc)
		}
	}

	// 4e1. Cross-origin POST, headerless POST, cross-origin WebSocket upgrade, and GET logout
	// MUST be rejected BEFORE reaching localApp!
	hitsBefore := mutationHits.Load()
	rCSRF, _ := http.NewRequest("POST", portalURL+"/api/items/1", strings.NewReader(`{"evil":true}`))
	rCSRF.Host = webSvc.Domain
	rCSRF.Header.Set("Origin", "https://evil.example")
	rCSRF.Header.Set("Content-Type", "application/json")
	rCSRF.AddCookie(appCookie)
	respCSRF, err := noRedirect.Do(rCSRF)
	if err != nil {
		t.Fatal(err)
	}
	respCSRF.Body.Close()
	if respCSRF.StatusCode != 403 {
		t.Fatalf("expected 403 for cross-origin POST, got %d", respCSRF.StatusCode)
	}

	// Mutating POST missing Origin, Sec-Fetch-Site, and Referer must be rejected (403).
	rNoOrig, _ := http.NewRequest("POST", portalURL+"/api/items/1", strings.NewReader(`{"noOrigin":true}`))
	rNoOrig.Host = webSvc.Domain
	rNoOrig.Header.Set("Content-Type", "application/json")
	rNoOrig.AddCookie(appCookie)
	respNoOrig, err := noRedirect.Do(rNoOrig)
	if err != nil {
		t.Fatal(err)
	}
	respNoOrig.Body.Close()
	if respNoOrig.StatusCode != 403 {
		t.Fatalf("expected 403 for headerless mutating POST, got %d", respNoOrig.StatusCode)
	}
	if mutationHits.Load() != hitsBefore {
		t.Fatal("rejected POST reached localApp instead of being blocked at gateway")
	}

	// Cross-origin GET must NOT have its Origin rewritten to loopback (so localApp does NOT echo loopback ACAO).
	rCrossGet, _ := http.NewRequest("GET", portalURL+"/api/items/1", nil)
	rCrossGet.Host = webSvc.Domain
	rCrossGet.Header.Set("Origin", "https://evil.example")
	rCrossGet.AddCookie(appCookie)
	respCrossGet, err := noRedirect.Do(rCrossGet)
	if err != nil {
		t.Fatal(err)
	}
	respCrossGet.Body.Close()
	if gotACAO := respCrossGet.Header.Get("Access-Control-Allow-Origin"); gotACAO != "" {
		t.Fatalf("cross-origin GET received unexpected ACAO=%q", gotACAO)
	}

	// Subdomain logout requires POST + same-origin.
	rLogoutGet, _ := http.NewRequest("GET", portalURL+authLogoutPath, nil)
	rLogoutGet.Host = webSvc.Domain
	rLogoutGet.AddCookie(appCookie)
	respLogoutGet, err := noRedirect.Do(rLogoutGet)
	if err != nil {
		t.Fatal(err)
	}
	respLogoutGet.Body.Close()
	if respLogoutGet.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET logout, got %d", respLogoutGet.StatusCode)
	}

	rWS, _ := http.NewRequest("GET", portalURL+"/ws", nil)
	rWS.Host = webSvc.Domain
	rWS.Header.Set("Connection", "Upgrade")
	rWS.Header.Set("Upgrade", "websocket")
	rWS.Header.Set("Origin", "https://evil.example")
	rWS.AddCookie(appCookie)
	respWS, err := noRedirect.Do(rWS)
	if err != nil {
		t.Fatal(err)
	}
	respWS.Body.Close()
	if respWS.StatusCode != 403 {
		t.Fatalf("expected 403 for cross-origin WebSocket upgrade, got %d", respWS.StatusCode)
	}

	// 4e2. Verify Vite HTML crossorigin rewrite, ETag tagging, Cache-Control, and Set-Cookie sanitization.
	rHTML, _ := http.NewRequest("GET", portalURL+"/", nil)
	rHTML.Host = webSvc.Domain
	rHTML.Header.Set("Accept", "text/html")
	rHTML.AddCookie(appCookie)
	respHTML, err := noRedirect.Do(rHTML)
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, _ := io.ReadAll(respHTML.Body)
	respHTML.Body.Close()
	htmlStr := string(htmlBytes)
	if respHTML.StatusCode != 200 {
		t.Fatalf("HTML GET failed: %d", respHTML.StatusCode)
	}
	if !strings.Contains(htmlStr, `<script type="module" crossorigin="use-credentials" src="/assets/app.js">`) ||
		!strings.Contains(htmlStr, `<link rel="stylesheet" crossorigin="use-credentials" href="/assets/app.css">`) {
		t.Fatalf("expected Vite tags rewritten to use-credentials, got: %s", htmlStr)
	}
	if !strings.Contains(htmlStr, `<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />`) {
		t.Fatalf("external crossorigin tag altered: %s", htmlStr)
	}
	if gotETag := respHTML.Header.Get("ETag"); gotETag != `W/"demo-1-lpcred1"` {
		t.Fatalf("unexpected ETag: %q", gotETag)
	}
	if cc := respHTML.Header.Get("Cache-Control"); cc != "private, no-store" {
		t.Fatalf("expected private, no-store on HTML, got %q", cc)
	}
	if gotACAO := respHTML.Header.Get("Access-Control-Allow-Origin"); gotACAO != "" {
		t.Fatalf("loopback ACAO leaked on non-Origin GET: %q", gotACAO)
	}
	// Verify Set-Cookie sanitization dropped spoofed gateway cookie and stripped parent Domain=example.test!
	for _, sc := range respHTML.Header.Values("Set-Cookie") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(sc)), strings.ToLower(appCookieName)+"=") {
			t.Fatalf("spoofed gateway Set-Cookie was not dropped: %q", sc)
		}
		if strings.Contains(strings.ToLower(sc), "domain=") {
			t.Fatalf("cross-subdomain Set-Cookie Domain attribute was not stripped: %q", sc)
		}
	}

	// 4e3. 206 Partial Content HTML must NOT be rewritten.
	rPart, _ := http.NewRequest("GET", portalURL+"/partial", nil)
	rPart.Host = webSvc.Domain
	rPart.AddCookie(appCookie)
	respPart, err := noRedirect.Do(rPart)
	if err != nil {
		t.Fatal(err)
	}
	partBytes, _ := io.ReadAll(respPart.Body)
	respPart.Body.Close()
	if respPart.StatusCode != 206 || strings.Contains(string(partBytes), "use-credentials") {
		t.Fatalf("206 HTML should pass through untouched, got %d %s", respPart.StatusCode, string(partBytes))
	}

	// 4e4. Static JS bundle traverses the FRP tunnel gzipped with Cache-Control: private, no-cache,
	// revalidates to 304 when authenticated, and returns 401 when unauthenticated.
	rawClient := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			DisableCompression: true,
		},
	}
	rJS, _ := http.NewRequest("GET", portalURL+"/assets/app.js", nil)
	rJS.Host = webSvc.Domain
	rJS.Header.Set("Accept-Encoding", "gzip, deflate, br")
	rJS.Header.Set("Sec-Fetch-Mode", "cors")
	rJS.AddCookie(appCookie)
	respJS, err := rawClient.Do(rJS)
	if err != nil {
		t.Fatal(err)
	}
	gzBody, _ := io.ReadAll(respJS.Body)
	respJS.Body.Close()
	if respJS.StatusCode != 200 || respJS.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected 200 gzip for /assets/app.js, got %d enc=%q", respJS.StatusCode, respJS.Header.Get("Content-Encoding"))
	}
	if cc := respJS.Header.Get("Cache-Control"); cc != "private, no-cache" {
		t.Fatalf("expected private, no-cache on static JS with ETag, got %q", cc)
	}
	gr, err := gzip.NewReader(bytes.NewReader(gzBody))
	if err != nil {
		t.Fatalf("invalid gzip payload: %v", err)
	}
	jsPlain, err := io.ReadAll(gr)
	_ = gr.Close()
	wantJS := strings.Repeat("export const codeupAuto = 'hello-world-bundle';\n", 1500)
	if err != nil || string(jsPlain) != wantJS || len(gzBody) >= len(wantJS)/4 {
		t.Fatalf("unexpected JS payload/ratio: err=%v plainLen=%d gzLen=%d", err, len(jsPlain), len(gzBody))
	}

	rJS304, _ := http.NewRequest("GET", portalURL+"/assets/app.js", nil)
	rJS304.Host = webSvc.Domain
	rJS304.Header.Set("If-None-Match", respJS.Header.Get("ETag"))
	rJS304.Header.Set("Sec-Fetch-Mode", "cors")
	rJS304.AddCookie(appCookie)
	respJS304, err := rawClient.Do(rJS304)
	if err != nil {
		t.Fatal(err)
	}
	respJS304.Body.Close()
	if respJS304.StatusCode != http.StatusNotModified || respJS304.Header.Get("Cache-Control") != "private, no-cache" {
		t.Fatalf("expected 304 private, no-cache on authed revalidation, got %d cc=%q", respJS304.StatusCode, respJS304.Header.Get("Cache-Control"))
	}

	rJSUnauth, _ := http.NewRequest("GET", portalURL+"/assets/app.js", nil)
	rJSUnauth.Host = webSvc.Domain
	rJSUnauth.Header.Set("If-None-Match", respJS.Header.Get("ETag"))
	rJSUnauth.Header.Set("Sec-Fetch-Mode", "cors")
	respJSUnauth, err := rawClient.Do(rJSUnauth)
	if err != nil {
		t.Fatal(err)
	}
	respJSUnauth.Body.Close()
	if respJSUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated conditional JS request, got %d", respJSUnauth.StatusCode)
	}

	// 4f. Streaming SSE stays open and is IMMEDIATELY canceled when service is stopped!
	sseClient := &http.Client{Timeout: 8 * time.Second}
	rSSE, _ := http.NewRequest("GET", portalURL+"/api/stream", nil)
	rSSE.Host = webSvc.Domain
	rSSE.AddCookie(appCookie)
	respSSE, err := sseClient.Do(rSSE)
	if err != nil {
		t.Fatal(err)
	}
	defer respSSE.Body.Close()
	if respSSE.StatusCode != 200 {
		t.Fatalf("SSE failed: %d", respSSE.StatusCode)
	}
	sseReader := bufio.NewReader(respSSE.Body)
	line1, err := sseReader.ReadString('\n')
	line2, err2 := sseReader.ReadString('\n')
	if err != nil || err2 != nil || !strings.Contains(line1+line2, "hello-sse") {
		t.Fatalf("SSE initial event failed: %q %q (%v %v)", line1, line2, err, err2)
	}

	// Admin stops web service -> active SSE stream must terminate immediately (well under 2s)!
	sseDone := make(chan error, 1)
	go func() {
		_, rerr := io.Copy(io.Discard, sseReader)
		sseDone <- rerr
	}()
	apiCall("admin", "stop", contract.Input{ID: webSvc.ID}, 200, nil)
	select {
	case <-sseDone:
	case <-time.After(2 * time.Second):
		t.Fatal("active SSE stream was NOT immediately canceled after admin stop")
	}

	// Next HTTP request after admin stop returns 503.
	rAfter, _ := http.NewRequest("GET", portalURL+"/api/items/1", nil)
	rAfter.Host = webSvc.Domain
	rAfter.AddCookie(appCookie)
	respAfter, err := noRedirect.Do(rAfter)
	if err != nil {
		t.Fatal(err)
	}
	respAfter.Body.Close()
	if respAfter.StatusCode != 503 {
		t.Fatalf("expected 503 after admin stop, got %d", respAfter.StatusCode)
	}

	checkNotice(webSvc.Domain, "/reports?secret=sensitivequery", appCookie, 503, "服务当前离线", contract.CodeTargetOffline)

	// 5. Shared Pure TCP (STCP over WebSocket) via linkport_loopback Visitor Plugin:
	//    test multi-member isolation, fixed-port conflict, Bob revoke, and Admin stop!
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				sc := bufio.NewScanner(conn)
				for sc.Scan() {
					_, _ = fmt.Fprintf(conn, "ECHO:%s\n", sc.Text())
				}
			}(c)
		}
	}()
	tcpPort := echoLn.Addr().(*net.TCPAddr).Port

	var tcpSvc contract.Service
	apiCall("alice", "create", contract.Input{Alias: "ssh", Protocol: "tcp", Port: tcpPort, Shared: true}, 200, &tcpSvc)
	var tcpGrant contract.Grant
	apiCall("alice", "claim", contract.Input{ID: tcpSvc.ID, Port: tcpPort, ControlRevision: tcpSvc.ControlRevision}, 200, &tcpGrant)

	tcpPub, err := tunnel.StartPublisher(tunnel.PublishOptions{
		PortalURL:  portalURL,
		ServiceID:  tcpSvc.ID,
		FRPUser:    tcpGrant.FRPUser,
		FRPToken:   tcpGrant.FRPToken,
		ProxyName:  tcpGrant.ProxyName,
		Protocol:   "tcp",
		LocalPort:  tcpPort,
		SecretKey:  tcpGrant.SecretKey,
		AllowUsers: tcpGrant.AllowUsers,
	})
	if err != nil {
		t.Fatalf("start tcp publisher: %v", err)
	}
	defer tcpPub.Stop()

	// Both Alice and Bob obtain distinct STCP visitor grants for the shared TCP service.
	var aliceVisGrant, bobVisGrant contract.VisitorGrant
	apiCall("alice", "connect", contract.Input{ID: tcpSvc.ID}, 200, &aliceVisGrant)
	apiCall("bob", "connect", contract.Input{ID: tcpSvc.ID}, 200, &bobVisGrant)

	aliceVis, err := tunnel.StartVisitor(tunnel.VisitorOptions{
		PortalURL:  portalURL,
		GrantID:    aliceVisGrant.GrantID,
		ServiceID:  tcpSvc.ID,
		FRPUser:    aliceVisGrant.FRPUser,
		FRPToken:   aliceVisGrant.FRPToken,
		ServerUser: aliceVisGrant.ServerUser,
		ServerName: aliceVisGrant.ServerName,
		SecretKey:  aliceVisGrant.SecretKey,
		BindPort:   0,
	})
	if err != nil {
		t.Fatalf("start alice tcp visitor: %v", err)
	}
	defer aliceVis.Stop()

	// Verify fixed-port bind conflict returns an immediate error (zero TOCTOU race)!
	_, busyPortStr, _ := net.SplitHostPort(aliceVis.Status().BindAddr)
	var busyPort int
	_, _ = fmt.Sscanf(busyPortStr, "%d", &busyPort)
	if badVis, err := tunnel.StartVisitor(tunnel.VisitorOptions{
		PortalURL:  portalURL,
		GrantID:    bobVisGrant.GrantID,
		ServiceID:  tcpSvc.ID,
		FRPUser:    bobVisGrant.FRPUser,
		FRPToken:   bobVisGrant.FRPToken,
		ServerUser: bobVisGrant.ServerUser,
		ServerName: bobVisGrant.ServerName,
		SecretKey:  bobVisGrant.SecretKey,
		BindPort:   busyPort,
	}); err == nil {
		badVis.Stop()
		t.Fatalf("expected fixed-port bind conflict error on port %d", busyPort)
	}

	bobVis, err := tunnel.StartVisitor(tunnel.VisitorOptions{
		PortalURL:  portalURL,
		GrantID:    bobVisGrant.GrantID,
		ServiceID:  tcpSvc.ID,
		FRPUser:    bobVisGrant.FRPUser,
		FRPToken:   bobVisGrant.FRPToken,
		ServerUser: bobVisGrant.ServerUser,
		ServerName: bobVisGrant.ServerName,
		SecretKey:  bobVisGrant.SecretKey,
		BindPort:   0,
	})
	if err != nil {
		t.Fatalf("start bob tcp visitor: %v", err)
	}
	defer bobVis.Stop()

	// Open active TCP connections for BOTH Alice and Bob.
	aliceConn, err := net.DialTimeout("tcp4", aliceVis.Status().BindAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial alice STCP visitor: %v", err)
	}
	defer aliceConn.Close()
	bobConn, err := net.DialTimeout("tcp4", bobVis.Status().BindAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial bob STCP visitor: %v", err)
	}
	defer bobConn.Close()

	aliceReader := bufio.NewReader(aliceConn)
	bobReader := bufio.NewReader(bobConn)
	_ = aliceConn.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = fmt.Fprintln(aliceConn, "alice-ping")
	if reply, err := aliceReader.ReadString('\n'); err != nil || strings.TrimSpace(reply) != "ECHO:alice-ping" {
		t.Fatalf("alice echo failed: %q err=%v", reply, err)
	}
	_ = bobConn.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = fmt.Fprintln(bobConn, "bob-ping")
	if reply, err := bobReader.ReadString('\n'); err != nil || strings.TrimSpace(reply) != "ECHO:bob-ping" {
		t.Fatalf("bob echo failed: %q err=%v", reply, err)
	}

	// Revoking Bob MUST immediately sever Bob's live STCP socket with non-timeout EOF/reset,
	// while Alice's live STCP socket stays healthy!
	apiCall("admin", "revoke", contract.Input{Name: "bob@co.test"}, 200, nil)
	_ = bobConn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = fmt.Fprintln(bobConn, "bob-after-revoke")
	buf := make([]byte, 64)
	n, rerr := bobConn.Read(buf)
	if rerr == nil {
		t.Fatalf("expected bob TCP socket severed after revoke, got %q", string(buf[:n]))
	}
	var netErr net.Error
	if errors.As(rerr, &netErr) && netErr.Timeout() {
		t.Fatalf("expected immediate EOF/reset on bob socket, got timeout: %v", rerr)
	}

	// Alice's socket is completely unaffected!
	_ = aliceConn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = fmt.Fprintln(aliceConn, "alice-still-alive")
	if reply, err := aliceReader.ReadString('\n'); err != nil || strings.TrimSpace(reply) != "ECHO:alice-still-alive" {
		t.Fatalf("alice socket broken by bob revoke: %q err=%v", reply, err)
	}

	// Admin stops the TCP service -> Alice's live open STCP socket is immediately severed (non-timeout)!
	apiCall("admin", "stop", contract.Input{ID: tcpSvc.ID}, 200, nil)
	_ = aliceConn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = fmt.Fprintln(aliceConn, "alice-after-stop")
	n, rerr = aliceConn.Read(buf)
	if rerr == nil {
		t.Fatalf("expected alice TCP socket severed after admin stop, got %q", string(buf[:n]))
	}
	if errors.As(rerr, &netErr) && netErr.Timeout() {
		t.Fatalf("expected immediate EOF/reset on alice socket, got timeout: %v", rerr)
	}
}
