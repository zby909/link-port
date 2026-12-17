package control

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linkport/internal/contract"
	"linkport/internal/tunnel"
)

// TestEndToEndFRPHTTPAndTCP exercises the real embedded frps + frpc data plane:
// 1. Native Host dynamic subdomain routing (as provided by upgraded StackNest)
// 2. Mandatory SSO login bridge -> per-subdomain __Host-lp-app cookie -> cookie stripping
// 3. Full-stack HTTP methods (GET/PUT/DELETE/POST) + SSE streaming + codeup-auto Host/Origin guard
// 4. Pure TCP forwarding (STCP over WebSocket) + unauthorized member rejection + instant admin revoke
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

	// Start the public portal HTTP server on loopback.
	portalSrv := httptest.NewServer(gate.Entries(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			gate.ServeHTTP(w, r)
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte("portal-ui"))
	})))
	defer portalSrv.Close()

	portalURL := portalSrv.URL
	if err := gate.configure(portalURL, "example.test", "lp-", "", "", true); err != nil {
		t.Fatal(err)
	}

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

	// 2. Start a local "codeup-auto"-like HTTP server enforcing strict loopback Host & Origin + SSE.
	var localPort int
	localApp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wantHost := fmt.Sprintf("127.0.0.1:%d", localPort)
		if r.Host != wantHost {
			http.Error(w, "bad host: "+r.Host, http.StatusForbidden)
			return
		}
		// Ensure gateway cookie was stripped while app cookie survived.
		if strings.Contains(r.Header.Get("Cookie"), appCookieName) {
			http.Error(w, "gateway cookie leaked!", http.StatusInternalServerError)
			return
		}
		if r.Method != "GET" {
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
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("ETag", `W/"demo-1"`)
			_, _ = io.WriteString(w, `<!doctype html><html><head>`+
				`<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />`+
				`<script type="module" crossorigin src="/assets/app.js"></script>`+
				`<link rel="stylesheet" crossorigin href="/assets/app.css">`+
				`</head><body><div id="root"></div></body></html>`)
		case "/api/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher := w.(http.Flusher)
			fmt.Fprint(w, "event: tick\ndata: hello-sse\n\n")
			flusher.Flush()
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
	apiCall("alice", "claim", contract.Input{ID: webSvc.ID, Port: localPort}, 200, &webGrant)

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

	// 4e. Test GET, PUT, DELETE, POST through real FRP tunnel with Host/Origin rewrite & cookie stripping!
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
	}

	// 4e2. Verify Vite HTML crossorigin rewrite, ETag tagging, and loopback ACAO stripping.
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
	if gotACAO := respHTML.Header.Get("Access-Control-Allow-Origin"); gotACAO != "" {
		t.Fatalf("loopback ACAO leaked on non-Origin GET: %q", gotACAO)
	}

	// Cross-origin request must not receive loopback ACAO.
	rEvil, _ := http.NewRequest("GET", portalURL+"/api/items/1", nil)
	rEvil.Host = webSvc.Domain
	rEvil.Header.Set("Origin", "https://evil.example")
	rEvil.AddCookie(appCookie)
	respEvil, err := noRedirect.Do(rEvil)
	if err != nil {
		t.Fatal(err)
	}
	respEvil.Body.Close()
	if gotACAO := respEvil.Header.Get("Access-Control-Allow-Origin"); gotACAO != "" {
		t.Fatalf("loopback ACAO leaked to cross-origin caller: %q", gotACAO)
	}

	// 4f. Test SSE streaming through real FRP tunnel!
	rSSE, _ := http.NewRequest("GET", portalURL+"/api/stream", nil)
	rSSE.Host = webSvc.Domain
	rSSE.AddCookie(appCookie)
	respSSE, err := noRedirect.Do(rSSE)
	if err != nil {
		t.Fatal(err)
	}
	sseLine, _ := io.ReadAll(respSSE.Body)
	respSSE.Body.Close()
	if respSSE.StatusCode != 200 || !strings.Contains(string(sseLine), "hello-sse") {
		t.Fatalf("SSE failed: %d %q", respSSE.StatusCode, string(sseLine))
	}

	// 5. Pure TCP (STCP over WebSocket) E2E!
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
	apiCall("alice", "create", contract.Input{Alias: "ssh", Protocol: "tcp", Port: tcpPort}, 200, &tcpSvc)
	var tcpGrant contract.Grant
	apiCall("alice", "claim", contract.Input{ID: tcpSvc.ID, Port: tcpPort}, 200, &tcpGrant)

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

	// Bob cannot connect to alice's private TCP service.
	apiCall("bob", "connect", contract.Input{ID: tcpSvc.ID}, 403, nil)

	// Alice connects as visitor and maps to an auto-allocated loopback port.
	var visGrant contract.VisitorGrant
	apiCall("alice", "connect", contract.Input{ID: tcpSvc.ID}, 200, &visGrant)

	vis, err := tunnel.StartVisitor(tunnel.VisitorOptions{
		PortalURL:  portalURL,
		GrantID:    visGrant.GrantID,
		ServiceID:  tcpSvc.ID,
		FRPUser:    visGrant.FRPUser,
		FRPToken:   visGrant.FRPToken,
		ServerUser: visGrant.ServerUser,
		ServerName: visGrant.ServerName,
		SecretKey:  visGrant.SecretKey,
		BindPort:   0,
	})
	if err != nil {
		t.Fatalf("start tcp visitor: %v", err)
	}
	defer vis.Stop()

	bindAddr := vis.Status().BindAddr
	conn, err := net.DialTimeout("tcp4", bindAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial local STCP visitor %s: %v", bindAddr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = fmt.Fprintln(conn, "ping-through-stacknest-wss")
	reply, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || strings.TrimSpace(reply) != "ECHO:ping-through-stacknest-wss" {
		t.Fatalf("unexpected TCP echo reply: %q err=%v", reply, err)
	}

	// 6. Admin stops the web service -> next HTTP request is immediately denied (503).
	apiCall("admin", "stop", contract.Input{ID: webSvc.ID}, 200, nil)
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

	// 7. Admin stops the TCP service -> live open STCP socket is immediately severed!
	apiCall("admin", "stop", contract.Input{ID: tcpSvc.ID}, 200, nil)
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = fmt.Fprintln(conn, "after-stop")
	buf := make([]byte, 64)
	if n, err := conn.Read(buf); err == nil {
		t.Fatalf("expected live TCP connection to be severed after admin stop, got %q", string(buf[:n]))
	}
}
