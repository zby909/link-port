package control

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"linkport/internal/contract"
)

func TestControlAuthAndDomainAllocation(t *testing.T) {
	const key = "unittest-password-456789"
	file := filepath.Join(t.TempDir(), "state.json")
	s, e := New(file, digest(key))
	if e != nil {
		t.Fatal(e)
	}
	if err := s.Configure("https://portal.example.test", "example.test", "lp-", "", ""); err != nil {
		t.Fatal(err)
	}

	cookies := map[string]*http.Cookie{}
	call := func(user, action string, in contract.Input, want int, out any) {
		t.Helper()
		payload, _ := json.Marshal(in)
		r := httptest.NewRequest("POST", "https://portal.example.test/api/"+action, bytes.NewReader(payload))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-LinkPort", "1")
		if c := cookies[user]; c != nil {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s / %s got %d %s", user, action, w.Code, w.Body.String())
		}
		for _, c := range w.Result().Cookies() {
			if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
				t.Fatalf("unsafe session cookie: %+v", c)
			}
			cookies[user] = c
		}
		if out != nil {
			if e := json.Unmarshal(w.Body.Bytes(), out); e != nil {
				t.Fatal(e)
			}
		}
	}

	empty := contract.Input{}
	admin := contract.Input{Name: "admin", Password: key}
	call("", "state", empty, 401, nil)
	call("admin", "login", admin, 200, nil)

	const alice = "alice@company.test"
	const alice2 = "alice@other.test"
	const bob = "bob@company.test"

	// Invite alice without specifying ports (any loopback port allowed), alice2 with auto-disambiguated handle, bob with custom handle.
	var inv struct{ Code, Handle string }
	call("admin", "invite", contract.Input{Name: alice}, 200, &inv)
	if inv.Handle != "alice" {
		t.Fatalf("expected handle alice, got %q", inv.Handle)
	}
	call(alice, "login", contract.Input{Name: alice, Password: key, Code: inv.Code}, 200, nil)

	// Legacy Ports field is still accepted for backward compatibility and normalized to unrestricted.
	call("admin", "invite", contract.Input{Name: alice2, Ports: []int{3000}}, 200, &inv)
	if inv.Handle != "alice2" {
		t.Fatalf("expected disambiguated handle alice2, got %q", inv.Handle)
	}
	call(alice2, "login", contract.Input{Name: alice2, Password: key, Code: inv.Code}, 200, nil)

	call("admin", "invite", contract.Input{Name: bob, Handle: "bobdev"}, 200, &inv)
	if inv.Handle != "bobdev" {
		t.Fatalf("expected custom handle bobdev, got %q", inv.Handle)
	}
	call(bob, "login", contract.Input{Name: bob, Password: key, Code: inv.Code}, 200, nil)

	// Non-admin cannot invite or reset passwords.
	call(alice, "invite", empty, 403, nil)
	call(alice, "reset-password", contract.Input{Name: bob}, 403, nil)
	// Invalid port numbers are rejected (400), while any valid loopback port 1..65535 is allowed.
	call(alice, "create", contract.Input{Alias: "badport0", Port: 0, Protocol: "http"}, 400, nil)
	call(alice, "create", contract.Input{Alias: "badport70k", Port: 70000, Protocol: "http"}, 400, nil)
	var extraSvc contract.Service
	call(alice, "create", contract.Input{Alias: "anyport", Port: 9999, Protocol: "http"}, 200, &extraSvc)
	call(alice, "delete", contract.Input{ID: extraSvc.ID}, 200, nil)

	// Same alias ("codeup") for alice and alice2 produces distinct non-colliding subdomains!
	var svcAlice, svcAlice2, svcBob contract.Service
	call(alice, "create", contract.Input{Alias: "codeup", Port: 4318, Protocol: "http"}, 200, &svcAlice)
	call(alice2, "create", contract.Input{Alias: "codeup", Port: 3000, Protocol: "http"}, 200, &svcAlice2)
	call(bob, "create", contract.Input{Alias: "codeup", Port: 5173, Protocol: "http", Shared: true}, 200, &svcBob)

	if svcAlice.Domain != "lp-alice-codeup.example.test" {
		t.Fatalf("unexpected alice domain: %s", svcAlice.Domain)
	}
	if svcAlice2.Domain != "lp-alice2-codeup.example.test" {
		t.Fatalf("unexpected alice2 domain: %s", svcAlice2.Domain)
	}
	if svcBob.Domain != "lp-bobdev-codeup.example.test" {
		t.Fatalf("unexpected bob domain: %s", svcBob.Domain)
	}
	if !svcAlice.RewriteLocal {
		t.Fatal("expected RewriteLocal default true for HTTP")
	}

	// Duplicate alias for same user rejected.
	call(alice, "create", contract.Input{Alias: "codeup", Port: 4318, Protocol: "http"}, 409, nil)

	// Private service invisible to bob; shared service visible to alice.
	var bobState, aliceState contract.Status
	call(bob, "state", empty, 200, &bobState)
	if len(bobState.Services) != 1 || bobState.Services[0].ID != svcBob.ID {
		t.Fatalf("bob should only see his own service, got %+v", bobState.Services)
	}
	call(alice, "state", empty, 200, &aliceState)
	if len(aliceState.Services) != 2 {
		t.Fatalf("alice should see own + bob's shared service, got %d", len(aliceState.Services))
	}

	// Bob cannot claim or delete alice's service.
	call(bob, "claim", contract.Input{ID: svcAlice.ID, Port: 4318, ControlRevision: svcAlice.ControlRevision}, 403, nil)
	call(bob, "delete", contract.Input{ID: svcAlice.ID}, 404, nil)

	// Missing/zero ControlRevision on claim is rejected with 409 CONFIG_CHANGED.
	call(alice, "claim", contract.Input{ID: svcAlice.ID, Port: 4318}, 409, nil)

	// Alice claims and cannot double-claim.
	var g contract.Grant
	call(alice, "claim", contract.Input{ID: svcAlice.ID, Port: 4318, ControlRevision: svcAlice.ControlRevision}, 200, &g)
	if g.Domain != svcAlice.Domain || g.FRPUser != "pub-alice" || g.FRPToken == "" {
		t.Fatalf("unexpected grant: %+v", g)
	}
	call(alice, "claim", contract.Input{ID: svcAlice.ID, Port: 4318, ControlRevision: svcAlice.ControlRevision}, 409, nil)

	// Invalid protocol is strictly rejected.
	call(alice, "create", contract.Input{Alias: "badproto", Port: 4318, Protocol: "udp"}, 400, nil)

	// Heartbeat succeeds for owner, fails after admin stop.
	call(alice, "heartbeat", contract.Input{ID: svcAlice.ID, Lease: g.Lease}, 200, nil)
	call("admin", "stop", contract.Input{ID: svcAlice.ID}, 200, nil)
	call(alice, "heartbeat", contract.Input{ID: svcAlice.ID, Lease: g.Lease}, 410, nil)

	// Revoke removes user, services, and invalidates session.
	call("admin", "revoke", contract.Input{Name: alice}, 200, nil)
	call(alice, "state", empty, 401, nil)

	// Restart reloads persisted state with handles intact.
	s2, err := New(file, digest(key))
	if err != nil {
		t.Fatal(err)
	}
	if s2.db.Accounts[bob].Profile.Handle != "bobdev" || !s2.db.Accounts[bob].Profile.AllowAllPorts {
		t.Fatalf("persisted handle/ports lost after reload: %+v", s2.db.Accounts[bob].Profile)
	}
	if !strings.Contains(s2.db.Log[0], "撤销成员") {
		t.Fatalf("unexpected audit log: %+v", s2.db.Log)
	}
}

func TestEdgeHeaderSecurity(t *testing.T) {
	s, err := New(filepath.Join(t.TempDir(), "state.json"), digest("admin-secret-key-123"))
	if err != nil {
		t.Fatal(err)
	}
	edgeKey := strings.Repeat("a", 40)
	if err := s.Configure("https://portal.example.test", "example.test", "lp-", "", edgeKey); err != nil {
		t.Fatal(err)
	}
	h := s.Entries(http.NotFoundHandler())

	// Spoofed X-Relay-Public-Host with wrong edge key must be 403.
	r := httptest.NewRequest("GET", "https://portal.example.test/", nil)
	r.Header.Set("X-Relay-Public-Host", "lp-alice-app.example.test")
	r.Header.Set("X-Relay-Edge-Key", "wrong-key")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 403 {
		t.Fatalf("expected 403 for invalid edge key, got %d", rec.Code)
	}

	// Valid edge key routes as subdomain (404 because no service registered yet, not 403).
	r2 := httptest.NewRequest("GET", "https://portal.example.test/", nil)
	r2.Header.Set("X-Relay-Public-Host", "lp-alice-app.example.test")
	r2.Header.Set("X-Relay-Edge-Key", edgeKey)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, r2)
	if rec2.Code != 404 {
		t.Fatalf("expected 404 for unknown subdomain with valid edge key, got %d", rec2.Code)
	}

	// Before StartTunnel, /healthz must return 503 (not ready).
	reqPre := httptest.NewRequest("GET", "http://127.0.0.1:3000/healthz", nil)
	reqPre.Host = "172.18.0.5:3000"
	recPre := httptest.NewRecorder()
	h.ServeHTTP(recPre, reqPre)
	if recPre.Code != 503 {
		t.Fatalf("expected 503 before StartTunnel, got %d %s", recPre.Code, recPre.Body.String())
	}

	if err := s.StartTunnel(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Container / bridge IP / IPv6 / internal hostname probes to /healthz must return 200.
	for _, host := range []string{"172.18.0.5:3000", "10.0.0.9:3000", "[::1]:3000", "q2-docker-app:3000", "portal.example.test"} {
		req := httptest.NewRequest("GET", "http://127.0.0.1:3000/healthz", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"version":"`+contract.Version+`"`) {
			t.Fatalf("healthz for host %q failed: %d %s", host, rec.Code, rec.Body.String())
		}
	}

	// Tunnel subdomain /healthz must NOT be intercepted by gateway health check.
	reqSub := httptest.NewRequest("GET", "https://lp-alice-app.example.test/healthz", nil)
	recSub := httptest.NewRecorder()
	h.ServeHTTP(recSub, reqSub)
	if recSub.Code != 404 {
		t.Fatalf("expected tunnel subdomain /healthz to dispatch to serveSubdomain (404), got %d", recSub.Code)
	}

	reqRelay := httptest.NewRequest("GET", "https://portal.example.test/healthz", nil)
	reqRelay.Header.Set("X-Relay-Public-Host", "lp-alice-app.example.test")
	reqRelay.Header.Set("X-Relay-Edge-Key", edgeKey)
	recRelay := httptest.NewRecorder()
	h.ServeHTTP(recRelay, reqRelay)
	if recRelay.Code != 404 {
		t.Fatalf("expected relayed /healthz to dispatch to serveSubdomain (404), got %d", recRelay.Code)
	}

	// Shutting down must immediately make /healthz return 503.
	s.SetShuttingDown()
	reqShut := httptest.NewRequest("GET", "http://127.0.0.1:3000/healthz", nil)
	reqShut.Host = "portal.example.test"
	recShut := httptest.NewRecorder()
	h.ServeHTTP(recShut, reqShut)
	if recShut.Code != 503 {
		t.Fatalf("expected 503 after SetShuttingDown, got %d %s", recShut.Code, recShut.Body.String())
	}

	// Uppercase / padded LINKPORT_ADMIN_SHA256 must normalize cleanly so admin can log in.
	upperSrv, err := New(filepath.Join(t.TempDir(), "state.json"), "  "+strings.ToUpper(digest("admin-secret-key-123"))+"\n")
	if err != nil {
		t.Fatalf("uppercase admin hash rejected: %v", err)
	}
	payload, _ := json.Marshal(contract.Input{Name: "admin", Password: "admin-secret-key-123"})
	loginReq := httptest.NewRequest("POST", "https://portal.example.test/api/login", bytes.NewReader(payload))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("X-LinkPort", "1")
	loginRec := httptest.NewRecorder()
	upperSrv.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != 200 {
		t.Fatalf("expected uppercase admin hash login 200, got %d %s", loginRec.Code, loginRec.Body.String())
	}
}

func TestDeviceAuthElevateIdempotentClaimAndStopReasons(t *testing.T) {
	const adminKey = "admin-key-device-test-123456"
	const alicePass = "alice-pass-device-test-123456"
	file := filepath.Join(t.TempDir(), "state.json")
	s, err := New(file, digest(adminKey))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Configure("https://portal.example.test", "example.test", "lp-", "", ""); err != nil {
		t.Fatal(err)
	}

	cookies := map[string]*http.Cookie{}
	call := func(who, action string, in contract.Input, want int, out any) {
		t.Helper()
		b, _ := json.Marshal(in)
		r := httptest.NewRequest("POST", "https://portal.example.test/api/"+action, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-LinkPort", "1")
		if c := cookies[who]; c != nil {
			r.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, r)
		if rec.Code != want {
			t.Fatalf("%s /api/%s got %d (want %d): %s", who, action, rec.Code, want, rec.Body.String())
		}
		for _, c := range rec.Result().Cookies() {
			cookies[who] = c
		}
		if out != nil {
			if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
				t.Fatalf("unmarshal %s: %v", action, err)
			}
		}
	}

	call("admin", "login", contract.Input{Name: "admin", Password: adminKey}, 200, nil)
	var inv struct{ Code string }
	call("admin", "invite", contract.Input{Name: "alice@co.test", Handle: "alice", AllowAllPorts: true}, 200, &inv)
	call("alice-web", "login", contract.Input{Name: "alice@co.test", Password: alicePass, Code: inv.Code}, 200, nil)

	var svc contract.Service
	call("alice-web", "create", contract.Input{Alias: "app", Protocol: "http", Port: 4318}, 200, &svc)

	// Issue a persistent device credential from interactive session.
	var devOut struct {
		DeviceID    string `json:"deviceId"`
		DeviceToken string `json:"deviceToken"`
	}
	call("alice-web", "device/issue", contract.Input{DeviceName: "Office-PC"}, 200, &devOut)
	if devOut.DeviceID == "" || devOut.DeviceToken == "" {
		t.Fatalf("missing device credentials: %+v", devOut)
	}

	// Authenticate as device session on a fresh cookie identity.
	call("alice-dev", "device/auth", contract.Input{DeviceID: devOut.DeviceID, DeviceToken: devOut.DeviceToken}, 200, nil)

	// Device session must NOT be accepted by browser SSO bridge.
	h := s.Entries(http.NotFoundHandler())
	reqBridge := httptest.NewRequest("GET", "https://portal.example.test/auth/bridge?host=lp-alice-app.example.test&next=%2F", nil)
	reqBridge.AddCookie(cookies["alice-dev"])
	recBridge := httptest.NewRecorder()
	h.ServeHTTP(recBridge, reqBridge)
	if recBridge.Code != 302 || !strings.Contains(recBridge.Header().Get("Location"), "/?auth_host=") {
		t.Fatalf("device session should be rejected by /auth/bridge, got %d %s", recBridge.Code, recBridge.Header().Get("Location"))
	}

	// Device session can claim with idempotent RequestID.
	var g1, g2 contract.Grant
	call("alice-dev", "claim", contract.Input{ID: svc.ID, Port: 4318, ControlRevision: svc.ControlRevision, RequestID: "req-idem-1"}, 200, &g1)
	call("alice-dev", "claim", contract.Input{ID: svc.ID, Port: 4318, ControlRevision: svc.ControlRevision, RequestID: "req-idem-1"}, 200, &g2)
	if g1.Lease != g2.Lease || g1.FRPToken != g2.FRPToken {
		t.Fatalf("idempotent claim should return same grant: %+v vs %+v", g1, g2)
	}
	// Different RequestID conflicts.
	var errBody map[string]string
	call("alice-dev", "claim", contract.Input{ID: svc.ID, Port: 4318, ControlRevision: svc.ControlRevision, RequestID: "req-other"}, 409, &errBody)
	if errBody["code"] != contract.CodeLeaseConflict {
		t.Fatalf("expected LEASE_CONFLICT, got %+v", errBody)
	}

	// Device session refreshing via device/auth keeps existing lease alive!
	call("alice-dev", "device/auth", contract.Input{DeviceID: devOut.DeviceID, DeviceToken: devOut.DeviceToken}, 200, nil)
	call("alice-dev", "heartbeat", contract.Input{ID: svc.ID, Lease: g1.Lease}, 200, nil)

	// Admin stops service -> StopReason=admin, ControlRevision increments (now 2), claim blocked with ADMIN_STOPPED.
	call("admin", "stop", contract.Input{ID: svc.ID}, 200, nil)
	errBody = nil
	call("alice-dev", "claim", contract.Input{ID: svc.ID, Port: 4318, ControlRevision: svc.ControlRevision + 1, RequestID: "req-after-stop"}, 403, &errBody)
	if errBody["code"] != contract.CodeAdminStopped {
		t.Fatalf("expected ADMIN_STOPPED, got %+v", errBody)
	}

	// Un-elevated device session receives REAUTH_REQUIRED on sensitive actions (create/delete/resume/device/revoke).
	errBody = nil
	call("alice-dev", "resume", contract.Input{ID: svc.ID, ControlRevision: svc.ControlRevision + 1}, 403, &errBody)
	if errBody["code"] != contract.CodeReauthRequired {
		t.Fatalf("expected REAUTH_REQUIRED on resume, got %+v", errBody)
	}
	errBody = nil
	call("alice-dev", "create", contract.Input{Alias: "other", Protocol: "http", Port: 3000}, 403, &errBody)
	if errBody["code"] != contract.CodeReauthRequired {
		t.Fatalf("expected REAUTH_REQUIRED on create, got %+v", errBody)
	}

	// Elevate with password -> missing/zero or stale ControlRevision on resume/update fails with 409 CONFIG_CHANGED!
	call("alice-dev", "device/elevate", contract.Input{Password: alicePass}, 200, nil)
	errBody = nil
	call("alice-dev", "resume", contract.Input{ID: svc.ID}, 409, &errBody)
	if errBody["code"] != contract.CodeConfigChanged {
		t.Fatalf("expected CONFIG_CHANGED for zero-revision resume, got %+v", errBody)
	}
	errBody = nil
	call("alice-dev", "update", contract.Input{ID: svc.ID, Shared: true}, 409, &errBody)
	if errBody["code"] != contract.CodeConfigChanged {
		t.Fatalf("expected CONFIG_CHANGED for zero-revision update, got %+v", errBody)
	}
	var resumed contract.Service
	call("alice-dev", "resume", contract.Input{ID: svc.ID, ControlRevision: svc.ControlRevision + 1}, 200, &resumed)
	if resumed.StopReason != "" || resumed.ControlRevision != svc.ControlRevision+2 {
		t.Fatalf("unexpected resumed service: %+v", resumed)
	}
	call("alice-dev", "claim", contract.Input{ID: svc.ID, Port: 4318, ControlRevision: resumed.ControlRevision - 1}, 409, nil)
	var g3 contract.Grant
	call("alice-dev", "claim", contract.Input{ID: svc.ID, Port: 4318, ControlRevision: resumed.ControlRevision}, 200, &g3)

	// Separate browser session (not bound to devOut) stays alive when devOut is revoked,
	// while both alice-dev and the issuing desktop interactive session alice-web are invalidated!
	call("alice-browser", "login", contract.Input{Name: "alice@co.test", Password: alicePass}, 200, nil)
	call("alice-browser", "device/revoke", contract.Input{DeviceID: devOut.DeviceID}, 200, nil)
	call("alice-browser", "state", contract.Input{}, 200, nil)
	call("alice-web", "state", contract.Input{}, 401, nil)
	call("alice-dev", "heartbeat", contract.Input{ID: svc.ID, Lease: g3.Lease}, 401, nil)
	errBody = nil
	call("alice-dev", "device/auth", contract.Input{DeviceID: devOut.DeviceID, DeviceToken: devOut.DeviceToken}, 401, &errBody)
	if errBody["code"] != contract.CodeDeviceRevoked {
		t.Fatalf("expected DEVICE_REVOKED, got %+v", errBody)
	}
}

func TestDownloadManifestEndpoint(t *testing.T) {
	const adminKey = "admin-key-manifest-test-123456"
	file := filepath.Join(t.TempDir(), "state.json")
	s, err := New(file, digest(adminKey))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Configure("https://portal.example.test", "example.test", "lp-", "", ""); err != nil {
		t.Fatal(err)
	}

	dlDir := t.TempDir()
	winBytes := []byte("fake-windows-zip-payload-v320")
	linBytes := []byte("fake-linux-zip-payload-v320")
	if err := os.WriteFile(filepath.Join(dlDir, "LinkPort-windows-amd64.zip"), winBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dlDir, "LinkPort-linux-amd64.zip"), linBytes, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LINKPORT_DOWNLOADS", dlDir)

	h := s.Entries(http.NotFoundHandler())

	// Unauthenticated request to manifest.json must return 401.
	reqUnauth := httptest.NewRequest("GET", "https://portal.example.test/downloads/manifest.json", nil)
	recUnauth := httptest.NewRecorder()
	h.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated manifest.json, got %d", recUnauth.Code)
	}

	// Authenticate as admin and fetch manifest.json.
	payload, _ := json.Marshal(contract.Input{Name: "admin", Password: adminKey})
	loginReq := httptest.NewRequest("POST", "https://portal.example.test/api/login", bytes.NewReader(payload))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("X-LinkPort", "1")
	loginRec := httptest.NewRecorder()
	s.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != 200 || len(loginRec.Result().Cookies()) == 0 {
		t.Fatalf("admin login failed: %d", loginRec.Code)
	}
	authCookie := loginRec.Result().Cookies()[0]

	reqMan := httptest.NewRequest("GET", "https://portal.example.test/downloads/manifest.json", nil)
	reqMan.AddCookie(authCookie)
	recMan := httptest.NewRecorder()
	h.ServeHTTP(recMan, reqMan)
	if recMan.Code != http.StatusOK {
		t.Fatalf("expected 200 for manifest.json, got %d %s", recMan.Code, recMan.Body.String())
	}
	var m contract.UpdateManifest
	if err := json.Unmarshal(recMan.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if m.Version != contract.Version {
		t.Fatalf("manifest version = %q, want %q", m.Version, contract.Version)
	}
	winAsset, ok := m.Assets["windows-amd64"]
	if !ok || winAsset.File != "LinkPort-windows-amd64.zip" || winAsset.Binary != "LinkPort-windows-amd64.exe" || winAsset.Size != int64(len(winBytes)) || winAsset.SHA256 != digest(string(winBytes)) {
		t.Fatalf("unexpected windows asset: %+v", winAsset)
	}
	linAsset, ok := m.Assets["linux-amd64"]
	if !ok || linAsset.File != "LinkPort-linux-amd64.zip" || linAsset.Binary != "LinkPort-linux-amd64" || linAsset.Size != int64(len(linBytes)) || linAsset.SHA256 != digest(string(linBytes)) {
		t.Fatalf("unexpected linux asset: %+v", linAsset)
	}
	if _, exists := m.Assets["darwin-arm64"]; exists {
		t.Fatalf("missing darwin-arm64 asset should be omitted from manifest")
	}
	if _, exists := m.Assets["darwin-amd64"]; exists {
		t.Fatalf("missing darwin-amd64 asset should be omitted from manifest")
	}

	// Add macOS Apple Silicon and Intel archives and verify both appear in manifest & downloads.
	macArmBytes := []byte("fake-darwin-arm64-zip")
	macAmdBytes := []byte("fake-darwin-amd64-zip")
	if err := os.WriteFile(filepath.Join(dlDir, "LinkPort-darwin-arm64.zip"), macArmBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dlDir, "LinkPort-darwin-amd64.zip"), macAmdBytes, 0600); err != nil {
		t.Fatal(err)
	}
	reqMan2 := httptest.NewRequest("GET", "https://portal.example.test/downloads/manifest.json", nil)
	reqMan2.AddCookie(authCookie)
	recMan2 := httptest.NewRecorder()
	h.ServeHTTP(recMan2, reqMan2)
	if recMan2.Code != http.StatusOK {
		t.Fatalf("expected 200 for manifest.json with darwin assets, got %d", recMan2.Code)
	}
	var m2 contract.UpdateManifest
	if err := json.Unmarshal(recMan2.Body.Bytes(), &m2); err != nil {
		t.Fatalf("decode manifest2: %v", err)
	}
	if a, ok := m2.Assets["darwin-arm64"]; !ok || a.File != "LinkPort-darwin-arm64.zip" || a.Binary != "LinkPort-darwin-arm64" || a.Size != int64(len(macArmBytes)) || a.SHA256 != digest(string(macArmBytes)) {
		t.Fatalf("unexpected darwin-arm64 asset: %+v", a)
	}
	if a, ok := m2.Assets["darwin-amd64"]; !ok || a.File != "LinkPort-darwin-amd64.zip" || a.Binary != "LinkPort-darwin-amd64" || a.Size != int64(len(macAmdBytes)) || a.SHA256 != digest(string(macAmdBytes)) {
		t.Fatalf("unexpected darwin-amd64 asset: %+v", a)
	}
	for _, fn := range []string{"LinkPort-darwin-arm64.zip", "LinkPort-darwin-amd64.zip"} {
		reqDL := httptest.NewRequest("HEAD", "https://portal.example.test/downloads/"+fn, nil)
		reqDL.AddCookie(authCookie)
		recDL := httptest.NewRecorder()
		h.ServeHTTP(recDL, reqDL)
		if recDL.Code != http.StatusOK {
			t.Fatalf("expected 200 for HEAD /downloads/%s, got %d", fn, recDL.Code)
		}
	}

	// HEAD manifest.json succeeds; unknown download path returns 404.
	reqHead := httptest.NewRequest("HEAD", "https://portal.example.test/downloads/manifest.json", nil)
	reqHead.AddCookie(authCookie)
	recHead := httptest.NewRecorder()
	h.ServeHTTP(recHead, reqHead)
	if recHead.Code != http.StatusOK {
		t.Fatalf("expected 200 for HEAD manifest.json, got %d", recHead.Code)
	}
	reqBad := httptest.NewRequest("GET", "https://portal.example.test/downloads/../../etc/passwd", nil)
	reqBad.AddCookie(authCookie)
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown download path, got %d", recBad.Code)
	}
}

func TestPasswordChangeAdminResetAndLegacyPortMigration(t *testing.T) {
	const adminKey = "admin-key-pwd-test-1234567890"
	const alice = "alice@company.test"
	const pass1 = "alice-initial-password-1234"
	const pass2 = "alice-second-password-5678"
	const pass3 = "alice-third-password-9012"
	const pass4 = "alice-reset-password-3456"

	file := filepath.Join(t.TempDir(), "state.json")
	s, err := New(file, digest(adminKey))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Configure("https://portal.example.test", "example.test", "lp-", "", ""); err != nil {
		t.Fatal(err)
	}

	cookies := map[string]*http.Cookie{}
	call := func(who, action string, in contract.Input, want int, out any) {
		t.Helper()
		b, _ := json.Marshal(in)
		r := httptest.NewRequest("POST", "https://portal.example.test/api/"+action, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-LinkPort", "1")
		if c := cookies[who]; c != nil {
			r.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, r)
		if rec.Code != want {
			t.Fatalf("%s /api/%s got %d (want %d): %s", who, action, rec.Code, want, rec.Body.String())
		}
		for _, c := range rec.Result().Cookies() {
			cookies[who] = c
		}
		if out != nil {
			if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
				t.Fatalf("unmarshal %s: %v", action, err)
			}
		}
	}

	call("admin", "login", contract.Input{Name: "admin", Password: adminKey}, 200, nil)
	var inv struct{ Code, Handle string }
	call("admin", "invite", contract.Input{Name: alice, Handle: "alice"}, 200, &inv)
	call("b1", "login", contract.Input{Name: alice, Password: pass1, Code: inv.Code}, 200, nil)
	call("b2", "login", contract.Input{Name: alice, Password: pass1}, 200, nil)

	// Create a service so we can confirm admin reset preserves it.
	var svc contract.Service
	call("b1", "create", contract.Input{Alias: "codeup", Protocol: "http", Port: 4318}, 200, &svc)

	// Bind two desktop devices.
	var dev1, dev2 struct {
		DeviceID    string `json:"deviceId"`
		DeviceToken string `json:"deviceToken"`
	}
	call("b1-desk", "login", contract.Input{Name: alice, Password: pass1}, 200, nil)
	call("b1-desk", "device/issue", contract.Input{DeviceName: "PC-1"}, 200, &dev1)
	call("d1", "device/auth", contract.Input{DeviceID: dev1.DeviceID, DeviceToken: dev1.DeviceToken}, 200, nil)

	call("b2-desk", "login", contract.Input{Name: alice, Password: pass1}, 200, nil)
	call("b2-desk", "device/issue", contract.Input{DeviceName: "PC-2"}, 200, &dev2)
	call("d2", "device/auth", contract.Input{DeviceID: dev2.DeviceID, DeviceToken: dev2.DeviceToken}, 200, nil)

	// Validation checks.
	call("admin", "password", contract.Input{Password: adminKey, NewPassword: "new-admin-pass-123456"}, 403, nil)
	var errBody map[string]string
	call("b1", "password", contract.Input{Password: "wrong-current-password", NewPassword: pass2}, 403, &errBody)
	if errBody["code"] != contract.CodeInvalidPassword {
		t.Fatalf("expected INVALID_PASSWORD, got %+v", errBody)
	}
	call("b1", "password", contract.Input{Password: pass1, NewPassword: "short"}, 400, nil)
	call("b1", "password", contract.Input{Password: pass1, NewPassword: pass1}, 400, nil)

	// 1. Desktop device d1 changes password with default revokeOthers=true:
	//    d1 (and paired b1-desk) stays alive; d2, b1, and b2 are revoked; cookie rotates.
	oldD1Cookie := cookies["d1"].Value
	var chRes struct {
		OK              bool `json:"ok"`
		RevokedSessions int  `json:"revokedSessions"`
		RevokedDevices  int  `json:"revokedDevices"`
	}
	call("d1", "password", contract.Input{Password: pass1, NewPassword: pass2}, 200, &chRes)
	if !chRes.OK || chRes.RevokedDevices != 1 || chRes.RevokedSessions != 2 {
		t.Fatalf("unexpected desktop password change result: %+v", chRes)
	}
	if cookies["d1"].Value == oldD1Cookie {
		t.Fatal("expected session cookie rotation on password change")
	}
	call("d1", "state", contract.Input{}, 200, nil)
	call("b1-desk", "state", contract.Input{}, 200, nil)
	call("d2", "state", contract.Input{}, 401, nil)
	call("b1", "state", contract.Input{}, 401, nil)
	call("b2", "state", contract.Input{}, 401, nil)
	call("check-old", "login", contract.Input{Name: alice, Password: pass1}, 401, nil)

	// 2. Browser logs in with pass2 and changes to pass3 with revokeOthers=false: d1 stays alive.
	call("b3", "login", contract.Input{Name: alice, Password: pass2}, 200, nil)
	keepOthers := false
	call("b3", "password", contract.Input{Password: pass2, NewPassword: pass3, RevokeOthers: &keepOthers}, 200, &chRes)
	if chRes.RevokedDevices != 0 || chRes.RevokedSessions != 0 {
		t.Fatalf("expected 0 revocations when revokeOthers=false, got %+v", chRes)
	}
	call("d1", "state", contract.Input{}, 200, nil)
	call("b3", "state", contract.Input{}, 200, nil)

	// 3. Admin resets alice's password: d1 and b3 are severed, old password fails,
	//    service & handle are preserved, and alice can re-activate with pass4.
	var resetRes struct {
		Code   string `json:"code"`
		Handle string `json:"handle"`
		Reset  bool   `json:"reset"`
	}
	call("admin", "reset-password", contract.Input{Name: alice}, 200, &resetRes)
	if !resetRes.Reset || resetRes.Code == "" || resetRes.Handle != "alice" {
		t.Fatalf("unexpected reset-password response: %+v", resetRes)
	}
	call("d1", "state", contract.Input{}, 401, nil)
	call("b3", "state", contract.Input{}, 401, nil)
	call("d1-reauth", "device/auth", contract.Input{DeviceID: dev1.DeviceID, DeviceToken: dev1.DeviceToken}, 401, nil)
	call("check-pass3", "login", contract.Input{Name: alice, Password: pass3}, 401, nil)

	call("b4", "login", contract.Input{Name: alice, Password: pass4, Code: resetRes.Code}, 200, nil)
	// Replaying the reset code must fail.
	call("b4-replay", "login", contract.Input{Name: alice, Password: pass4, Code: resetRes.Code}, 401, nil)

	var st contract.Status
	call("b4", "state", contract.Input{}, 200, &st)
	if st.Me.Handle != "alice" || len(st.Services) != 1 || st.Services[0].ID != svc.ID || st.Services[0].Domain != "lp-alice-codeup.example.test" {
		t.Fatalf("service/handle not preserved after reset-password: me=%+v services=%+v", st.Me, st.Services)
	}

	// 4. Legacy state.json with AllowAllPorts=false & Ports=[4318] migrates cleanly on reload.
	s.mu.Lock()
	a := s.db.Accounts[alice]
	a.Profile.AllowAllPorts = false
	a.Profile.Ports = []int{4318}
	s.db.Accounts[alice] = a
	snap := s.db
	s.mu.Unlock()
	if err := s.save(snap, "legacy test"); err != nil {
		t.Fatal(err)
	}
	s2, err := New(file, digest(adminKey))
	if err != nil {
		t.Fatal(err)
	}
	if !s2.db.Accounts[alice].Profile.AllowAllPorts || len(s2.db.Accounts[alice].Profile.Ports) != 0 {
		t.Fatalf("expected legacy account migrated to AllowAllPorts=true, got %+v", s2.db.Accounts[alice].Profile)
	}
}
