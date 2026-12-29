package desktop

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"linkport/internal/contract"
	"linkport/internal/control"
	"linkport/internal/credential"
)

type memCredStore struct {
	mu  sync.Mutex
	has bool
	dev credential.ProtectedDevice
}

func (m *memCredStore) Supported() bool { return true }
func (m *memCredStore) Load() (credential.ProtectedDevice, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.has {
		return credential.ProtectedDevice{}, credential.ErrNotFound
	}
	return m.dev, nil
}
func (m *memCredStore) Save(dev credential.ProtectedDevice) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	dev.Version = credential.CurrentVersion
	m.dev = dev
	m.has = true
	return nil
}
func (m *memCredStore) Clear() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.has = false
	m.dev = credential.ProtectedDevice{}
	return nil
}

func exchangeTicket(t *testing.T, app *App) string {
	t.Helper()
	ticket := app.IssueLaunchTicket()
	body, _ := json.Marshal(contract.Input{Ticket: ticket})
	r := httptest.NewRequest("POST", "http://127.0.0.1:19010/api/exchange", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-LinkPort", "1")
	r.Header.Set("Origin", "http://127.0.0.1:19010")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, r)
	if rec.Code != 200 {
		t.Fatalf("ticket exchange failed: %d %s", rec.Code, rec.Body.String())
	}
	var out struct{ Token string }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Token == "" {
		t.Fatalf("unexpected exchange payload: %s", rec.Body.String())
	}
	// Replaying the same one-time ticket must fail (401).
	r2 := httptest.NewRequest("POST", "http://127.0.0.1:19010/api/exchange", bytes.NewReader(body))
	r2.Header.Set("Content-Type", "application/json")
	r2.Header.Set("X-LinkPort", "1")
	r2.Header.Set("Origin", "http://127.0.0.1:19010")
	rec2 := httptest.NewRecorder()
	app.ServeHTTP(rec2, r2)
	if rec2.Code != 401 {
		t.Fatalf("replayed ticket should return 401, got %d", rec2.Code)
	}
	return out.Token
}

func TestLocalAdmissionAndConsolePortProtection(t *testing.T) {
	app := NewApp(Options{
		PortalURL:   "https://portal.example.test",
		ConsolePort: 19010,
		CredStore:   &memCredStore{},
	})
	defer app.Shutdown()

	deskToken := exchangeTicket(t, app)
	for _, c := range []struct {
		origin, site, key string
		want              int
	}{
		{"", "", deskToken, 200},
		{"http://127.0.0.1:19010", "same-origin", deskToken, 200},
		{"", "same-origin", "", 403},
		{"https://untrusted.example", "", deskToken, 403},
		{"", "cross-site", deskToken, 403},
	} {
		r := httptest.NewRequest("POST", "http://127.0.0.1:19010/api/local", strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", c.origin)
		r.Header.Set("X-Desk", c.key)
		r.Header.Set("Sec-Fetch-Site", c.site)
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, r)
		if rec.Code != c.want {
			t.Errorf("origin=%q site=%q got %d want %d", c.origin, c.site, rec.Code, c.want)
		}
	}

	// Self-loop prevention: publishing the desktop's own console port must be rejected.
	if _, code := app.startPublish(context.Background(), contract.Input{ID: "0123456789abcdef", Port: 19010}, true); code != 400 {
		t.Fatalf("expected 400 rejecting console port self-loop, got %d", code)
	}
}

func TestDesktopRealServerRestartRecoveryAndAdminStop(t *testing.T) {
	const adminKey = "desk-test-admin-key-999888777"
	const pass = "desk-member-pass-123456"

	localSite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("local-app-alive"))
	}))
	defer localSite.Close()
	localPort := localSite.Listener.Addr().(*net.TCPAddr).Port

	statePath := filepath.Join(t.TempDir(), "state.json")
	sum := sha256.Sum256([]byte(adminKey))
	adminDigest := hex.EncodeToString(sum[:])

	// Reserve a fixed loopback portal address so we can truly destroy and restart
	// the portal server + embedded frps on the EXACT same origin!
	portalLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	portalAddr := portalLn.Addr().String()
	portalURL := "http://" + portalAddr

	startPortal := func(ln net.Listener) (*control.Server, *http.Server) {
		t.Helper()
		gate, err := control.New(statePath, adminDigest)
		if err != nil {
			t.Fatal(err)
		}
		// Allow HTTP loopback for local unit test portal.
		if err := gate.ConfigureTestHTTP(portalURL, "example.test", "lp-"); err != nil {
			t.Fatal(err)
		}
		if err := gate.StartTunnel(); err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{
			Handler: gate.Entries(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gate.ServeHTTP(w, r)
			})),
		}
		go func() { _ = srv.Serve(ln) }()
		return gate, srv
	}

	gate1, srv1 := startPortal(portalLn)

	httpCli := &http.Client{Timeout: 5 * time.Second}
	postPortal := func(c *http.Cookie, action string, in contract.Input, out any) *http.Cookie {
		t.Helper()
		b, _ := json.Marshal(in)
		req, _ := http.NewRequest("POST", portalURL+"/api/"+action, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-LinkPort", "1")
		if c != nil {
			req.AddCookie(c)
		}
		res, err := httpCli.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatalf("%s got %d", action, res.StatusCode)
		}
		if out != nil {
			_ = json.NewDecoder(res.Body).Decode(out)
		}
		for _, ck := range res.Cookies() {
			return ck
		}
		return c
	}

	adminCookie := postPortal(nil, "login", contract.Input{Name: "admin", Password: adminKey}, nil)
	var inv struct{ Code string }
	postPortal(adminCookie, "invite", contract.Input{Name: "u@example.test", Handle: "usera", Ports: []int{localPort}}, &inv)

	credStore := &memCredStore{}
	dataDir := t.TempDir()
	app := NewApp(Options{
		PortalURL:   portalURL,
		DataDir:     dataDir,
		ConsolePort: 19099,
		CredStore:   credStore,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	app.Start(ctx)
	defer app.Shutdown()

	deskTok := exchangeTicket(t, app)
	callDesk := func(action string, in contract.Input, want int, out any) {
		t.Helper()
		b, _ := json.Marshal(in)
		r := httptest.NewRequest("POST", "http://127.0.0.1:19099/api/"+action, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-LinkPort", "1")
		r.Header.Set("X-Desk", deskTok)
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, r)
		if rec.Code != want {
			t.Fatalf("desk %s got %d (want %d): %s", action, rec.Code, want, rec.Body.String())
		}
		if out != nil {
			if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
				t.Fatalf("unmarshal %s: %v", action, err)
			}
		}
	}

	// 1. User activates account & logs in via desktop (binds persistent device!).
	remember := true
	var login struct {
		DeviceBound    bool
		BindingWarning string
	}
	callDesk("login", contract.Input{Name: "u@example.test", Password: pass, Code: inv.Code, RememberDevice: &remember}, 200, &login)
	if !login.DeviceBound || login.BindingWarning != "" {
		t.Fatalf("expected a bound device, got %+v", login)
	}
	if _, err := credStore.Load(); err != nil {
		t.Fatalf("expected device credential persisted on login: %v", err)
	}

	// 2. Create and publish HTTP service (approved for auto-start).
	var svc contract.Service
	callDesk("create", contract.Input{Alias: "demo", Protocol: "http", Port: localPort}, 200, &svc)
	autoOn := true
	callDesk("start", contract.Input{ID: svc.ID, Port: localPort, ControlRevision: svc.ControlRevision, AutoStart: &autoOn}, 200, nil)

	// 3. Wrong password on login must NOT stop already-running tunnels!
	callDesk("login", contract.Input{Name: "u@example.test", Password: "wrong-password-999999"}, 401, nil)
	app.mu.Lock()
	stillRunning := app.pubs[svc.ID] != nil && app.pubs[svc.ID].handle.Status().Online
	app.mu.Unlock()
	if !stillRunning {
		t.Fatal("failed login disrupted already-running tunnel")
	}

	// 4. Proactive device session refresh (12h renewal) keeps existing lease alive!
	if err := app.EnsureAuthenticated(ctx); err != nil {
		t.Fatalf("device refresh failed: %v", err)
	}
	app.mu.Lock()
	refreshedClient := app.deviceClient
	leaseTok := app.pubs[svc.ID].lease
	app.mu.Unlock()
	if body, code := app.postWithClient(ctx, refreshedClient, "heartbeat", contract.Input{ID: svc.ID, Lease: leaseTok}); code != 200 {
		t.Fatalf("heartbeat failed after device session refresh: %d %s", code, string(body))
	}

	// 5. TRUE SERVER RESTART: destroy gate1 + srv1, reload state.json into brand-new gate2 + srv2!
	_ = srv1.Close()
	_ = gate1.Close()

	portalLn2, err := net.Listen("tcp4", portalAddr)
	if err != nil {
		t.Fatalf("rebind portal %s: %v", portalAddr, err)
	}
	gate2, srv2 := startPortal(portalLn2)
	defer func() {
		_ = srv2.Close()
		_ = gate2.Close()
	}()

	// Trigger reconcile on the existing running desktop app — it must re-auth via
	// device/auth and automatically recover the approved tunnel WITHOUT user login!
	app.TriggerReconcile()
	deadline := time.Now().Add(8 * time.Second)
	recovered := false
	for time.Now().Before(deadline) {
		app.mu.Lock()
		if p := app.pubs[svc.ID]; p != nil && p.handle.Status().Online {
			// Verify gate2 actually sees the tunnel online!
			recovered = true
		}
		app.mu.Unlock()
		if recovered {
			// Also confirm server side sees it online via admin state on gate2.
			adminCookie2 := postPortal(nil, "login", contract.Input{Name: "admin", Password: adminKey}, nil)
			var st contract.Status
			postPortal(adminCookie2, "state", contract.Input{}, &st)
			if len(st.Services) == 1 && st.Services[0].Online {
				break
			}
			recovered = false
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !recovered {
		t.Fatal("desktop supervisor did not automatically recover approved tunnel after full server restart")
	}

	// 6. Admin force-stops service -> supervisor must NOT auto-restart it!
	adminCookie2 := postPortal(nil, "login", contract.Input{Name: "admin", Password: adminKey}, nil)
	postPortal(adminCookie2, "stop", contract.Input{ID: svc.ID}, nil)

	// Force reconcile immediately and confirm it stays blocked (not re-claimed).
	app.TriggerReconcile()
	time.Sleep(500 * time.Millisecond)
	var stAfterStop contract.Status
	postPortal(adminCookie2, "state", contract.Input{}, &stAfterStop)
	if len(stAfterStop.Services) != 1 || stAfterStop.Services[0].StopReason != contract.StopReasonAdmin || stAfterStop.Services[0].Online {
		t.Fatalf("service should remain admin-stopped and offline, got %+v", stAfterStop.Services)
	}

	// 7. Real post-restart elevation path WITHOUT manually clearing hasInteractive!
	// interactiveClient still holds a dead pre-restart cookie, while deviceClient is active:
	// resume -> 401 on dead interactive -> transparently drops dead interactive & uses deviceClient
	// -> 403 REAUTH_REQUIRED -> device/elevate -> resume succeeds without clobbering elevation!
	var errResp map[string]string
	callDesk("resume", contract.Input{ID: svc.ID, ControlRevision: stAfterStop.Services[0].ControlRevision}, 403, &errResp)
	if errResp["code"] != contract.CodeReauthRequired {
		t.Fatalf("expected REAUTH_REQUIRED on un-elevated resume, got %+v", errResp)
	}
	// Stale revision after elevation must be rejected with 409 CONFIG_CHANGED!
	callDesk("device/elevate", contract.Input{Password: pass}, 200, nil)
	errResp = nil
	callDesk("resume", contract.Input{ID: svc.ID, ControlRevision: 1}, 409, &errResp)
	if errResp["code"] != contract.CodeConfigChanged {
		t.Fatalf("expected CONFIG_CHANGED for stale resume revision, got %+v", errResp)
	}
	var resumed contract.Service
	callDesk("resume", contract.Input{ID: svc.ID, ControlRevision: stAfterStop.Services[0].ControlRevision}, 200, &resumed)
	if resumed.StopReason != "" {
		t.Fatalf("expected StopReason cleared after resume, got %+v", resumed)
	}
	callDesk("start", contract.Input{ID: svc.ID, Port: localPort, ControlRevision: resumed.ControlRevision}, 200, nil)

	// 8. Clicking delete when un-elevated must NOT stop the running tunnel or wipe ApprovedPubs!
	// Re-issue a fresh un-elevated device session to test REAUTH_REQUIRED on delete.
	if err := app.EnsureAuthenticated(ctx); err != nil {
		t.Fatal(err)
	}
	errResp = nil
	callDesk("delete", contract.Input{ID: svc.ID}, 403, &errResp)
	if errResp["code"] != contract.CodeReauthRequired {
		t.Fatalf("expected REAUTH_REQUIRED on un-elevated delete, got %+v", errResp)
	}
	app.mu.Lock()
	stillPub := app.pubs[svc.ID] != nil && app.pubs[svc.ID].handle.Status().Online
	_, stillApproved := app.cfg.ApprovedPubs[svc.ID]
	// Also verify same-service cross-kind port conflict is blocked!
	sameSvcConflict := app.checkPortConflictLocked(localPort, "vis", svc.ID)
	app.mu.Unlock()
	if !stillPub || !stillApproved {
		t.Fatalf("failed delete disrupted running pub=%v or approved=%v", stillPub, stillApproved)
	}
	if sameSvcConflict == nil {
		t.Fatal("expected same-service pub/vis cross-kind port conflict error")
	}

	// 9. P0 regression: admin revokes this desktop's device -> desktop must NEVER
	// fall back to interactive session or auto-recover after reconcile!
	devCred, err := credStore.Load()
	if err != nil {
		t.Fatal(err)
	}
	postPortal(adminCookie2, "device/revoke", contract.Input{DeviceID: devCred.DeviceID}, nil)
	app.TriggerReconcile()
	revokeDeadline := time.Now().Add(5 * time.Second)
	var hasDevAfter, hasIntAfter, needsLoginAfter bool
	var pubsAfter int
	for time.Now().Before(revokeDeadline) {
		app.mu.Lock()
		hasDevAfter = app.hasDevice
		hasIntAfter = app.hasInteractive
		needsLoginAfter = app.needsLogin
		pubsAfter = len(app.pubs)
		app.mu.Unlock()
		if !hasDevAfter && !hasIntAfter && needsLoginAfter && pubsAfter == 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if hasDevAfter || hasIntAfter || !needsLoginAfter || pubsAfter != 0 {
		t.Fatalf("revoked device was not fully cleared/stopped: hasDev=%v hasInt=%v needsLogin=%v pubs=%d",
			hasDevAfter, hasIntAfter, needsLoginAfter, pubsAfter)
	}
	var stFinal contract.Status
	postPortal(adminCookie2, "state", contract.Input{}, &stFinal)
	if len(stFinal.Services) == 1 && (stFinal.Services[0].Active || stFinal.Services[0].Online) {
		t.Fatalf("revoked desktop auto-recovered service: %+v", stFinal.Services[0])
	}
}
