package desktop

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"linkport/internal/contract"
	"linkport/internal/credential"
)

func TestLateLoginCannotUndoLogoutAndLatestLoginWins(t *testing.T) {
	var mu sync.Mutex
	gates := map[string]chan struct{}{
		"slow@co.test":  make(chan struct{}),
		"first@co.test": make(chan struct{}),
	}
	entered := map[string]chan struct{}{
		"slow@co.test":  make(chan struct{}, 1),
		"first@co.test": make(chan struct{}, 1),
	}
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/login" {
			var in contract.Input
			_ = json.NewDecoder(r.Body).Decode(&in)
			mu.Lock()
			en := entered[in.Name]
			g := gates[in.Name]
			mu.Unlock()
			if en != nil {
				select {
				case en <- struct{}{}:
				default:
				}
			}
			if g != nil {
				<-g
			}
			http.SetCookie(w, &http.Cookie{Name: portalSessionCookieName, Value: "tok-" + in.Name, Path: "/"})
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer portal.Close()

	app := NewApp(Options{PortalURL: portal.URL, DataDir: t.TempDir(), CredStore: &memCredStore{}})
	defer app.Shutdown()

	rem := false
	// 1. Slow login starts, Logout happens while it's in flight -> slow login MUST NOT log user back in!
	slowDone := make(chan int, 1)
	go func() {
		_, code := app.handleLogin(context.Background(), contract.Input{Name: "slow@co.test", Password: "password-123456", RememberDevice: &rem})
		slowDone <- code
	}()
	<-entered["slow@co.test"]
	app.Logout(context.Background())
	close(gates["slow@co.test"])
	if code := <-slowDone; code != 409 {
		t.Fatalf("expected late login rejected with 409, got %d", code)
	}
	app.mu.Lock()
	u := app.user
	app.mu.Unlock()
	if u != "" {
		t.Fatalf("late login revived user %q after logout", u)
	}

	// 2. Two concurrent logins: first starts, second starts & finishes first -> first finishing later loses!
	firstDone := make(chan int, 1)
	go func() {
		_, code := app.handleLogin(context.Background(), contract.Input{Name: "first@co.test", Password: "password-123456", RememberDevice: &rem})
		firstDone <- code
	}()
	<-entered["first@co.test"]
	_, secondCode := app.handleLogin(context.Background(), contract.Input{Name: "second@co.test", Password: "password-123456", RememberDevice: &rem})
	if secondCode != 200 {
		t.Fatalf("second login failed: %d", secondCode)
	}
	close(gates["first@co.test"])
	if code := <-firstDone; code != 409 {
		t.Fatalf("expected older login rejected with 409, got %d", code)
	}
	app.mu.Lock()
	winner := app.user
	app.mu.Unlock()
	if winner != "second@co.test" {
		t.Fatalf("expected second@co.test to win, got %q", winner)
	}
}

func TestDesktopLogoutRotatesDeskTokenAndCapsSessions(t *testing.T) {
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer portal.Close()

	app := NewApp(Options{PortalURL: portal.URL, DataDir: t.TempDir(), CredStore: &memCredStore{}})
	defer app.Shutdown()

	tab1 := exchangeTicket(t, app)
	tab2 := exchangeTicket(t, app)

	post := func(tok, action string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "http://127.0.0.1:19010/api/"+action, bytes.NewReader([]byte(`{}`)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Desk", tok)
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, r)
		return rec
	}

	rec := post(tab1, "logout")
	if rec.Code != 200 {
		t.Fatalf("logout failed: %d", rec.Code)
	}
	var out struct {
		OK    bool   `json:"ok"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || !out.OK || out.Token == "" || out.Token == tab1 {
		t.Fatalf("expected rotated desk token on logout, got %s", rec.Body.String())
	}
	if post(tab1, "local").Code != 403 {
		t.Fatal("old tab1 token should be revoked after logout")
	}
	if post(tab2, "local").Code != 403 {
		t.Fatal("other tab2 token should be revoked after logout")
	}
	if post(out.Token, "local").Code != 200 {
		t.Fatal("rotated tab1 token must remain valid so user can log back in")
	}

	// Hard LRU cap of 32 desk sessions.
	for i := 0; i < 40; i++ {
		_ = exchangeTicket(t, app)
	}
	app.mu.Lock()
	n := len(app.deskSessions)
	app.mu.Unlock()
	if n != maxDeskSessions {
		t.Fatalf("expected deskSessions capped at %d, got %d", maxDeskSessions, n)
	}
}

func TestWrongElevate403AndTerminalRevokeAndCookieRotation(t *testing.T) {
	var devAuthCalls atomic.Int32
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/login":
			http.SetCookie(w, &http.Cookie{Name: portalSessionCookieName, Value: "int-1", Path: "/"})
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/device/issue":
			_, _ = w.Write([]byte(`{"deviceId":"dev123456789012345678901","deviceToken":"` + strings.Repeat("t", 64) + `"}`))
		case "/api/device/auth":
			devAuthCalls.Add(1)
			http.SetCookie(w, &http.Cookie{Name: portalSessionCookieName, Value: "dev-1", Path: "/"})
			_, _ = w.Write([]byte(`{"ok":true,"user":"alice@co.test","expires":9999999999}`))
		case "/api/device/elevate":
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"error":"密码验证失败","code":"INVALID_PASSWORD"}`))
		case "/api/state":
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"成员账号已失效","code":"MEMBER_REVOKED"}`))
		}
	}))
	defer portal.Close()

	app := NewApp(Options{PortalURL: portal.URL, DataDir: t.TempDir(), CredStore: &memCredStore{}})
	defer app.Shutdown()

	rem := true
	if _, code := app.handleLogin(context.Background(), contract.Input{Name: "alice@co.test", Password: "password-123456", RememberDevice: &rem}); code != 200 {
		t.Fatalf("login failed: %d", code)
	}
	before := devAuthCalls.Load()

	// 1. 403 INVALID_PASSWORD on elevate must NOT trigger device/auth retry.
	if _, code := app.forwardPortal(context.Background(), "device/elevate", contract.Input{Password: "wrong"}, false); code != 403 {
		t.Fatalf("expected 403, got %d", code)
	}
	if devAuthCalls.Load() != before {
		t.Fatal("wrong elevate password triggered spurious device/auth retry")
	}

	// 2. 401 MEMBER_REVOKED must immediately revoke local auth without retrying device/auth.
	if _, code := app.forwardPortal(context.Background(), "state", contract.Input{}, false); code != 401 {
		t.Fatalf("expected 401, got %d", code)
	}
	if devAuthCalls.Load() != before {
		t.Fatal("MEMBER_REVOKED must not trigger device/auth retry")
	}
	app.mu.Lock()
	needsLogin := app.needsLogin
	hasDev := app.hasDevice
	app.mu.Unlock()
	if !needsLogin || hasDev {
		t.Fatalf("expected local auth revoked on MEMBER_REVOKED: needsLogin=%v hasDev=%v", needsLogin, hasDev)
	}
}

func TestAutostartScopeIsolationAndInstanceCheck(t *testing.T) {
	// checkApprovedInstance matrix.
	if ok, bf := checkApprovedInstance("", "inst-new", false); ok || bf {
		t.Fatal("empty savedID must be rejected on restored/new instance (allowLegacy=false)")
	}
	if ok, bf := checkApprovedInstance("", "inst-mig", true); !ok || !bf {
		t.Fatal("empty savedID must be adopted + backfilled on in-place migrated instance")
	}
	if ok, _ := checkApprovedInstance("inst-1", "inst-2", true); ok {
		t.Fatal("mismatched savedID must be rejected even if allowLegacy=true")
	}
	if ok, _ := checkApprovedInstance("inst-1", "", true); ok {
		t.Fatal("bound savedID must never silently downgrade to empty serverID")
	}
	if ok, bf := checkApprovedInstance("inst-1", "inst-1", false); !ok || bf {
		t.Fatal("matching savedID must succeed without backfill")
	}

	app := NewApp(Options{PortalURL: "https://portal.example.test", DataDir: t.TempDir(), CredStore: &memCredStore{}})
	defer app.Shutdown()

	const svcID = "0123456789abcdef"
	app.mu.Lock()
	app.user = "alice@co.test"
	app.cfg.ApprovedPubs[svcID] = ApprovedPub{ServiceID: svcID, Portal: app.portal, Account: "alice@co.test", LocalPort: 3000}
	app.cfg.ApprovedVisitors[svcID] = ApprovedVisitor{ServiceID: svcID, Portal: app.portal, Account: "alice@co.test", BindPort: 13000}
	app.cfg.ApprovedPubs["other-user-svc"] = ApprovedPub{ServiceID: "other-user-svc", Portal: app.portal, Account: "bob@co.test", LocalPort: 4000}
	app.mu.Unlock()

	tok := exchangeTicket(t, app)
	// Snapshot filters out other account's approved pubs.
	var snap struct {
		Pubs map[string]localPubView `json:"pubs"`
	}
	_ = json.Unmarshal(app.buildLocalSnapshot(), &snap)
	if _, leaked := snap.Pubs["other-user-svc"]; leaked {
		t.Fatal("snapshot leaked another account's approved pub")
	}

	// Disabling pub autostart must NOT delete ApprovedVisitors[svcID].
	off := false
	b, _ := json.Marshal(contract.Input{ID: svcID, Scope: "pub", AutoStart: &off})
	r := httptest.NewRequest("POST", "http://127.0.0.1:19010/api/autostart", bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Desk", tok)
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, r)
	if rec.Code != 200 {
		t.Fatalf("autostart disable pub failed: %d %s", rec.Code, rec.Body.String())
	}
	app.mu.Lock()
	_, hasPub := app.cfg.ApprovedPubs[svcID]
	_, hasVis := app.cfg.ApprovedVisitors[svcID]
	app.mu.Unlock()
	if hasPub || !hasVis {
		t.Fatalf("expected pub removed and visitor preserved, got hasPub=%v hasVis=%v", hasPub, hasVis)
	}
}

type failingSaveCredStore struct {
	memCredStore
	saveErr error
}

func (f *failingSaveCredStore) Save(credential.ProtectedDevice) error {
	return f.saveErr
}

func TestPasswordRotationBlocksConcurrentStale401(t *testing.T) {
	pwdStarted := make(chan struct{})
	releasePwd := make(chan struct{})
	var mu sync.Mutex
	activeCookie := "int-old"
	var state401Count atomic.Int32

	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/login":
			http.SetCookie(w, &http.Cookie{Name: portalSessionCookieName, Value: "int-old", Path: "/"})
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/password":
			// Delete old SID immediately (before returning Set-Cookie), mimicking server syncDir window.
			mu.Lock()
			activeCookie = "int-new"
			mu.Unlock()
			close(pwdStarted)
			<-releasePwd
			http.SetCookie(w, &http.Cookie{Name: portalSessionCookieName, Value: "int-new", Path: "/"})
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/state":
			c, err := r.Cookie(portalSessionCookieName)
			mu.Lock()
			want := activeCookie
			mu.Unlock()
			if err != nil || c.Value != want {
				state401Count.Add(1)
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"error":"expired","code":"SESSION_EXPIRED"}`))
				return
			}
			_, _ = w.Write([]byte(`{"me":{"name":"alice@co.test"}}`))
		}
	}))
	defer portal.Close()

	app := NewApp(Options{PortalURL: portal.URL, DataDir: t.TempDir(), CredStore: &memCredStore{}})
	defer app.Shutdown()

	rem := false
	if _, code := app.handleLogin(context.Background(), contract.Input{Name: "alice@co.test", Password: "old-password-1234", RememberDevice: &rem}); code != 200 {
		t.Fatalf("login failed: %d", code)
	}

	pwdDone := make(chan int, 1)
	go func() {
		_, code := app.forwardPortal(context.Background(), "password", contract.Input{Password: "old-password-1234", NewPassword: "new-password-5678"}, false)
		pwdDone <- code
	}()
	<-pwdStarted

	stateDone := make(chan int, 1)
	go func() {
		_, code := app.forwardPortal(context.Background(), "state", contract.Input{}, false)
		stateDone <- code
	}()
	// Wait until /api/state actually hit the stale-SID 401 while /api/password is still blocked.
	deadline := time.Now().Add(2 * time.Second)
	for state401Count.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if state401Count.Load() == 0 {
		t.Fatal("expected concurrent /api/state to receive 401 before /api/password returned")
	}

	close(releasePwd)
	if code := <-pwdDone; code != 200 {
		t.Fatalf("password change failed: %d", code)
	}
	if code := <-stateDone; code != 200 {
		t.Fatalf("expected concurrent /api/state to wait for rotation and succeed with 200, got %d", code)
	}
	app.mu.Lock()
	hasInt := app.hasInteractive
	app.mu.Unlock()
	if !hasInt {
		t.Fatal("interactive session was wrongly wiped during password cookie rotation")
	}
}

func TestLoginCredStoreSaveFailureFallbackSession(t *testing.T) {
	var mu sync.Mutex
	var loginCodes []string
	validSessions := map[string]string{} // cookie -> deviceID ("" if unbound)
	revokedDev := make(chan string, 2)
	var failSecondLogin atomic.Bool

	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/login":
			var in contract.Input
			_ = json.NewDecoder(r.Body).Decode(&in)
			mu.Lock()
			loginCodes = append(loginCodes, in.Code)
			idx := len(loginCodes)
			mu.Unlock()
			if idx > 1 && failSecondLogin.Load() {
				w.WriteHeader(500)
				_, _ = w.Write([]byte(`{"error":"boom"}`))
				return
			}
			tok := "sess-" + string(rune('0'+idx))
			mu.Lock()
			validSessions[tok] = ""
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: portalSessionCookieName, Value: tok, Path: "/"})
			_, _ = w.Write([]byte(`{"ok":true,"instanceId":"inst-1"}`))
		case "/api/device/issue":
			c, _ := r.Cookie(portalSessionCookieName)
			mu.Lock()
			if c != nil {
				validSessions[c.Value] = "dev-fail-save"
			}
			mu.Unlock()
			_, _ = w.Write([]byte(`{"deviceId":"dev-fail-save","deviceToken":"` + strings.Repeat("d", 64) + `"}`))
		case "/api/device/auth":
			mu.Lock()
			validSessions["dev-sess"] = "dev-fail-save"
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: portalSessionCookieName, Value: "dev-sess", Path: "/"})
			_, _ = w.Write([]byte(`{"ok":true,"user":"alice@co.test","expires":9999999999}`))
		case "/api/device/revoke":
			var in contract.Input
			_ = json.NewDecoder(r.Body).Decode(&in)
			mu.Lock()
			for k, d := range validSessions {
				if d == in.DeviceID {
					delete(validSessions, k)
				}
			}
			mu.Unlock()
			select {
			case revokedDev <- in.DeviceID:
			default:
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/logout":
			if c, err := r.Cookie(portalSessionCookieName); err == nil {
				mu.Lock()
				delete(validSessions, c.Value)
				mu.Unlock()
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/state":
			c, err := r.Cookie(portalSessionCookieName)
			ok := false
			if err == nil {
				mu.Lock()
				_, ok = validSessions[c.Value]
				mu.Unlock()
			}
			if !ok {
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"code":"SESSION_EXPIRED"}`))
				return
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer portal.Close()

	store := &failingSaveCredStore{saveErr: errors.New("dpapi unavailable")}
	app := NewApp(Options{PortalURL: portal.URL, DataDir: t.TempDir(), CredStore: store})
	defer app.Shutdown()

	// Subcase A: fallback login succeeds, does NOT resend invite code, and survives device revocation.
	rem := true
	_, code := app.handleLogin(context.Background(), contract.Input{
		Name:           "alice@co.test",
		Password:       "alice-pass-123456",
		Code:           "once-invite-code",
		RememberDevice: &rem,
	})
	if code != 200 {
		t.Fatalf("expected 200 with independent temp session, got %d", code)
	}
	select {
	case id := <-revokedDev:
		if id != "dev-fail-save" {
			t.Fatalf("unexpected revoked device: %s", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("failed-save device was not revoked")
	}
	mu.Lock()
	if len(loginCodes) != 2 || loginCodes[0] != "once-invite-code" || loginCodes[1] != "" {
		t.Fatalf("expected fallback login to omit consumed invite code, got %v", loginCodes)
	}
	mu.Unlock()
	if _, stCode := app.forwardPortal(context.Background(), "state", contract.Input{}, false); stCode != 200 {
		t.Fatalf("independent fallback session failed after device revocation: %d", stCode)
	}

	// Subcase B: fallback login also fails -> returns 500 instead of claiming temporary login success.
	failSecondLogin.Store(true)
	mu.Lock()
	loginCodes = nil
	mu.Unlock()
	app2 := NewApp(Options{PortalURL: portal.URL, DataDir: t.TempDir(), CredStore: store})
	defer app2.Shutdown()
	_, code2 := app2.handleLogin(context.Background(), contract.Input{
		Name:           "alice@co.test",
		Password:       "alice-pass-123456",
		RememberDevice: &rem,
	})
	if code2 != 500 {
		t.Fatalf("expected 500 when both DPAPI save and fallback login fail, got %d", code2)
	}
	app2.mu.Lock()
	hasInt2 := app2.hasInteractive
	app2.mu.Unlock()
	if hasInt2 {
		t.Fatal("app2 must not report active interactive session when fallback login failed")
	}
}

func TestSelfDeviceRevokeStoppedNotPersistedClearsLocalAuth(t *testing.T) {
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/login":
			http.SetCookie(w, &http.Cookie{Name: portalSessionCookieName, Value: "i1", Path: "/"})
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/device/issue":
			_, _ = w.Write([]byte(`{"deviceId":"dev-self-001","deviceToken":"` + strings.Repeat("x", 64) + `"}`))
		case "/api/device/auth":
			http.SetCookie(w, &http.Cookie{Name: portalSessionCookieName, Value: "d1", Path: "/"})
			_, _ = w.Write([]byte(`{"ok":true,"user":"alice@co.test","expires":9999999999}`))
		case "/api/device/revoke":
			w.WriteHeader(500)
			_, _ = w.Write([]byte(`{"error":"设备已在内存立即切断，但持久化写入失败","code":"STOPPED_NOT_PERSISTED"}`))
		}
	}))
	defer portal.Close()

	store := &memCredStore{}
	app := NewApp(Options{PortalURL: portal.URL, DataDir: t.TempDir(), CredStore: store})
	defer app.Shutdown()

	rem := true
	if _, code := app.handleLogin(context.Background(), contract.Input{Name: "alice@co.test", Password: "password-123456", RememberDevice: &rem}); code != 200 {
		t.Fatalf("login failed: %d", code)
	}
	tok := exchangeTicket(t, app)

	sendRevoke := func(id string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(contract.Input{DeviceID: id})
		r := httptest.NewRequest("POST", "http://127.0.0.1:19010/api/device/revoke", bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Desk", tok)
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, r)
		return rec
	}

	// Revoking a DIFFERENT device with STOPPED_NOT_PERSISTED must keep local auth intact.
	if rec := sendRevoke("dev-other-999"); rec.Code != 500 {
		t.Fatalf("expected 500, got %d", rec.Code)
	}
	app.mu.Lock()
	stillHasDev := app.hasDevice
	app.mu.Unlock()
	if !stillHasDev {
		t.Fatal("revoking another device cleared current device auth")
	}

	// Revoking SELF (even with surrounding whitespace) with STOPPED_NOT_PERSISTED clears local auth & DPAPI while preserving 500 warning.
	rec := sendRevoke("  dev-self-001  ")
	if rec.Code != 500 || !strings.Contains(rec.Body.String(), contract.CodeStoppedNotPersisted) {
		t.Fatalf("expected 500 STOPPED_NOT_PERSISTED preserved, got %d %s", rec.Code, rec.Body.String())
	}
	app.mu.Lock()
	hasDev := app.hasDevice
	needsLogin := app.needsLogin
	lastErr := app.lastError
	app.mu.Unlock()
	if hasDev || !needsLogin || lastErr == "" {
		t.Fatalf("expected local auth cleared with warning preserved: hasDev=%v needsLogin=%v lastErr=%q", hasDev, needsLogin, lastErr)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("expected local credential store cleared on self STOPPED_NOT_PERSISTED")
	}
}

func TestDisconnectSuppressesAutoRestoreAndAutostartNoRace(t *testing.T) {
	var connectCalls atomic.Int32
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/connect" {
			connectCalls.Add(1)
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer portal.Close()

	dataDir := t.TempDir()
	app := NewApp(Options{PortalURL: portal.URL, DataDir: dataDir, CredStore: &memCredStore{}})
	defer app.Shutdown()

	// Make cfgPath a non-empty directory so saveConfig fails on both Windows and POSIX.
	badCfg := filepath.Join(dataDir, "bad-config-dir")
	if err := os.MkdirAll(badCfg, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badCfg, "keep"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	app.cfgPath = badCfg

	const svcID = "abcdef0123456789"
	app.mu.Lock()
	app.user = "alice@co.test"
	app.hasDevice = true
	app.hasDeviceSess = true
	app.cfg.ApprovedVisitors[svcID] = ApprovedVisitor{
		ServiceID: svcID,
		Portal:    app.portal,
		Account:   "alice@co.test",
		BindPort:  13555,
	}
	app.mu.Unlock()

	tok := exchangeTicket(t, app)
	b, _ := json.Marshal(contract.Input{ID: svcID})
	r := httptest.NewRequest("POST", "http://127.0.0.1:19010/api/disconnect", bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Desk", tok)
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, r)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "warning") {
		t.Fatalf("expected 200 with config-save warning, got %d %s", rec.Code, rec.Body.String())
	}

	// Auto-restore must stay suppressed even though stale ApprovedVisitors remains in memory.
	_, autoCode := app.startVisitorWithGen(context.Background(), contract.Input{ID: svcID, BindPort: 13555, Auto: true}, false, nil, nil)
	if autoCode == 200 || connectCalls.Load() != 0 {
		t.Fatalf("suppressed visitor was auto-restored: code=%d connectCalls=%d", autoCode, connectCalls.Load())
	}

	// Concurrent /api/autostart (visitor) vs bindPort mutation under a.mu (verified under -race in CI).
	app.cfgPath = filepath.Join(dataDir, "config.json")
	vj := &visJob{service: contract.Service{ID: svcID, Alias: "db"}, bindPort: 13555}
	app.mu.Lock()
	app.visitors[svcID] = vj
	app.mu.Unlock()
	on := true
	ab, _ := json.Marshal(contract.Input{ID: svcID, Scope: "visitor", AutoStart: &on})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			app.mu.Lock()
			vj.bindPort = 13555 + (i % 5)
			app.mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			req := httptest.NewRequest("POST", "http://127.0.0.1:19010/api/autostart", bytes.NewReader(ab))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Desk", tok)
			rr := httptest.NewRecorder()
			app.ServeHTTP(rr, req)
		}
	}()
	wg.Wait()
	app.mu.Lock()
	suppressed := app.suppressedVis[svcID]
	app.mu.Unlock()
	if suppressed {
		t.Fatal("explicitly enabling visitor autostart should clear suppressedVis")
	}
}

func TestSessionRecoveredVisitorHeartbeatWaitsForPasswordRotation(t *testing.T) {
	const svcID = "1122334455667788"
	var mu sync.Mutex
	activeCookie := "dev-fresh"
	stateCalls := 0
	var hb401Seen atomic.Int32
	var hb200Seen atomic.Int32
	pwdStarted := make(chan struct{})
	releasePwd := make(chan struct{})
	var startPwdOnce sync.Once
	var app *App

	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/login":
			http.SetCookie(w, &http.Cookie{Name: portalSessionCookieName, Value: "int-1", Path: "/"})
			_, _ = w.Write([]byte(`{"ok":true,"instanceId":"inst-1"}`))
		case "/api/device/issue":
			_, _ = w.Write([]byte(`{"deviceId":"dev-hb-1","deviceToken":"` + strings.Repeat("k", 64) + `"}`))
		case "/api/device/auth":
			mu.Lock()
			activeCookie = "dev-fresh"
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: portalSessionCookieName, Value: "dev-fresh", Path: "/"})
			_, _ = w.Write([]byte(`{"ok":true,"user":"alice@co.test","expires":9999999999,"instanceId":"inst-1"}`))
		case "/api/state":
			mu.Lock()
			stateCalls++
			callNum := stateCalls
			mu.Unlock()
			if callNum == 1 {
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"code":"SESSION_EXPIRED","error":"expired"}`))
				return
			}
			// After sessionRecovered=true, start a concurrent password rotation on deviceClient.
			startPwdOnce.Do(func() {
				go func() {
					_, _ = app.forwardPortal(context.Background(), "password", contract.Input{
						Password:    "old-pass-123456",
						NewPassword: "new-pass-654321",
					}, false)
				}()
				<-pwdStarted
			})
			_, _ = w.Write([]byte(`{"instanceId":"inst-1","services":[{"id":"` + svcID + `","alias":"db","protocol":"tcp","online":true}]}`))
		case "/api/password":
			mu.Lock()
			activeCookie = "dev-rotated"
			mu.Unlock()
			close(pwdStarted)
			<-releasePwd
			http.SetCookie(w, &http.Cookie{Name: portalSessionCookieName, Value: "dev-rotated", Path: "/"})
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/visitor-heartbeat":
			c, err := r.Cookie(portalSessionCookieName)
			mu.Lock()
			want := activeCookie
			mu.Unlock()
			if err != nil || c.Value != want {
				if hb401Seen.Add(1) == 1 {
					go func() {
						time.Sleep(30 * time.Millisecond)
						close(releasePwd)
					}()
				}
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"code":"SESSION_EXPIRED","error":"expired"}`))
				return
			}
			hb200Seen.Add(1)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer portal.Close()

	app = NewApp(Options{PortalURL: portal.URL, DataDir: t.TempDir(), CredStore: &memCredStore{}})
	defer app.Shutdown()

	rem := true
	if _, code := app.handleLogin(context.Background(), contract.Input{Name: "alice@co.test", Password: "old-pass-123456", RememberDevice: &rem}); code != 200 {
		t.Fatalf("login failed: %d", code)
	}
	app.mu.Lock()
	vj := &visJob{
		service:   contract.Service{ID: svcID, Alias: "db"},
		authGen:   app.authGen,
		grantID:   "grant-1",
		token:     "tok-1",
		bindPort:  15432,
		startedAt: time.Now().Add(-time.Minute),
	}
	app.visitors[svcID] = vj
	app.mu.Unlock()

	app.reconcileOnce(context.Background())

	if hb401Seen.Load() == 0 || hb200Seen.Load() == 0 {
		t.Fatalf("expected heartbeat to hit stale 401 then succeed after rotation: 401=%d 200=%d", hb401Seen.Load(), hb200Seen.Load())
	}
	app.mu.Lock()
	kept := app.visitors[svcID] == vj
	app.mu.Unlock()
	if !kept {
		t.Fatal("valid visitor was dropped during sessionRecovered heartbeat vs password rotation")
	}
}

func TestDeleteStoppedNotPersistedClearsAndSuppressesAutoRestore(t *testing.T) {
	var claimCalls atomic.Int32
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/login":
			http.SetCookie(w, &http.Cookie{Name: portalSessionCookieName, Value: "i1", Path: "/"})
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/device/issue":
			_, _ = w.Write([]byte(`{"deviceId":"dev-del-1","deviceToken":"` + strings.Repeat("d", 64) + `"}`))
		case "/api/device/auth":
			http.SetCookie(w, &http.Cookie{Name: portalSessionCookieName, Value: "d1", Path: "/"})
			_, _ = w.Write([]byte(`{"ok":true,"user":"alice@co.test","expires":9999999999}`))
		case "/api/delete":
			w.WriteHeader(500)
			_, _ = w.Write([]byte(`{"error":"服务已在内存删除，但持久化失败","code":"STOPPED_NOT_PERSISTED"}`))
		case "/api/claim":
			claimCalls.Add(1)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer portal.Close()

	dataDir := t.TempDir()
	app := NewApp(Options{PortalURL: portal.URL, DataDir: dataDir, CredStore: &memCredStore{}})
	defer app.Shutdown()

	rem := true
	if _, code := app.handleLogin(context.Background(), contract.Input{Name: "alice@co.test", Password: "password-123456", RememberDevice: &rem}); code != 200 {
		t.Fatalf("login failed: %d", code)
	}
	const svcID = "deadbeef00112233"
	app.mu.Lock()
	app.pubs[svcID] = &pubJob{service: contract.Service{ID: svcID, Alias: "web", Port: 3000}, authGen: app.authGen}
	app.cfg.ApprovedPubs[svcID] = ApprovedPub{ServiceID: svcID, Portal: app.portal, Account: "alice@co.test", LocalPort: 3000}
	app.mu.Unlock()

	tok := exchangeTicket(t, app)
	b, _ := json.Marshal(contract.Input{ID: svcID})
	r := httptest.NewRequest("POST", "http://127.0.0.1:19010/api/delete", bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Desk", tok)
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, r)
	if rec.Code != 500 || !strings.Contains(rec.Body.String(), contract.CodeStoppedNotPersisted) {
		t.Fatalf("expected 500 STOPPED_NOT_PERSISTED preserved, got %d %s", rec.Code, rec.Body.String())
	}
	app.mu.Lock()
	_, hasPub := app.pubs[svcID]
	_, hasApproved := app.cfg.ApprovedPubs[svcID]
	app.mu.Unlock()
	if hasPub || hasApproved {
		t.Fatalf("expected pub and approval removed on delete STOPPED_NOT_PERSISTED: hasPub=%v hasApproved=%v", hasPub, hasApproved)
	}
	if _, code := app.startPublishWithGen(context.Background(), contract.Input{ID: svcID, Port: 3000, Auto: true}, false, nil, nil); code == 200 || claimCalls.Load() != 0 {
		t.Fatalf("deleted service was auto-republished: code=%d claims=%d", code, claimCalls.Load())
	}
}

func TestAutostartInterleavedWithDisconnectAndManualNoAutoKeepsSuppression(t *testing.T) {
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(500)
		_, _ = w.Write([]byte(`{"error":"connect unavailable"}`))
	}))
	defer portal.Close()

	dataDir := t.TempDir()
	app := NewApp(Options{PortalURL: portal.URL, DataDir: dataDir, CredStore: &memCredStore{}})
	defer app.Shutdown()

	badCfg := filepath.Join(dataDir, "bad-cfg-dir")
	_ = os.MkdirAll(badCfg, 0700)
	_ = os.WriteFile(filepath.Join(badCfg, "keep"), []byte("x"), 0600)
	app.cfgPath = badCfg

	const svcID = "fedcba0011223344"
	app.mu.Lock()
	app.user = "alice@co.test"
	app.hasDevice = true
	app.hasDeviceSess = true
	app.visitors[svcID] = &visJob{service: contract.Service{ID: svcID, Alias: "db"}, bindPort: 14555, authGen: app.authGen}
	app.cfg.ApprovedVisitors[svcID] = ApprovedVisitor{ServiceID: svcID, Portal: app.portal, Account: "alice@co.test", BindPort: 14555}
	app.mu.Unlock()

	tok := exchangeTicket(t, app)

	// 1. Hold cfgMu so autostart(true) captures the old svcGen and blocks before saving.
	app.cfgMu.Lock()
	on := true
	ab, _ := json.Marshal(contract.Input{ID: svcID, Scope: "visitor", AutoStart: &on})
	autoDone := make(chan struct{})
	go func() {
		defer close(autoDone)
		req := httptest.NewRequest("POST", "http://127.0.0.1:19010/api/autostart", bytes.NewReader(ab))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Desk", tok)
		app.ServeHTTP(httptest.NewRecorder(), req)
	}()
	time.Sleep(30 * time.Millisecond)

	// Concurrently run disconnect: increments svcGen and sets suppressedVis=true before blocking on cfgMu.
	db, _ := json.Marshal(contract.Input{ID: svcID})
	discDone := make(chan struct{})
	go func() {
		defer close(discDone)
		req := httptest.NewRequest("POST", "http://127.0.0.1:19010/api/disconnect", bytes.NewReader(db))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Desk", tok)
		app.ServeHTTP(httptest.NewRecorder(), req)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		app.mu.Lock()
		sup := app.suppressedVis[svcID]
		app.mu.Unlock()
		if sup {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	app.cfgMu.Unlock()
	<-autoDone
	<-discDone

	app.mu.Lock()
	stillSuppressed := app.suppressedVis[svcID]
	app.mu.Unlock()
	if !stillSuppressed {
		t.Fatal("stale concurrent autostart(true) cleared suppressedVis set by disconnect")
	}

	// 2. Manual temporary connect with AutoStart=false (even when failing) MUST NOT clear suppressedVis.
	off := false
	_, _ = app.startVisitorWithGen(context.Background(), contract.Input{ID: svcID, BindPort: 0, AutoStart: &off}, true, nil, nil)
	app.mu.Lock()
	stillSuppressedAfterManual := app.suppressedVis[svcID]
	app.mu.Unlock()
	if !stillSuppressedAfterManual {
		t.Fatal("manual temporary connect cleared suppressedVis and would reactivate stale ApprovedVisitor")
	}
}

func TestDisconnectApprovalDeletionNotSkippedByFailedTempConnect(t *testing.T) {
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/delete":
			w.WriteHeader(500)
			_, _ = w.Write([]byte(`{"error":"持久化失败","code":"STOPPED_NOT_PERSISTED"}`))
		default:
			w.WriteHeader(500)
			_, _ = w.Write([]byte(`{"error":"connect unavailable"}`))
		}
	}))
	defer portal.Close()

	dataDir := t.TempDir()
	app := NewApp(Options{PortalURL: portal.URL, DataDir: dataDir, CredStore: &memCredStore{}})
	defer app.Shutdown()

	const svcID = "abcdef9988776655"
	initCfg := defaultConfig()
	initCfg.Portal = app.portal
	initCfg.ApprovedVisitors[svcID] = ApprovedVisitor{
		ServiceID: svcID,
		Portal:    app.portal,
		Account:   "alice@co.test",
		BindPort:  14666,
	}
	initCfg.ApprovedPubs[svcID] = ApprovedPub{
		ServiceID: svcID,
		Portal:    app.portal,
		Account:   "alice@co.test",
		LocalPort: 3000,
	}
	if err := saveConfig(app.cfgPath, initCfg); err != nil {
		t.Fatal(err)
	}
	app.mu.Lock()
	app.cfg = initCfg
	app.user = "alice@co.test"
	app.hasDevice = true
	app.hasDeviceSess = true
	app.mu.Unlock()

	tok := exchangeTicket(t, app)

	// 1. Hold cfgMu, invoke disconnect, then run a failing manual temporary connect
	// (which bumps svcGen), then release cfgMu. Old ApprovedVisitor MUST be deleted on disk!
	app.cfgMu.Lock()
	discRec := httptest.NewRecorder()
	discDone := make(chan struct{})
	go func() {
		defer close(discDone)
		db, _ := json.Marshal(contract.Input{ID: svcID})
		req := httptest.NewRequest("POST", "http://127.0.0.1:19010/api/disconnect", bytes.NewReader(db))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Desk", tok)
		app.ServeHTTP(discRec, req)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		app.mu.Lock()
		sup := app.suppressedVis[svcID]
		app.mu.Unlock()
		if sup {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	off := false
	_, _ = app.startVisitorWithGen(context.Background(), contract.Input{ID: svcID, BindPort: 0, AutoStart: &off}, true, nil, nil)
	app.cfgMu.Unlock()
	<-discDone

	if discRec.Code != 200 || strings.Contains(discRec.Body.String(), "warning") {
		t.Fatalf("unexpected disconnect response: %d %s", discRec.Code, discRec.Body.String())
	}
	reloaded := loadConfig(app.cfgPath)
	if _, still := reloaded.ApprovedVisitors[svcID]; still {
		t.Fatal("disconnect silently skipped deleting ApprovedVisitor after concurrent failed temp connect")
	}

	// 2. Same check for delete returning 500 STOPPED_NOT_PERSISTED interleaved with a failing manual start.
	app.cfgMu.Lock()
	delDone := make(chan struct{})
	go func() {
		defer close(delDone)
		db, _ := json.Marshal(contract.Input{ID: svcID})
		req := httptest.NewRequest("POST", "http://127.0.0.1:19010/api/delete", bytes.NewReader(db))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Desk", tok)
		app.ServeHTTP(httptest.NewRecorder(), req)
	}()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		app.mu.Lock()
		sup := app.suppressedPub[svcID]
		app.mu.Unlock()
		if sup {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	_, _ = app.startPublishWithGen(context.Background(), contract.Input{ID: svcID, Port: 3000, AutoStart: &off}, true, nil, nil)
	app.cfgMu.Unlock()
	<-delDone

	reloaded2 := loadConfig(app.cfgPath)
	if _, still := reloaded2.ApprovedPubs[svcID]; still {
		t.Fatal("delete (STOPPED_NOT_PERSISTED) silently skipped deleting ApprovedPub after concurrent failed start")
	}
}

func TestAutostartDisableInterleavedWithApprovalSave(t *testing.T) {
	defer func() { syncDirHook = nil }()

	dataDir := t.TempDir()
	app := NewApp(Options{PortalURL: "https://portal.example.test", DataDir: dataDir, CredStore: &memCredStore{}})
	defer app.Shutdown()

	const svcID = "1234567890abcdef"
	app.mu.Lock()
	app.user = "alice@co.test"
	app.hasDevice = true
	app.hasDeviceSess = true
	app.pubs[svcID] = &pubJob{service: contract.Service{ID: svcID, Alias: "web", Port: 3000}, authGen: app.authGen}
	app.visitors[svcID] = &visJob{service: contract.Service{ID: svcID, Alias: "db"}, bindPort: 14777, authGen: app.authGen}
	app.mu.Unlock()

	tok := exchangeTicket(t, app)
	runCase := func(scope string) {
		t.Helper()
		firstSyncEntered := make(chan struct{})
		releaseFirstSync := make(chan struct{})
		var syncCount atomic.Int32
		syncDirHook = func(string) error {
			if syncCount.Add(1) == 1 {
				close(firstSyncEntered)
				<-releaseFirstSync
			}
			return nil
		}

		// Request A: enable autostart (blocks inside saveConfig/syncDirHook while holding cfgMu).
		on := true
		enableRec := httptest.NewRecorder()
		enableDone := make(chan struct{})
		go func() {
			defer close(enableDone)
			b, _ := json.Marshal(contract.Input{ID: svcID, Scope: scope, AutoStart: &on})
			req := httptest.NewRequest("POST", "http://127.0.0.1:19010/api/autostart", bytes.NewReader(b))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Desk", tok)
			app.ServeHTTP(enableRec, req)
		}()
		<-firstSyncEntered

		// Request B: disable autostart while Request A is mid-saveConfig (old gen G).
		off := false
		disableRec := httptest.NewRecorder()
		disableDone := make(chan struct{})
		go func() {
			defer close(disableDone)
			b, _ := json.Marshal(contract.Input{ID: svcID, Scope: scope, AutoStart: &off})
			req := httptest.NewRequest("POST", "http://127.0.0.1:19010/api/autostart", bytes.NewReader(b))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Desk", tok)
			app.ServeHTTP(disableRec, req)
		}()
		// Wait until B has registered its cancel intent (suppressed flag set).
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			app.mu.Lock()
			sup := app.suppressedPub[svcID]
			if scope == "visitor" {
				sup = app.suppressedVis[svcID]
			}
			app.mu.Unlock()
			if sup {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}

		close(releaseFirstSync)
		<-enableDone
		<-disableDone
		syncDirHook = nil

		if disableRec.Code != 200 {
			t.Fatalf("scope=%s: expected disable 200 (or explicit conflict if superseded), got %d %s", scope, disableRec.Code, disableRec.Body.String())
		}
		reloaded := loadConfig(app.cfgPath)
		if scope == "pub" {
			if _, still := reloaded.ApprovedPubs[svcID]; still {
				t.Fatalf("scope=pub: disable returned 200 yet ApprovedPub remained on disk after interleaved save")
			}
		} else {
			if _, still := reloaded.ApprovedVisitors[svcID]; still {
				t.Fatalf("scope=visitor: disable returned 200 yet ApprovedVisitor remained on disk after interleaved save")
			}
		}
	}

	runCase("pub")
	runCase("visitor")

	// Also verify a concurrent newer approval after disable causes disable to return 409 TX_CONFLICT (never silent 200).
	app.cfgMu.Lock()
	off := false
	discRec := httptest.NewRecorder()
	discDone := make(chan struct{})
	go func() {
		defer close(discDone)
		b, _ := json.Marshal(contract.Input{ID: svcID, Scope: "pub", AutoStart: &off})
		req := httptest.NewRequest("POST", "http://127.0.0.1:19010/api/autostart", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Desk", tok)
		app.ServeHTTP(discRec, req)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		app.mu.Lock()
		sup := app.suppressedPub[svcID]
		app.mu.Unlock()
		if sup {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Simulate a newer concurrent writer publishing an approval and advancing pubApproveGen.
	app.mu.Lock()
	app.pubApproveGen[svcID]++
	app.cfg.ApprovedPubs[svcID] = ApprovedPub{ServiceID: svcID, Portal: app.portal, Account: "alice@co.test", LocalPort: 3000}
	app.mu.Unlock()
	app.cfgMu.Unlock()
	<-discDone

	if discRec.Code != 409 || !strings.Contains(discRec.Body.String(), contract.CodeTxConflict) {
		t.Fatalf("expected 409 TX_CONFLICT when superseded disable sees approval still present, got %d %s", discRec.Code, discRec.Body.String())
	}

	// Verify account switch (authGen++, user switched from Alice to Bob) while Alice's disable waits
	// on cfgMu returns 409 TX_CONFLICT instead of silently succeeding against Bob's username.
	app.mu.Lock()
	app.user = "alice@co.test"
	app.cfg.ApprovedPubs[svcID] = ApprovedPub{ServiceID: svcID, Portal: app.portal, Account: "alice@co.test", LocalPort: 3000}
	app.cfg.ApprovedVisitors[svcID] = ApprovedVisitor{ServiceID: svcID, Portal: app.portal, Account: "alice@co.test", BindPort: 14777}
	delete(app.suppressedPub, svcID)
	delete(app.suppressedVis, svcID)
	app.mu.Unlock()

	for _, scope := range []string{"pub", "visitor"} {
		app.cfgMu.Lock()
		swRec := httptest.NewRecorder()
		swDone := make(chan struct{})
		go func(sc string) {
			defer close(swDone)
			b, _ := json.Marshal(contract.Input{ID: svcID, Scope: sc, AutoStart: &off})
			req := httptest.NewRequest("POST", "http://127.0.0.1:19010/api/autostart", bytes.NewReader(b))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Desk", tok)
			app.ServeHTTP(swRec, req)
		}(scope)
		deadline = time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			app.mu.Lock()
			sup := app.suppressedPub[svcID]
			if scope == "visitor" {
				sup = app.suppressedVis[svcID]
			}
			app.mu.Unlock()
			if sup {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		// Simulate Bob logging in concurrently while Alice's approval stays in cfg.
		app.mu.Lock()
		app.authGen++
		app.user = "bob@co.test"
		clear(app.suppressedPub)
		clear(app.suppressedVis)
		app.mu.Unlock()
		app.cfgMu.Unlock()
		<-swDone
		if swRec.Code != 409 || !strings.Contains(swRec.Body.String(), contract.CodeTxConflict) {
			t.Fatalf("scope=%s: expected 409 TX_CONFLICT when account switched during disable, got %d %s", scope, swRec.Code, swRec.Body.String())
		}
		// Reset user back to Alice for next scope iteration.
		app.mu.Lock()
		app.user = "alice@co.test"
		app.mu.Unlock()
	}
}
