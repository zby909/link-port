package desktop

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	if expired := post(tab2, "local"); expired.Code != 403 || parseAPIError(expired.Body.Bytes()).Code != contract.CodeDeskSessionExpired || !strings.HasPrefix(expired.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("other tab should get structured session expiry: %d %s", expired.Code, expired.Body)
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
	loginData, code := app.handleLogin(context.Background(), contract.Input{
		Name:           "alice@co.test",
		Password:       "alice-pass-123456",
		Code:           "once-invite-code",
		RememberDevice: &rem,
	})
	if code != 200 {
		t.Fatalf("expected 200 with independent temp session, got %d", code)
	}
	assertBindingWarning(t, loginData, app.buildLocalSnapshot(), "加密凭据")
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
	_, autoCode := app.startVisitor(context.Background(), contract.Input{ID: svcID, BindPort: 13555, Auto: true}, false)
	if autoCode == 200 || connectCalls.Load() != 0 {
		t.Fatalf("suppressed visitor was auto-restored: code=%d connectCalls=%d", autoCode, connectCalls.Load())
	}

	// Concurrent /api/autostart (visitor) vs bindPort mutation under a.mu (verified under -race in CI).
	app.cfgPath = filepath.Join(dataDir, "config.json")
	vj := &visJob{service: contract.Service{ID: svcID, Alias: "db", Owner: "alice@co.test", Port: 5432, Protocol: contract.ProtocolTCP}, bindPort: 13555}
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
			_, _ = w.Write([]byte(`{"instanceId":"inst-1","me":{"name":"alice@co.test"},"services":[{"id":"` + svcID + `","owner":"alice@co.test","port":5432,"alias":"db","protocol":"tcp","active":true,"online":true}]}`))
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
	app.visitors[svcID] = &visJob{service: contract.Service{ID: svcID, Alias: "db", Owner: "alice@co.test", Port: 5432, Protocol: contract.ProtocolTCP}, bindPort: 14555, authGen: app.authGen}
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
	_, _ = app.startVisitor(context.Background(), contract.Input{ID: svcID, BindPort: 0, AutoStart: &off}, true)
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
	_, _ = app.startVisitor(context.Background(), contract.Input{ID: svcID, BindPort: 0, AutoStart: &off}, true)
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
	app.visitors[svcID] = &visJob{service: contract.Service{ID: svcID, Alias: "db", Owner: "alice@co.test", Port: 5432, Protocol: contract.ProtocolTCP}, bindPort: 14777, authGen: app.authGen}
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

type flakyCredStore struct {
	mu           sync.Mutex
	dev          credential.ProtectedDevice
	has          bool
	loadFails    int
	clearFails   int
	clearEntered chan struct{}
	releaseClear chan struct{}
}

func (f *flakyCredStore) Supported() bool { return true }

func (f *flakyCredStore) Load() (credential.ProtectedDevice, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.loadFails > 0 {
		f.loadFails--
		return credential.ProtectedDevice{}, errors.New("keychain temporarily locked")
	}
	if !f.has {
		return credential.ProtectedDevice{}, credential.ErrNotFound
	}
	return f.dev, nil
}

func (f *flakyCredStore) Save(dev credential.ProtectedDevice) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dev = dev
	f.has = true
	return nil
}

func (f *flakyCredStore) Clear() error {
	f.mu.Lock()
	entered := f.clearEntered
	release := f.releaseClear
	f.clearEntered = nil
	f.releaseClear = nil
	f.mu.Unlock()
	if entered != nil {
		close(entered)
		<-release
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.clearFails > 0 {
		f.clearFails--
		return errors.New("keychain delete failed")
	}
	f.dev = credential.ProtectedDevice{}
	f.has = false
	return nil
}

func TestCredentialClearDoesNotHoldAppLockAndRetries(t *testing.T) {
	origDelays := credClearRetryDelays
	credClearRetryDelays = []time.Duration{20 * time.Millisecond, 40 * time.Millisecond}
	defer func() { credClearRetryDelays = origDelays }()

	clearEntered := make(chan struct{})
	releaseClear := make(chan struct{})
	store := &flakyCredStore{
		dev: credential.ProtectedDevice{
			Version:      credential.CurrentVersion,
			PortalOrigin: "https://portal.example.test",
			Account:      "alice@co.test",
			DeviceID:     "dev-1",
			DeviceToken:  "tok-1",
		},
		has:          true,
		clearFails:   1, // First Clear() fails, background retry #1 succeeds.
		clearEntered: clearEntered,
		releaseClear: releaseClear,
	}

	app := NewApp(Options{
		PortalURL: "https://portal.example.test",
		DataDir:   t.TempDir(),
		CredStore: store,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	app.Start(ctx)
	defer app.Shutdown()

	logoutDone := make(chan struct{})
	go func() {
		defer close(logoutDone)
		app.Logout(context.Background())
	}()

	<-clearEntered
	// While Clear() is blocked in Keychain I/O, app.mu MUST NOT be held!
	snapDone := make(chan []byte, 1)
	go func() {
		snapDone <- app.buildLocalSnapshot()
	}()
	select {
	case <-snapDone:
	case <-time.After(1 * time.Second):
		t.Fatal("buildLocalSnapshot blocked while credStore.Clear() was running (a.mu was held!)")
	}
	close(releaseClear)
	<-logoutDone

	// First Clear failed -> credClearPending should be true, then cleared by background retry.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		app.mu.Lock()
		pending := app.credClearPending
		app.mu.Unlock()
		if !pending {
			if _, err := store.Load(); errors.Is(err, credential.ErrNotFound) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	app.mu.Lock()
	pending := app.credClearPending
	app.mu.Unlock()
	if pending {
		t.Fatal("expected background retry to clear credClearPending")
	}
	if _, err := store.Load(); !errors.Is(err, credential.ErrNotFound) {
		t.Fatalf("expected credential cleared after background retry, got %v", err)
	}

	// Verify stale older-gen clearCredStoreForGen NEVER deletes a newer login's saved credential.
	wantNew := credential.ProtectedDevice{
		Version:      credential.CurrentVersion,
		PortalOrigin: "https://portal.example.test",
		Account:      "bob@co.test",
		DeviceID:     "dev-2",
		DeviceToken:  "tok-2",
	}
	_ = store.Save(wantNew)
	app.mu.Lock()
	staleGen := app.credGen
	app.credGen++
	app.mu.Unlock()
	if err := app.clearCredStoreForGen(staleGen, ""); err != nil {
		t.Fatalf("stale clearCredStoreForGen returned error: %v", err)
	}
	got, err := store.Load()
	if err != nil || got.DeviceID != "dev-2" {
		t.Fatalf("stale clear wiped newer credential! got=%+v err=%v", got, err)
	}
}

func TestSelfRevokeClearDoesNotHoldAppLockAndRetries(t *testing.T) {
	origDelays := credClearRetryDelays
	credClearRetryDelays = []time.Duration{20 * time.Millisecond, 40 * time.Millisecond}
	defer func() { credClearRetryDelays = origDelays }()

	for _, tc := range []struct {
		name       string
		statusCode int
		respBody   string
	}{
		{"http-200", 200, `{"ok":true}`},
		{"stopped-not-persisted-500", 500, `{"error":"写入磁盘失败","code":"STOPPED_NOT_PERSISTED"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/login":
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: "i1", Path: "/"})
					_, _ = w.Write([]byte(`{"ok":true}`))
				case "/api/device/issue":
					_, _ = w.Write([]byte(`{"deviceId":"dev-self","deviceToken":"tok-self"}`))
				case "/api/device/auth":
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: "d1", Path: "/"})
					_, _ = w.Write([]byte(`{"expires":9999999999}`))
				case "/api/device/revoke":
					w.WriteHeader(tc.statusCode)
					_, _ = w.Write([]byte(tc.respBody))
				default:
					_, _ = w.Write([]byte(`{"ok":true}`))
				}
			}))
			defer portal.Close()

			clearEntered := make(chan struct{})
			releaseClear := make(chan struct{})
			store := &flakyCredStore{
				clearFails:   1, // First Clear fails, background retry succeeds.
				clearEntered: clearEntered,
				releaseClear: releaseClear,
			}
			app := NewApp(Options{PortalURL: portal.URL, DataDir: t.TempDir(), CredStore: store})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			app.Start(ctx)
			defer app.Shutdown()

			rem := true
			if _, code := app.handleLogin(ctx, contract.Input{Name: "alice@co.test", Password: "password-123456", RememberDevice: &rem}); code != 200 {
				t.Fatalf("login failed: %d", code)
			}
			tok := exchangeTicket(t, app)

			revokeDone := make(chan int, 1)
			go func() {
				b, _ := json.Marshal(contract.Input{DeviceID: "dev-self"})
				req := httptest.NewRequest("POST", "http://127.0.0.1:19010/api/device/revoke", bytes.NewReader(b))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-Desk", tok)
				rec := httptest.NewRecorder()
				app.ServeHTTP(rec, req)
				revokeDone <- rec.Code
			}()

			<-clearEntered
			// While self-revoke Clear() is blocked, a.mu MUST NOT be held!
			snapDone := make(chan []byte, 1)
			go func() { snapDone <- app.buildLocalSnapshot() }()
			select {
			case <-snapDone:
			case <-time.After(1 * time.Second):
				t.Fatal("buildLocalSnapshot blocked during self-revoke Clear() (a.mu was held!)")
			}
			close(releaseClear)

			if gotCode := <-revokeDone; gotCode != tc.statusCode {
				t.Fatalf("device/revoke code=%d want %d", gotCode, tc.statusCode)
			}

			// Background retry must finish clearing the credential and clear credClearPending.
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				app.mu.Lock()
				pending := app.credClearPending
				app.mu.Unlock()
				if !pending {
					if _, err := store.Load(); errors.Is(err, credential.ErrNotFound) {
						return
					}
				}
				time.Sleep(15 * time.Millisecond)
			}
			t.Fatal("expected background retry to clear credential after self-revoke")
		})
	}
}

// Simulate a temporary OS backend failure with a misleading no-op Clear.
type unsupportedStore struct{ memCredStore }

func (*unsupportedStore) Supported() bool { return false }

func TestLogoutPendingClearSurvivesRestart(t *testing.T) {
	origDelays := credClearRetryDelays
	credClearRetryDelays = []time.Duration{20 * time.Millisecond}
	defer func() { credClearRetryDelays = origDelays }()

	dataDir := t.TempDir()
	store := &flakyCredStore{
		dev: credential.ProtectedDevice{
			Version:      credential.CurrentVersion,
			PortalOrigin: "https://portal.example.test",
			Account:      "alice@co.test",
			DeviceID:     "dev-persist-clear",
			DeviceToken:  "tok-persist-clear",
		},
		has:        true,
		clearFails: 5, // Fails on logout and all retries during first process lifetime.
	}

	app1 := NewApp(Options{PortalURL: "https://portal.example.test", DataDir: dataDir, CredStore: store})
	ctx1, cancel1 := context.WithCancel(context.Background())
	app1.Start(ctx1)
	app1.Logout(context.Background())

	// Wait until retries exhaust so credClearStatus transitions to "failed".
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		app1.mu.Lock()
		st := app1.credClearStatus
		app1.mu.Unlock()
		if st == "failed" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	app1.mu.Lock()
	gotStatus := app1.credClearStatus
	app1.mu.Unlock()
	if gotStatus != "failed" {
		t.Fatalf("expected credClearStatus == failed after retries exhausted, got %q", gotStatus)
	}
	cancel1()
	app1.Shutdown()

	marker := filepath.Join(dataDir, "cred-state.json")
	before, err := os.ReadFile(marker)
	if err != nil || !bytes.Contains(before, []byte("dev-persist-clear")) {
		t.Fatalf("missing persisted block: %v", err)
	}
	unavailable := NewApp(Options{PortalURL: "https://portal.example.test", DataDir: dataDir, CredStore: &unsupportedStore{}})
	unavailable.Start(context.Background())
	if err := unavailable.clearCredStoreForGen(0, ""); !errors.Is(err, credential.ErrBackendUnavailable) {
		t.Fatalf("no-op Clear must not confirm persistent deletion: %v", err)
	}
	unavailable.Shutdown()
	if unavailable.hasDevice || !unavailable.credClearPending || unavailable.credClearStatus != "failed" {
		t.Fatal("unsupported store did not fail closed")
	}
	if after, err := os.ReadFile(marker); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("unsupported restart changed pending marker: %v", err)
	}

	// Simulate Keychain unlocked on restart while old credential is STILL in store.
	store.mu.Lock()
	store.clearFails = 0
	store.mu.Unlock()

	app2 := NewApp(Options{PortalURL: "https://portal.example.test", DataDir: dataDir, CredStore: store})
	app2.mu.Lock()
	if app2.hasDevice {
		app2.mu.Unlock()
		t.Fatal("restarted App MUST NOT auto-load credential after pending-clear marker was persisted!")
	}
	app2.mu.Unlock()

	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	app2.Start(ctx2)
	defer app2.Shutdown()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := store.Load(); errors.Is(err, credential.ErrNotFound) {
			app2.mu.Lock()
			pending := app2.credClearPending
			app2.mu.Unlock()
			if !pending {
				if _, err := os.Stat(marker); !os.IsNotExist(err) {
					t.Fatalf("marker not removed after real clear: %v", err)
				}
				return
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("expected restarted App to finish clearing stale credential in background")
}

type writeThenErrorCredStore struct {
	mu          sync.Mutex
	dev         credential.ProtectedDevice
	has         bool
	saveErr     error
	loadErr     error
	clearErr    error
	writeOnSave bool
}

func (s *writeThenErrorCredStore) Supported() bool { return true }
func (s *writeThenErrorCredStore) Load() (credential.ProtectedDevice, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return credential.ProtectedDevice{}, s.loadErr
	}
	if !s.has {
		return credential.ProtectedDevice{}, credential.ErrNotFound
	}
	return s.dev, nil
}
func (s *writeThenErrorCredStore) Save(dev credential.ProtectedDevice) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writeOnSave {
		s.dev = dev
		s.has = true
	}
	return s.saveErr
}
func (s *writeThenErrorCredStore) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.clearErr != nil {
		return s.clearErr
	}
	s.dev = credential.ProtectedDevice{}
	s.has = false
	return nil
}

func TestCredentialSaveWritesThenReturnsError(t *testing.T) {
	var loginCount atomic.Int32
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login":
			if loginCount.Add(1) > 1 {
				w.WriteHeader(503)
				_, _ = w.Write([]byte(`{"error":"fallback unavailable"}`))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "i1", Path: "/"})
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/device/issue":
			_, _ = w.Write([]byte(`{"deviceId":"dev-orphan-1","deviceToken":"tok-orphan-1"}`))
		case "/api/device/auth":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "d1", Path: "/"})
			_, _ = w.Write([]byte(`{"expires":9999999999}`))
		default:
			w.WriteHeader(503)
		}
	}))
	defer portal.Close()

	// Case A: Save writes uncommitted dev-orphan-1 and returns uncertain error;
	// readback succeeds, Clear fails -> blocked across restart!
	dataDirA := t.TempDir()
	storeA := &writeThenErrorCredStore{
		writeOnSave: true,
		saveErr:     &credential.WriteError{Uncertain: true, Err: errors.New("readback failed")},
		clearErr:    errors.New("clear failed"),
	}
	appA := NewApp(Options{PortalURL: portal.URL, DataDir: dataDirA, CredStore: storeA})
	rem := true
	_, codeA := appA.handleLogin(context.Background(), contract.Input{Name: "alice@co.test", Password: "password-123456", RememberDevice: &rem})
	if codeA != 500 {
		t.Fatalf("expected 500 when both Save and fallback fail, got %d", codeA)
	}
	appA.Shutdown()

	appA2 := NewApp(Options{PortalURL: portal.URL, DataDir: dataDirA, CredStore: storeA})
	appA2.mu.Lock()
	if appA2.hasDevice {
		appA2.mu.Unlock()
		t.Fatal("Case A: uncommitted orphan credential MUST NOT auto-load on restart")
	}
	appA2.mu.Unlock()
	appA2.Shutdown()

	// Case B: Save returns uncertain error and probe Load fails while a DIFFERENT valid prior device exists.
	// Must NOT delete the prior valid device, yet MUST still block dev-orphan-1 if it had landed.
	loginCount.Store(0)
	dataDirB := t.TempDir()
	priorDev := credential.ProtectedDevice{
		Version:      credential.CurrentVersion,
		PortalOrigin: portal.URL,
		Account:      "prior@co.test",
		DeviceID:     "dev-prior-valid",
		DeviceToken:  "tok-prior-valid",
	}
	storeB := &writeThenErrorCredStore{
		dev:         priorDev,
		has:         true,
		writeOnSave: false,
		saveErr:     &credential.WriteError{Uncertain: true, Err: errors.New("keychain timeout")},
		loadErr:     errors.New("keychain temporarily locked"),
	}
	appB := NewApp(Options{PortalURL: portal.URL, DataDir: dataDirB, CredStore: storeB})
	_, codeB := appB.handleLogin(context.Background(), contract.Input{Name: "alice@co.test", Password: "password-123456", RememberDevice: &rem})
	if codeB != 500 {
		t.Fatalf("Case B: expected 500, got %d", codeB)
	}
	appB.Shutdown()

	storeB.mu.Lock()
	storeB.loadErr = nil
	storeB.mu.Unlock()
	appB2 := NewApp(Options{PortalURL: portal.URL, DataDir: dataDirB, CredStore: storeB})
	appB2.mu.Lock()
	if !appB2.hasDevice || appB2.device.DeviceID != "dev-prior-valid" {
		appB2.mu.Unlock()
		t.Fatalf("Case B: valid prior device should remain preserved, got hasDevice=%v id=%q", appB2.hasDevice, appB2.device.DeviceID)
	}
	appB2.mu.Unlock()
	appB2.Shutdown()
}

func TestConcurrentLoginDuringBlockedClear(t *testing.T) {
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "i2", Path: "/"})
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/device/issue":
			_, _ = w.Write([]byte(`{"deviceId":"dev-fresh-login","deviceToken":"tok-fresh-login"}`))
		case "/api/device/auth":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "d2", Path: "/"})
			_, _ = w.Write([]byte(`{"expires":9999999999}`))
		default:
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer portal.Close()

	clearEntered := make(chan struct{})
	releaseClear := make(chan struct{})
	store := &flakyCredStore{
		dev: credential.ProtectedDevice{
			Version:      credential.CurrentVersion,
			PortalOrigin: portal.URL,
			Account:      "old@co.test",
			DeviceID:     "dev-old",
			DeviceToken:  "tok-old",
		},
		has:          true,
		clearEntered: clearEntered,
		releaseClear: releaseClear,
	}

	app := NewApp(Options{PortalURL: portal.URL, DataDir: t.TempDir(), CredStore: store})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	app.Start(ctx)
	defer app.Shutdown()

	logoutDone := make(chan struct{})
	go func() {
		defer close(logoutDone)
		app.Logout(context.Background())
	}()
	<-clearEntered

	// Start concurrent login while old Clear() is blocked inside credStore.
	loginDone := make(chan int, 1)
	go func() {
		rem := true
		_, code := app.handleLogin(ctx, contract.Input{Name: "new@co.test", Password: "password-123456", RememberDevice: &rem})
		loginDone <- code
	}()
	time.Sleep(50 * time.Millisecond)
	close(releaseClear)

	<-logoutDone
	if code := <-loginDone; code != 200 {
		t.Fatalf("concurrent login failed: %d", code)
	}
	got, err := store.Load()
	if err != nil || got.DeviceID != "dev-fresh-login" {
		t.Fatalf("concurrent blocked Clear must never wipe newer login credential: got=%+v err=%v", got, err)
	}
}

func TestSavedPortalPersistsAcrossLaunches(t *testing.T) {
	defer func() { syncDirHook = nil }()

	dir := t.TempDir()
	if got := LoadSavedPortal(dir); got != "" {
		t.Fatalf("expected empty saved portal initially, got %q", got)
	}
	const want = "https://selfhosted.example.test"
	if err := SavePreferredPortal(dir, want); err != nil {
		t.Fatalf("SavePreferredPortal failed: %v", err)
	}
	if got := LoadSavedPortal(dir); got != want {
		t.Fatalf("LoadSavedPortal = %q, want %q", got, want)
	}

	// Updating Portal must preserve existing ApprovedPubs.
	cfgPath := filepath.Join(dir, "config.json")
	cfg := loadConfig(cfgPath)
	cfg.ApprovedPubs["svc1"] = ApprovedPub{ServiceID: "svc1", Portal: want, Account: "a@co.test", LocalPort: 3000}
	if err := saveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	const want2 = "https://selfhosted2.example.test"
	if err := SavePreferredPortal(dir, want2); err != nil {
		t.Fatalf("SavePreferredPortal update failed: %v", err)
	}
	cfgAfter := loadConfig(cfgPath)
	if cfgAfter.Portal != want2 || cfgAfter.ApprovedPubs["svc1"].LocalPort != 3000 {
		t.Fatalf("SavePreferredPortal lost ApprovedPubs or failed to update: %+v", cfgAfter)
	}

	// Corrupt / null / empty-object config.json must return an explicit error (never silently overwrite).
	for _, badBody := range []string{"{not-json", "null", "{}", "[]"} {
		dirBadJSON := t.TempDir()
		if err := os.WriteFile(filepath.Join(dirBadJSON, "config.json"), []byte(badBody), 0600); err != nil {
			t.Fatal(err)
		}
		if err := SavePreferredPortal(dirBadJSON, want); err == nil {
			t.Fatalf("expected SavePreferredPortal error on %q config.json", badBody)
		}
	}

	// config.json as a directory must return an explicit error.
	dirIsDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dirIsDir, "config.json"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := SavePreferredPortal(dirIsDir, want); err == nil {
		t.Fatal("expected SavePreferredPortal error when config.json is a directory")
	}

	// Directory sync failure must propagate out of SavePreferredPortal.
	dirSyncFail := t.TempDir()
	syncDirHook = func(string) error { return os.ErrPermission }
	err := SavePreferredPortal(dirSyncFail, want)
	syncDirHook = nil
	if err == nil {
		t.Fatal("expected SavePreferredPortal error on syncDirHook failure")
	}
}

func TestCredBlockStateFailClosedAndNewLoginMarkerRemovalFailure(t *testing.T) {
	defer func() { syncDirHook = nil }()
	origDelays := credClearRetryDelays
	credClearRetryDelays = []time.Duration{20 * time.Millisecond}
	defer func() { credClearRetryDelays = origDelays }()

	validDev := credential.ProtectedDevice{
		Version:      credential.CurrentVersion,
		PortalOrigin: "https://portal.example.test",
		Account:      "alice@co.test",
		DeviceID:     "dev-existing",
		DeviceToken:  "tok-existing",
	}

	// 1. Corrupt / null / empty-object cred-state.json MUST fail closed (refuse auto-load of OS credential).
	for _, badBody := range []string{"{corrupt", "null", "{}", "[]", `{"version":0}`} {
		dirCorrupt := t.TempDir()
		if err := os.WriteFile(filepath.Join(dirCorrupt, "cred-state.json"), []byte(badBody), 0600); err != nil {
			t.Fatal(err)
		}
		store1 := &flakyCredStore{dev: validDev, has: true}
		app1 := NewApp(Options{PortalURL: validDev.PortalOrigin, DataDir: dirCorrupt, CredStore: store1})
		app1.mu.Lock()
		if app1.hasDevice || !app1.credClearPending || app1.credClearStatus != "failed" || !app1.needsLogin {
			app1.mu.Unlock()
			t.Fatalf("expected fail-closed on %q cred-state.json: hasDev=%v pending=%v status=%q needsLogin=%v",
				badBody, app1.hasDevice, app1.credClearPending, app1.credClearStatus, app1.needsLogin)
		}
		app1.mu.Unlock()
		app1.Shutdown()
	}

	// 2. Unreadable cred-state.json (directory) MUST fail closed.
	dirUnreadable := t.TempDir()
	if err := os.Mkdir(filepath.Join(dirUnreadable, "cred-state.json"), 0700); err != nil {
		t.Fatal(err)
	}
	store2 := &flakyCredStore{dev: validDev, has: true}
	app2 := NewApp(Options{PortalURL: validDev.PortalOrigin, DataDir: dirUnreadable, CredStore: store2})
	app2.mu.Lock()
	if app2.hasDevice || !app2.credClearPending || app2.credClearStatus != "failed" {
		app2.mu.Unlock()
		t.Fatalf("expected fail-closed on directory cred-state.json: hasDev=%v pending=%v status=%q",
			app2.hasDevice, app2.credClearPending, app2.credClearStatus)
	}
	app2.mu.Unlock()
	app2.Shutdown()

	// 3. New bound login MUST roll back new credential and fall back to unbound
	// session if removing an old cred-state.json fails (e.g. non-empty directory).
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "i-ok", Path: "/"})
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/device/issue":
			_, _ = w.Write([]byte(`{"deviceId":"dev-new-1","deviceToken":"tok-new-1"}`))
		case "/api/device/auth":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "d-ok", Path: "/"})
			_, _ = w.Write([]byte(`{"expires":9999999999}`))
		default:
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer portal.Close()

	dirBlockedMarker := t.TempDir()
	markerDir := filepath.Join(dirBlockedMarker, "cred-state.json")
	if err := os.Mkdir(markerDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(markerDir, "hold"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	store3 := &flakyCredStore{}
	app3 := NewApp(Options{PortalURL: portal.URL, DataDir: dirBlockedMarker, CredStore: store3})
	rem := true
	_, code3 := app3.handleLogin(context.Background(), contract.Input{Name: "alice@co.test", Password: "password-123456", RememberDevice: &rem})
	if code3 != 200 {
		t.Fatalf("expected fallback interactive login 200 when old marker removal fails, got %d", code3)
	}
	app3.mu.Lock()
	bound3 := app3.hasDevice
	app3.mu.Unlock()
	if bound3 {
		t.Fatal("must NOT commit bound device when old cred-state.json removal failed")
	}
	if _, err := store3.Load(); !errors.Is(err, credential.ErrNotFound) {
		t.Fatalf("expected newly saved credential rolled back on marker removal failure, got %v", err)
	}
	app3.Shutdown()

	// 4. Clear() succeeds while removing cred-state.json fails once -> retried in background until clean.
	dirRetryMarker := t.TempDir()
	if err := saveCredBlockState(filepath.Join(dirRetryMarker, "cred-state.json"), credBlockState{
		Version:      1,
		PortalOrigin: validDev.PortalOrigin,
		PendingClear: true,
	}); err != nil {
		t.Fatal(err)
	}
	var syncCalls atomic.Int32
	syncDirHook = func(string) error {
		if syncCalls.Add(1) == 1 {
			return os.ErrPermission
		}
		return nil
	}
	store4 := &flakyCredStore{dev: validDev, has: true}
	app4 := NewApp(Options{PortalURL: validDev.PortalOrigin, DataDir: dirRetryMarker, CredStore: store4})
	ctx4, cancel4 := context.WithCancel(context.Background())
	defer cancel4()
	app4.Start(ctx4)
	defer app4.Shutdown()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		app4.mu.Lock()
		pending := app4.credClearPending
		app4.mu.Unlock()
		if !pending {
			if _, err := os.Stat(filepath.Join(dirRetryMarker, "cred-state.json")); os.IsNotExist(err) {
				if syncCalls.Load() < 2 {
					t.Fatalf("expected second syncDirPath call on retry after unlink+sync failure, got %d", syncCalls.Load())
				}
				return
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("expected background retry to finish removing cred-state.json after transient sync error")
}

func TestNewLoginMarkerRemovalAndRollbackClearFailureBlocksNewDevice(t *testing.T) {
	defer func() { syncDirHook = nil }()

	var loginCalls atomic.Int32
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login":
			// First login succeeds; fallback unbound login MUST fail with 503 so
			// handleLogin exits directly from the rollback path without reaching
			// clearCredStoreForGen.
			if loginCalls.Add(1) > 1 {
				w.WriteHeader(503)
				_, _ = w.Write([]byte(`{"error":"fallback unavailable"}`))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "i-ok", Path: "/"})
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/device/issue":
			_, _ = w.Write([]byte(`{"deviceId":"dev-double-fail","deviceToken":"tok-double-fail"}`))
		case "/api/device/auth":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "d-ok", Path: "/"})
			_, _ = w.Write([]byte(`{"expires":9999999999}`))
		default:
			w.WriteHeader(503)
		}
	}))
	defer portal.Close()

	dir := t.TempDir()
	// Pre-existing pending clear marker; first syncDir (during removal) fails,
	// AND credStore.Clear() rollback fails, AND fallback login returns 503 ->
	// handleLogin itself must immediately write PendingClear + dev-double-fail
	// into cred-state.json before releasing credMu!
	markerPath := filepath.Join(dir, "cred-state.json")
	if err := saveCredBlockState(markerPath, credBlockState{
		Version:      1,
		PortalOrigin: portal.URL,
		PendingClear: true,
	}); err != nil {
		t.Fatal(err)
	}
	var syncN atomic.Int32
	syncDirHook = func(string) error {
		if syncN.Add(1) == 1 {
			return os.ErrPermission
		}
		return nil
	}
	store := &writeThenErrorCredStore{
		writeOnSave: true,
		clearErr:    errors.New("keychain locked during rollback"),
	}
	app1 := NewApp(Options{PortalURL: portal.URL, DataDir: dir, CredStore: store})
	rem := true
	_, code := app1.handleLogin(context.Background(), contract.Input{Name: "alice@co.test", Password: "password-123456", RememberDevice: &rem})
	if code != 500 {
		t.Fatalf("expected 500 when marker removal, rollback Clear, and fallback login all fail, got %d", code)
	}
	app1.Shutdown()

	// Directly assert cred-state.json contains PendingClear=true and dev-double-fail.
	st, err := loadCredBlockState(markerPath)
	if err != nil {
		t.Fatalf("expected valid cred-state.json written on double failure, got err=%v", err)
	}
	if !st.PendingClear || !st.isBlocked("dev-double-fail") {
		t.Fatalf("expected PendingClear=true and dev-double-fail blocked, got %+v", st)
	}

	// Restart: cred-state.json MUST block dev-double-fail from auto-loading!
	store.mu.Lock()
	store.clearErr = nil
	store.mu.Unlock()
	app2 := NewApp(Options{PortalURL: portal.URL, DataDir: dir, CredStore: store})
	app2.mu.Lock()
	if app2.hasDevice {
		app2.mu.Unlock()
		t.Fatal("double-failure uncommitted device MUST NOT auto-load on restart")
	}
	app2.mu.Unlock()
	app2.Shutdown()

	// Cross-portal fail-closed check: corrupt cred-state.json merged during an
	// uncertain write on Portal B must keep global PortalOrigin=="" and
	// PendingClear=true so switching back to Portal A stays blocked!
	dirCross := t.TempDir()
	crossMarker := filepath.Join(dirCross, "cred-state.json")
	if err := os.WriteFile(crossMarker, []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := mergeCredBlockState(crossMarker, "https://portal-b.example.test", "dev-b", false); err != nil {
		t.Fatalf("mergeCredBlockState on corrupt prior marker failed: %v", err)
	}
	stCross, err := loadCredBlockState(crossMarker)
	if err != nil || !stCross.PendingClear || stCross.PortalOrigin != "" || !stCross.isBlocked("dev-b") {
		t.Fatalf("expected global fail-closed block across portals, got st=%+v err=%v", stCross, err)
	}
	storeA := &flakyCredStore{
		dev: credential.ProtectedDevice{
			Version:      credential.CurrentVersion,
			PortalOrigin: "https://portal-a.example.test",
			Account:      "alice@a.test",
			DeviceID:     "dev-a",
			DeviceToken:  "tok-a",
		},
		has: true,
	}
	appA := NewApp(Options{PortalURL: "https://portal-a.example.test", DataDir: dirCross, CredStore: storeA})
	appA.mu.Lock()
	if appA.hasDevice {
		appA.mu.Unlock()
		t.Fatal("cross-portal global PendingClear MUST block auto-load on Portal A")
	}
	appA.mu.Unlock()
	appA.Shutdown()

	// Cross-portal global scope preserved through retryCredLoadLoop + failing Clear().
	origLoadDelays := credLoadRetryDelays
	origClearDelays := credClearRetryDelays
	credLoadRetryDelays = []time.Duration{15 * time.Millisecond}
	credClearRetryDelays = []time.Duration{15 * time.Millisecond}
	defer func() {
		credLoadRetryDelays = origLoadDelays
		credClearRetryDelays = origClearDelays
	}()

	dirGlobalRetry := t.TempDir()
	globalMarker := filepath.Join(dirGlobalRetry, "cred-state.json")
	if err := mergeCredBlockState(globalMarker, "https://portal-a.example.test", "dev-a", false); err != nil {
		t.Fatal(err)
	}
	if err := mergeCredBlockState(globalMarker, "https://portal-b.example.test", "dev-b", false); err != nil {
		t.Fatal(err)
	}
	storeB := &flakyCredStore{
		dev: credential.ProtectedDevice{
			Version:      credential.CurrentVersion,
			PortalOrigin: "https://portal-b.example.test",
			Account:      "bob@b.test",
			DeviceID:     "dev-b",
			DeviceToken:  "tok-b",
		},
		has:        true,
		loadFails:  1, // Fail at NewApp, unlock on first retryCredLoadLoop attempt.
		clearFails: 5, // Clear fails during retry -> must preserve global PortalOrigin=="".
	}
	appB := NewApp(Options{PortalURL: "https://portal-b.example.test", DataDir: dirGlobalRetry, CredStore: storeB})
	ctxB, cancelB := context.WithCancel(context.Background())
	appB.Start(ctxB)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		stB, err := loadCredBlockState(globalMarker)
		if err == nil && stB.PendingClear {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancelB()
	appB.Shutdown()

	stAfterB, err := loadCredBlockState(globalMarker)
	if err != nil || !stAfterB.PendingClear || stAfterB.PortalOrigin != "" {
		t.Fatalf("expected global PortalOrigin==\"\" and PendingClear=true preserved after retryCredLoadLoop, got st=%+v err=%v", stAfterB, err)
	}
	appAFromGlobal := NewApp(Options{PortalURL: "https://portal-a.example.test", DataDir: dirGlobalRetry, CredStore: storeA})
	appAFromGlobal.mu.Lock()
	if appAFromGlobal.hasDevice {
		appAFromGlobal.mu.Unlock()
		t.Fatal("Portal A must remain blocked after Portal B retryCredLoadLoop failed Clear")
	}
	appAFromGlobal.mu.Unlock()
	appAFromGlobal.Shutdown()

	// Capacity overflow (>16 blocked IDs across portals with forcePendingClear=false)
	// must escalate to conservative global PendingClear=true so earliest evicted ID is never unblocked.
	dirOverflow := t.TempDir()
	overflowMarker := filepath.Join(dirOverflow, "cred-state.json")
	for i := 0; i < maxBlockedCredIDs; i++ {
		if err := mergeCredBlockState(overflowMarker, "https://portal-a.example.test", fmt.Sprintf("dev-a-%02d", i), false); err != nil {
			t.Fatal(err)
		}
	}
	if err := mergeCredBlockState(overflowMarker, "https://portal-b.example.test", "dev-b-overflow", false); err != nil {
		t.Fatal(err)
	}
	stOver, err := loadCredBlockState(overflowMarker)
	if err != nil || !stOver.PendingClear || stOver.PortalOrigin != "" {
		t.Fatalf("expected capacity overflow to escalate to global PendingClear=true, got st=%+v err=%v", stOver, err)
	}
}

func TestCredentialStartupLoadRetryWhenTemporarilyLocked(t *testing.T) {
	origDelays := credLoadRetryDelays
	credLoadRetryDelays = []time.Duration{20 * time.Millisecond, 40 * time.Millisecond}
	defer func() { credLoadRetryDelays = origDelays }()

	store := &flakyCredStore{
		dev: credential.ProtectedDevice{
			Version:      credential.CurrentVersion,
			PortalOrigin: "https://portal.example.test",
			Account:      "alice@co.test",
			DeviceID:     "dev-mac-retry",
			DeviceToken:  "tok-mac-retry",
		},
		has:       true,
		loadFails: 1, // Fail once at NewApp, succeed on first retry in Start().
	}

	app := NewApp(Options{
		PortalURL: "https://portal.example.test",
		DataDir:   t.TempDir(),
		CredStore: store,
	})
	app.mu.Lock()
	initialPending := app.credLoadPending
	initialHasDev := app.hasDevice
	app.mu.Unlock()
	if !initialPending || initialHasDev {
		t.Fatalf("expected credLoadPending=true and hasDevice=false initially, got pending=%v hasDev=%v", initialPending, initialHasDev)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	app.Start(ctx)
	defer app.Shutdown()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		app.mu.Lock()
		ok := app.hasDevice && !app.credLoadPending && app.device.DeviceID == "dev-mac-retry"
		app.mu.Unlock()
		if ok {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("expected background startup load retry to load credential after keychain unlock")
}
