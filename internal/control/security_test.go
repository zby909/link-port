package control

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
	"sync/atomic"
	"testing"
	"time"

	"linkport/internal/contract"
)

func newTestControlServer(t *testing.T, adminKey string) (*Server, string, func(who, action string, in contract.Input, want int, out any), map[string]*http.Cookie) {
	t.Helper()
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
	return s, file, call, cookies
}

func TestEmergencySnapshotRetryAndSyncDirFailure(t *testing.T) {
	const adminKey = "admin-persist-key-123456"
	const alicePass = "alice-persist-pass-123456"
	s, file, call, _ := newTestControlServer(t, adminKey)

	call("admin", "login", contract.Input{Name: "admin", Password: adminKey}, 200, nil)
	var inv struct{ Code string }
	call("admin", "invite", contract.Input{Name: "alice@co.test", Handle: "alice"}, 200, &inv)
	call("alice", "login", contract.Input{Name: "alice@co.test", Password: alicePass, Code: inv.Code}, 200, nil)

	var svc contract.Service
	call("alice", "create", contract.Input{Alias: "app", Protocol: "http", Port: 4318}, 200, &svc)
	var g contract.Grant
	call("alice", "claim", contract.Input{ID: svc.ID, Port: 4318, ControlRevision: svc.ControlRevision}, 200, &g)

	// 1. Inject disk write failure on emergency stop: lease is severed in memory
	// immediately, response is 500 STOPPED_NOT_PERSISTED, admin sees persistWarning.
	var failPrepare atomic.Bool
	failPrepare.Store(true)
	s.prepareFileFn = func(path string, data []byte) (string, error) {
		if failPrepare.Load() {
			return "", errors.New("injected ENOSPC")
		}
		return prepareAtomicFile(path, data)
	}
	var errBody map[string]string
	call("admin", "stop", contract.Input{ID: svc.ID}, 500, &errBody)
	if errBody["code"] != contract.CodeStoppedNotPersisted {
		t.Fatalf("expected STOPPED_NOT_PERSISTED, got %+v", errBody)
	}
	call("alice", "heartbeat", contract.Input{ID: svc.ID, Lease: g.Lease}, 410, nil)

	var adminSt contract.Status
	call("admin", "state", contract.Input{}, 200, &adminSt)
	if !strings.Contains(adminSt.PersistWarning, "ENOSPC") {
		t.Fatalf("expected persistWarning containing ENOSPC, got %q", adminSt.PersistWarning)
	}

	// Clear disk failure and flush via Close(): state must be persisted to disk.
	failPrepare.Store(false)
	if err := s.Close(); err != nil {
		t.Fatalf("Close final flush failed: %v", err)
	}
	reloaded, err := New(file, digest(adminKey))
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.db.Services[svc.ID].StopReason != contract.StopReasonAdmin {
		t.Fatalf("expected admin StopReason persisted after Close flush, got %+v", reloaded.db.Services[svc.ID])
	}

	// 2. Inject syncDir failure during changePassword: rename+publish still succeeds,
	// new session cookie is delivered, durableVer < stateVer, and persistWarning appears.
	s2, _, call2, cookies2 := newTestControlServer(t, adminKey)
	call2("admin", "login", contract.Input{Name: "admin", Password: adminKey}, 200, nil)
	call2("admin", "invite", contract.Input{Name: "bob@co.test", Handle: "bob"}, 200, &inv)
	call2("bob", "login", contract.Input{Name: "bob@co.test", Password: alicePass, Code: inv.Code}, 200, nil)
	var failSync atomic.Bool
	failSync.Store(true)
	s2.syncDirFn = func(dir string) error {
		if failSync.Load() {
			return errors.New("injected sync EIO")
		}
		return syncDir(dir)
	}
	oldCookie := cookies2["bob"].Value
	call2("bob", "password", contract.Input{Password: alicePass, NewPassword: "bob-new-password-999999"}, 200, nil)
	if cookies2["bob"].Value == oldCookie {
		t.Fatal("expected rotated session cookie even when syncDir failed after rename")
	}
	call2("bob", "state", contract.Input{}, 200, nil)
	var st2 contract.Status
	call2("admin", "state", contract.Input{}, 200, &st2)
	if !strings.Contains(st2.PersistWarning, "sync EIO") {
		t.Fatalf("expected syncDir persistWarning, got %q", st2.PersistWarning)
	}
	// An older markDurable(ver-1) must NOT clear persistDirty.
	s2.mu.Lock()
	curVer := s2.stateVer
	s2.mu.Unlock()
	s2.markDurable(curVer - 1)
	s2.mu.Lock()
	stillDirty := s2.persistDirty
	s2.mu.Unlock()
	if !stillDirty {
		t.Fatal("stale markDurable cleared newer persistDirty")
	}
	failSync.Store(false)
	if err := s2.commitSnapshot(cloneState(s2.db), curVer); err != nil {
		t.Fatalf("retry commitSnapshot failed: %v", err)
	}
	var st3 contract.Status
	call2("admin", "state", contract.Input{}, 200, &st3)
	if st3.PersistWarning != "" {
		t.Fatalf("expected persistWarning cleared after successful retry, got %q", st3.PersistWarning)
	}
}

func TestElevateWrongPassword403AndDeviceSingleBindAndThrottle(t *testing.T) {
	const adminKey = "admin-elev-key-123456"
	const alicePass = "alice-elev-pass-123456"
	s, _, call, _ := newTestControlServer(t, adminKey)

	call("admin", "login", contract.Input{Name: "admin", Password: adminKey}, 200, nil)
	var inv struct{ Code string }
	call("admin", "invite", contract.Input{Name: "alice@co.test", Handle: "alice"}, 200, &inv)
	call("alice", "login", contract.Input{Name: "alice@co.test", Password: alicePass, Code: inv.Code}, 200, nil)

	// Wrong elevate password returns 403 INVALID_PASSWORD (not 401).
	var errBody map[string]string
	call("alice", "device/elevate", contract.Input{Password: "wrong-password-123456"}, 403, &errBody)
	if errBody["code"] != contract.CodeInvalidPassword {
		t.Fatalf("expected INVALID_PASSWORD, got %+v", errBody)
	}
	// Short password also returns 403 INVALID_PASSWORD.
	call("alice", "device/elevate", contract.Input{Password: "short"}, 403, &errBody)
	if errBody["code"] != contract.CodeInvalidPassword {
		t.Fatalf("expected INVALID_PASSWORD for short pwd, got %+v", errBody)
	}

	// Device name control characters are sanitized, and a second device/issue on
	// the same already-bound interactive session is rejected (409).
	var dev struct {
		DeviceID   string `json:"deviceId"`
		DeviceName string `json:"deviceName"`
	}
	call("alice", "device/issue", contract.Input{DeviceName: "My\r\nPC\x00测试" + strings.Repeat("中", 40)}, 200, &dev)
	if strings.ContainsAny(dev.DeviceName, "\r\n\x00") || len(dev.DeviceName) > 64 {
		t.Fatalf("device name not sanitized/truncated properly: %q (len=%d)", dev.DeviceName, len(dev.DeviceName))
	}
	call("alice", "device/issue", contract.Input{DeviceName: "Second-PC"}, 409, nil)

	// Unknown deviceIds share the "dev:unknown" bucket without creating distinct throttle keys.
	for i := 0; i < 5; i++ {
		call("anon", "device/auth", contract.Input{
			DeviceID:    random(12),
			DeviceToken: random(32),
		}, 401, nil)
	}
	s.mu.Lock()
	unknownCount := s.throttle["dev:unknown"].n
	totalKeys := len(s.throttle)
	s.mu.Unlock()
	if unknownCount != 5 {
		t.Fatalf("expected dev:unknown bucket n=5, got %d", unknownCount)
	}
	if totalKeys > 3 {
		t.Fatalf("unknown deviceIds leaked throttle entries: %d keys", totalKeys)
	}
}

func TestExpiredSessionsCancelActiveStreamsAndOrphans(t *testing.T) {
	s, _, _, _ := newTestControlServer(t, "admin-stream-key-123456")
	ctx1, cancel1 := context.WithCancel(context.Background())
	ctx2, cancel2 := context.WithCancel(context.Background())
	ctx3, cancel3 := context.WithCancel(context.Background())
	defer cancel1()
	defer cancel2()
	defer cancel3()

	now := time.Now().Unix()
	s.mu.Lock()
	s.sessions["expired-main"] = session{User: "alice", Until: now - 1}
	s.appSessions["expired-app"] = appSession{User: "alice", MainSID: "expired-main", Until: now + 60}
	s.activeReqs[1] = activeRequest{Cancel: cancel1, MainSID: "expired-main", User: "alice"}
	s.activeReqs[2] = activeRequest{Cancel: cancel2, AppSID: "expired-app", User: "alice"}
	// Orphan request whose session was already removed from s.sessions.
	s.activeReqs[3] = activeRequest{Cancel: cancel3, MainSID: "already-gone", User: "alice"}
	_, cancels := s.cleanLocked(now)
	s.mu.Unlock()
	cancelAll(cancels)

	for i, ctx := range []context.Context{ctx1, ctx2, ctx3} {
		if ctx.Err() == nil {
			t.Errorf("active request %d was not canceled by cleanLocked", i+1)
		}
	}
}

func TestRestorePreservesStopReasonAndIsolatesInstanceID(t *testing.T) {
	const adminKey = "admin-restore-key-123456"
	s, file, call, _ := newTestControlServer(t, adminKey)
	call("admin", "login", contract.Input{Name: "admin", Password: adminKey}, 200, nil)

	var stBefore contract.Status
	call("admin", "state", contract.Input{}, 200, &stBefore)
	if stBefore.InstanceID == "" || stBefore.AllowLegacyInstance {
		t.Fatalf("brand-new instance should have InstanceID and AllowLegacyInstance=false: %+v", stBefore)
	}

	addr := "alice@example.test"
	code := random(24)
	roster := contract.Roster{
		Members: []contract.User{{Name: addr, Handle: "alice"}},
		Services: []contract.Service{{
			ID:              "abcdef0123456789",
			Alias:           "web",
			Protocol:        contract.ProtocolHTTP,
			Port:            3000,
			Owner:           addr,
			StopReason:      contract.StopReasonAdmin,
			ControlRevision: 3,
		}},
		Invitations: map[string]string{addr: digest(code)},
		History:     []string{"saved event"},
	}
	b, _ := json.Marshal(roster)
	r := httptest.NewRequest("POST", "https://portal.example.test/api/restore", bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-LinkPort", "1")
	s.mu.Lock()
	var adminSessKey string
	adminSessKey = random(24)
	s.sessions[digest(adminSessKey)] = session{User: "admin", Until: time.Now().Unix() + 60}
	s.mu.Unlock()
	r.AddCookie(&http.Cookie{Name: cookieName, Value: adminSessKey})
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, r)
	if rec.Code != 200 {
		t.Fatalf("restore failed: %d %s", rec.Code, rec.Body.String())
	}

	reloaded, err := New(file, digest(adminKey))
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.db.InstanceID == "" || reloaded.db.InstanceID == stBefore.InstanceID || reloaded.db.AllowLegacyInstance {
		t.Fatalf("restored instance should have distinct InstanceID and AllowLegacyInstance=false: got %q allowLegacy=%v", reloaded.db.InstanceID, reloaded.db.AllowLegacyInstance)
	}
	svc := reloaded.db.Services["abcdef0123456789"]
	if svc.StopReason != contract.StopReasonAdmin || svc.ControlRevision != 4 {
		t.Fatalf("expected StopReason=admin and ControlRevision=4, got %+v", svc)
	}

	// Simulate in-place migration of a pre-3.3.0 state.json lacking InstanceID.
	legacyFile := filepath.Join(t.TempDir(), "state.json")
	legacyJSON := `{"Accounts":{"alice@co.test":{"Profile":{"name":"alice@co.test","handle":"alice","allowAllPorts":true},"Salt":"s","Hash":"h"}},"Services":{},"Devices":{},"Log":["init"]}`
	if err := os.WriteFile(legacyFile, []byte(legacyJSON), 0600); err != nil {
		t.Fatal(err)
	}
	migrated, err := New(legacyFile, digest(adminKey))
	if err != nil {
		t.Fatal(err)
	}
	if migrated.db.InstanceID == "" || !migrated.db.AllowLegacyInstance {
		t.Fatalf("in-place migration should set InstanceID and AllowLegacyInstance=true: %+v", migrated.db)
	}
}

func TestDownloadStaticManifestVersionMismatchAndAuthChecks(t *testing.T) {
	const adminKey = "admin-dl-key-123456"
	const alicePass = "alice-dl-pass-123456"
	s, _, call, cookies := newTestControlServer(t, adminKey)
	call("admin", "login", contract.Input{Name: "admin", Password: adminKey}, 200, nil)
	var inv struct{ Code string }
	call("admin", "invite", contract.Input{Name: "alice@co.test", Handle: "alice"}, 200, &inv)
	call("alice", "login", contract.Input{Name: "alice@co.test", Password: alicePass, Code: inv.Code}, 200, nil)

	dlDir := t.TempDir()
	t.Setenv("LINKPORT_DOWNLOADS", dlDir)
	h := s.Entries(http.NotFoundHandler())

	// 1. Mismatched static manifest.json version returns 500.
	if err := os.WriteFile(filepath.Join(dlDir, "manifest.json"), []byte(`{"version":"0.0.1","assets":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "https://portal.example.test/downloads/manifest.json", nil)
	req.AddCookie(cookies["admin"])
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 500 {
		t.Fatalf("expected 500 for version-mismatched manifest, got %d", rec.Code)
	}

	// 2. Valid static manifest.json returns 200 + Content-Length on HEAD.
	good := `{"version":"` + contract.Version + `","assets":{"linux-amd64":{"file":"LinkPort-linux-amd64.zip","binary":"LinkPort-linux-amd64","sha256":"` + strings.Repeat("a", 64) + `","size":123}}}`
	if err := os.WriteFile(filepath.Join(dlDir, "manifest.json"), []byte(good), 0600); err != nil {
		t.Fatal(err)
	}
	reqHead := httptest.NewRequest("HEAD", "https://portal.example.test/downloads/manifest.json", nil)
	reqHead.AddCookie(cookies["admin"])
	recHead := httptest.NewRecorder()
	h.ServeHTTP(recHead, reqHead)
	if recHead.Code != 200 || recHead.Header().Get("Content-Length") == "" {
		t.Fatalf("expected 200 + Content-Length on HEAD manifest, got %d cl=%q", recHead.Code, recHead.Header().Get("Content-Length"))
	}

	// 3. Revoked/expired member account returns structured JSON 401 MEMBER_REVOKED.
	s.mu.Lock()
	a := s.db.Accounts["alice@co.test"]
	a.Profile.Expires = time.Now().Unix() + 60
	s.db.Accounts["alice@co.test"] = a
	s.mu.Unlock()
	reqAlice := httptest.NewRequest("GET", "https://portal.example.test/downloads/manifest.json", nil)
	reqAlice.AddCookie(cookies["alice"])
	recAlice := httptest.NewRecorder()
	h.ServeHTTP(recAlice, reqAlice)
	if recAlice.Code != 401 || !strings.Contains(recAlice.Body.String(), contract.CodeMemberRevoked) {
		t.Fatalf("expected 401 MEMBER_REVOKED, got %d %s", recAlice.Code, recAlice.Body.String())
	}
}

func TestEarlierEmergencySnapshotFailsWhenNewerRenameNotDurable(t *testing.T) {
	const adminKey = "admin-order-key-123456"
	s, file, _, _ := newTestControlServer(t, adminKey)

	var failSync atomic.Bool
	failSync.Store(true)
	s.syncDirFn = func(dir string) error {
		if failSync.Load() {
			return errors.New("injected sync failure")
		}
		return syncDir(dir)
	}

	// Stage V1 and V2, then let V2 rename while syncDir fails (durableVer stays < V1).
	s.mu.Lock()
	d1 := s.next()
	d1.Log = append([]string{"v1-only"}, d1.Log...)
	snap1, v1 := s.stageStateLocked(d1, "emerg-1")
	d2 := s.next()
	d2.Log = append([]string{"v2-marker"}, d2.Log...)
	snap2, v2 := s.stageStateLocked(d2, "emerg-2")
	s.mu.Unlock()

	if err := s.commitSnapshot(snap2, v2); err == nil {
		t.Fatal("expected v2 commitSnapshot to fail on syncDir error")
	}
	// Earlier emergency A (v1 < renamedVer v2) MUST NOT report nil while durableVer < v1!
	if err := s.commitSnapshot(snap1, v1); err == nil {
		t.Fatal("expected v1 commitSnapshot to fail when v2 rename is not yet durable")
	}
	raw, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(raw), "v2-marker") {
		t.Fatalf("older v1 snapshot overwrote newer v2 file on disk: err=%v", err)
	}

	// Once syncDir recovers, committing v1 syncs the already-renamed v2 and marks v2 durable.
	failSync.Store(false)
	if err := s.commitSnapshot(snap1, v1); err != nil {
		t.Fatalf("expected v1 commitSnapshot retry to succeed after syncDir recovery: %v", err)
	}
	s.mu.Lock()
	dur := s.durableVer
	dirty := s.persistDirty
	s.mu.Unlock()
	if dur != v2 || dirty {
		t.Fatalf("expected durableVer=%d and persistDirty=false, got dur=%d dirty=%v", v2, dur, dirty)
	}
	raw2, _ := os.ReadFile(file)
	if !strings.Contains(string(raw2), "v2-marker") {
		t.Fatal("v2 content lost after v1 sync retry")
	}
}

func TestInPlaceUpgradePristineEmptyInstanceAllowsRestore(t *testing.T) {
	const adminKey = "admin-pristine-key-123456"
	file := filepath.Join(t.TempDir(), "state.json")
	pristineLegacy := `{"Accounts":{},"Services":{},"Devices":{},"Log":["2026-12-01T00:00:00Z  服务初始化"]}`
	if err := os.WriteFile(file, []byte(pristineLegacy), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := New(file, digest(adminKey))
	if err != nil {
		t.Fatal(err)
	}
	if s.db.InstanceID == "" || s.db.AllowLegacyInstance {
		t.Fatalf("expected InstanceID backfilled and AllowLegacyInstance=false, got %+v", s.db)
	}
	if len(s.db.Log) != 1 || !strings.HasSuffix(s.db.Log[0], "  服务初始化") {
		t.Fatalf("pristine empty upgrade must keep exactly 1 init log line, got %v", s.db.Log)
	}

	// Verify /api/restore succeeds on the upgraded pristine empty instance.
	adminKeySess := random(24)
	s.mu.Lock()
	s.sessions[digest(adminKeySess)] = session{User: "admin", Until: time.Now().Unix() + 60}
	s.mu.Unlock()
	roster := contract.Roster{
		Members:     []contract.User{{Name: "alice@example.test", Handle: "alice"}},
		Invitations: map[string]string{"alice@example.test": digest(random(24))},
		History:     []string{"restored"},
	}
	b, _ := json.Marshal(roster)
	r := httptest.NewRequest("POST", "https://portal.example.test/api/restore", bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-LinkPort", "1")
	r.AddCookie(&http.Cookie{Name: cookieName, Value: adminKeySess})
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, r)
	if rec.Code != 200 {
		t.Fatalf("expected /api/restore 200 on upgraded pristine empty instance, got %d %s", rec.Code, rec.Body.String())
	}
}
