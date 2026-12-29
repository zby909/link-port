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
	"sync/atomic"
	"testing"

	"linkport/internal/contract"
	"linkport/internal/credential"
)

func postLocalAPI(app *App, token, action string, in any) *httptest.ResponseRecorder {
	body, _ := json.Marshal(in)
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19010/api/"+action, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Desk", token)
	r.Header.Set("X-LinkPort", "1")
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, r)
	return rec
}

func TestLogoutIntentPrecedesRemoteCleanup(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "cred-state.json")
	var revokes, logouts atomic.Int32
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st, err := loadCredBlockState(marker)
		if err != nil || !st.PendingClear || !st.isBlocked("device-1") {
			t.Errorf("%s before durable intent: %+v %v", r.URL.Path, st, err)
		}
		switch r.URL.Path {
		case "/api/device/revoke":
			if revokes.Add(1) == 1 {
				w.WriteHeader(500)
				_, _ = w.Write([]byte(`{"code":"STOPPED_NOT_PERSISTED"}`))
				return
			}
			w.WriteHeader(404)
		case "/api/logout":
			logouts.Add(1)
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer portal.Close()
	store := &flakyCredStore{has: true, clearFails: 1, dev: credential.ProtectedDevice{
		PortalOrigin: portal.URL, Account: "user@example.test", DeviceID: "device-1", DeviceToken: "never-export-this",
	}}
	app := NewApp(Options{PortalURL: portal.URL, DataDir: dir, CredStore: store})
	defer app.Shutdown()
	app.hasDeviceSess, app.hasInteractive = true, true
	tok := exchangeTicket(t, app)
	unused := app.IssueLaunchTicket()
	rec := postLocalAPI(app, tok, "logout", contract.Input{})
	var out struct{ Warning, Token string }
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.Token == "" || !strings.Contains(out.Warning, "本机凭据") || !strings.Contains(out.Warning, "远端设备") || !strings.Contains(out.Warning, "持久化") {
		t.Fatalf("missing logout outcome: %d %s", rec.Code, rec.Body)
	}
	if revokes.Load() == 0 || logouts.Load() != 2 {
		t.Fatalf("revokes=%d logouts=%d", revokes.Load(), logouts.Load())
	}
	if rec := postLocalAPI(app, "", "exchange", contract.Input{Ticket: unused}); rec.Code != 401 {
		t.Fatalf("pre-logout ticket accepted: %d", rec.Code)
	}
	if raw, err := os.ReadFile(marker); err != nil || bytes.Contains(raw, []byte("never-export-this")) {
		t.Fatalf("unsafe or missing marker: %v", err)
	}
}

func TestLogoutRemoteAndLocalErrorsIndependent(t *testing.T) {
	for _, tc := range []struct {
		first, second         int
		localFail, remoteFail bool
	}{
		{401, 404, true, false}, {401, 200, false, false}, {503, 503, false, true},
	} {
		var requests atomic.Int32
		portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/device/revoke" {
				if requests.Add(1) == 1 {
					w.WriteHeader(tc.first)
				} else {
					w.WriteHeader(tc.second)
				}
			}
			_, _ = w.Write([]byte(`{}`))
		}))
		store := &flakyCredStore{has: true, dev: credential.ProtectedDevice{DeviceID: "dev", PortalOrigin: portal.URL}}
		if tc.localFail {
			store.clearFails = 1
		}
		app := NewApp(Options{PortalURL: portal.URL, CredStore: store, DataDir: t.TempDir()})
		app.hasDeviceSess, app.hasInteractive = true, true
		result := app.Logout(context.Background())
		app.Shutdown()
		portal.Close()
		if (result.LocalClearErr != nil) != tc.localFail || (result.RemoteRevokeErr != nil) != tc.remoteFail || requests.Load() != 2 || (result.Warning() != "") != (tc.localFail || tc.remoteFail) {
			t.Errorf("case %+v: %+v", tc, result)
		}
	}
}

func assertBindingWarning(t *testing.T, login, local []byte, reason string) {
	t.Helper()
	var warning string
	for _, data := range [][]byte{login, local} {
		var response struct {
			DeviceBound    *bool
			BindingWarning string
		}
		if json.Unmarshal(data, &response) != nil || response.DeviceBound == nil || *response.DeviceBound || !strings.Contains(response.BindingWarning, "临时登录") || !strings.Contains(response.BindingWarning, reason) {
			t.Fatalf("expected temporary session explaining %q: %s", reason, data)
		}
		if warning != "" && warning != response.BindingWarning {
			t.Fatal("binding warning changed in local snapshot")
		}
		warning = response.BindingWarning
	}
}

func TestBindingWarningSessionLifetime(t *testing.T) {
	for _, tc := range []struct {
		code         int
		body, reason string
	}{
		{409, `{"error":"绑定设备数量已达上限"}`, "上限"},
		{503, `{"error":"private details"}`, "503"},
		{200, `{}`, "凭据无效"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/device/issue" {
					w.WriteHeader(tc.code)
					_, _ = w.Write([]byte(tc.body))
					return
				}
				_, _ = w.Write([]byte(`{"ok":true,"instanceId":"instance1"}`))
			}))
			defer portal.Close()
			app := NewApp(Options{PortalURL: portal.URL, CredStore: &memCredStore{}})
			defer app.Shutdown()
			token := exchangeTicket(t, app)
			login := func(remember bool) []byte {
				rec := postLocalAPI(app, token, "login", contract.Input{Name: "alice@example.test", RememberDevice: &remember})
				if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"instanceId":"instance1"`) || strings.Contains(rec.Body.String(), "private details") {
					t.Fatalf("invalid login response: %d %s", rec.Code, rec.Body)
				}
				return rec.Body.Bytes()
			}
			assertBindingWarning(t, login(true), postLocalAPI(app, token, "local", contract.Input{}).Body.Bytes(), tc.reason)
			login(false)
			if app.bindingWarning != "" {
				t.Error("new login inherited old warning")
			}
			login(true)
			app.Logout(context.Background())
			if app.bindingWarning != "" {
				t.Error("warning survived logout")
			}
		})
	}
}

type missingBackendStore struct{ unsupportedStore }

func (*missingBackendStore) Load() (credential.ProtectedDevice, error) {
	return credential.ProtectedDevice{}, credential.ErrBackendUnavailable
}

func TestLogoutWhileBackendUnavailableCreatesIntent(t *testing.T) {
	app := NewApp(Options{DataDir: t.TempDir(), CredStore: &missingBackendStore{}})
	defer app.Shutdown()
	result := app.Logout(context.Background())
	st, err := loadCredBlockState(app.credStatePath)
	if !errors.Is(result.LocalClearErr, credential.ErrBackendUnavailable) || err != nil || !st.PendingClear || !app.credClearPending || app.credClearStatus != "failed" {
		t.Fatalf("missing protection for an inaccessible backend: %+v %+v %v", result, st, err)
	}
}

func TestCrossPortalUnavailableCleanupAndRestart(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "cred-state.json")
	var logouts atomic.Int32
	newPortal := func(global bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/logout":
				logouts.Add(1)
				st, err := loadCredBlockState(marker)
				if err != nil || !st.PendingClear || (st.PortalOrigin == "") != global {
					t.Errorf("remote logout before durable intent: %+v %v", st, err)
				}
			case "/api/login":
			default:
				t.Errorf("unexpected action %s", r.URL.Path)
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
	}
	pa, pb := newPortal(true), newPortal(false)
	defer pa.Close()
	defer pb.Close()
	store := &memCredStore{has: true, dev: credential.ProtectedDevice{PortalOrigin: pa.URL, Account: "user@example.test", DeviceID: "stale"}}
	for _, portal := range []string{pb.URL, pa.URL} {
		a := NewApp(Options{PortalURL: portal, DataDir: dir, CredStore: &missingBackendStore{}})
		if _, code := a.handleLogin(t.Context(), contract.Input{Name: "user@example.test"}); code != 200 || a.hasDevice {
			t.Fatalf("temporary login: %d", code)
		}
		st, err := loadCredBlockState(marker)
		if err != nil || !st.PendingClear || (portal == pb.URL && st.PortalOrigin != pb.URL) || (portal == pa.URL && st.PortalOrigin != "") {
			t.Fatalf("temporary login cleanup: %+v %v", st, err)
		}
		if portal == pa.URL {
			// Exercise logout independently, starting from the old B-only intent.
			if err := saveCredBlockState(marker, credBlockState{PortalOrigin: pb.URL, PendingClear: true}); err != nil {
				t.Fatal(err)
			}
		}
		if result := a.Logout(t.Context()); !errors.Is(result.LocalClearErr, credential.ErrBackendUnavailable) {
			t.Fatalf("cleanup unexpectedly confirmed: %v", result)
		}
		a.Shutdown()
	}
	if logouts.Load() != 2 {
		t.Fatalf("remote logouts: %d", logouts.Load())
	}
	restarted := NewApp(Options{PortalURL: pa.URL, DataDir: dir, CredStore: store})
	if restarted.hasDevice || !restarted.credClearPending || restarted.credClearStatus != "retrying" {
		t.Fatal("restored stale Portal A identity")
	}
	restarted.Start(t.Context())
	restarted.Shutdown() // joins the startup cleanup
	if _, err := store.Load(); !errors.Is(err, credential.ErrNotFound) || restarted.credClearPending || credMarkerExists(marker) {
		t.Fatal("startup failed to finish pending cleanup")
	}
}

func TestUnavailableCleanupWidensCorruptMarker(t *testing.T) {
	a := NewApp(Options{PortalURL: "https://a.example.test", DataDir: t.TempDir(), CredStore: &unsupportedStore{}})
	defer a.Shutdown()
	if err := os.WriteFile(a.credStatePath, []byte(`{"version":`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := a.clearCredStoreForGen(0, "dev"); !errors.Is(err, credential.ErrBackendUnavailable) {
		t.Fatal(err)
	}
	st, err := loadCredBlockState(a.credStatePath)
	if err != nil || st.PortalOrigin != "" || !st.PendingClear || !st.isBlocked("dev") {
		t.Fatalf("corrupt marker fail-closed: %+v %v", st, err)
	}
}

func TestMemoryOnlyLoginWithoutPendingMarker(t *testing.T) {
	app := NewApp(Options{DataDir: t.TempDir(), CredStore: &unsupportedStore{}})
	defer app.Shutdown()
	if result := app.Logout(context.Background()); result.Warning() != "" || app.credClearPending {
		t.Fatal("memory-only logout fabricated a credential cleanup")
	}
	if _, err := os.Stat(app.credStatePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected marker: %v", err)
	}
}
