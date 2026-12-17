package desktop

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
)

func buildTestUpdateZip(t *testing.T, entryName string, content []byte) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(entryName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func TestDesktopUpdateCheckDownloadSwapRollbackAndCleanup(t *testing.T) {
	origExeBytes := []byte("MZ-old-linkport-binary-3.2.0")
	newExeBytes := []byte("MZ-new-linkport-binary-9.9.9-payload")
	zipBytes, zipSum := buildTestUpdateZip(t, "LinkPort-windows-amd64.exe", newExeBytes)

	manifest := contract.UpdateManifest{
		Version: "9.9.9",
		Assets: map[string]contract.UpdateAsset{
			"windows-amd64": {
				File:   "LinkPort-windows-amd64.zip",
				Binary: "LinkPort-windows-amd64.exe",
				SHA256: zipSum,
				Size:   int64(len(zipBytes)),
			},
		},
	}

	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "ok", Path: "/"})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/downloads/manifest.json":
			c, err := r.Cookie("sid")
			if err != nil || c.Value != "ok" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(manifest)
		case "/downloads/LinkPort-windows-amd64.zip":
			c, err := r.Cookie("sid")
			if err != nil || c.Value != "ok" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/zip")
			_, _ = w.Write(zipBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer portal.Close()

	exeDir := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(exeDir); err == nil && resolved != "" {
		exeDir = resolved
	}
	exePath := filepath.Join(exeDir, "LinkPort-windows-amd64.exe")
	if err := os.WriteFile(exePath, origExeBytes, 0755); err != nil {
		t.Fatal(err)
	}

	var quitCalled atomic.Bool
	app := NewApp(Options{
		PortalURL:   portal.URL,
		DataDir:     t.TempDir(),
		ConsolePort: 19099,
		CredStore:   &memCredStore{},
		OnQuit:      func() { quitCalled.Store(true) },
	})
	app.platformKey = "windows-amd64"
	app.exePathFn = func() (string, error) { return exePath, nil }
	defer app.Shutdown()

	// 1. Unauthenticated manual check reports a clear login prompt.
	unauth := app.CheckUpdate(context.Background(), true)
	if unauth.State != "error" || !strings.Contains(unauth.Error, "登录") {
		t.Fatalf("expected login-required error, got %+v", unauth)
	}

	// 2. Log in via interactive session (without device persistence for unit test).
	rememberFalse := false
	_, code := app.handleLogin(context.Background(), contract.Input{
		Name:           "alice@co.test",
		Password:       "alice-pass-123456",
		RememberDevice: &rememberFalse,
	})
	if code != 200 {
		t.Fatalf("mock login failed: %d", code)
	}

	// 3. CheckUpdate detects version 9.9.9 and exposes updateAvailable in Summary.
	st := app.CheckUpdate(context.Background(), true)
	if !st.Available || !st.CanSelfUpdate || st.State != "available" || st.LatestVersion != "9.9.9" {
		t.Fatalf("unexpected update check result: %+v", st)
	}
	if sum := app.Summary(); sum.UpdateAvailable != "9.9.9" {
		t.Fatalf("expected summary UpdateAvailable=9.9.9, got %+v", sum)
	}

	// 4. RunUpdate downloads, verifies SHA-256 + MZ magic, stages binary, and triggers quit.
	if err := app.RunUpdate(context.Background(), true); err != nil {
		t.Fatalf("RunUpdate failed: %v", err)
	}
	pending := app.PendingUpdate()
	if pending == nil || pending.Target != exePath || !pending.OpenConsole || pending.Version != "9.9.9" {
		t.Fatalf("unexpected pending update: %+v", pending)
	}
	if app.UpdateState().State != "restarting" {
		t.Fatalf("expected restarting state, got %+v", app.UpdateState())
	}
	deadline := time.Now().Add(2 * time.Second)
	for !quitCalled.Load() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !quitCalled.Load() {
		t.Fatal("expected OnQuit to be invoked after staging update")
	}

	// 5. ApplyStagedUpdate swaps new binary in place and backs up old to .old.
	if err := ApplyStagedUpdate(pending); err != nil {
		t.Fatalf("ApplyStagedUpdate failed: %v", err)
	}
	gotNew, err := os.ReadFile(exePath)
	if err != nil || !bytes.Equal(gotNew, newExeBytes) {
		t.Fatalf("target binary mismatch after apply: err=%v got=%q", err, string(gotNew))
	}
	gotOld, err := os.ReadFile(exePath + ".old")
	if err != nil || !bytes.Equal(gotOld, origExeBytes) {
		t.Fatalf("backup .old binary mismatch: err=%v got=%q", err, string(gotOld))
	}

	// 6. RollbackStagedUpdate restores the original binary cleanly.
	RollbackStagedUpdate(pending)
	gotRolled, err := os.ReadFile(exePath)
	if err != nil || !bytes.Equal(gotRolled, origExeBytes) {
		t.Fatalf("target binary mismatch after rollback: err=%v got=%q", err, string(gotRolled))
	}

	// 7. CleanupStagedUpdates removes leftover .old and stale temp files.
	if err := os.WriteFile(exePath+".old", origExeBytes, 0600); err != nil {
		t.Fatal(err)
	}
	CleanupStagedUpdates(exePath)
	if _, err := os.Stat(exePath + ".old"); !os.IsNotExist(err) {
		t.Fatalf("expected .old to be cleaned up, stat err=%v", err)
	}
}

func TestDesktopUpdateSecurityRejections(t *testing.T) {
	goodZip, goodSum := buildTestUpdateZip(t, "LinkPort-windows-amd64.exe", []byte("MZ-valid-pe-binary"))
	badMagicZip, badMagicSum := buildTestUpdateZip(t, "LinkPort-windows-amd64.exe", []byte("#!/bin/sh\necho bad"))

	var (
		mu          sync.Mutex
		curManifest contract.UpdateManifest
		curZip      []byte
		redirectZip bool
	)

	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "ok", Path: "/"})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/downloads/manifest.json":
			mu.Lock()
			m := curManifest
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(m)
		case "/downloads/LinkPort-windows-amd64.zip":
			mu.Lock()
			redir := redirectZip
			body := append([]byte(nil), curZip...)
			mu.Unlock()
			if redir {
				http.Redirect(w, r, "https://evil.example/payload.zip", http.StatusFound)
				return
			}
			_, _ = w.Write(body)
		default:
			http.NotFound(w, r)
		}
	}))
	defer portal.Close()

	exeDir := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(exeDir); err == nil && resolved != "" {
		exeDir = resolved
	}
	exePath := filepath.Join(exeDir, "LinkPort-windows-amd64.exe")
	if err := os.WriteFile(exePath, []byte("MZ-orig"), 0755); err != nil {
		t.Fatal(err)
	}

	app := NewApp(Options{
		PortalURL:   portal.URL,
		DataDir:     t.TempDir(),
		ConsolePort: 19098,
		CredStore:   &memCredStore{},
	})
	app.platformKey = "windows-amd64"
	app.exePathFn = func() (string, error) { return exePath, nil }
	defer app.Shutdown()

	rememberFalse := false
	app.handleLogin(context.Background(), contract.Input{
		Name:           "alice@co.test",
		Password:       "alice-pass-123456",
		RememberDevice: &rememberFalse,
	})

	setState := func(m contract.UpdateManifest, z []byte, redir bool) {
		mu.Lock()
		curManifest = m
		curZip = z
		redirectZip = redir
		mu.Unlock()
	}

	// Case 1: Up-to-date manifest.
	setState(contract.UpdateManifest{Version: contract.Version}, nil, false)
	if st := app.CheckUpdate(context.Background(), true); st.State != "up_to_date" || st.Available {
		t.Fatalf("expected up_to_date, got %+v", st)
	}

	// Case 2: SHA-256 mismatch must fail and leave no pending update.
	setState(contract.UpdateManifest{
		Version: "9.9.9",
		Assets: map[string]contract.UpdateAsset{
			"windows-amd64": {
				File:   "LinkPort-windows-amd64.zip",
				Binary: "LinkPort-windows-amd64.exe",
				SHA256: strings.Repeat("0", 64),
				Size:   int64(len(goodZip)),
			},
		},
	}, goodZip, false)
	if err := app.RunUpdate(context.Background(), true); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected SHA-256 mismatch error, got %v", err)
	}
	if app.PendingUpdate() != nil {
		t.Fatal("pending update must remain nil after SHA-256 mismatch")
	}

	// Case 3: Invalid binary header (non-MZ for Windows) must be rejected.
	setState(contract.UpdateManifest{
		Version: "9.9.9",
		Assets: map[string]contract.UpdateAsset{
			"windows-amd64": {
				File:   "LinkPort-windows-amd64.zip",
				Binary: "LinkPort-windows-amd64.exe",
				SHA256: badMagicSum,
				Size:   int64(len(badMagicZip)),
			},
		},
	}, badMagicZip, false)
	if err := app.RunUpdate(context.Background(), true); err == nil || !strings.Contains(err.Error(), "文件头") {
		t.Fatalf("expected magic header rejection, got %v", err)
	}

	// Case 4: Redirect on download endpoint must be rejected (HTTP 302).
	setState(contract.UpdateManifest{
		Version: "9.9.9",
		Assets: map[string]contract.UpdateAsset{
			"windows-amd64": {
				File:   "LinkPort-windows-amd64.zip",
				Binary: "LinkPort-windows-amd64.exe",
				SHA256: goodSum,
				Size:   int64(len(goodZip)),
			},
		},
	}, goodZip, true)
	if err := app.RunUpdate(context.Background(), true); err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatalf("expected redirect rejection (HTTP 302), got %v", err)
	}

	// Case 5: Tampered binary filename in manifest must disable self-update.
	setState(contract.UpdateManifest{
		Version: "9.9.9",
		Assets: map[string]contract.UpdateAsset{
			"windows-amd64": {
				File:   "LinkPort-windows-amd64.zip",
				Binary: "../evil.exe",
				SHA256: goodSum,
				Size:   int64(len(goodZip)),
			},
		},
	}, goodZip, false)
	if st := app.CheckUpdate(context.Background(), true); st.CanSelfUpdate {
		t.Fatalf("tampered asset binary name must disable CanSelfUpdate: %+v", st)
	}

	// Verify no stray temp files remain in exeDir.
	entries, err := os.ReadDir(exeDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "LinkPort-windows-amd64.exe" {
		t.Fatalf("unexpected leftover files in exeDir: %v", entries)
	}
}
