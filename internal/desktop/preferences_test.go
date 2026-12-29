package desktop

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"linkport/internal/contract"
)

type testAutostart struct {
	enabled                      bool
	readErr, setErr, rollbackErr error
	writes                       []bool
}

func (*testAutostart) Supported() bool          { return true }
func (s *testAutostart) Enabled() (bool, error) { return s.enabled, s.readErr }
func (s *testAutostart) SetEnabled(enabled bool) error {
	s.writes = append(s.writes, enabled)
	if s.setErr != nil {
		return s.setErr
	}
	if !enabled && s.rollbackErr != nil {
		return s.rollbackErr
	}
	s.enabled = enabled
	return nil
}

func TestRuntimePortalIsNotPersisted(t *testing.T) {
	const runtimePortal = "https://temporary.example.test"
	for _, saved := range []string{"", "https://saved.example.test"} {
		dir := t.TempDir()
		if err := SavePreferredPortal(dir, saved); err != nil {
			t.Fatal(err)
		}
		controller := &testAutostart{}
		notified := 0
		app := NewApp(Options{DataDir: dir, PortalURL: runtimePortal, Autostart: controller, CredStore: &memCredStore{}, OnSummaryChange: func(Summary) { notified++ }})
		if got, err := LoadSavedPortalStrict(dir); err != nil || got != saved || app.PortalURL() != runtimePortal {
			t.Fatalf("portal persisted at startup: %q %v", got, err)
		}
		on := true
		rec := postLocalAPI(app, exchangeTicket(t, app), "prefs", contract.Input{LaunchOnStartup: &on})
		cfg, err := loadConfigStrict(app.cfgPath)
		app.Shutdown()
		if rec.Code != 200 || err != nil || cfg.Portal != saved || !controller.enabled || !cfg.LaunchOnStartup || notified == 0 {
			t.Fatalf("preference save changed portal or lost OS preference: %d %+v %v", rec.Code, cfg, err)
		}
	}
}

func TestSetLaunchOnStartupFailures(t *testing.T) {
	for _, tc := range []struct {
		name       string
		controller *testAutostart
		writes     []bool
		want       string
	}{
		{"read", &testAutostart{readErr: os.ErrPermission}, nil, "读取"},
		{"write", &testAutostart{setErr: os.ErrPermission}, []bool{true}, "更新"},
		{"rollback", &testAutostart{}, []bool{true, false}, "保存"},
		{"rollback-failed", &testAutostart{rollbackErr: errors.New("registry busy")}, []bool{true, false}, "回滚系统自启状态失败"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := NewApp(Options{DataDir: t.TempDir(), CredStore: &memCredStore{}, Autostart: tc.controller})
			defer app.Shutdown()
			if err := os.Mkdir(app.cfgPath, 0700); err != nil {
				t.Fatal(err)
			}
			err := app.SetLaunchOnStartup(true)
			if err == nil || !strings.Contains(err.Error(), tc.want) || app.cfg.LaunchOnStartup || !slices.Equal(tc.controller.writes, tc.writes) {
				t.Fatalf("err=%v writes=%v saved=%v", err, tc.controller.writes, app.cfg.LaunchOnStartup)
			}
		})
	}
	app := NewApp(Options{CredStore: &memCredStore{}})
	defer app.Shutdown()
	if err := app.SetLaunchOnStartup(true); err == nil {
		t.Fatal("unsupported OS reported success")
	}
}

func TestSetLaunchOnStartupRollsBackAfterRename(t *testing.T) {
	controller := &testAutostart{}
	app := NewApp(Options{DataDir: t.TempDir(), CredStore: &memCredStore{}, Autostart: controller})
	defer app.Shutdown()
	syncDirHook = func(string) error { syncDirHook = nil; return os.ErrPermission }
	defer func() { syncDirHook = nil }()
	if err := app.SetLaunchOnStartup(true); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("sync error lost: %v", err)
	}
	disk, err := loadConfigStrict(app.cfgPath)
	if err != nil || controller.enabled || disk.LaunchOnStartup || app.cfg.LaunchOnStartup {
		t.Fatalf("failed to roll back after rename: %+v %v", disk, err)
	}
}

func TestSetLaunchOnStartupSerializesOSAndDisk(t *testing.T) {
	controller := &testAutostart{}
	app := NewApp(Options{DataDir: t.TempDir(), CredStore: &memCredStore{}, Autostart: controller})
	defer app.Shutdown()
	var calls atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	syncDirHook = func(string) error {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
			return os.ErrPermission
		}
		return nil
	}
	defer func() { syncDirHook = nil }()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if app.SetLaunchOnStartup(true) == nil {
			t.Error("expected first save to fail")
		}
	}()
	<-entered
	go func() {
		defer wg.Done()
		if err := app.SetLaunchOnStartup(true); err != nil {
			t.Error(err)
		}
	}()
	close(release)
	wg.Wait()
	if !slices.Equal(controller.writes, []bool{true, false, true}) || !controller.enabled || !app.cfg.LaunchOnStartup || !loadConfig(app.cfgPath).LaunchOnStartup {
		t.Fatalf("OS and disk diverged: %v", controller.writes)
	}
}

func TestStrictConfigRejectsInvalidFiles(t *testing.T) {
	for _, body := range []string{"null", "{}", "[]", "{", `{"version":2}`, `{"version":1,"portal":42}`} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadSavedPortalStrict(dir); err == nil {
			t.Errorf("accepted config %q", body)
		}
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "config.json"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSavedPortalStrict(dir); err == nil {
		t.Fatal("directory accepted as config")
	}
}
