package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"linkport/internal/contract"
	"linkport/internal/desktop"
)

func TestResolvePortalURLRejectsBrokenSavedConfig(t *testing.T) {
	const fallback = "https://default.example.test"
	const override = "https://env.example.test"
	for _, bad := range []string{"{", "null", "{}", `{"version":1,"portal":null}`, `{"version":1,"portal":" "}`, `{"version":1,"portal":"http://wrong.test"}`, "directory"} {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		if bad == "directory" {
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if got, _, err := resolvePortalURL(dir, "", "", fallback); err == nil || got != "" {
			t.Errorf("broken config %q fell back to %q", bad, got)
		}
		if got, explicit, err := resolvePortalURL(dir, "", override, fallback); err != nil || explicit || got != override {
			t.Errorf("env override: got %q explicit=%v err=%v", got, explicit, err)
		}
	}
}

type startupStub struct {
	supported, enabled bool
	readErr, setErr    error
	writes             int
}

func (s *startupStub) Supported() bool        { return s.supported }
func (s *startupStub) Enabled() (bool, error) { return s.enabled, s.readErr }
func (s *startupStub) SetEnabled(enabled bool) error {
	s.writes++
	s.enabled = enabled
	return s.setErr
}

func TestRefreshAutostartPortal(t *testing.T) {
	for _, tc := range []struct {
		stub    startupStub
		writes  int
		wantErr error
	}{
		{startupStub{enabled: true}, 0, nil},
		{startupStub{supported: true}, 0, nil},
		{startupStub{supported: true, enabled: true}, 1, nil},
		{startupStub{supported: true, readErr: os.ErrPermission}, 0, os.ErrPermission},
		{startupStub{supported: true, enabled: true, setErr: os.ErrPermission}, 1, os.ErrPermission},
	} {
		err := refreshAutostartPortal(&tc.stub)
		if !errors.Is(err, tc.wantErr) || tc.stub.writes != tc.writes || (tc.writes == 1 && !tc.stub.enabled) {
			t.Errorf("unexpected refresh %+v, err=%v", tc.stub, err)
		}
	}
}

func TestDefaultPortalURLValid(t *testing.T) {
	got, err := contract.ValidatePortalURL(portalURL, false)
	if err != nil {
		t.Fatalf("default portalURL %q invalid: %v", portalURL, err)
	}
	if got == "" {
		t.Fatal("normalized default portalURL is empty")
	}
}

func TestResolvePortalURLPriorityAndPersistenceFailure(t *testing.T) {
	dir := t.TempDir()
	// Fallback when no flag, env, or saved portal exists.
	got, explicit, err := resolvePortalURL(dir, "", "", "https://default.example.test")
	if err != nil || explicit || got != "https://default.example.test" {
		t.Fatalf("fallback unexpected: got=%q explicit=%v err=%v", got, explicit, err)
	}

	// Saved portal wins over fallback once persisted.
	if err := desktop.SavePreferredPortal(dir, "https://saved.example.test"); err != nil {
		t.Fatalf("SavePreferredPortal failed: %v", err)
	}
	got, explicit, err = resolvePortalURL(dir, "", "", "https://default.example.test")
	if err != nil || explicit || got != "https://saved.example.test" {
		t.Fatalf("saved portal unexpected: got=%q explicit=%v err=%v", got, explicit, err)
	}

	// Env wins over saved; explicit -portal wins over env.
	got, explicit, err = resolvePortalURL(dir, "", "https://env.example.test/", "https://default.example.test")
	if err != nil || explicit || got != "https://env.example.test" {
		t.Fatalf("env portal unexpected: got=%q explicit=%v err=%v", got, explicit, err)
	}
	got, explicit, err = resolvePortalURL(dir, "https://flag.example.test/", "https://env.example.test", "https://default.example.test")
	if err != nil || !explicit || got != "https://flag.example.test" {
		t.Fatalf("flag portal unexpected: got=%q explicit=%v err=%v", got, explicit, err)
	}

	// Persisting explicit -portal into a directory config.json must surface error.
	badDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(badDir, "config.json"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := desktop.SavePreferredPortal(badDir, "https://flag.example.test"); err == nil {
		t.Fatal("expected SavePreferredPortal error when config.json is a directory")
	}
}
