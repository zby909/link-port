package main

import (
	"os"
	"path/filepath"
	"testing"

	"linkport/internal/contract"
	"linkport/internal/desktop"
)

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
