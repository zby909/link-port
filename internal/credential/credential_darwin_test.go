//go:build darwin

package credential

import (
	"errors"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestDarwinKeychainRealSecurityRoundTrip(t *testing.T) {
	if _, err := exec.LookPath(securityBinaryPath); err != nil {
		t.Skip("/usr/bin/security unavailable")
	}

	kcPath := filepath.Join(t.TempDir(), "linkport-test.keychain-db")
	const kcPass = "linkport-ci-test-keychain-pass"

	runSec := func(args ...string) {
		t.Helper()
		cmd := exec.Command(securityBinaryPath, args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("security %v failed: %v (%s)", args, err, string(out))
		}
	}

	runSec("create-keychain", "-p", kcPass, kcPath)
	t.Cleanup(func() {
		_ = exec.Command(securityBinaryPath, "delete-keychain", kcPath).Run()
	})
	runSec("set-keychain-settings", kcPath)
	runSec("unlock-keychain", "-p", kcPass, kcPath)

	store := &keychainStore{
		service:      keychainService,
		account:      keychainAccountForPath(filepath.Join(t.TempDir(), "device.dat")),
		keychainPath: kcPath,
		runner:       execSecurityRunner{},
	}

	if _, err := store.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on fresh keychain, got %v", err)
	}
	if err := store.Clear(); err != nil {
		t.Fatalf("Clear on empty keychain failed: %v", err)
	}

	want1 := ProtectedDevice{
		Version:      CurrentVersion,
		PortalOrigin: "https://portal.example.test",
		Account:      "alice@example.test",
		DeviceID:     "dev-darwin-1",
		DeviceToken:  "darwin-secret-token-0123456789abcdef",
	}
	if err := store.Save(want1); err != nil {
		t.Fatalf("Save #1 failed: %v", err)
	}
	got1, err := store.Load()
	if err != nil {
		t.Fatalf("Load #1 failed: %v", err)
	}
	if !devicesEqualConstantTime(got1, want1) {
		t.Fatalf("round-trip #1 mismatch: got %+v want %+v", got1, want1)
	}

	// Overwrite (-U) with a rotated token and verify readback.
	want2 := want1
	want2.DeviceID = "dev-darwin-2"
	want2.DeviceToken = "darwin-rotated-token-fedcba9876543210"
	if err := store.Save(want2); err != nil {
		t.Fatalf("Save #2 (update) failed: %v", err)
	}
	got2, err := store.Load()
	if err != nil {
		t.Fatalf("Load #2 failed: %v", err)
	}
	if !devicesEqualConstantTime(got2, want2) {
		t.Fatalf("round-trip #2 mismatch: got %+v want %+v", got2, want2)
	}

	if err := store.Clear(); err != nil {
		t.Fatalf("Clear failed: %v", err)
	}
	if _, err := store.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after Clear, got %v", err)
	}
}
