package credential

import (
	"path/filepath"
	"testing"
)

func TestCredentialStoreRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device.dat")
	s := NewStore(path)
	if !s.Supported() {
		if _, err := s.Load(); err != ErrNotFound {
			t.Fatalf("expected ErrNotFound on unsupported platform, got %v", err)
		}
		if err := s.Save(ProtectedDevice{PortalOrigin: "https://a.test", Account: "u@a.test", DeviceID: "d1", DeviceToken: "t1"}); err != ErrUnsupported {
			t.Fatalf("expected ErrUnsupported, got %v", err)
		}
		return
	}

	want := ProtectedDevice{
		PortalOrigin: "https://portal.example.test",
		Account:      "alice@example.test",
		DeviceID:     "dev1234567890",
		DeviceToken:  "super-secret-device-token-abcdef0123456789",
	}
	if err := s.Save(want); err != nil {
		t.Fatalf("Save DPAPI credential failed: %v", err)
	}
	got, err := s.Load()
	if err != nil {
		t.Fatalf("Load DPAPI credential failed: %v", err)
	}
	if got.PortalOrigin != want.PortalOrigin || got.Account != want.Account || got.DeviceID != want.DeviceID || got.DeviceToken != want.DeviceToken || got.Version != CurrentVersion {
		t.Fatalf("DPAPI round-trip mismatch: got %+v want %+v", got, want)
	}
	if err := s.Clear(); err != nil {
		t.Fatalf("Clear failed: %v", err)
	}
	if _, err := s.Load(); err == nil {
		t.Fatal("expected error loading cleared credential")
	}
}
