package credential

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestUnavailableStoreNeverConfirmsClear(t *testing.T) {
	s := unavailableStore{cause: errors.New("security unavailable")}
	if s.Supported() {
		t.Fatal("missing backend advertised as available")
	}
	_, loadErr := s.Load()
	for _, err := range []error{loadErr, s.Save(ProtectedDevice{}), s.Clear()} {
		if !errors.Is(err, ErrBackendUnavailable) || err == ErrBackendUnavailable || errors.Is(err, ErrNotFound) {
			t.Fatalf("expected wrapped backend error, got %v", err)
		}
	}
}

func TestCredentialStoreRoundTrip(t *testing.T) {
	if runtime.GOOS == "darwin" {
		// macOS Keychain integration is tested against an isolated temporary
		// keychain in credential_darwin_test.go so tests never touch or block on
		// the user's login keychain (including headless CI runners).
		t.Skip("covered by isolated temporary keychain test on darwin")
	}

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

type mockSecurityCall struct {
	args  []string
	stdin string
}

type mockSecurityRunner struct {
	items           map[string][][]byte // key: service + "\x00" + account
	calls           []mockSecurityCall
	returnHexOnFind bool
	addStderrEvenOK string
	tamperOnFind    bool
}

func newMockSecurityRunner() *mockSecurityRunner {
	return &mockSecurityRunner{items: map[string][][]byte{}}
}

func (m *mockSecurityRunner) Run(_ context.Context, stdin []byte, args ...string) ([]byte, []byte, int, error) {
	cpArgs := append([]string(nil), args...)
	m.calls = append(m.calls, mockSecurityCall{args: cpArgs, stdin: string(stdin)})

	if len(args) == 1 && args[0] == "-i" {
		if m.addStderrEvenOK != "" {
			return nil, []byte(m.addStderrEvenOK), 0, nil
		}
		fields := strings.Fields(string(stdin))
		if len(fields) < 10 || fields[0] != "add-generic-password" {
			return nil, []byte("security: bad interactive command"), 0, nil
		}
		var svc, acct, hexVal string
		for i := 1; i < len(fields); i++ {
			switch fields[i] {
			case "-s":
				i++
				svc = fields[i]
			case "-a":
				i++
				acct = fields[i]
			case "-X":
				i++
				hexVal = fields[i]
			}
		}
		raw, err := hex.DecodeString(hexVal)
		if err != nil {
			return nil, []byte("security: bad hex"), 0, nil
		}
		key := svc + "\x00" + acct
		m.items[key] = [][]byte{raw}
		return nil, nil, 0, nil
	}

	if len(args) >= 6 && args[0] == "find-generic-password" {
		var svc, acct string
		for i := 1; i < len(args); i++ {
			if args[i] == "-s" && i+1 < len(args) {
				i++
				svc = args[i]
			} else if args[i] == "-a" && i+1 < len(args) {
				i++
				acct = args[i]
			}
		}
		list := m.items[svc+"\x00"+acct]
		if len(list) == 0 {
			return nil, []byte("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\n"), errSecItemNotFoundExit, errors.New("exit status 44")
		}
		val := append([]byte(nil), list[0]...)
		if m.tamperOnFind {
			bad, _ := encodeKeychainPayload(ProtectedDevice{
				PortalOrigin: "https://other.example.test",
				Account:      "bob@example.test",
				DeviceID:     "other",
				DeviceToken:  "wrong-token",
			})
			val, _ = hex.DecodeString(string(bad))
		}
		if m.returnHexOnFind {
			out := make([]byte, hex.EncodedLen(len(val))+1)
			hex.Encode(out, val)
			out[len(out)-1] = '\n'
			return out, nil, 0, nil
		}
		return append(val, '\n'), nil, 0, nil
	}

	if len(args) >= 5 && args[0] == "delete-generic-password" {
		var svc, acct string
		for i := 1; i < len(args); i++ {
			if args[i] == "-s" && i+1 < len(args) {
				i++
				svc = args[i]
			} else if args[i] == "-a" && i+1 < len(args) {
				i++
				acct = args[i]
			}
		}
		key := svc + "\x00" + acct
		list := m.items[key]
		if len(list) == 0 {
			return nil, []byte("security: The specified item could not be found in the keychain.\n"), errSecItemNotFoundExit, errors.New("exit status 44")
		}
		if len(list) == 1 {
			delete(m.items, key)
		} else {
			m.items[key] = list[1:]
		}
		return []byte("password has been deleted.\n"), nil, 0, nil
	}

	return nil, []byte("unexpected command"), 1, errors.New("unexpected command")
}

func TestKeychainStoreSecurityAndBehavior(t *testing.T) {
	mock := newMockSecurityRunner()
	p1 := filepath.Join(t.TempDir(), "a", "device.dat")
	p2 := filepath.Join(t.TempDir(), "b", "device.dat")
	s1 := newKeychainStore(p1, mock)
	s2 := newKeychainStore(p2, mock)

	if !s1.Supported() {
		t.Fatal("expected keychainStore Supported() == true")
	}
	if _, err := s1.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound before Save, got %v", err)
	}
	if err := s1.Clear(); err != nil {
		t.Fatalf("idempotent Clear on missing item failed: %v", err)
	}

	want := ProtectedDevice{
		Version:      CurrentVersion,
		PortalOrigin: "https://portal.example.test",
		Account:      "alice@example.test",
		DeviceID:     "dev-mac-001",
		DeviceToken:  "super-secret-mac-token-9988776655",
	}
	if err := s1.Save(want); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	// Verify ZERO secret or hex payload ever appeared in any argv across all calls!
	for _, call := range mock.calls {
		joined := strings.Join(call.args, " ")
		if strings.Contains(joined, want.DeviceToken) || strings.Contains(joined, want.DeviceID) || strings.Contains(joined, "-X") || strings.Contains(joined, "-w "+want.DeviceToken) {
			t.Fatalf("secret leaked into argv: %v", call.args)
		}
		if len(call.args) == 1 && call.args[0] == "-i" {
			if strings.Contains(call.stdin, " -A ") {
				t.Fatalf("must never grant unrestricted -A ACL: %q", call.stdin)
			}
			if strings.Contains(call.stdin, " -T ") {
				t.Fatalf("must omit -T so -U updates do not invoke SecKeychainItemSetAccess prompt: %q", call.stdin)
			}
			if !strings.HasPrefix(call.stdin, "add-generic-password -U ") || !strings.Contains(call.stdin, " -X ") {
				t.Fatalf("expected add-generic-password -U with -X hex payload: %q", call.stdin)
			}
		}
	}

	// Per-path isolation: s2 must NOT see s1's credential.
	if _, err := s2.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected separate path store to return ErrNotFound, got %v", err)
	}

	// Normal ASCII output load.
	got, err := s1.Load()
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if !devicesEqualConstantTime(got, want) {
		t.Fatalf("Load mismatch: got %+v want %+v", got, want)
	}

	// Hex output fallback (as returned by security -w in some macOS edge cases).
	mock.returnHexOnFind = true
	gotHex, err := s1.Load()
	if err != nil {
		t.Fatalf("Load hex fallback failed: %v", err)
	}
	if !devicesEqualConstantTime(gotHex, want) {
		t.Fatalf("Load hex mismatch: got %+v want %+v", gotHex, want)
	}
	mock.returnHexOnFind = false

	// Duplicate entries in keychain are all removed by Clear().
	ks := s1.(*keychainStore)
	key := ks.service + "\x00" + ks.account
	mock.items[key] = append(mock.items[key], bytes.Clone(mock.items[key][0]))
	if err := s1.Clear(); err != nil {
		t.Fatalf("Clear duplicate items failed: %v", err)
	}
	if _, err := s1.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after Clear, got %v", err)
	}

	// security -i exiting 0 with non-empty stderr must fail Save() with Uncertain write classification.
	mock.addStderrEvenOK = "security: SecKeychainItemCreateFromContent: User interaction is not allowed."
	if err := s1.Save(want); err == nil || !IsWriteUncertain(err) {
		t.Fatalf("expected uncertain Save failure when security -i writes stderr with exit 0, got %v", err)
	}
	mock.addStderrEvenOK = ""

	// Readback mismatch must fail Save() with Uncertain write classification.
	mock.tamperOnFind = true
	if err := s1.Save(want); err == nil || !IsWriteUncertain(err) {
		t.Fatalf("expected uncertain Save failure when readback verification mismatches, got %v", err)
	}
	mock.tamperOnFind = false

	// Missing keychain (exit 50 "specified keychain could not be found") must NOT be misclassified as ErrNotFound.
	if isKeychainNotFound(50, []byte("security: SecKeychainSearchCopyNext: The specified keychain could not be found.\n")) {
		t.Fatal("missing keychain error (exit 50) must not be classified as ErrNotFound")
	}
	if !isKeychainNotFound(errSecItemNotFoundExit, []byte("security: err 44")) {
		t.Fatal("exit 44 must be classified as ErrNotFound")
	}
	if !isKeychainNotFound(1, []byte("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\n")) {
		t.Fatal("exact item-not-found stderr must be classified as ErrNotFound")
	}

	// Empty path falls back safely to unsupported memoryOnlyStore.
	if newKeychainStore("", mock).Supported() {
		t.Fatal("expected empty path to fall back to unsupported store")
	}
}
