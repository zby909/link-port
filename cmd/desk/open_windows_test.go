//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestShellExecuteInfoWSize(t *testing.T) {
	got := unsafe.Sizeof(shellExecuteInfoW{})
	want := uintptr(112)
	if unsafe.Sizeof(uintptr(0)) == 4 {
		want = 60
	}
	if got != want {
		t.Fatalf("sizeof(shellExecuteInfoW) = %d, want %d", got, want)
	}
}

func TestValidateBrowserURL(t *testing.T) {
	valid := []struct {
		in         string
		wantURL    string
		wantScheme string
	}{
		{"http://127.0.0.1:9373/#ticket=abc123", "http://127.0.0.1:9373/#ticket=abc123", "http"},
		{"  https://portal.example.com/download?os=windows  ", "https://portal.example.com/download?os=windows", "https"},
		{"HTTPS://Example.COM/path", "HTTPS://Example.COM/path", "https"},
	}
	for _, tc := range valid {
		gotURL, gotScheme, err := validateBrowserURL(tc.in)
		if err != nil || gotURL != tc.wantURL || gotScheme != tc.wantScheme {
			t.Errorf("validateBrowserURL(%q) = (%q, %q, %v), want (%q, %q, nil)", tc.in, gotURL, gotScheme, err, tc.wantURL, tc.wantScheme)
		}
	}

	invalid := []string{
		"",
		"   ",
		"file:///C:/Windows/win.ini",
		"javascript:alert(1)",
		"ms-settings:defaultapps",
		"http://",
		"https:///missing-host",
		"http://127.0.0.1:8080/a b",
		"http://127.0.0.1:8080/\nfoo",
		"http://127.0.0.1:8080/\x00foo",
	}
	for _, raw := range invalid {
		if got, _, err := validateBrowserURL(raw); err == nil {
			t.Errorf("validateBrowserURL(%q) succeeded with %q, want error", raw, got)
		}
	}
}

func TestRedactURLForLog(t *testing.T) {
	if got := redactURLForLog("http://127.0.0.1:9373/#ticket=secret123456"); got != "http://127.0.0.1:9373/" {
		t.Fatalf("redactURLForLog leaked fragment: %q", got)
	}
	if got := redactURLForLog("https://portal.example.com/download?token=abc#frag"); got != "https://portal.example.com/download" {
		t.Fatalf("redactURLForLog leaked query/fragment: %q", got)
	}
	if got := redactURLForLog("://bad"); got != "<invalid-url>" {
		t.Fatalf("redactURLForLog invalid = %q, want <invalid-url>", got)
	}
}

func TestExtractCommandExecutable(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "quoted with args",
			in:   `"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --single-argument %1`,
			want: `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		},
		{
			name: "quoted bare",
			in:   `"C:\Program Files\Google\Chrome\Application\chrome.exe"`,
			want: `C:\Program Files\Google\Chrome\Application\chrome.exe`,
		},
		{
			name: "unquoted with spaces and args",
			in:   `C:\Program Files\Mozilla Firefox\firefox.exe -osint -url "%1"`,
			want: `C:\Program Files\Mozilla Firefox\firefox.exe`,
		},
		{
			name: "unquoted with spaces bare",
			in:   `D:\My Browsers\Brave\brave.exe`,
			want: `D:\My Browsers\Brave\brave.exe`,
		},
		{
			name: "dot exe inside parent directory name",
			in:   `C:\Apps.exe.dir\browser.exe "%1"`,
			want: `C:\Apps.exe.dir\browser.exe`,
		},
		{
			name: "rejects iexplore",
			in:   `C:\Program Files\Internet Explorer\iexplore.exe`,
			want: "",
		},
		{
			name: "rejects cmd",
			in:   `"C:\Windows\System32\cmd.exe" /c start %1`,
			want: "",
		},
		{
			name: "rejects powershell",
			in:   `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
			want: "",
		},
		{
			name: "rejects UNC path",
			in:   `\\evil-server\share\chrome.exe "%1"`,
			want: "",
		},
		{
			name: "rejects device path",
			in:   `\\?\C:\Program Files\Google\Chrome\Application\chrome.exe`,
			want: "",
		},
		{
			name: "rejects relative path",
			in:   `chrome.exe "%1"`,
			want: "",
		},
		{
			name: "rejects drive-relative path",
			in:   `C:chrome.exe`,
			want: "",
		},
		{
			name: "rejects non-exe script",
			in:   `"C:\Tools\open.bat" %1`,
			want: "",
		},
		{
			name: "rejects unclosed quote",
			in:   `"C:\Program Files\Google\Chrome\Application\chrome.exe`,
			want: "",
		},
		{
			name: "empty",
			in:   "   ",
			want: "",
		},
	}

	for _, tc := range cases {
		if got := extractCommandExecutable(tc.in); got != tc.want {
			t.Errorf("%s: extractCommandExecutable(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}
}

func TestDedupeBrowserPaths(t *testing.T) {
	in := []string{
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
		`c:\program files\google\chrome\application\CHROME.EXE`,
		`C:\Program Files (x86)\Microsoft\Edge\Application\..\Application\msedge.exe`,
		"",
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
	}
	want := []string{
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
	}
	if got := dedupeBrowserPaths(in); !reflect.DeepEqual(got, want) {
		t.Fatalf("dedupeBrowserPaths = %#v, want %#v", got, want)
	}
}

func TestBrowserOpenerFallbackFlow(t *testing.T) {
	const target = "http://127.0.0.1:9373/#ticket=deadbeef"

	t.Run("primary succeeds without fallback", func(t *testing.T) {
		discoverCalled := false
		startCalled := false
		o := browserOpener{
			shellOpen: func(got string) error {
				if got != target {
					t.Errorf("shellOpen target = %q, want %q", got, target)
				}
				return nil
			},
			discover: func(string) []string {
				discoverCalled = true
				return []string{`C:\msedge.exe`}
			},
			startExe: func(string, string) error {
				startCalled = true
				return nil
			},
		}
		exe, err := o.openURL(target)
		if err != nil || exe != "" || discoverCalled || startCalled {
			t.Fatalf("got (%q, %v) discover=%v start=%v, want empty fallback & nil err", exe, err, discoverCalled, startCalled)
		}
	})

	t.Run("primary broken association falls back to working browser", func(t *testing.T) {
		var tried []string
		o := browserOpener{
			shellOpen: func(string) error {
				return windows.ERROR_NO_ASSOCIATION
			},
			discover: func(scheme string) []string {
				if scheme != "http" {
					t.Errorf("discover scheme = %q, want http", scheme)
				}
				return []string{`C:\broken.exe`, `C:\Program Files\Google\Chrome\Application\chrome.exe`}
			},
			startExe: func(exe, url string) error {
				tried = append(tried, exe)
				if url != target {
					t.Errorf("startExe url = %q, want %q", url, target)
				}
				if strings.HasSuffix(exe, "broken.exe") {
					return windows.ERROR_ACCESS_DENIED
				}
				return nil
			},
		}
		exe, err := o.openURL(target)
		if err != nil || exe != `C:\Program Files\Google\Chrome\Application\chrome.exe` {
			t.Fatalf("got (%q, %v), want chrome fallback", exe, err)
		}
		if len(tried) != 2 {
			t.Fatalf("expected 2 fallback attempts, got %v", tried)
		}
	})

	t.Run("cancelled skips fallback", func(t *testing.T) {
		discoverCalled := false
		o := browserOpener{
			shellOpen: func(string) error { return windows.ERROR_CANCELLED },
			discover: func(string) []string {
				discoverCalled = true
				return []string{`C:\msedge.exe`}
			},
			startExe: func(string, string) error { return nil },
		}
		_, err := o.openURL(target)
		if !errors.Is(err, windows.ERROR_CANCELLED) || discoverCalled {
			t.Fatalf("got err=%v discoverCalled=%v, want ERROR_CANCELLED without fallback", err, discoverCalled)
		}
	})

	t.Run("no fallback browser found returns error", func(t *testing.T) {
		o := browserOpener{
			shellOpen: func(string) error { return windows.ERROR_NO_ASSOCIATION },
			discover:  func(string) []string { return nil },
			startExe:  func(string, string) error { return nil },
		}
		if _, err := o.openURL(target); err == nil {
			t.Fatal("expected error when no fallback browsers exist")
		}
	})

	t.Run("all fallback browsers fail returns error", func(t *testing.T) {
		o := browserOpener{
			shellOpen: func(string) error { return windows.ERROR_NO_ASSOCIATION },
			discover:  func(string) []string { return []string{`C:\msedge.exe`, `C:\chrome.exe`} },
			startExe:  func(string, string) error { return errors.New("blocked by policy") },
		}
		_, err := o.openURL(target)
		if err == nil || !strings.Contains(err.Error(), "msedge.exe") {
			t.Fatalf("expected detailed fallback error, got %v", err)
		}
	})

	t.Run("invalid URL rejected before shellOpen", func(t *testing.T) {
		called := false
		o := browserOpener{
			shellOpen: func(string) error { called = true; return nil },
			discover:  func(string) []string { called = true; return nil },
			startExe:  func(string, string) error { called = true; return nil },
		}
		if _, err := o.openURL("file:///C:/Windows/win.ini"); err == nil || called {
			t.Fatalf("expected rejection without calling OS hooks, err=%v called=%v", err, called)
		}
	})
}

func TestFolderOpenerFallbackFlow(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(filePath, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}

	t.Run("rejects file path", func(t *testing.T) {
		called := false
		o := folderOpener{
			statDir:       requireExistingDir,
			shellOpen:     func(string) error { called = true; return nil },
			explorerExe:   func() string { return `C:\Windows\explorer.exe` },
			startExplorer: func(string, string) error { called = true; return nil },
		}
		if err := o.openFolder(filePath); err == nil || called {
			t.Fatalf("expected file path rejection, err=%v called=%v", err, called)
		}
	})

	t.Run("falls back to explorer on shellOpen failure", func(t *testing.T) {
		var gotExe, gotDir string
		o := folderOpener{
			statDir:     requireExistingDir,
			shellOpen:   func(string) error { return windows.ERROR_NO_ASSOCIATION },
			explorerExe: func() string { return `C:\Windows\explorer.exe` },
			startExplorer: func(exe, d string) error {
				gotExe, gotDir = exe, d
				return nil
			},
		}
		if err := o.openFolder(dir); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotExe != `C:\Windows\explorer.exe` || gotDir != dir {
			t.Fatalf("got (%q, %q), want explorer + %q", gotExe, gotDir, dir)
		}
	})
}

func TestDiscoverFallbackBrowsersLive(t *testing.T) {
	browsers := discoverFallbackBrowsers("http")
	seen := make(map[string]struct{}, len(browsers))
	for _, b := range browsers {
		if !isLocalDrivePath(b) {
			t.Errorf("non-local path returned: %q", b)
		}
		if !strings.EqualFold(filepath.Ext(b), ".exe") {
			t.Errorf("non-exe path returned: %q", b)
		}
		if isDisallowedBrowserExe(b) {
			t.Errorf("disallowed exe returned: %q", b)
		}
		if !isExistingExecutableFile(b) {
			t.Errorf("non-existent exe returned: %q", b)
		}
		key := strings.ToLower(b)
		if _, dup := seen[key]; dup {
			t.Errorf("duplicate browser path returned: %q", b)
		}
		seen[key] = struct{}{}
	}
}

func TestSystemExplorerPath(t *testing.T) {
	p := systemExplorerPath()
	if p == "" || !strings.EqualFold(filepath.Base(p), "explorer.exe") {
		t.Fatalf("systemExplorerPath() = %q, want explorer.exe", p)
	}
}

func TestEncodeClipboardUTF16(t *testing.T) {
	u16 := encodeClipboardUTF16("http://127.0.0.1/\x00测试")
	if len(u16) == 0 || u16[len(u16)-1] != 0 {
		t.Fatalf("missing NUL terminator: %v", u16)
	}
	decoded := string(utf16.Decode(u16[:len(u16)-1]))
	if decoded != "http://127.0.0.1/测试" {
		t.Fatalf("decoded = %q, want %q", decoded, "http://127.0.0.1/测试")
	}
}
