package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLaunchAgentAutostartLifecycleAndEscaping(t *testing.T) {
	tmp := t.TempDir()
	plistPath := filepath.Join(tmp, "LaunchAgents", launchAgentLabel+".plist")
	logPath := filepath.Join(tmp, "Logs & Output", "launchd.log")
	fakeExe := filepath.Join(tmp, "My App & Co", "LinkPort-darwin-arm64")
	if err := os.MkdirAll(filepath.Dir(fakeExe), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fakeExe, []byte("bin"), 0755); err != nil {
		t.Fatal(err)
	}

	auto := &launchAgentAutostart{
		portal:    "https://portal.example.test",
		plistPath: plistPath,
		logPath:   logPath,
		exePathFn: func() (string, error) { return fakeExe, nil },
	}

	if !auto.Supported() {
		t.Fatal("expected Supported() == true")
	}
	if on, err := auto.Enabled(); err != nil || on {
		t.Fatalf("expected disabled initially, got on=%v err=%v", on, err)
	}

	if err := auto.SetEnabled(true); err != nil {
		t.Fatalf("SetEnabled(true) failed: %v", err)
	}
	if on, err := auto.Enabled(); err != nil || !on {
		t.Fatalf("expected enabled after SetEnabled(true), got on=%v err=%v", on, err)
	}

	raw, err := os.ReadFile(plistPath)
	if err != nil {
		t.Fatalf("read plist failed: %v", err)
	}
	text := string(raw)
	if !strings.Contains(text, "My App &amp; Co") {
		t.Fatalf("expected XML-escaped exe path in plist:\n%s", text)
	}
	if !strings.Contains(text, "<key>RunAtLoad</key>\n\t<true/>") {
		t.Fatalf("expected RunAtLoad=true in plist:\n%s", text)
	}
	if !strings.Contains(text, "<key>KeepAlive</key>\n\t<false/>") {
		t.Fatalf("expected KeepAlive=false in plist:\n%s", text)
	}
	if !strings.Contains(text, "<string>-minimized</string>") || !strings.Contains(text, "<string>-portal</string>") {
		t.Fatalf("expected -minimized and -portal args in plist:\n%s", text)
	}

	// Verify XML escaping for angle brackets & quotes directly (cross-platform safe).
	escaped, err := renderLaunchAgentPlist(launchAgentLabel, []string{`/Applications/My <App> & "Co"/LinkPort`, "-minimized"}, `/tmp/a<b&c>.log`)
	if err != nil {
		t.Fatalf("renderLaunchAgentPlist failed: %v", err)
	}
	if !strings.Contains(string(escaped), `&lt;App&gt; &amp; &#34;Co&#34;`) || !isLaunchAgentPlistEnabled(escaped) {
		t.Fatalf("unexpected escaped plist output:\n%s", string(escaped))
	}

	// Disabled RunAtLoad=false plist must NOT report Enabled() == true.
	disabledXML := strings.Replace(text, "<key>RunAtLoad</key>\n\t<true/>", "<key>RunAtLoad</key>\n\t<false/>", 1)
	if err := os.WriteFile(plistPath, []byte(disabledXML), 0600); err != nil {
		t.Fatal(err)
	}
	if on, err := auto.Enabled(); err != nil || on {
		t.Fatalf("expected RunAtLoad=false plist to report disabled, got on=%v err=%v", on, err)
	}

	// Re-enable and then disable cleanly.
	if err := auto.SetEnabled(true); err != nil {
		t.Fatalf("re-enable failed: %v", err)
	}
	if err := auto.SetEnabled(false); err != nil {
		t.Fatalf("SetEnabled(false) failed: %v", err)
	}
	if on, err := auto.Enabled(); err != nil || on {
		t.Fatalf("expected disabled after SetEnabled(false), got on=%v err=%v", on, err)
	}
	// Idempotent disable.
	if err := auto.SetEnabled(false); err != nil {
		t.Fatalf("idempotent SetEnabled(false) failed: %v", err)
	}
}
