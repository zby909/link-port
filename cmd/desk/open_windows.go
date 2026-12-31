//go:build windows

package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	ole32 = windows.NewLazySystemDLL("ole32.dll")

	procShellExecuteExW  = shell32.NewProc("ShellExecuteExW")
	procCoInitializeEx   = ole32.NewProc("CoInitializeEx")
	procCoUninitialize   = ole32.NewProc("CoUninitialize")
	procOpenClipboard    = user32.NewProc("OpenClipboard")
	procEmptyClipboard   = user32.NewProc("EmptyClipboard")
	procSetClipboardData = user32.NewProc("SetClipboardData")
	procCloseClipboard   = user32.NewProc("CloseClipboard")
	procGlobalAlloc      = kernel32.NewProc("GlobalAlloc")
	procGlobalLock       = kernel32.NewProc("GlobalLock")
	procGlobalUnlock     = kernel32.NewProc("GlobalUnlock")
	procGlobalFree       = kernel32.NewProc("GlobalFree")
	procRtlMoveMemory    = kernel32.NewProc("RtlMoveMemory")
)

const (
	swShowNormal = 1

	seeMaskNoAsync  = 0x00000100
	seeMaskFlagNoUI = 0x00000400

	coinitApartmentThreaded = 0x2
	coinitDisableOLE1DDE    = 0x4

	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

type shellExecuteInfoW struct {
	cbSize         uint32
	fMask          uint32
	hwnd           windows.Handle
	lpVerb         *uint16
	lpFile         *uint16
	lpParameters   *uint16
	lpDirectory    *uint16
	nShow          int32
	hInstApp       windows.Handle
	lpIDList       uintptr
	lpClass        *uint16
	hkeyClass      windows.Handle
	dwHotKey       uint32
	hIconOrMonitor windows.Handle
	hProcess       windows.Handle
}

type browserOpener struct {
	shellOpen func(target string) error
	discover  func(scheme string) []string
	startExe  func(exePath, rawURL string) error
}

var defaultBrowserOpener = browserOpener{
	shellOpen: shellExecuteOpen,
	discover:  discoverFallbackBrowsers,
	startExe:  startBrowserProcess,
}

type folderOpener struct {
	statDir       func(path string) error
	shellOpen     func(target string) error
	explorerExe   func() string
	startExplorer func(explorerExe, dir string) error
}

var defaultFolderOpener = folderOpener{
	statDir:       requireExistingDir,
	shellOpen:     shellExecuteOpen,
	explorerExe:   systemExplorerPath,
	startExplorer: startBrowserProcess,
}

// openBrowserURL opens an http/https URL using the OS default browser first,
// falling back to discovered installed browsers if the default association is
// missing or broken (e.g. stale uninstalled browser ProgId in UserChoice).
// On fallback success, fallbackExe is the executable path used.
func openBrowserURL(rawURL string) (fallbackExe string, err error) {
	return defaultBrowserOpener.openURL(rawURL)
}

func openFolderPath(dir string) error {
	return defaultFolderOpener.openFolder(dir)
}

func (o browserOpener) openURL(rawURL string) (string, error) {
	cleanURL, scheme, err := validateBrowserURL(rawURL)
	if err != nil {
		return "", err
	}
	shellErr := o.shellOpen(cleanURL)
	if shellErr == nil {
		return "", nil
	}
	if errors.Is(shellErr, windows.ERROR_CANCELLED) {
		return "", shellErr
	}

	candidates := o.discover(scheme)
	var fallbackErr error
	for _, exe := range candidates {
		if startErr := o.startExe(exe, cleanURL); startErr == nil {
			return exe, nil
		} else if fallbackErr == nil {
			fallbackErr = fmt.Errorf("%s: %w", filepath.Base(exe), startErr)
		}
	}
	if len(candidates) == 0 {
		return "", fmt.Errorf("默认浏览器打开失败（%v），且未找到可用的备用浏览器", shellErr)
	}
	return "", fmt.Errorf("默认浏览器打开失败（%v），尝试备用浏览器也失败（%v）", shellErr, fallbackErr)
}

func (o folderOpener) openFolder(dir string) error {
	cleanDir := strings.TrimSpace(dir)
	if cleanDir == "" {
		return errors.New("目录路径为空")
	}
	if err := o.statDir(cleanDir); err != nil {
		return err
	}
	shellErr := o.shellOpen(cleanDir)
	if shellErr == nil {
		return nil
	}
	if errors.Is(shellErr, windows.ERROR_CANCELLED) {
		return shellErr
	}
	explorer := o.explorerExe()
	if explorer == "" {
		return shellErr
	}
	if err := o.startExplorer(explorer, cleanDir); err != nil {
		return fmt.Errorf("默认方式打开目录失败（%v），调用资源管理器也失败（%v）", shellErr, err)
	}
	return nil
}

func validateBrowserURL(raw string) (cleanURL, scheme string, err error) {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return "", "", errors.New("链接为空")
	}
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		if c <= 0x20 || c == 0x7f {
			return "", "", errors.New("链接包含无效空白或控制字符")
		}
	}
	u, err := url.Parse(clean)
	if err != nil {
		return "", "", fmt.Errorf("链接格式无效：%w", err)
	}
	scheme = strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return "", "", errors.New("仅支持打开 http 或 https 链接")
	}
	return clean, scheme, nil
}

// redactURLForLog strips query parameters and fragments (such as #ticket=...)
// so one-time launch secrets are never written to log files.
func redactURLForLog(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "<invalid-url>"
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func shellExecuteOpen(target string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Microsoft recommends STA COM initialization on the calling thread before
	// ShellExecuteExW so Shell/DelegateExecute handlers activate reliably.
	hr, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded|coinitDisableOLE1DDE)
	if int32(hr) == 0 || int32(hr) == 1 { // S_OK or S_FALSE
		defer procCoUninitialize.Call()
	}

	verb, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	sei := shellExecuteInfoW{
		cbSize: uint32(unsafe.Sizeof(shellExecuteInfoW{})),
		fMask:  seeMaskFlagNoUI | seeMaskNoAsync,
		lpVerb: verb,
		lpFile: file,
		nShow:  swShowNormal,
	}
	r, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei)))
	runtime.KeepAlive(verb)
	runtime.KeepAlive(file)
	runtime.KeepAlive(&sei)
	if r != 0 {
		return nil
	}
	if callErr != nil && !errors.Is(callErr, windows.ERROR_SUCCESS) {
		return fmt.Errorf("ShellExecuteExW: %w", callErr)
	}
	return fmt.Errorf("ShellExecuteExW failed (hInstApp=%d)", sei.hInstApp)
}

func startBrowserProcess(exePath, arg string) error {
	cmd := exec.Command(exePath, arg)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		return err
	}
	// Release the OS process handle immediately; GUI browsers either hand off to
	// an existing instance or outlive LinkPort.
	_ = cmd.Process.Release()
	return nil
}

func requireExistingDir(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("目标路径不是目录")
	}
	return nil
}

func systemExplorerPath() string {
	root := strings.TrimSpace(os.Getenv("SystemRoot"))
	if root == "" {
		root = `C:\Windows`
	}
	p := filepath.Join(root, "explorer.exe")
	if isExistingExecutableFile(p) {
		return p
	}
	return ""
}

func discoverFallbackBrowsers(scheme string) []string {
	var raw []string

	// 1. Prefer any valid browser from Windows URL associations (including
	// Windows 11 UserChoiceLatest and the sibling http/https scheme).
	schemes := []string{"http", "https"}
	if strings.EqualFold(scheme, "https") {
		schemes = []string{"https", "http"}
	}
	for _, s := range schemes {
		for _, progID := range []string{
			readRegString(registry.CURRENT_USER, `Software\Microsoft\Windows\Shell\Associations\UrlAssociations\`+s+`\UserChoiceLatest\ProgId`, "ProgId"),
			readRegString(registry.CURRENT_USER, `Software\Microsoft\Windows\Shell\Associations\UrlAssociations\`+s+`\UserChoice`, "ProgId"),
		} {
			if exe := resolveProgIDExecutable(progID); exe != "" {
				raw = append(raw, exe)
			}
		}
	}

	// 2. Well-known modern browsers registered in Windows App Paths.
	wellKnownExes := []string{
		"msedge.exe",
		"chrome.exe",
		"firefox.exe",
		"brave.exe",
		"vivaldi.exe",
		"opera.exe",
	}
	for _, exeName := range wellKnownExes {
		subkey := `SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\` + exeName
		for _, item := range []struct {
			root   registry.Key
			access uint32
		}{
			{registry.CURRENT_USER, registry.QUERY_VALUE},
			{registry.LOCAL_MACHINE, registry.QUERY_VALUE},
			{registry.LOCAL_MACHINE, registry.QUERY_VALUE | registry.WOW64_32KEY},
		} {
			if cmd := readRegStringWithAccess(item.root, subkey, "", item.access); cmd != "" {
				if exe := extractCommandExecutable(cmd); exe != "" {
					raw = append(raw, exe)
				}
			}
		}
	}

	// 3. Standard filesystem locations for Edge/Chrome/Firefox/Brave in case
	// registry entries are missing or stripped.
	raw = append(raw, wellKnownBrowserPaths()...)

	// 4. Any other registered browsers under StartMenuInternet (e.g. Yandex,
	// 360, QQBrowser, Arc, Floorp).
	appendStartMenuBrowsers(&raw, registry.CURRENT_USER, registry.QUERY_VALUE)
	appendStartMenuBrowsers(&raw, registry.LOCAL_MACHINE, registry.QUERY_VALUE)
	appendStartMenuBrowsers(&raw, registry.LOCAL_MACHINE, registry.QUERY_VALUE|registry.WOW64_32KEY)

	deduped := dedupeBrowserPaths(raw)
	out := make([]string, 0, len(deduped))
	for _, exe := range deduped {
		if isExistingExecutableFile(exe) {
			out = append(out, exe)
		}
	}
	return out
}

func resolveProgIDExecutable(progID string) string {
	progID = strings.TrimSpace(progID)
	if progID == "" || strings.ContainsAny(progID, `\/`+"\x00") || strings.Contains(progID, "..") {
		return ""
	}
	cmd := readRegString(registry.CLASSES_ROOT, progID+`\shell\open\command`, "")
	return extractCommandExecutable(cmd)
}

func appendStartMenuBrowsers(dst *[]string, root registry.Key, access uint32) {
	k, err := registry.OpenKey(root, `SOFTWARE\Clients\StartMenuInternet`, registry.ENUMERATE_SUB_KEYS|access)
	if err != nil {
		return
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return
	}
	sort.Strings(names)
	var withHTTP, others []string
	for _, name := range names {
		if name == "" || strings.ContainsAny(name, `\/`+"\x00") {
			continue
		}
		base := `SOFTWARE\Clients\StartMenuInternet\` + name
		cmd := readRegStringWithAccess(root, base+`\shell\open\command`, "", access)
		exe := extractCommandExecutable(cmd)
		if exe == "" {
			continue
		}
		hasHTTP := readRegStringWithAccess(root, base+`\Capabilities\URLAssociations`, "http", access) != "" ||
			readRegStringWithAccess(root, base+`\Capabilities\URLAssociations`, "https", access) != ""
		if hasHTTP {
			withHTTP = append(withHTTP, exe)
		} else {
			others = append(others, exe)
		}
	}
	*dst = append(*dst, withHTTP...)
	*dst = append(*dst, others...)
}

func wellKnownBrowserPaths() []string {
	pf86 := strings.TrimSpace(os.Getenv("ProgramFiles(x86)"))
	pf := strings.TrimSpace(os.Getenv("ProgramFiles"))
	localApp := strings.TrimSpace(os.Getenv("LocalAppData"))

	type rel struct {
		base string
		path string
	}
	specs := []rel{
		{pf86, `Microsoft\Edge\Application\msedge.exe`},
		{pf, `Microsoft\Edge\Application\msedge.exe`},
		{localApp, `Microsoft\Edge\Application\msedge.exe`},
		{pf, `Google\Chrome\Application\chrome.exe`},
		{pf86, `Google\Chrome\Application\chrome.exe`},
		{localApp, `Google\Chrome\Application\chrome.exe`},
		{pf, `Mozilla Firefox\firefox.exe`},
		{pf86, `Mozilla Firefox\firefox.exe`},
		{pf, `BraveSoftware\Brave-Browser\Application\brave.exe`},
		{pf86, `BraveSoftware\Brave-Browser\Application\brave.exe`},
		{localApp, `BraveSoftware\Brave-Browser\Application\brave.exe`},
	}
	out := make([]string, 0, len(specs))
	for _, s := range specs {
		if s.base == "" {
			continue
		}
		if exe := extractCommandExecutable(filepath.Join(s.base, s.path)); exe != "" {
			out = append(out, exe)
		}
	}
	return out
}

func readRegString(root registry.Key, subkey, name string) string {
	return readRegStringWithAccess(root, subkey, name, registry.QUERY_VALUE)
}

func readRegStringWithAccess(root registry.Key, subkey, name string, access uint32) string {
	k, err := registry.OpenKey(root, subkey, access)
	if err != nil {
		return ""
	}
	defer k.Close()
	val, valType, err := k.GetStringValue(name)
	if err != nil {
		return ""
	}
	if valType == registry.EXPAND_SZ || strings.Contains(val, "%") {
		if expanded, err := registry.ExpandString(val); err == nil {
			val = expanded
		}
	}
	return strings.TrimSpace(val)
}

// extractCommandExecutable extracts a safe, absolute .exe path from a Windows
// registry shell\open\command string (quoted or unquoted, with or without args).
func extractCommandExecutable(command string) string {
	s := strings.TrimSpace(command)
	if s == "" {
		return ""
	}
	var candidate string
	if s[0] == '"' {
		end := strings.IndexByte(s[1:], '"')
		if end < 0 {
			return ""
		}
		candidate = strings.TrimSpace(s[1 : 1+end])
	} else {
		lower := strings.ToLower(s)
		searchFrom := 0
		for {
			idx := strings.Index(lower[searchFrom:], ".exe")
			if idx < 0 {
				break
			}
			end := searchFrom + idx + 4
			if end == len(s) || s[end] == ' ' || s[end] == '\t' {
				candidate = strings.TrimSpace(s[:end])
				break
			}
			searchFrom = end
		}
		if candidate == "" {
			if sp := strings.IndexAny(s, " \t"); sp >= 0 {
				candidate = s[:sp]
			} else {
				candidate = s
			}
		}
	}
	if candidate == "" || strings.ContainsAny(candidate, "\x00\r\n") {
		return ""
	}
	// Require a local drive-letter path (e.g. C:\...) to reject relative paths,
	// drive-relative paths, device paths (\\?\), and UNC shares (\\server\share).
	cleaned := filepath.Clean(candidate)
	if !isLocalDrivePath(cleaned) {
		return ""
	}
	if !strings.EqualFold(filepath.Ext(cleaned), ".exe") {
		return ""
	}
	if isDisallowedBrowserExe(cleaned) {
		return ""
	}
	return cleaned
}

func isLocalDrivePath(p string) bool {
	if len(p) < 3 {
		return false
	}
	drive := p[0]
	isAlpha := (drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z')
	return isAlpha && p[1] == ':' && p[2] == '\\'
}

func isDisallowedBrowserExe(path string) bool {
	switch strings.ToLower(filepath.Base(path)) {
	case "iexplore.exe",
		"cmd.exe",
		"powershell.exe",
		"pwsh.exe",
		"wscript.exe",
		"cscript.exe",
		"mshta.exe",
		"rundll32.exe",
		"explorer.exe":
		return true
	default:
		return false
	}
}

func dedupeBrowserPaths(paths []string) []string {
	seen := make(map[string]struct{}, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if p == "" {
			continue
		}
		key := strings.ToLower(filepath.Clean(p))
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, filepath.Clean(p))
	}
	return out
}

func isExistingExecutableFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	// Accept regular files as well as Windows Store / MSIX app execution aliases
	// (which Go reports with ModeIrregular), while rejecting pipes/sockets/devices.
	return info.Mode()&(os.ModeNamedPipe|os.ModeSocket|os.ModeDevice) == 0
}

func encodeClipboardUTF16(text string) []uint16 {
	u16 := utf16.Encode([]rune(strings.ReplaceAll(text, "\x00", "")))
	return append(u16, 0)
}

func copyTextToClipboard(text string) bool {
	if text == "" {
		return false
	}
	// Win32 requires CloseClipboard to run on the same OS thread as OpenClipboard.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	data := encodeClipboardUTF16(text)
	byteLen := uintptr(len(data) * 2)

	opened := false
	for i := 0; i < 3; i++ {
		if r, _, _ := procOpenClipboard.Call(0); r != 0 {
			opened = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !opened {
		return false
	}
	defer procCloseClipboard.Call()

	if r, _, _ := procEmptyClipboard.Call(); r == 0 {
		return false
	}
	hMem, _, _ := procGlobalAlloc.Call(gmemMoveable, byteLen)
	if hMem == 0 {
		return false
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return false
	}
	_, _, _ = procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&data[0])), byteLen)
	runtime.KeepAlive(data)
	_, _, _ = procGlobalUnlock.Call(hMem)

	if r, _, _ := procSetClipboardData.Call(cfUnicodeText, hMem); r == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return false
	}
	// Ownership of hMem transfers to the OS once SetClipboardData succeeds.
	return true
}
