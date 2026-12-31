//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"linkport/internal/contract"
	"linkport/internal/desktop"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procGetModuleHandleW    = kernel32.NewProc("GetModuleHandleW")
	procRegisterClassExW    = user32.NewProc("RegisterClassExW")
	procCreateWindowExW     = user32.NewProc("CreateWindowExW")
	procDestroyWindow       = user32.NewProc("DestroyWindow")
	procDefWindowProcW      = user32.NewProc("DefWindowProcW")
	procGetMessageW         = user32.NewProc("GetMessageW")
	procTranslateMessage    = user32.NewProc("TranslateMessage")
	procDispatchMessageW    = user32.NewProc("DispatchMessageW")
	procPostMessageW        = user32.NewProc("PostMessageW")
	procPostQuitMessage     = user32.NewProc("PostQuitMessage")
	procRegisterWindowMsgW  = user32.NewProc("RegisterWindowMessageW")
	procCreatePopupMenu     = user32.NewProc("CreatePopupMenu")
	procAppendMenuW         = user32.NewProc("AppendMenuW")
	procDestroyMenu         = user32.NewProc("DestroyMenu")
	procTrackPopupMenu      = user32.NewProc("TrackPopupMenu")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	procGetCursorPos        = user32.NewProc("GetCursorPos")
	procGetSystemMetrics    = user32.NewProc("GetSystemMetrics")
	procCreateIconIndirect  = user32.NewProc("CreateIconIndirect")
	procDestroyIcon         = user32.NewProc("DestroyIcon")
	procMessageBoxW         = user32.NewProc("MessageBoxW")
	procShellNotifyIconW    = shell32.NewProc("Shell_NotifyIconW")
	procCreateDIBSection    = gdi32.NewProc("CreateDIBSection")
	procCreateBitmap        = gdi32.NewProc("CreateBitmap")
	procDeleteObject        = gdi32.NewProc("DeleteObject")
)

const (
	wmNull           = 0x0000
	wmDestroy        = 0x0002
	wmQueryEndSess   = 0x0011
	wmEndSession     = 0x0016
	wmCommand        = 0x0111
	wmPowerBroadcast = 0x0218
	wmLButtonUp      = 0x0202
	wmRButtonUp      = 0x0205
	wmUser           = 0x0400
	wmTrayCallback   = wmUser + 1
	wmTrayUpdate     = wmUser + 2
	wmTrayOpenURL    = wmUser + 3
	wmTrayQuit       = wmUser + 4

	pbtApmResumeSuspend   = 0x0007
	pbtApmResumeAutomatic = 0x0012

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	mfString    = 0x00000000
	mfSeparator = 0x00000800
	mfGrayed    = 0x00000001
	mfChecked   = 0x00000008

	tpmRightButton = 0x0002
	tpmBottomAlign = 0x0020
	tpmReturnCmd   = 0x0100

	smCxSmIcon = 49
	smCySmIcon = 50

	biRGB        = 0
	dibRGBColors = 0

	mbOK          = 0x00000000
	mbYesNo       = 0x00000004
	mbIconError   = 0x00000010
	mbIconWarning = 0x00000030
	mbIconInfo    = 0x00000040
	idYes         = 6

	cmdOpen        = 1001
	cmdReconnect   = 1002
	cmdPause       = 1003
	cmdAutostart   = 1004
	cmdOpenLogs    = 1005
	cmdCheckUpdate = 1006
	cmdLogout      = 1007
	cmdExit        = 1008
)

type winGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     windows.Handle
	hIcon         windows.Handle
	hCursor       windows.Handle
	hbrBackground windows.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       windows.Handle
}

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             windows.Handle
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            windows.Handle
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         winGUID
	hBalloonIcon     windows.Handle
}

type winPoint struct {
	X int32
	Y int32
}

type winMsg struct {
	hwnd     windows.Handle
	message  uint32
	wParam   uintptr
	lParam   uintptr
	time     uint32
	pt       winPoint
	lPrivate uint32
}

type bitmapInfoHeader struct {
	biSize          uint32
	biWidth         int32
	biHeight        int32
	biPlanes        uint16
	biBitCount      uint16
	biCompression   uint32
	biSizeImage     uint32
	biXPelsPerMeter int32
	biYPelsPerMeter int32
	biClrUsed       uint32
	biClrImportant  uint32
}

type iconInfo struct {
	fIcon    uint32
	xHotspot uint32
	yHotspot uint32
	hbmMask  windows.Handle
	hbmColor windows.Handle
}

type winTray struct {
	ctx            context.Context
	app            *desktop.App
	host           string
	autostart      desktop.AutostartController
	taskbarCreated uint32
	icons          map[desktop.TrayColor]windows.Handle

	mu            sync.Mutex
	hwnd          windows.Handle
	openRequested bool
	summary       desktop.Summary
	lastOpenClick time.Time
	iconAdded     bool
	updateBusy    atomic.Bool
	openAlertBusy atomic.Bool
}

var (
	activeTrayMu sync.Mutex
	activeTray   *winTray
)

func showMessageBox(title, msg string, flags uintptr) uintptr {
	t, _ := windows.UTF16PtrFromString(title)
	m, _ := windows.UTF16PtrFromString(msg)
	ret, _, _ := procMessageBoxW.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), flags)
	return ret
}

func showFatalError(title, msg string) {
	showMessageBox(title, msg, mbOK|mbIconError)
}

func runPlatform(ctx context.Context, cancel context.CancelFunc, app *desktop.App, host string, autostart desktop.AutostartController, openInitial bool, onReady func()) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	tray := &winTray{
		ctx:       ctx,
		app:       app,
		host:      host,
		autostart: autostart,
		summary:   app.Summary(),
		icons:     make(map[desktop.TrayColor]windows.Handle, 4),
	}

	// Pre-create and reuse all 4 DPI-aware colored HICONs to guarantee zero GDI handle leaks.
	size := int(getSystemMetric(smCxSmIcon))
	if size < 16 || size > 64 {
		size = 16
	}
	tray.icons[desktop.TrayGreen] = createBadgeIcon(size, [4]byte{0x43, 0x4f, 0x14, 0xff}, [4]byte{0x8c, 0xff, 0xd2, 0xff})  // deep emerald + lime
	tray.icons[desktop.TrayYellow] = createBadgeIcon(size, [4]byte{0x18, 0x62, 0x99, 0xff}, [4]byte{0x95, 0xe8, 0xff, 0xff}) // amber + bright yellow
	tray.icons[desktop.TrayRed] = createBadgeIcon(size, [4]byte{0x2b, 0x24, 0x9c, 0xff}, [4]byte{0xd4, 0xd8, 0xff, 0xff})    // crimson + light rose
	tray.icons[desktop.TrayGray] = createBadgeIcon(size, [4]byte{0x57, 0x5d, 0x55, 0xff}, [4]byte{0xe8, 0xee, 0xe9, 0xff})   // slate gray + off-white
	defer func() {
		for _, h := range tray.icons {
			if h != 0 {
				_, _, _ = procDestroyIcon.Call(uintptr(h))
			}
		}
	}()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	className, err := windows.UTF16PtrFromString("LinkPortTrayWindowClass")
	if err != nil {
		return err
	}
	windowTitle, _ := windows.UTF16PtrFromString("LinkPort")
	tbMsgName, _ := windows.UTF16PtrFromString("TaskbarCreated")
	tbMsg, _, _ := procRegisterWindowMsgW.Call(uintptr(unsafe.Pointer(tbMsgName)))
	tray.taskbarCreated = uint32(tbMsg)

	activeTrayMu.Lock()
	activeTray = tray
	activeTrayMu.Unlock()
	defer func() {
		activeTrayMu.Lock()
		if activeTray == tray {
			activeTray = nil
		}
		activeTrayMu.Unlock()
	}()

	wndProc := windows.NewCallback(trayWndProc)
	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   wndProc,
		hInstance:     windows.Handle(hInst),
		hIcon:         tray.icons[desktop.TrayGreen],
		hIconSm:       tray.icons[desktop.TrayGreen],
		lpszClassName: className,
	}
	if r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return fmt.Errorf("register window class: %w", err)
	}

	// Real hidden top-level window (parent=0, NOT HWND_MESSAGE) so Windows delivers
	// TaskbarCreated, WM_POWERBROADCAST, WM_QUERYENDSESSION, and WM_ENDSESSION.
	hwnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(windowTitle)),
		0,
		0, 0, 0, 0,
		0, 0,
		hInst,
		0,
	)
	if hwnd == 0 {
		return fmt.Errorf("create tray window: %w", err)
	}
	winHandle := windows.Handle(hwnd)
	tray.mu.Lock()
	tray.hwnd = winHandle
	queuedOpen := tray.openRequested
	tray.openRequested = false
	tray.mu.Unlock()
	defer func() {
		activeTrayMu.Lock()
		if activeTray == tray {
			activeTray = nil
		}
		activeTrayMu.Unlock()
		tray.removeIcon(winHandle)
		tray.mu.Lock()
		tray.hwnd = 0
		tray.mu.Unlock()
		_, _, _ = procDestroyWindow.Call(hwnd)
	}()

	tray.addIconWithRetry()
	if onReady != nil {
		onReady()
	}

	// Bridge context cancellation (e.g. Web UI "exit" or signal) into Win32 message loop.
	go func() {
		<-ctx.Done()
		tray.mu.Lock()
		h := tray.hwnd
		tray.mu.Unlock()
		if h != 0 {
			_, _, _ = procPostMessageW.Call(uintptr(h), wmTrayQuit, 0, 0)
		}
	}()

	if openInitial || queuedOpen {
		tray.openConsole()
	}

	var m winMsg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		signed := int32(ret)
		if signed <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	cancel()
	return nil
}

func notifyTraySummary(s desktop.Summary) {
	activeTrayMu.Lock()
	t := activeTray
	activeTrayMu.Unlock()
	if t == nil {
		return
	}
	t.mu.Lock()
	t.summary = s
	hwnd := t.hwnd
	t.mu.Unlock()
	if hwnd != 0 {
		_, _, _ = procPostMessageW.Call(uintptr(hwnd), wmTrayUpdate, 0, 0)
	}
}

func requestTrayOpenConsole() {
	activeTrayMu.Lock()
	t := activeTray
	activeTrayMu.Unlock()
	if t == nil {
		return
	}
	t.mu.Lock()
	hwnd := t.hwnd
	if hwnd == 0 {
		t.openRequested = true
	}
	t.mu.Unlock()
	if hwnd != 0 {
		_, _, _ = procPostMessageW.Call(uintptr(hwnd), wmTrayOpenURL, 0, 0)
	}
}

func (t *winTray) buildNID(hwnd windows.Handle, s desktop.Summary) notifyIconDataW {
	icon := t.icons[s.Color]
	if icon == 0 {
		icon = t.icons[desktop.TrayGray]
	}
	nid := notifyIconDataW{
		cbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:             hwnd,
		uID:              1,
		uFlags:           nifMessage | nifIcon | nifTip,
		uCallbackMessage: wmTrayCallback,
		hIcon:            icon,
	}
	tip := s.Tooltip
	if tip == "" {
		tip = "LinkPort " + contract.Version
	}
	utf16, _ := windows.UTF16FromString(tip)
	if len(utf16) > len(nid.szTip) {
		utf16 = utf16[:len(nid.szTip)-1]
		utf16 = append(utf16, 0)
	}
	copy(nid.szTip[:], utf16)
	return nid
}

func (t *winTray) addIconWithRetry() {
	t.mu.Lock()
	hwnd := t.hwnd
	s := t.summary
	t.mu.Unlock()
	if hwnd == 0 {
		return
	}
	nid := t.buildNID(hwnd, s)
	for i := 0; i < 5; i++ {
		if r, _, _ := procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid))); r != 0 {
			t.mu.Lock()
			t.iconAdded = true
			t.mu.Unlock()
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (t *winTray) updateIcon() {
	t.mu.Lock()
	hwnd := t.hwnd
	s := t.summary
	added := t.iconAdded
	t.mu.Unlock()
	if hwnd == 0 {
		return
	}
	nid := t.buildNID(hwnd, s)
	if !added {
		t.addIconWithRetry()
		return
	}
	if r, _, _ := procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid))); r == 0 {
		t.addIconWithRetry()
	}
}

func (t *winTray) removeIcon(hwnd windows.Handle) {
	if hwnd == 0 {
		return
	}
	nid := notifyIconDataW{
		cbSize: uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:   hwnd,
		uID:    1,
	}
	_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func (t *winTray) openConsole() {
	t.mu.Lock()
	now := time.Now()
	if now.Sub(t.lastOpenClick) < 500*time.Millisecond {
		t.mu.Unlock()
		return
	}
	t.lastOpenClick = now
	t.mu.Unlock()
	url := t.app.LaunchURL(t.host)
	go t.launchBrowserURL(url, true)
}

func (t *winTray) launchBrowserURL(rawURL string, isConsole bool) {
	label := "网页链接"
	if isConsole {
		label = "本地控制台"
	}
	fallbackExe, err := openBrowserURL(rawURL)
	if err == nil {
		if fallbackExe != "" {
			t.app.Logf("系统默认浏览器打开失败，已自动使用备用浏览器（%s）打开%s（%s）", filepath.Base(fallbackExe), label, redactURLForLog(rawURL))
		}
		return
	}
	if errors.Is(err, windows.ERROR_CANCELLED) {
		return
	}
	t.app.Logf("打开%s失败（%s）：%v", label, redactURLForLog(rawURL), err)
	if t.ctx != nil && t.ctx.Err() != nil {
		return
	}

	copied := copyTextToClipboard(rawURL)
	if !t.openAlertBusy.CompareAndSwap(false, true) {
		return
	}
	defer t.openAlertBusy.Store(false)

	var msg string
	if isConsole {
		if copied {
			msg = fmt.Sprintf("无法自动打开本地控制台（%v）。\n\n已将控制台一次性链接复制到剪贴板（30 秒内有效），请手动粘贴到浏览器地址栏打开；如已过期请再次点击托盘图标重新生成。\n\n建议在 Windows「设置 → 应用 → 默认应用」中重新设置默认浏览器。", err)
		} else {
			msg = fmt.Sprintf("无法自动打开本地控制台（%v），且复制到剪贴板失败。\n\n请手动在浏览器打开以下一次性链接（30 秒内有效）：\n%s\n\n建议在 Windows「设置 → 应用 → 默认应用」中重新设置默认浏览器。", err, rawURL)
		}
	} else {
		if copied {
			msg = fmt.Sprintf("无法自动打开下载页面（%v）。\n\n已将链接复制到剪贴板，请手动粘贴到浏览器地址栏打开：\n%s\n\n建议在 Windows「设置 → 应用 → 默认应用」中重新设置默认浏览器。", err, rawURL)
		} else {
			msg = fmt.Sprintf("无法自动打开下载页面（%v）。\n\n请手动在浏览器打开以下链接：\n%s\n\n建议在 Windows「设置 → 应用 → 默认应用」中重新设置默认浏览器。", err, rawURL)
		}
	}
	showMessageBox("LinkPort 无法自动打开浏览器", msg, mbOK|mbIconWarning)
}

func (t *winTray) openFolder(dir string) {
	err := openFolderPath(dir)
	if err == nil || errors.Is(err, windows.ERROR_CANCELLED) {
		return
	}
	t.app.Logf("打开日志目录失败（%s）：%v", dir, err)
	if t.ctx != nil && t.ctx.Err() != nil {
		return
	}
	if !t.openAlertBusy.CompareAndSwap(false, true) {
		return
	}
	defer t.openAlertBusy.Store(false)
	showMessageBox("LinkPort 打开日志目录失败", fmt.Sprintf("无法自动打开日志目录（%v）。\n\n目录路径：%s", err, dir), mbOK|mbIconWarning)
}

func (t *winTray) showContextMenu() {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)

	t.mu.Lock()
	s := t.summary
	t.mu.Unlock()

	autoOn := false
	var autoErr error
	if t.autostart != nil && t.autostart.Supported() {
		autoOn, autoErr = t.autostart.Enabled()
	}

	appendMenuItem(menu, mfString|mfGrayed, 0, "LinkPort "+contract.Version+" · "+s.Headline)
	appendMenuItem(menu, mfSeparator, 0, "")
	appendMenuItem(menu, mfString, cmdOpen, "打开控制台")
	appendMenuItem(menu, mfString, cmdReconnect, "立即重连全部")
	if s.Paused {
		appendMenuItem(menu, mfString, cmdPause, "恢复自动挂机")
	} else {
		appendMenuItem(menu, mfString, cmdPause, "暂停全部隧道")
	}
	appendMenuItem(menu, mfSeparator, 0, "")
	autoFlags := uint32(mfString)
	if autoOn {
		autoFlags |= mfChecked
	}
	appendMenuItem(menu, autoFlags, cmdAutostart, "开机自动启动")
	if s.Updating {
		appendMenuItem(menu, mfString|mfGrayed, 0, "正在下载并更新...")
	} else if s.UpdateAvailable != "" {
		appendMenuItem(menu, mfString, cmdCheckUpdate, "发现新版本 "+s.UpdateAvailable+"（点击更新）")
	} else {
		appendMenuItem(menu, mfString, cmdCheckUpdate, "检查更新")
	}
	if t.app.LogDir() != "" {
		appendMenuItem(menu, mfString, cmdOpenLogs, "打开日志目录")
	}
	appendMenuItem(menu, mfSeparator, 0, "")
	if s.Authenticated || s.DeviceBound {
		appendMenuItem(menu, mfString, cmdLogout, "退出登录并解绑设备")
	}
	appendMenuItem(menu, mfString, cmdExit, "退出 LinkPort")

	t.mu.Lock()
	hwnd := t.hwnd
	t.mu.Unlock()
	if hwnd == 0 {
		return
	}
	var pt winPoint
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(uintptr(hwnd))
	cmd, _, _ := procTrackPopupMenu.Call(
		menu,
		tpmRightButton|tpmBottomAlign|tpmReturnCmd,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		uintptr(hwnd),
		0,
	)
	_, _, _ = procPostMessageW.Call(uintptr(hwnd), wmNull, 0, 0)

	switch uint32(cmd) {
	case cmdOpen:
		t.openConsole()
	case cmdReconnect:
		go t.app.ReconnectAll()
	case cmdPause:
		if s.Paused {
			go t.app.ResumeAll()
		} else {
			go t.app.PauseAll()
		}
	case cmdAutostart:
		if autoErr != nil {
			showMessageBox("LinkPort 开机自启", "读取开机自启状态失败："+autoErr.Error(), mbOK|mbIconWarning)
			break
		}
		go func() {
			if err := t.app.SetLaunchOnStartup(!autoOn); err != nil {
				showMessageBox("LinkPort 开机自启", err.Error(), mbOK|mbIconWarning)
			}
		}()
	case cmdOpenLogs:
		if dir := t.app.LogDir(); dir != "" {
			go t.openFolder(dir)
		}
	case cmdCheckUpdate:
		go t.handleCheckUpdate()
	case cmdLogout:
		if showMessageBox("LinkPort 退出登录", "退出登录将停止全部隧道并解绑本机设备，确认继续？", mbYesNo|mbIconWarning) == idYes {
			go func() {
				if warning := t.app.Logout(t.ctx).Warning(); warning != "" {
					showMessageBox("LinkPort 退出登录", warning, mbOK|mbIconWarning)
				}
			}()
		}
	case cmdExit:
		_, _, _ = procPostQuitMessage.Call(0)
	}
}

func (t *winTray) handleCheckUpdate() {
	if !t.updateBusy.CompareAndSwap(false, true) {
		return
	}
	defer t.updateBusy.Store(false)

	ctx := t.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	st := t.app.CheckUpdate(ctx, true)
	if ctx.Err() != nil {
		return
	}
	switch {
	case st.State == "checking":
		showMessageBox("LinkPort 检查更新", "正在检查更新，请稍候...", mbOK|mbIconInfo)
		return
	case st.State == "downloading" || st.State == "restarting":
		showMessageBox("LinkPort 检查更新", "更新正在后台进行中，完成后会自动重启。", mbOK|mbIconInfo)
		return
	case st.State == "error" && !st.Available:
		showMessageBox("LinkPort 检查更新", st.Error, mbOK|mbIconWarning)
		return
	case !st.Available:
		showMessageBox("LinkPort 检查更新", "当前已是最新版本（"+st.CurrentVersion+"）。", mbOK|mbIconInfo)
		return
	}

	if !st.CanSelfUpdate {
		prompt := fmt.Sprintf("发现新版本 %s（当前 %s）。\n\n是否打开浏览器前往控制台下载安装包？", st.LatestVersion, st.CurrentVersion)
		if showMessageBox("LinkPort 发现新版本", prompt, mbYesNo|mbIconInfo) == idYes && st.DownloadURL != "" {
			t.launchBrowserURL(st.DownloadURL, false)
		}
		return
	}

	sizeMB := float64(st.Size) / (1024 * 1024)
	prompt := fmt.Sprintf("发现新版本 %s（当前 %s，约 %.1f MB）。\n\n是否立即下载、校验 SHA-256 并自动重启更新？\n更新期间隧道会断开。重启后仅已绑定设备且启用后台自启的隧道会自动恢复，临时登录和临时映射需手动重连。", st.LatestVersion, st.CurrentVersion, sizeMB)
	if showMessageBox("LinkPort 发现新版本", prompt, mbYesNo|mbIconInfo) != idYes || ctx.Err() != nil {
		return
	}
	if _, err := t.app.StartUpdateWithExpect(false, st.LatestVersion, st.SHA256); err != nil {
		if ctx.Err() != nil || errors.Is(err, context.Canceled) {
			return
		}
		fallback := fmt.Sprintf("%s\n\n是否改为打开控制台手动下载新版？", err.Error())
		if showMessageBox("LinkPort 更新失败", fallback, mbYesNo|mbIconWarning) == idYes && st.DownloadURL != "" {
			t.launchBrowserURL(st.DownloadURL, false)
		}
		return
	}
	if done := t.app.WaitUpdate(); done != nil {
		var err error
		select {
		case err = <-done:
		case <-ctx.Done():
			return
		}
		if err != nil && !errors.Is(err, context.Canceled) && ctx.Err() == nil {
			fallback := fmt.Sprintf("%s\n\n是否改为打开控制台手动下载新版？", err.Error())
			if showMessageBox("LinkPort 更新失败", fallback, mbYesNo|mbIconWarning) == idYes && st.DownloadURL != "" {
				t.launchBrowserURL(st.DownloadURL, false)
			}
		}
	}
}

func appendMenuItem(menu uintptr, flags uint32, id uintptr, text string) {
	if flags&mfSeparator != 0 {
		_, _, _ = procAppendMenuW.Call(menu, uintptr(flags), 0, 0)
		return
	}
	ptr, _ := windows.UTF16PtrFromString(text)
	_, _, _ = procAppendMenuW.Call(menu, uintptr(flags), id, uintptr(unsafe.Pointer(ptr)))
}

func trayWndProc(hwnd windows.Handle, msg uint32, wParam, lParam uintptr) uintptr {
	activeTrayMu.Lock()
	t := activeTray
	activeTrayMu.Unlock()

	if t != nil {
		if t.taskbarCreated != 0 && msg == t.taskbarCreated {
			t.addIconWithRetry()
			return 0
		}
		switch msg {
		case wmTrayCallback:
			switch uint32(lParam) {
			case wmLButtonUp:
				t.openConsole()
			case wmRButtonUp:
				t.showContextMenu()
			}
			return 0
		case wmTrayUpdate:
			t.updateIcon()
			return 0
		case wmTrayOpenURL:
			t.openConsole()
			return 0
		case wmTrayQuit:
			_, _, _ = procPostQuitMessage.Call(0)
			return 0
		case wmPowerBroadcast:
			if wParam == pbtApmResumeAutomatic || wParam == pbtApmResumeSuspend {
				t.app.OnPowerResume()
			}
			return 1
		case wmQueryEndSess:
			// Never block Windows shutdown/logoff waiting for network release.
			return 1
		case wmEndSession:
			if wParam != 0 {
				_, _, _ = procPostQuitMessage.Call(0)
			}
			return 0
		case wmDestroy:
			_, _, _ = procPostQuitMessage.Call(0)
			return 0
		}
	}
	ret, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(msg), wParam, lParam)
	return ret
}

func getSystemMetric(idx int) int32 {
	r, _, _ := procGetSystemMetrics.Call(uintptr(idx))
	return int32(r)
}

// createBadgeIcon generates a crisp rounded-square BGRA icon with a bold "LP"
// monogram at native system small-icon DPI, freeing temporary GDI bitmaps immediately.
func createBadgeIcon(size int, bgBGRA, fgBGRA [4]byte) windows.Handle {
	bmi := bitmapInfoHeader{
		biSize:        uint32(unsafe.Sizeof(bitmapInfoHeader{})),
		biWidth:       int32(size),
		biHeight:      -int32(size), // top-down DIB
		biPlanes:      1,
		biBitCount:    32,
		biCompression: biRGB,
	}
	var bits unsafe.Pointer
	hColor, _, _ := procCreateDIBSection.Call(0, uintptr(unsafe.Pointer(&bmi)), dibRGBColors, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if hColor == 0 || bits == nil {
		return 0
	}
	defer procDeleteObject.Call(hColor)

	pixels := unsafe.Slice((*byte)(bits), size*size*4)
	radius := float64(size) * 0.24
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if !inRoundedSquare(float64(x)+0.5, float64(y)+0.5, float64(size), radius) {
				continue
			}
			off := (y*size + x) * 4
			if isLPGlyph(float64(x)/float64(size), float64(y)/float64(size)) {
				pixels[off+0] = fgBGRA[0]
				pixels[off+1] = fgBGRA[1]
				pixels[off+2] = fgBGRA[2]
				pixels[off+3] = fgBGRA[3]
			} else {
				pixels[off+0] = bgBGRA[0]
				pixels[off+1] = bgBGRA[1]
				pixels[off+2] = bgBGRA[2]
				pixels[off+3] = bgBGRA[3]
			}
		}
	}

	// Empty monochrome mask (alpha channel controls transparency on 32bpp icons).
	maskBytes := make([]byte, ((size+15)/16)*2*size)
	hMask, _, _ := procCreateBitmap.Call(uintptr(size), uintptr(size), 1, 1, uintptr(unsafe.Pointer(&maskBytes[0])))
	if hMask == 0 {
		return 0
	}
	defer procDeleteObject.Call(hMask)

	ii := iconInfo{
		fIcon:    1,
		hbmMask:  windows.Handle(hMask),
		hbmColor: windows.Handle(hColor),
	}
	hIcon, _, _ := procCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	return windows.Handle(hIcon)
}

func inRoundedSquare(x, y, size, r float64) bool {
	if x < r && y < r {
		dx, dy := x-r, y-r
		return dx*dx+dy*dy <= r*r
	}
	if x > size-r && y < r {
		dx, dy := x-(size-r), y-r
		return dx*dx+dy*dy <= r*r
	}
	if x < r && y > size-r {
		dx, dy := x-r, y-(size-r)
		return dx*dx+dy*dy <= r*r
	}
	if x > size-r && y > size-r {
		dx, dy := x-(size-r), y-(size-r)
		return dx*dx+dy*dy <= r*r
	}
	return true
}

func isLPGlyph(u, v float64) bool {
	// Letter "L" on the left half (x: 0.18..0.46, y: 0.22..0.78).
	if u >= 0.18 && u <= 0.30 && v >= 0.22 && v <= 0.78 {
		return true
	}
	if u >= 0.18 && u <= 0.46 && v >= 0.66 && v <= 0.78 {
		return true
	}
	// Letter "P" on the right half (x: 0.54..0.84, y: 0.22..0.78).
	if u >= 0.54 && u <= 0.66 && v >= 0.22 && v <= 0.78 {
		return true
	}
	if u >= 0.54 && u <= 0.82 && v >= 0.22 && v <= 0.34 {
		return true
	}
	if u >= 0.54 && u <= 0.82 && v >= 0.46 && v <= 0.58 {
		return true
	}
	if u >= 0.72 && u <= 0.84 && v >= 0.22 && v <= 0.58 {
		return true
	}
	return false
}
