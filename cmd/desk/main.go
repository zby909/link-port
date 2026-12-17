package main

import (
	"context"
	"errors"
	"flag"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"linkport/internal/contract"
	"linkport/internal/desktop"
	"linkport/internal/web"
)

var portalURL = contract.ControlURL

func main() {
	var customPortal string
	var noOpen bool
	var minimized bool
	flag.StringVar(&customPortal, "portal", "", "HTTPS portal URL (overrides LINKPORT_PORTAL)")
	flag.BoolVar(&noOpen, "no-open", false, "do not automatically launch browser")
	flag.BoolVar(&minimized, "minimized", false, "start silently in system tray without opening browser")
	flag.Parse()

	target := strings.TrimSpace(customPortal)
	if target == "" {
		target = strings.TrimSpace(os.Getenv("LINKPORT_PORTAL"))
	}
	if target == "" {
		target = portalURL
	}
	normalizedPortal, err := contract.ValidatePortalURL(target, false)
	if err != nil {
		showFatalError("LinkPort 启动失败", err.Error())
		os.Exit(1)
	}

	inst, alreadyRunning, err := acquireSingleInstance(requestTrayOpenConsole)
	if err != nil {
		showFatalError("LinkPort 启动失败", "无法初始化单实例锁："+err.Error())
		os.Exit(1)
	}
	if alreadyRunning {
		// Existing instance has been signaled to open the console in the browser.
		return
	}
	defer inst.Close()

	if exe, exeErr := os.Executable(); exeErr == nil {
		go desktop.CleanupStagedUpdates(exe)
	}

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		showFatalError("LinkPort 启动失败", "无法监听本机回环端口："+err.Error())
		os.Exit(1)
	}
	tcpAddr := listener.Addr().(*net.TCPAddr)
	host := listener.Addr().String()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	autostart := newAutostart(normalizedPortal)
	app := desktop.NewApp(desktop.Options{
		PortalURL:       normalizedPortal,
		DataDir:         desktop.DefaultDataDir(),
		ConsolePort:     tcpAddr.Port,
		TrayMode:        runtime.GOOS == "windows",
		Autostart:       autostart,
		OnSummaryChange: notifyTraySummary,
		OnQuit:          cancel,
	})

	handler := web.Handler(app)
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host != host {
				http.Error(w, "invalid host", http.StatusForbidden)
				return
			}
			handler.ServeHTTP(w, r)
		}),
	}
	go func() {
		if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			cancel()
		}
	}()

	app.Start(ctx)
	openInitial := !noOpen && !minimized
	if err := runPlatform(ctx, cancel, app, host, autostart, openInitial); err != nil {
		showFatalError("LinkPort 托盘初始化失败", err.Error())
	}

	app.Shutdown()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = srv.Shutdown(shutCtx)
	shutCancel()

	if pending := app.PendingUpdate(); pending != nil {
		// Release the single-instance lock before launching the updated binary
		// so the new process becomes the active instance immediately.
		inst.Close()
		if err := desktop.ApplyStagedUpdate(pending); err != nil {
			showFatalError("LinkPort 更新失败", err.Error()+"\n\n你可以手动登录控制台重新下载新版。")
			return
		}
		var args []string
		if strings.TrimSpace(customPortal) != "" {
			args = append(args, "-portal", normalizedPortal)
		}
		if !pending.OpenConsole {
			args = append(args, "-minimized")
		}
		cmd := exec.Command(pending.Target, args...)
		cmd.Stdin = nil
		cmd.Stdout = nil
		cmd.Stderr = nil
		if err := cmd.Start(); err != nil {
			desktop.RollbackStagedUpdate(pending)
			showFatalError("LinkPort 更新失败", "已自动回滚到原版本，无法启动新版程序："+err.Error())
		}
	}
}
