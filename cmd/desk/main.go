package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"linkport/internal/contract"
	"linkport/internal/desktop"
	"linkport/internal/web"
)

var portalURL = contract.ControlURL

func formatRollbackNotice(cause string, rbErr error, backupPath string) string {
	if rbErr == nil {
		return "已自动回滚到原版本：" + cause
	}
	return fmt.Sprintf("更新失败（%s），且自动回滚失败（%v）。\n\n原版本备份保留在：%s\n请手动将其改回原程序名，或登录控制台重新下载。", cause, rbErr, backupPath)
}

func envWithVar(base []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(base)+1)
	for _, kv := range base {
		if strings.HasPrefix(kv, prefix) {
			continue
		}
		if runtime.GOOS == "windows" && len(kv) >= len(prefix) && strings.EqualFold(kv[:len(prefix)], prefix) {
			continue
		}
		out = append(out, kv)
	}
	return append(out, prefix+value)
}

func main() {
	exePath, _ := os.Executable()
	updateTx := strings.TrimSpace(os.Getenv(desktop.EnvUpdateTx))
	_ = os.Unsetenv(desktop.EnvUpdateTx)
	var readyReported atomic.Bool

	failStartup := func(title, msg string) {
		// When spawned by the updater parent, report fatal pre-ready errors via
		// the update fail marker and exit immediately instead of blocking on a
		// modal MessageBoxW (which would outlast the parent's rollback timeout).
		if updateTx != "" && !readyReported.Load() {
			desktop.ReportUpdateStartFailure(exePath, updateTx, title+"："+msg)
			fmt.Fprintf(os.Stderr, "%s: %s\n", title, msg)
			os.Exit(1)
		}
		showFatalError(title, msg)
		os.Exit(1)
	}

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
		failStartup("LinkPort 启动失败", err.Error())
	}

	inst, alreadyRunning, err := acquireSingleInstance(requestTrayOpenConsole)
	if err != nil {
		failStartup("LinkPort 启动失败", "无法初始化单实例锁："+err.Error())
	}
	if alreadyRunning {
		if updateTx != "" {
			failStartup("LinkPort 启动失败", "检测到另一个 LinkPort 实例正在运行")
		}
		// Existing instance has been signaled to open the console in the browser.
		return
	}
	defer inst.Close()

	dataDir := desktop.DefaultDataDir()

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		failStartup("LinkPort 启动失败", "无法监听本机回环端口："+err.Error())
	}
	tcpAddr := listener.Addr().(*net.TCPAddr)
	host := listener.Addr().String()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	autostart := newAutostart(normalizedPortal)
	app := desktop.NewApp(desktop.Options{
		PortalURL:       normalizedPortal,
		DataDir:         dataDir,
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

	var readyOnce sync.Once
	onReady := func() {
		readyOnce.Do(func() {
			readyReported.Store(true)
			if exePath != "" {
				go desktop.MarkUpdateReadyAndCleanup(exePath, updateTx)
			}
		})
	}

	app.Start(ctx)
	openInitial := !noOpen && !minimized
	platformErr := runPlatform(ctx, cancel, app, host, autostart, openInitial, onReady)

	app.Shutdown()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = srv.Shutdown(shutCtx)
	shutCancel()

	if platformErr != nil {
		failStartup("LinkPort 托盘初始化失败", platformErr.Error())
	}
	if updateTx != "" && !readyReported.Load() {
		failStartup("LinkPort 启动失败", "本机控制台服务在完成初始化前已退出")
	}

	if pending := app.TakePendingUpdate(); pending != nil {
		// Release the non-inherited runner lock only after Apply/Rollback/Handshake
		// finishes (so the child cannot self-commit while parent might still rollback).
		// Note: call pending.Close() explicitly before os.Exit.
		swapped, err := desktop.ApplyStagedUpdate(pending)
		if err != nil {
			if swapped {
				rbErr := desktop.RollbackStagedUpdate(pending)
				pending.Close()
				showFatalError("LinkPort 更新失败", formatRollbackNotice(err.Error(), rbErr, pending.Backup))
			} else {
				pending.Close()
				showFatalError("LinkPort 更新失败", err.Error()+"\n\n你可以手动登录控制台重新下载新版。")
			}
			os.Exit(1)
		}
		if err := desktop.VerifyAppliedUpdate(pending); err != nil {
			pending.Close()
			showFatalError("LinkPort 更新失败", fmt.Sprintf("启动前校验新版程序失败（%v），已保留现场并禁止启动。\n\n原版本备份位于：%s", err, pending.Backup))
			os.Exit(1)
		}
		var args []string
		if strings.TrimSpace(customPortal) != "" {
			args = append(args, "-portal", normalizedPortal)
		}
		if !pending.OpenConsole {
			args = append(args, "-minimized")
		}
		cmd := exec.Command(pending.Target, args...)
		cmd.Env = envWithVar(os.Environ(), desktop.EnvUpdateTx, pending.TxID)
		cmd.Stdin = nil
		cmd.Stdout = nil
		cmd.Stderr = nil

		inst.Close()
		if err := cmd.Start(); err != nil {
			rbErr := desktop.RollbackStagedUpdate(pending)
			pending.Close()
			showFatalError("LinkPort 更新失败", formatRollbackNotice("无法启动新版程序："+err.Error(), rbErr, pending.Backup))
			os.Exit(1)
		}
		outcome, waitErr := desktop.WaitAndCommitStartedUpdate(pending, cmd, 15*time.Second)
		switch outcome {
		case desktop.HandshakeCommitted:
			pending.Close()
		case desktop.HandshakeFailed:
			rbErr := desktop.RollbackStagedUpdate(pending)
			pending.Close()
			showFatalError("LinkPort 更新失败", formatRollbackNotice(waitErr.Error(), rbErr, pending.Backup))
			os.Exit(1)
		case desktop.HandshakeCommitFailed:
			pending.Close()
			showFatalError("LinkPort 更新未完成提交", fmt.Sprintf("新版程序已启动就绪，但写入更新提交回执失败（%v）。\n\n已保留原版本备份（%s）及就绪标记，未执行自动回滚；新进程将在检测到本进程退出后自动尝试补交。", waitErr, pending.Backup))
			os.Exit(1)
		case desktop.HandshakeTimeout:
			// Child is still running (e.g. slow AV scan); release runner lock and leave
			// backup preserved without rolling back so the child can self-commit once ready.
			pending.Close()
		}
	}
}
