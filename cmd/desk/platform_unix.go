//go:build !windows

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"time"

	"linkport/internal/contract"
	"linkport/internal/desktop"
)

var wakeOpenCh = make(chan struct{}, 1)

func notifyTraySummary(desktop.Summary) {}

func requestTrayOpenConsole() {
	select {
	case wakeOpenCh <- struct{}{}:
	default:
	}
}

func showFatalError(title, msg string) {
	fmt.Fprintf(os.Stderr, "%s: %s\n", title, msg)
}

func printLaunchHint(app *desktop.App, host string) {
	fmt.Printf("请手动在浏览器打开控制台（一次性链接 30 秒内有效）：\n  %s\n", app.LaunchURL(host))
}

func openConsoleBrowser(ctx context.Context, app *desktop.App, host string) {
	url := app.LaunchURL(host)
	var browser *exec.Cmd
	if runtime.GOOS == "darwin" {
		browser = exec.Command("/usr/bin/open", url)
	} else {
		browser = exec.Command("xdg-open", url)
	}
	if err := browser.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "自动打开浏览器失败：%v\n", err)
		fmt.Printf("请手动在浏览器打开控制台（一次性链接 30 秒内有效）：\n  %s\n", url)
		return
	}
	go func() {
		if err := browser.Wait(); err != nil && ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "浏览器启动器异常退出：%v\n", err)
			printLaunchHint(app, host)
		}
	}()
}

func runPlatform(ctx context.Context, _ context.CancelFunc, app *desktop.App, host string, _ desktop.AutostartController, openInitial bool, onReady func()) error {
	if runtime.GOOS == "darwin" && !openInitial {
		fmt.Printf("LinkPort %s 桌面端已在后台启动（本机监听 http://%s ，再次运行 LinkPort 可自动在浏览器打开控制台）。\n", contract.Version, host)
	} else {
		fmt.Printf("LinkPort %s 桌面端已启动（本机监听 http://%s ，按 Ctrl+C 或在网页点击退出）。\n", contract.Version, host)
	}
	if onReady != nil {
		onReady()
	}

	var lastWake time.Time
	if openInitial {
		lastWake = time.Now()
		openConsoleBrowser(ctx, app, host)
	} else if runtime.GOOS != "darwin" {
		printLaunchHint(app, host)
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-wakeOpenCh:
			if time.Since(lastWake) < 500*time.Millisecond {
				continue
			}
			lastWake = time.Now()
			openConsoleBrowser(ctx, app, host)
		}
	}
}
