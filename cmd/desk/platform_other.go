//go:build !windows

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"

	"linkport/internal/contract"
	"linkport/internal/desktop"
)

type noopInstance struct{}

func (noopInstance) Close() {}

func acquireSingleInstance(func()) (*noopInstance, bool, error) {
	return &noopInstance{}, false, nil
}

type noopAutostart struct{}

func newAutostart(string) *noopAutostart      { return &noopAutostart{} }
func (*noopAutostart) Supported() bool        { return false }
func (*noopAutostart) Enabled() (bool, error) { return false, nil }
func (*noopAutostart) SetEnabled(bool) error  { return nil }

func notifyTraySummary(desktop.Summary) {}
func requestTrayOpenConsole()           {}
func showFatalError(title, msg string)  { fmt.Fprintf(os.Stderr, "%s: %s\n", title, msg) }

func printLaunchHint(app *desktop.App, host string) {
	fmt.Printf("请手动在浏览器打开控制台（一次性链接 30 秒内有效）：\n  %s\n", app.LaunchURL(host))
}

func runPlatform(ctx context.Context, _ context.CancelFunc, app *desktop.App, host string, _ desktop.AutostartController, openInitial bool, onReady func()) error {
	fmt.Printf("LinkPort %s 桌面端已启动（本机监听 http://%s ，按 Ctrl+C 或在网页点击退出）。\n", contract.Version, host)
	if onReady != nil {
		onReady()
	}
	if !openInitial {
		printLaunchHint(app, host)
	} else {
		url := app.LaunchURL(host)
		var browser *exec.Cmd
		if runtime.GOOS == "darwin" {
			browser = exec.Command("open", url)
		} else {
			browser = exec.Command("xdg-open", url)
		}
		if err := browser.Start(); err != nil {
			fmt.Fprintf(os.Stderr, "自动打开浏览器失败：%v\n", err)
			fmt.Printf("请手动在浏览器打开控制台（一次性链接 30 秒内有效）：\n  %s\n", url)
		} else {
			go func() {
				if err := browser.Wait(); err != nil && ctx.Err() == nil {
					fmt.Fprintf(os.Stderr, "浏览器启动器异常退出：%v\n", err)
					printLaunchHint(app, host)
				}
			}()
		}
	}
	<-ctx.Done()
	return nil
}
