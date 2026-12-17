//go:build !windows

package main

import (
	"context"
	"fmt"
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
func showFatalError(title, msg string)  { fmt.Printf("%s: %s\n", title, msg) }

func runPlatform(ctx context.Context, _ context.CancelFunc, app *desktop.App, host string, _ desktop.AutostartController, openInitial bool) error {
	fmt.Printf("LinkPort %s 桌面端已启动（本机监听 http://%s ，按 Ctrl+C 或在网页点击退出）。\n", contract.Version, host)
	if openInitial {
		url := app.LaunchURL(host)
		var browser *exec.Cmd
		if runtime.GOOS == "darwin" {
			browser = exec.Command("open", url)
		} else {
			browser = exec.Command("xdg-open", url)
		}
		if browser.Start() == nil {
			go browser.Wait()
		}
	}
	<-ctx.Done()
	return nil
}
