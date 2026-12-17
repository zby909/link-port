//go:build windows

package main

import (
	"errors"
	"os"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	runRegPath   = `Software\Microsoft\Windows\CurrentVersion\Run`
	runValueName = "LinkPort"
)

type windowsAutostart struct {
	portal string
}

func newAutostart(portal string) *windowsAutostart {
	return &windowsAutostart{portal: strings.TrimSpace(portal)}
}

func (*windowsAutostart) Supported() bool { return true }

func (*windowsAutostart) Enabled() (bool, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, runRegPath, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer k.Close()
	val, _, err := k.GetStringValue(runValueName)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return strings.TrimSpace(val) != "", nil
}

func (a *windowsAutostart) SetEnabled(enabled bool) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runRegPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if !enabled {
		err := k.DeleteValue(runValueName)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	args := []string{exe, "-minimized"}
	if a.portal != "" {
		args = append(args, "-portal", a.portal)
	}
	// Use Win32 CommandLineToArgv-compatible quoting (never Go %q which double-escapes backslashes).
	cmd := windows.ComposeCommandLine(args)
	return k.SetStringValue(runValueName, cmd)
}
