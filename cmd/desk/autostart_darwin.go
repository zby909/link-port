//go:build darwin

package main

import (
	"os"
	"path/filepath"
	"strings"

	"linkport/internal/desktop"
)

func newAutostart(portal string) *launchAgentAutostart {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return &launchAgentAutostart{}
	}
	return &launchAgentAutostart{
		portal:    strings.TrimSpace(portal),
		plistPath: filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist"),
		logPath:   filepath.Join(desktop.DefaultDataDir(), "logs", "launchd.log"),
	}
}
