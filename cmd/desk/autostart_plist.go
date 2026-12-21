package main

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	launchAgentLabel        = "top.linkport.desk"
	maxLaunchAgentPlistSize = 64 << 10
)

type launchAgentAutostart struct {
	portal    string
	plistPath string
	logPath   string
	exePathFn func() (string, error)
}

func (a *launchAgentAutostart) Supported() bool {
	return a != nil && a.plistPath != ""
}

func (a *launchAgentAutostart) Enabled() (bool, error) {
	if !a.Supported() {
		return false, nil
	}
	info, err := os.Lstat(a.plistPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxLaunchAgentPlistSize {
		return false, nil
	}
	raw, err := os.ReadFile(a.plistPath)
	if err != nil {
		return false, err
	}
	return isLaunchAgentPlistEnabled(raw), nil
}

func (a *launchAgentAutostart) SetEnabled(enabled bool) error {
	if !a.Supported() {
		return errors.New("当前环境无法确定 macOS LaunchAgents 目录")
	}
	if !enabled {
		info, err := os.Lstat(a.plistPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if info.IsDir() {
			return errors.New("LaunchAgent 配置路径为目录，拒绝删除")
		}
		if err := os.Remove(a.plistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		syncDirIfUnix(filepath.Dir(a.plistPath))
		return nil
	}

	exeFn := a.exePathFn
	if exeFn == nil {
		exeFn = os.Executable
	}
	exe, err := exeFn()
	if err != nil {
		return err
	}
	if exe == "" || strings.ContainsRune(exe, '\x00') {
		return errors.New("无法解析当前程序路径")
	}
	if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil && resolved != "" {
		exe = resolved
	}

	args := []string{exe, "-minimized"}
	if a.portal != "" {
		args = append(args, "-portal", a.portal)
	}
	content, err := renderLaunchAgentPlist(launchAgentLabel, args, a.logPath)
	if err != nil {
		return err
	}

	dir := filepath.Dir(a.plistPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if a.logPath != "" {
		if err := os.MkdirAll(filepath.Dir(a.logPath), 0700); err != nil {
			return err
		}
	}
	if info, err := os.Lstat(a.plistPath); err == nil {
		if info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("LaunchAgent 目标路径类型非法，拒绝覆盖")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".top.linkport.desk.*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0600); err != nil {
			cleanup()
			return err
		}
	}
	if _, err := tmp.Write(content); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, a.plistPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	syncDirIfUnix(dir)
	return nil
}

func renderLaunchAgentPlist(label string, args []string, logPath string) ([]byte, error) {
	if label == "" || len(args) == 0 {
		return nil, errors.New("LaunchAgent 参数不完整")
	}
	for _, s := range append([]string{label, logPath}, args...) {
		if strings.ContainsRune(s, '\x00') {
			return nil, errors.New("LaunchAgent 参数包含非法空字节")
		}
	}
	var b bytes.Buffer
	writeEscaped := func(s string) error {
		return xml.EscapeText(&b, []byte(s))
	}

	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0">` + "\n<dict>\n")
	b.WriteString("\t<key>Label</key>\n\t<string>")
	if err := writeEscaped(label); err != nil {
		return nil, err
	}
	b.WriteString("</string>\n")
	b.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	for _, arg := range args {
		b.WriteString("\t\t<string>")
		if err := writeEscaped(arg); err != nil {
			return nil, err
		}
		b.WriteString("</string>\n")
	}
	b.WriteString("\t</array>\n")
	b.WriteString("\t<key>RunAtLoad</key>\n\t<true/>\n")
	b.WriteString("\t<key>KeepAlive</key>\n\t<false/>\n")
	b.WriteString("\t<key>ProcessType</key>\n\t<string>Background</string>\n")
	if logPath != "" {
		b.WriteString("\t<key>StandardOutPath</key>\n\t<string>")
		if err := writeEscaped(logPath); err != nil {
			return nil, err
		}
		b.WriteString("</string>\n")
		b.WriteString("\t<key>StandardErrorPath</key>\n\t<string>")
		if err := writeEscaped(logPath); err != nil {
			return nil, err
		}
		b.WriteString("</string>\n")
	}
	b.WriteString("</dict>\n</plist>\n")
	return b.Bytes(), nil
}

func isLaunchAgentPlistEnabled(raw []byte) bool {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dictDepth := 0
	var currentKey string
	var labelOK bool
	var runAtLoad bool
	var hasProgramArgs bool

	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "dict":
				dictDepth++
			case "key":
				if dictDepth == 1 {
					var k string
					if err := dec.DecodeElement(&k, &t); err != nil {
						return false
					}
					currentKey = strings.TrimSpace(k)
				}
			case "string":
				if dictDepth == 1 && currentKey == "Label" {
					var v string
					if err := dec.DecodeElement(&v, &t); err != nil {
						return false
					}
					labelOK = strings.TrimSpace(v) == launchAgentLabel
					currentKey = ""
				} else if dictDepth == 1 && currentKey != "" {
					if err := dec.Skip(); err != nil {
						return false
					}
					currentKey = ""
				}
			case "true":
				if dictDepth == 1 && currentKey == "RunAtLoad" {
					runAtLoad = true
					currentKey = ""
				} else if dictDepth == 1 {
					currentKey = ""
				}
			case "false":
				if dictDepth == 1 && currentKey == "RunAtLoad" {
					runAtLoad = false
					currentKey = ""
				} else if dictDepth == 1 {
					currentKey = ""
				}
			case "array":
				if dictDepth == 1 && currentKey == "ProgramArguments" {
					var arr struct {
						Items []string `xml:"string"`
					}
					if err := dec.DecodeElement(&arr, &t); err != nil {
						return false
					}
					hasProgramArgs = len(arr.Items) > 0 && arr.Items[0] != ""
					currentKey = ""
				} else if dictDepth == 1 && currentKey != "" {
					if err := dec.Skip(); err != nil {
						return false
					}
					currentKey = ""
				}
			default:
				if dictDepth == 1 && currentKey != "" {
					if err := dec.Skip(); err != nil {
						return false
					}
					currentKey = ""
				}
			}
		case xml.EndElement:
			if t.Name.Local == "dict" && dictDepth > 0 {
				dictDepth--
			}
		}
	}
	return labelOK && runAtLoad && hasProgramArgs
}

func syncDirIfUnix(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}
