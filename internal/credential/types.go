// Package credential protects persistent desktop device credentials using OS-native
// user-scoped encryption (Windows DPAPI) with strict portal and account binding.
package credential

import (
	"errors"
	"os"
	"path/filepath"
)

const CurrentVersion = 1

var ErrNotFound = os.ErrNotExist
var ErrUnsupported = errors.New("当前系统不支持本机加密凭据持久化")

// ProtectedDevice is encrypted as a single atomic JSON blob so portal and account
// binding can never be tampered with independently of the token.
type ProtectedDevice struct {
	Version      int    `json:"version"`
	PortalOrigin string `json:"portalOrigin"`
	Account      string `json:"account"`
	DeviceID     string `json:"deviceId"`
	DeviceToken  string `json:"deviceToken"`
}

// Store persists and loads a single ProtectedDevice bound to the current OS user.
type Store interface {
	Supported() bool
	Load() (ProtectedDevice, error)
	Save(dev ProtectedDevice) error
	Clear() error
}

func atomicWriteProtected(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp := path + ".new"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
