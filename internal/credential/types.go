// Package credential protects persistent desktop device credentials using OS-native
// user-scoped storage (Windows DPAPI, macOS Keychain) with strict portal and account binding.
package credential

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const CurrentVersion = 1

var ErrNotFound = os.ErrNotExist
var ErrUnsupported = errors.New("当前系统不支持本机加密凭据持久化")

// WriteError classifies a credential store Save failure so callers can
// distinguish pre-write validation failures from uncertain writes where the OS
// store may have already persisted the new item (e.g. macOS Keychain write
// succeeded before readback failed).
type WriteError struct {
	Uncertain bool
	Err       error
}

func (e *WriteError) Error() string {
	if e == nil || e.Err == nil {
		return "保存设备凭据失败"
	}
	return e.Err.Error()
}

func (e *WriteError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// IsWriteUncertain reports whether err indicates an uncertain persistence state
// where the credential store may already contain the attempted credential.
func IsWriteUncertain(err error) bool {
	var we *WriteError
	return errors.As(err, &we) && we.Uncertain
}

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

// A missing persistent backend may still hold a credential. In particular,
// Clear must not indicate success just because the backend cannot be reached.
var ErrBackendUnavailable = errors.New("本机加密凭据存储暂不可用")

type unavailableStore struct{ cause error }

func (unavailableStore) Supported() bool                  { return false }
func (s unavailableStore) err() error                     { return fmt.Errorf("%w：%v", ErrBackendUnavailable, s.cause) }
func (s unavailableStore) Load() (ProtectedDevice, error) { return ProtectedDevice{}, s.err() }
func (s unavailableStore) Save(ProtectedDevice) error     { return s.err() }
func (s unavailableStore) Clear() error                   { return s.err() }

type memoryOnlyStore struct{}

func (memoryOnlyStore) Supported() bool                { return false }
func (memoryOnlyStore) Load() (ProtectedDevice, error) { return ProtectedDevice{}, ErrNotFound }
func (memoryOnlyStore) Save(ProtectedDevice) error     { return ErrUnsupported }
func (memoryOnlyStore) Clear() error                   { return nil }

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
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
