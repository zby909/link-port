//go:build windows

package credential

import (
	"encoding/json"
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

type windowsStore struct {
	path string
}

// NewStore returns a Windows DPAPI current-user credential store at path.
func NewStore(path string) Store {
	return &windowsStore{path: path}
}

func (s *windowsStore) Supported() bool { return true }

func (s *windowsStore) Save(dev ProtectedDevice) error {
	if dev.PortalOrigin == "" || dev.Account == "" || dev.DeviceID == "" || dev.DeviceToken == "" {
		return errors.New("设备凭据字段不完整")
	}
	dev.Version = CurrentVersion
	plain, err := json.Marshal(dev)
	if err != nil {
		return err
	}
	cipher, err := dpapiProtect(plain)
	zeroBytes(plain)
	if err != nil {
		return err
	}
	return atomicWriteProtected(s.path, cipher)
}

func (s *windowsStore) Load() (ProtectedDevice, error) {
	cipher, err := os.ReadFile(s.path)
	if err != nil {
		return ProtectedDevice{}, err
	}
	if len(cipher) == 0 {
		return ProtectedDevice{}, ErrNotFound
	}
	plain, err := dpapiUnprotect(cipher)
	if err != nil {
		return ProtectedDevice{}, err
	}
	defer zeroBytes(plain)
	var dev ProtectedDevice
	if err := json.Unmarshal(plain, &dev); err != nil {
		return ProtectedDevice{}, err
	}
	if dev.Version != CurrentVersion || dev.PortalOrigin == "" || dev.Account == "" || dev.DeviceID == "" || dev.DeviceToken == "" {
		return ProtectedDevice{}, errors.New("设备凭据格式无效")
	}
	return dev, nil
}

func (s *windowsStore) Clear() error {
	err := os.Remove(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func dpapiProtect(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, errors.New("empty data")
	}
	in := windows.DataBlob{
		Size: uint32(len(plain)),
		Data: &plain[0],
	}
	var out windows.DataBlob
	// Current-user scope only (no CRYPTPROTECT_LOCAL_MACHINE), never display UI.
	const flags = windows.CRYPTPROTECT_UI_FORBIDDEN
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, flags, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	res := make([]byte, out.Size)
	copy(res, unsafe.Slice(out.Data, out.Size))
	return res, nil
}

func dpapiUnprotect(cipher []byte) ([]byte, error) {
	if len(cipher) == 0 {
		return nil, errors.New("empty ciphertext")
	}
	in := windows.DataBlob{
		Size: uint32(len(cipher)),
		Data: &cipher[0],
	}
	var out windows.DataBlob
	const flags = windows.CRYPTPROTECT_UI_FORBIDDEN
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, flags, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	res := make([]byte, out.Size)
	copy(res, unsafe.Slice(out.Data, out.Size))
	return res, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
