//go:build windows

package main

import (
	"fmt"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

type singleInstance struct {
	mutex  windows.Handle
	openEv windows.Handle
	stopEv windows.Handle
	done   chan struct{}
	once   sync.Once
}

func currentUserScope() string {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err == nil && tu != nil && tu.User.Sid != nil {
		return strings.ReplaceAll(tu.User.Sid.String(), "\\", "_")
	}
	return "default"
}

func ownerOnlySecurityAttrs() (*windows.SecurityAttributes, error) {
	// D:P(A;;GA;;;OW) grants Full Control strictly to the current object owner.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;OW)")
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}, nil
}

// acquireSingleInstance ensures only one LinkPort desktop instance runs per
// Windows user session. If another instance is already running, it signals that
// instance to open the console and returns (nil, true, nil).
func acquireSingleInstance(onWake func()) (*singleInstance, bool, error) {
	scope := currentUserScope()
	mutexName, err := windows.UTF16PtrFromString(`Local\LinkPortDesktop-Mutex-` + scope)
	if err != nil {
		return nil, false, err
	}
	eventName, err := windows.UTF16PtrFromString(`Local\LinkPortDesktop-Open-` + scope)
	if err != nil {
		return nil, false, err
	}
	sa, err := ownerOnlySecurityAttrs()
	if err != nil {
		sa = nil
	}

	// initialOwner=false: mutex handle lifetime itself marks the active instance,
	// avoiding Win32 thread-affinity issues across Go goroutines.
	hMutex, err := windows.CreateMutex(sa, false, mutexName)
	if err == windows.ERROR_ALREADY_EXISTS {
		if hMutex != 0 {
			_ = windows.CloseHandle(hMutex)
		}
		if hEv, openErr := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, eventName); openErr == nil && hEv != 0 {
			_ = windows.SetEvent(hEv)
			_ = windows.CloseHandle(hEv)
		}
		return nil, true, nil
	}
	if err != nil || hMutex == 0 {
		if hMutex != 0 {
			_ = windows.CloseHandle(hMutex)
		}
		return nil, false, fmt.Errorf("create instance mutex: %w", err)
	}

	hOpen, err := windows.CreateEvent(sa, 0, 0, eventName)
	if err != nil || hOpen == 0 {
		_ = windows.CloseHandle(hMutex)
		return nil, false, fmt.Errorf("create wake event: %w", err)
	}
	hStop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil || hStop == 0 {
		_ = windows.CloseHandle(hOpen)
		_ = windows.CloseHandle(hMutex)
		return nil, false, fmt.Errorf("create stop event: %w", err)
	}

	inst := &singleInstance{
		mutex:  hMutex,
		openEv: hOpen,
		stopEv: hStop,
		done:   make(chan struct{}),
	}
	go func() {
		defer close(inst.done)
		handles := []windows.Handle{hStop, hOpen}
		for {
			waitRes, err := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
			if err != nil || waitRes == windows.WAIT_OBJECT_0 {
				return
			}
			if waitRes == windows.WAIT_OBJECT_0+1 && onWake != nil {
				onWake()
			}
		}
	}()
	return inst, false, nil
}

func (s *singleInstance) Close() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		_ = windows.SetEvent(s.stopEv)
		<-s.done
		_ = windows.CloseHandle(s.stopEv)
		_ = windows.CloseHandle(s.openEv)
		_ = windows.CloseHandle(s.mutex)
	})
}
