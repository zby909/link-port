//go:build !windows && !darwin

package main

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
