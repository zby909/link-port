//go:build !windows

package credential

type memoryOnlyStore struct{}

// NewStore returns a non-persistent store on non-Windows platforms so credentials
// never silently downgrade to plaintext files.
func NewStore(string) Store {
	return memoryOnlyStore{}
}

func (memoryOnlyStore) Supported() bool                      { return false }
func (memoryOnlyStore) Load() (ProtectedDevice, error)       { return ProtectedDevice{}, ErrNotFound }
func (memoryOnlyStore) Save(ProtectedDevice) error           { return ErrUnsupported }
func (memoryOnlyStore) Clear() error                         { return nil }
