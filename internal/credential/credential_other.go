//go:build !windows && !darwin

package credential

// NewStore returns a non-persistent store on unsupported platforms so credentials
// never silently downgrade to plaintext files.
func NewStore(string) Store {
	return memoryOnlyStore{}
}
