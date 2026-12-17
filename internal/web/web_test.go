package web

import (
	"io/fs"
	"strings"
	"testing"

	"linkport/internal/contract"
)

func TestUIVersionMatchesContract(t *testing.T) {
	for _, name := range []string{"ui/index.html", "ui/app.js"} {
		raw, err := fs.ReadFile(ui, name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if !strings.Contains(string(raw), contract.Version) {
			t.Fatalf("%s does not contain contract.Version %q", name, contract.Version)
		}
	}
}
