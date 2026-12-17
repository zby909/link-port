package contract

import (
	"strconv"
	"strings"
)

// Version is the single source of truth for both portal and desktop releases.
const Version = "3.2.0"

// UpdateAsset describes one downloadable desktop client archive hosted by the portal.
type UpdateAsset struct {
	File   string `json:"file"`   // archive filename under /downloads/
	Binary string `json:"binary"` // executable entry name inside the archive
	SHA256 string `json:"sha256"` // lowercase hex SHA-256 of the archive
	Size   int64  `json:"size"`   // archive size in bytes
}

// UpdateManifest is returned by GET /downloads/manifest.json for authenticated clients.
type UpdateManifest struct {
	Version string                 `json:"version"`
	Assets  map[string]UpdateAsset `json:"assets"` // keyed by "<goos>-<goarch>"
}

// CompareVersions compares two dot-separated version strings (e.g. "3.1.1" vs "3.2.0").
// Returns -1 if a < b, 0 if equal, and +1 if a > b.
// Optional leading "v" is stripped; a release version ranks higher than a pre-release
// suffix (e.g. "3.2.0" > "3.2.0-rc1").
func CompareVersions(a, b string) int {
	aCore, aPre := splitVersion(a)
	bCore, bPre := splitVersion(b)
	n := len(aCore)
	if len(bCore) > n {
		n = len(bCore)
	}
	for i := 0; i < n; i++ {
		var av, bv int
		if i < len(aCore) {
			av = aCore[i]
		}
		if i < len(bCore) {
			bv = bCore[i]
		}
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	switch {
	case aPre == "" && bPre == "":
		return 0
	case aPre == "":
		return 1
	case bPre == "":
		return -1
	default:
		return strings.Compare(aPre, bPre)
	}
}

func splitVersion(raw string) ([]int, string) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if core, _, ok := strings.Cut(s, "+"); ok {
		s = core
	}
	core, pre, _ := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	nums := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || n < 0 {
			n = 0
		}
		nums = append(nums, n)
	}
	return nums, strings.TrimSpace(pre)
}
