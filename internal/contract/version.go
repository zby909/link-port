package contract

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// Version is the single source of truth for both portal and desktop releases.
const Version = "3.3.0"

var strictSemverPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)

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

// ParseStrictVersion validates a strict SemVer 2.0.0 version string (without a
// leading "v") and rejects empty, malformed, or leading-zero numeric identifiers.
func ParseStrictVersion(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	m := strictSemverPattern.FindStringSubmatch(s)
	if m == nil {
		return "", errors.New("版本号不符合 SemVer 规范")
	}
	if pre := m[4]; pre != "" {
		for _, id := range strings.Split(pre, ".") {
			if len(id) > 1 && id[0] == '0' && isAllDigits(id) {
				return "", errors.New("预发布版本号包含非法前导零")
			}
		}
	}
	return s, nil
}

// CompareVersions compares two dot-separated version strings (e.g. "3.2.1" vs "3.3.0").
// Returns -1 if a < b, 0 if equal, and +1 if a > b.
// Optional leading "v" is stripped; a release version ranks higher than a pre-release
// suffix (e.g. "3.3.0" > "3.3.0-rc1"), and numeric pre-release runs compare numerically
// (e.g. "3.3.0-rc.2" < "3.3.0-rc.10", "3.3.0-rc2" < "3.3.0-rc10").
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
		return comparePreRelease(aPre, bPre)
	}
}

func comparePreRelease(a, b string) int {
	ap := strings.Split(a, ".")
	bp := strings.Split(b, ".")
	n := len(ap)
	if len(bp) < n {
		n = len(bp)
	}
	for i := 0; i < n; i++ {
		if ap[i] == bp[i] {
			continue
		}
		aNum := isAllDigits(ap[i])
		bNum := isAllDigits(bp[i])
		switch {
		case aNum && bNum:
			if c := compareDigitStrings(ap[i], bp[i]); c != 0 {
				return c
			}
		case aNum:
			return -1
		case bNum:
			return 1
		default:
			if c := compareNatural(ap[i], bp[i]); c != 0 {
				return c
			}
		}
	}
	if len(ap) < len(bp) {
		return -1
	}
	if len(ap) > len(bp) {
		return 1
	}
	return 0
}

func compareNatural(a, b string) int {
	ia, ib := 0, 0
	for ia < len(a) && ib < len(b) {
		da := a[ia] >= '0' && a[ia] <= '9'
		db := b[ib] >= '0' && b[ib] <= '9'
		if da && db {
			ja, jb := ia, ib
			for ja < len(a) && a[ja] >= '0' && a[ja] <= '9' {
				ja++
			}
			for jb < len(b) && b[jb] >= '0' && b[jb] <= '9' {
				jb++
			}
			if c := compareDigitStrings(a[ia:ja], b[ib:jb]); c != 0 {
				return c
			}
			ia, ib = ja, jb
			continue
		}
		if a[ia] < b[ib] {
			return -1
		}
		if a[ia] > b[ib] {
			return 1
		}
		ia++
		ib++
	}
	if ia < len(a) {
		return 1
	}
	if ib < len(b) {
		return -1
	}
	return 0
}

func compareDigitStrings(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return strings.Compare(a, b)
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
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
