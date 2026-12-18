package contract

import "testing"

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"3.1.1", "3.2.0", -1},
		{"3.2.0", "3.1.1", 1},
		{"3.2.0", "3.2.0", 0},
		{"3.2", "3.2.0", 0},
		{"v3.2.0", "3.2.0", 0},
		{"3.10.0", "3.2.9", 1},
		{"3.2.0-rc1", "3.2.0", -1},
		{"3.2.0", "3.2.0-rc1", 1},
		{"3.2.0-rc2", "3.2.0-rc10", -1},
		{"3.2.0-rc.2", "3.2.0-rc.10", -1},
		{"3.2.0-1", "3.2.0-alpha", -1},
		{"3.2.0-alpha", "3.2.0-beta", -1},
		{"3.2.0+build1", "3.2.0+build2", 0},
	}
	for _, tc := range cases {
		if got := CompareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestParseStrictVersion(t *testing.T) {
	for _, good := range []string{"3.3.0", "0.0.1", "10.20.30-rc.1", "3.3.0-beta.2+sha.abc123"} {
		if _, err := ParseStrictVersion(good); err != nil {
			t.Errorf("ParseStrictVersion(%q) unexpected error: %v", good, err)
		}
	}
	for _, bad := range []string{"", "v3.3.0", "3.3", "03.3.0", "3.03.0", "3.3.0-01", "3.3.0-", "not-a-version", "3.3.0.1"} {
		if _, err := ParseStrictVersion(bad); err == nil {
			t.Errorf("ParseStrictVersion(%q) expected error, got nil", bad)
		}
	}
}
