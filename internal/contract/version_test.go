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
		{"3.2.0-alpha", "3.2.0-beta", -1},
		{"3.2.0+build1", "3.2.0+build2", 0},
	}
	for _, tc := range cases {
		if got := CompareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}
