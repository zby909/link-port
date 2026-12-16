package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLocalAdmission(t *testing.T) {
	d := &desk{key: "only-in-test", pubs: map[string]*pubJob{}, visitors: map[string]*visJob{}}
	for _, c := range []struct {
		origin, site, key string
		want              int
	}{
		{"", "", "only-in-test", 200},
		{"http://127.0.0.1:19010", "same-origin", "only-in-test", 200},
		{"", "same-origin", "", 403},
		{"https://untrusted.example", "", "only-in-test", 403},
		{"", "cross-site", "only-in-test", 403},
	} {
		r := httptest.NewRequest("POST", "http://127.0.0.1:19010/api/local", strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", c.origin)
		r.Header.Set("X-Desk", c.key)
		r.Header.Set("Sec-Fetch-Site", c.site)
		rec := httptest.NewRecorder()
		d.ServeHTTP(rec, r)
		if rec.Code != c.want {
			t.Errorf("got %v want %v", rec.Code, c.want)
		}
	}
}
