package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"linkport/internal/contract"
	"linkport/internal/control"
)

func TestDesktopStartAndRepublish(t *testing.T) {
	const adminKey = "desk-test-admin-key-999888777"
	const pass = "desk-member-pass-123456"

	localSite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer localSite.Close()
	port := localSite.Listener.Addr().(*net.TCPAddr).Port

	sum := sha256.Sum256([]byte(adminKey))
	gate, err := control.New(filepath.Join(t.TempDir(), "state.json"), hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	if err := gate.Configure("https://127.0.0.1", "example.test", "lp-", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := gate.StartTunnel(); err != nil {
		t.Fatal(err)
	}
	defer gate.Close()

	srv := httptest.NewServer(gate.Entries(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gate.ServeHTTP(w, r)
	})))
	defer srv.Close()

	client := &http.Client{Timeout: 5 * time.Second}
	postPortal := func(c *http.Cookie, action string, in contract.Input, out any) *http.Cookie {
		t.Helper()
		b, _ := json.Marshal(in)
		req, _ := http.NewRequest("POST", srv.URL+"/api/"+action, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-LinkPort", "1")
		if c != nil {
			req.AddCookie(c)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatalf("%s got %d", action, res.StatusCode)
		}
		if out != nil {
			_ = json.NewDecoder(res.Body).Decode(out)
		}
		for _, ck := range res.Cookies() {
			return ck
		}
		return c
	}

	adminCookie := postPortal(nil, "login", contract.Input{Name: "admin", Password: adminKey}, nil)
	var inv struct{ Code string }
	postPortal(adminCookie, "invite", contract.Input{Name: "u@example.test", Handle: "usera", Ports: []int{port}}, &inv)
	memberCookie := postPortal(nil, "login", contract.Input{Name: "u@example.test", Password: pass, Code: inv.Code}, nil)
	var svc contract.Service
	postPortal(memberCookie, "create", contract.Input{Alias: "demo", Protocol: "http", Port: port}, &svc)

	d := &desk{
		key:      "k",
		portal:   srv.URL,
		pubs:     map[string]*pubJob{},
		visitors: map[string]*visJob{},
		http: &http.Client{
			Timeout:   8 * time.Second,
			Transport: &cookieTransport{base: http.DefaultTransport, cookie: memberCookie},
		},
	}
	defer func() {
		d.mu.Lock()
		d.closeAllLocked(true)
		d.mu.Unlock()
	}()

	if _, code := d.startPublish(context.Background(), contract.Input{ID: svc.ID, Port: 0}); code != 400 {
		t.Fatalf("expected 400 for port 0, got %d", code)
	}

	// First publish succeeds and registers online via embedded frpc.
	d.mu.Lock()
	data, code := d.startPublish(context.Background(), contract.Input{ID: svc.ID, Port: port})
	firstJob := d.pubs[svc.ID]
	d.mu.Unlock()
	if code != 200 || firstJob == nil || !firstJob.handle.Status().Online {
		t.Fatalf("first publish failed: code=%d data=%s", code, string(data))
	}

	// Remote admin stops the lease; desktop can immediately republish cleanly.
	postPortal(adminCookie, "stop", contract.Input{ID: svc.ID}, nil)

	d.mu.Lock()
	data2, code2 := d.startPublish(context.Background(), contract.Input{ID: svc.ID, Port: port})
	secondJob := d.pubs[svc.ID]
	d.mu.Unlock()
	if code2 != 200 || secondJob == nil || secondJob == firstJob || !secondJob.handle.Status().Online {
		t.Fatalf("republish failed: code=%d data=%s", code2, string(data2))
	}
}

type cookieTransport struct {
	base   http.RoundTripper
	cookie *http.Cookie
}

func (t *cookieTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	if t.cookie != nil {
		clone.AddCookie(t.cookie)
	}
	return t.base.RoundTrip(clone)
}
