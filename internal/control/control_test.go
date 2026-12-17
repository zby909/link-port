package control

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"linkport/internal/contract"
)

func TestControlAuthAndDomainAllocation(t *testing.T) {
	const key = "unittest-password-456789"
	file := filepath.Join(t.TempDir(), "state.json")
	s, e := New(file, digest(key))
	if e != nil {
		t.Fatal(e)
	}
	if err := s.Configure("https://portal.example.test", "example.test", "lp-", "", ""); err != nil {
		t.Fatal(err)
	}

	cookies := map[string]*http.Cookie{}
	call := func(user, action string, in contract.Input, want int, out any) {
		t.Helper()
		payload, _ := json.Marshal(in)
		r := httptest.NewRequest("POST", "https://portal.example.test/api/"+action, bytes.NewReader(payload))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-LinkPort", "1")
		if c := cookies[user]; c != nil {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s / %s got %d %s", user, action, w.Code, w.Body.String())
		}
		for _, c := range w.Result().Cookies() {
			if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
				t.Fatalf("unsafe session cookie: %+v", c)
			}
			cookies[user] = c
		}
		if out != nil {
			if e := json.Unmarshal(w.Body.Bytes(), out); e != nil {
				t.Fatal(e)
			}
		}
	}

	empty := contract.Input{}
	admin := contract.Input{Name: "admin", Password: key}
	call("", "state", empty, 401, nil)
	call("admin", "login", admin, 200, nil)

	const alice = "alice@company.test"
	const alice2 = "alice@other.test"
	const bob = "bob@company.test"

	// Invite alice with explicit ports, alice2 with auto-disambiguated handle, bob with AllowAllPorts.
	var inv struct{ Code, Handle string }
	call("admin", "invite", contract.Input{Name: alice, Ports: []int{4318, 22}}, 200, &inv)
	if inv.Handle != "alice" {
		t.Fatalf("expected handle alice, got %q", inv.Handle)
	}
	call(alice, "login", contract.Input{Name: alice, Password: key, Code: inv.Code}, 200, nil)

	call("admin", "invite", contract.Input{Name: alice2, Ports: []int{3000}}, 200, &inv)
	if inv.Handle != "alice2" {
		t.Fatalf("expected disambiguated handle alice2, got %q", inv.Handle)
	}
	call(alice2, "login", contract.Input{Name: alice2, Password: key, Code: inv.Code}, 200, nil)

	call("admin", "invite", contract.Input{Name: bob, Handle: "bobdev", AllowAllPorts: true}, 200, &inv)
	if inv.Handle != "bobdev" {
		t.Fatalf("expected custom handle bobdev, got %q", inv.Handle)
	}
	call(bob, "login", contract.Input{Name: bob, Password: key, Code: inv.Code}, 200, nil)

	// Non-admin cannot invite.
	call(alice, "invite", empty, 403, nil)
	// Unauthorized port rejected for alice, allowed for bob.
	call(alice, "create", contract.Input{Alias: "app", Port: 9999, Protocol: "http"}, 403, nil)

	// Same alias ("codeup") for alice and alice2 produces distinct non-colliding subdomains!
	var svcAlice, svcAlice2, svcBob contract.Service
	call(alice, "create", contract.Input{Alias: "codeup", Port: 4318, Protocol: "http"}, 200, &svcAlice)
	call(alice2, "create", contract.Input{Alias: "codeup", Port: 3000, Protocol: "http"}, 200, &svcAlice2)
	call(bob, "create", contract.Input{Alias: "codeup", Port: 5173, Protocol: "http", Shared: true}, 200, &svcBob)

	if svcAlice.Domain != "lp-alice-codeup.example.test" {
		t.Fatalf("unexpected alice domain: %s", svcAlice.Domain)
	}
	if svcAlice2.Domain != "lp-alice2-codeup.example.test" {
		t.Fatalf("unexpected alice2 domain: %s", svcAlice2.Domain)
	}
	if svcBob.Domain != "lp-bobdev-codeup.example.test" {
		t.Fatalf("unexpected bob domain: %s", svcBob.Domain)
	}
	if !svcAlice.RewriteLocal {
		t.Fatal("expected RewriteLocal default true for HTTP")
	}

	// Duplicate alias for same user rejected.
	call(alice, "create", contract.Input{Alias: "codeup", Port: 4318, Protocol: "http"}, 409, nil)

	// Private service invisible to bob; shared service visible to alice.
	var bobState, aliceState contract.Status
	call(bob, "state", empty, 200, &bobState)
	if len(bobState.Services) != 1 || bobState.Services[0].ID != svcBob.ID {
		t.Fatalf("bob should only see his own service, got %+v", bobState.Services)
	}
	call(alice, "state", empty, 200, &aliceState)
	if len(aliceState.Services) != 2 {
		t.Fatalf("alice should see own + bob's shared service, got %d", len(aliceState.Services))
	}

	// Bob cannot claim or delete alice's service.
	call(bob, "claim", contract.Input{ID: svcAlice.ID, Port: 4318}, 403, nil)
	call(bob, "delete", contract.Input{ID: svcAlice.ID}, 404, nil)

	// Alice claims and cannot double-claim.
	var g contract.Grant
	call(alice, "claim", contract.Input{ID: svcAlice.ID, Port: 4318}, 200, &g)
	if g.Domain != svcAlice.Domain || g.FRPUser != "alice" || g.FRPToken == "" {
		t.Fatalf("unexpected grant: %+v", g)
	}
	call(alice, "claim", contract.Input{ID: svcAlice.ID, Port: 4318}, 409, nil)

	// Heartbeat succeeds for owner, fails after admin stop.
	call(alice, "heartbeat", contract.Input{ID: svcAlice.ID, Lease: g.Lease}, 200, nil)
	call("admin", "stop", contract.Input{ID: svcAlice.ID}, 200, nil)
	call(alice, "heartbeat", contract.Input{ID: svcAlice.ID, Lease: g.Lease}, 410, nil)

	// Revoke removes user, services, and invalidates session.
	call("admin", "revoke", contract.Input{Name: alice}, 200, nil)
	call(alice, "state", empty, 401, nil)

	// Restart reloads persisted state with handles intact.
	s2, err := New(file, digest(key))
	if err != nil {
		t.Fatal(err)
	}
	if s2.db.Accounts[bob].Profile.Handle != "bobdev" || !s2.db.Accounts[bob].Profile.AllowAllPorts {
		t.Fatalf("persisted handle/ports lost after reload: %+v", s2.db.Accounts[bob].Profile)
	}
	if !strings.Contains(s2.db.Log[0], "撤销成员") {
		t.Fatalf("unexpected audit log: %+v", s2.db.Log)
	}
}

func TestEdgeHeaderSecurity(t *testing.T) {
	s, err := New(filepath.Join(t.TempDir(), "state.json"), digest("admin-secret-key-123"))
	if err != nil {
		t.Fatal(err)
	}
	edgeKey := strings.Repeat("a", 40)
	if err := s.Configure("https://portal.example.test", "example.test", "lp-", "", edgeKey); err != nil {
		t.Fatal(err)
	}
	h := s.Entries(http.NotFoundHandler())

	// Spoofed X-Relay-Public-Host with wrong edge key must be 403.
	r := httptest.NewRequest("GET", "https://portal.example.test/", nil)
	r.Header.Set("X-Relay-Public-Host", "lp-alice-app.example.test")
	r.Header.Set("X-Relay-Edge-Key", "wrong-key")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 403 {
		t.Fatalf("expected 403 for invalid edge key, got %d", rec.Code)
	}

	// Valid edge key routes as subdomain (404 because no service registered yet, not 403).
	r2 := httptest.NewRequest("GET", "https://portal.example.test/", nil)
	r2.Header.Set("X-Relay-Public-Host", "lp-alice-app.example.test")
	r2.Header.Set("X-Relay-Edge-Key", edgeKey)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, r2)
	if rec2.Code != 404 {
		t.Fatalf("expected 404 for unknown subdomain with valid edge key, got %d", rec2.Code)
	}

	// Container / bridge IP / IPv6 / internal hostname probes to /healthz must return 200.
	for _, host := range []string{"172.18.0.5:3000", "10.0.0.9:3000", "[::1]:3000", "q2-docker-app:3000", "portal.example.test"} {
		req := httptest.NewRequest("GET", "http://127.0.0.1:3000/healthz", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"version":"3.0"`) {
			t.Fatalf("healthz for host %q failed: %d %s", host, rec.Code, rec.Body.String())
		}
	}

	// Tunnel subdomain /healthz must NOT be intercepted by gateway health check.
	reqSub := httptest.NewRequest("GET", "https://lp-alice-app.example.test/healthz", nil)
	recSub := httptest.NewRecorder()
	h.ServeHTTP(recSub, reqSub)
	if recSub.Code != 404 {
		t.Fatalf("expected tunnel subdomain /healthz to dispatch to serveSubdomain (404), got %d", recSub.Code)
	}

	reqRelay := httptest.NewRequest("GET", "https://portal.example.test/healthz", nil)
	reqRelay.Header.Set("X-Relay-Public-Host", "lp-alice-app.example.test")
	reqRelay.Header.Set("X-Relay-Edge-Key", edgeKey)
	recRelay := httptest.NewRecorder()
	h.ServeHTTP(recRelay, reqRelay)
	if recRelay.Code != 404 {
		t.Fatalf("expected relayed /healthz to dispatch to serveSubdomain (404), got %d", recRelay.Code)
	}

	// Uppercase / padded LINKPORT_ADMIN_SHA256 must normalize cleanly so admin can log in.
	upperSrv, err := New(filepath.Join(t.TempDir(), "state.json"), "  "+strings.ToUpper(digest("admin-secret-key-123"))+"\n")
	if err != nil {
		t.Fatalf("uppercase admin hash rejected: %v", err)
	}
	payload, _ := json.Marshal(contract.Input{Name: "admin", Password: "admin-secret-key-123"})
	loginReq := httptest.NewRequest("POST", "https://portal.example.test/api/login", bytes.NewReader(payload))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("X-LinkPort", "1")
	loginRec := httptest.NewRecorder()
	upperSrv.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != 200 {
		t.Fatalf("expected uppercase admin hash login 200, got %d %s", loginRec.Code, loginRec.Body.String())
	}
}
