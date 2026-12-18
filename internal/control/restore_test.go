package control

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linkport/internal/contract"
)

func TestOneTimeImportAndLegacyMigration(t *testing.T) {
	file := filepath.Join(t.TempDir(), "state.json")
	s, e := New(file, digest("admin-example-12345"))
	if e != nil {
		t.Fatal(e)
	}
	if err := s.Configure("https://portal.example.invalid", "example.invalid", "lp-", "", ""); err != nil {
		t.Fatal(err)
	}
	addr := "fixture@example.invalid"
	code := random(24)
	// Simulate a legacy 2.x roster without Handle or Protocol.
	svc := contract.Service{ID: "1234567890abcdef", Alias: "my-site", Port: 4318, Owner: addr, Active: true, Updated: 3}
	roster := contract.Roster{
		Members:     []contract.User{{Name: addr, Ports: []int{4318}}},
		Services:    []contract.Service{svc},
		Invitations: map[string]string{addr: digest(code)},
		History:     []string{"legacy event"},
	}
	expiry := time.Now().Unix() + 90
	s.sessions[digest("operator")] = session{User: "admin", Until: expiry}
	s.sessions[digest("other")] = session{User: addr, Until: expiry}
	call := func(action, cookie string, body any, want int) {
		t.Helper()
		b, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", "https://portal.example.invalid/api/"+action, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-LinkPort", "1")
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: cookieName, Value: cookie})
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, r)
		if rec.Code != want {
			t.Errorf("%s %d expected %d (%s)", action, rec.Code, want, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), code) {
			t.Error("invitation disclosed")
		}
	}
	call("restore", "", roster, 401)
	call("restore", "other", roster, 403)
	delete(s.sessions, digest("other"))
	roster.Services[0].Port = 70000
	call("restore", "operator", roster, 400)
	roster.Services[0] = svc
	call("restore", "operator", roster, 200)
	call("restore", "operator", roster, 409)

	s, e = New(file, digest("admin-example-12345"))
	if e != nil {
		t.Fatal(e)
	}
	if err := s.Configure("https://portal.example.invalid", "example.invalid", "lp-", "", ""); err != nil {
		t.Fatal(err)
	}
	acct := s.db.Accounts[addr]
	if acct.Profile.Handle != "fixture" || !acct.Profile.AllowAllPorts || len(acct.Profile.Ports) != 0 {
		t.Fatalf("expected auto handle fixture and AllowAllPorts=true, got %+v", acct.Profile)
	}
	saved := s.db.Services[svc.ID]
	view := s.serviceViewLocked(saved, time.Now().Unix())
	if view.Active || view.Online || view.Updated != 0 || view.Owner != addr || view.ControlRevision != 1 || view.Domain != "lp-fixture-my-site.example.invalid" || s.db.Log[1] != "legacy event" {
		t.Fatalf("invalid restored service: %+v", view)
	}
	in := contract.Input{Name: addr, Password: "sample-password-725"}
	call("login", "", in, 401)
	in.Code = code
	call("login", "", in, 200)
	call("login", "", in, 401)
	if s.db.Accounts[addr].Invitation != "" {
		t.Fatal("invitation not consumed")
	}
}
