package control

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"linkport/internal/contract"
	"linkport/internal/tunnel"
	"linkport/internal/web/notice"
)

func TestProxyErrorCapabilityFollowsRegistration(t *testing.T) {
	s, _, _, _ := newTestControlServer(t, "gateway-tests")
	until := time.Now().Add(time.Hour).Unix()
	s.sessions["sess"] = session{User: "alice", Until: until}
	s.db.Services["site"] = contract.Service{ID: "site", Protocol: contract.ProtocolHTTP}
	s.leases["site"] = lease{Owner: "alice", Session: "sess", Until: until, Token: "live", FRPUser: "user", FRPToken: "test", ProxyName: "site", Domain: "site.example.test"}
	register := func(conn string, capable bool) {
		t.Helper()
		ok, why := s.AuthorizeNewProxy("user", "test", "user.site", "http", []string{"site.example.test"}, "", "", nil, conn, capable)
		if !ok || s.leases["site"].SupportsProxyError != capable {
			t.Fatalf("registration %s: %s", conn, why)
		}
	}
	register("new", true)
	register("old", false)
	register("current", true)
	s.OnCloseProxy("user", "test", "user.site", "old")
	if !s.leases["site"].SupportsProxyError {
		t.Fatal("stale close cleared active connection capability")
	}
	s.OnCloseProxy("user", "test", "user.site", "current")
	if s.leases["site"].SupportsProxyError {
		t.Fatal("capability survived disconnect")
	}
}

func TestGatewaySSOAndLimits(t *testing.T) {
	const portal = "https://portal.example.test"
	const host = "lp-alice-site.example.test"
	const site = "https://" + host
	const bridge = "/auth/bridge?host=" + host
	s, _, _, _ := newTestControlServer(t, "gateway-tests")
	until := time.Now().Add(time.Hour).Unix()
	sid := digest("main")
	s.sessions[sid] = session{Kind: contract.SessionInteractive, User: "alice", Until: until}
	s.db.Accounts["alice"] = account{}
	s.db.Services["site"] = contract.Service{ID: "site", Owner: "alice", Protocol: contract.ProtocolHTTP}
	s.domainIndex[host] = "site"
	h := s.Entries(http.NotFoundHandler())
	request := func(target, accept string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		if accept != "" {
			r.Header.Set("Accept", accept)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, accept := range []string{"", "*/*", "application/json", "text/event-stream"} {
		w := request(site+"/dashboard", accept, nil)
		var api map[string]string
		if w.Code != 401 || w.Header().Get("Location") != "" || json.Unmarshal(w.Body.Bytes(), &api) != nil || api["code"] != contract.CodeSessionExpired {
			t.Fatalf("non-navigation %q got %d %s", accept, w.Code, w.Body.String())
		}
	}
	if w := request(site+"/dashboard", "text/html", nil); w.Code != 302 || !strings.HasPrefix(w.Header().Get("Location"), portal+bridge+"&next=") {
		t.Fatalf("lost SSO redirect: %d %v", w.Code, w.Header())
	}

	// Exercise all three capacity guards without opening thousands of sockets.
	for i := range maxSSOTickets {
		s.tickets[strconv.Itoa(i)] = ssoTicket{Until: until}
	}
	for i := 1; i < maxAppSessions; i++ {
		s.appSessions[strconv.Itoa(i)] = appSession{MainSID: sid, Until: until}
	}
	s.appSessions[digest("app")] = appSession{MainSID: sid, Until: until, User: "alice", Domain: host, ServiceID: "site"}
	for i := range maxActiveReqs {
		s.activeReqs[uint64(i)] = activeRequest{}
	}
	s.leases["site"] = lease{Online: true, Session: sid, Owner: "alice", Until: until, Token: "live"}
	s.tunnel = &tunnel.Server{}
	for _, test := range []struct {
		title, target, retry string
		cookie               *http.Cookie
	}{
		{"登录繁忙", portal + bridge + "&next=%2Fprivate%3Fsecret%3D1", bridge, &http.Cookie{Name: cookieName, Value: "main"}},
		{"会话已满", site + authCallback + "?ticket=secret", "/", nil},
		{"连接繁忙", site + "/documents?secret=1", "/documents", &http.Cookie{Name: appCookieName, Value: "app"}},
	} {
		for _, accept := range []string{"text/html", "application/json"} {
			// Each callback consumes its ticket, including on capacity errors.
			if test.cookie == nil {
				s.tickets[digest("secret")] = ssoTicket{MainSID: sid, ServiceID: "site", Domain: host, User: "alice", Until: until, Next: "/"}
			}
			w := request(test.target, accept, test.cookie)
			body := w.Body.String()
			if w.Code != 429 || strings.Contains(body, "secret") || !strings.HasPrefix(w.Header().Get("Content-Type"), accept) || w.Header().Get("Cache-Control") != "private, no-store" {
				t.Fatalf("%s %s got %d %s", test.title, accept, w.Code, body)
			}
			if accept == "text/html" {
				if w.Header().Get("Content-Security-Policy") != notice.CSP || !strings.Contains(body, test.title) || !strings.Contains(body, `href="`+test.retry+`">重新尝试`) {
					t.Fatalf("unsafe or missing retry: %s", body)
				}
			} else {
				var api map[string]string
				if json.Unmarshal(w.Body.Bytes(), &api) != nil || api["code"] != contract.CodeRateLimited {
					t.Fatalf("%s JSON: %s", test.title, body)
				}
			}
		}
	}
}
