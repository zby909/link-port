package control

import (
	"encoding/json"
	"strings"
	"testing"

	"linkport/internal/contract"
)

func TestPublisherIdentityRestrictedToOwnerAndAdmin(t *testing.T) {
	const owner, visitor = "owner@example.test", "visitor@example.test"
	const now = 1000
	svc := contract.Service{ID: "0123456789abcdef", Alias: "db", Owner: owner, Protocol: "tcp", Port: 5432, Shared: true, ControlRevision: 1,
		PublisherDeviceID: "stale", PublisherDeviceName: "stale"}
	s := &Server{db: state{
		Accounts: map[string]account{owner: {}, visitor: {}},
		Services: map[string]contract.Service{svc.ID: svc},
		Devices:  map[string]deviceRecord{"dev1": {ID: "dev1", Name: "Office", User: owner, AuthEpoch: 1, IdleExpiresAt: now + 120}},
	}, leases: map[string]lease{}, visitors: map[string]visitorGrant{}}
	check := func(view contract.Service, want bool) {
		t.Helper()
		if want {
			if view.PublisherDeviceID != "dev1" || view.PublisherDeviceName != "Office" {
				t.Fatalf("missing identity: %+v", view)
			}
		} else if raw, _ := json.Marshal(view); strings.Contains(string(raw), "publisherDevice") {
			t.Fatalf("publisher identity leaked: %s", raw)
		}
	}
	check(s.serviceViewForLocked(svc, now, owner, false), false)
	sess := session{DeviceID: "dev1", User: owner, AuthEpoch: 1}
	var claim actionResult
	in := contract.Input{ControlRevision: 1, Port: svc.Port, RequestID: "request"}
	s.handleClaimLocked("sid", owner, contract.User{Handle: "member"}, sess, svc, true, lease{}, false, in, now, &claim)
	check(claim.payload.(contract.Grant).Service, true)
	claim.txCommitHook(now)
	l := s.leases[svc.ID]
	l.Online = true
	s.leases[svc.ID] = l
	var retry actionResult
	s.handleClaimLocked("sid", owner, contract.User{Handle: "member"}, sess, svc, true, l, true, in, now, &retry)
	check(retry.payload.(contract.Grant).Service, true)
	for _, user := range []string{owner, "admin", visitor} {
		var res actionResult
		s.handleStateLocked(user, user == "admin", contract.User{Name: user}, session{}, now, &res)
		st := res.payload.(contract.Status)
		if len(st.Services) != 1 || !st.Services[0].Online {
			t.Fatalf("missing shared service for %s", user)
		}
		check(st.Services[0], user != visitor)
		if user != "admin" {
			var connect actionResult
			s.handleConnectLocked("sid", user, false, session{}, svc, true, l, true, now, &connect)
			check(connect.payload.(contract.VisitorGrant).Service, user == owner)
		}
	}
	check(s.serviceViewForLocked(svc, l.Until, owner, false), false)
}
