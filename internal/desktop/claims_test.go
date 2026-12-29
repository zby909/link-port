package desktop

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"linkport/internal/contract"
)

func newRecoveryApp(t *testing.T) *App {
	t.Helper()
	a := NewApp(Options{PortalURL: "https://portal.example.test", CredStore: &memCredStore{}})
	a.hasDevice, a.hasDeviceSess = true, true
	a.user, a.instanceID, a.device.DeviceID = "alice@example.test", "inst", "device-a"
	a.deviceClient.Transport = startTransport(func(r *http.Request) (*http.Response, error) {
		t.Errorf("unexpected request %s", r.URL.Path)
		return nil, io.EOF
	})
	return a
}

func recoveryService() contract.Service {
	return contract.Service{ID: "0123456789abcdef", Owner: "alice@example.test", Protocol: contract.ProtocolTCP, Alias: "db", Port: 5432, ControlRevision: 7}
}

func recoveryPub(a *App, svc contract.Service) ApprovedPub {
	return ApprovedPub{ServiceID: svc.ID, Account: a.user, Portal: a.portal, InstanceID: a.instanceID, LocalPort: svc.Port, Protocol: svc.Protocol, Shared: svc.Shared, ControlRevision: svc.ControlRevision}
}

func TestPendingClaimIdentity(t *testing.T) {
	for _, change := range []string{"none", "device", "unbound", "auth", "generation", "port", "revision", "service", "expired", "clock rollback"} {
		t.Run(change, func(t *testing.T) {
			a := newRecoveryApp(t)
			defer a.Shutdown()
			in := contract.Input{ID: "0123456789abcdef", Port: 5432, ControlRevision: 7}
			now := time.Unix(1000, 0)
			first := a.beginClaimLocked(in, true, now)
			next := now.Add(contract.LeaseLifetime*time.Second - time.Nanosecond)
			switch change {
			case "device":
				a.device.DeviceID = "device-b"
			case "unbound":
				a.hasDevice = false
			case "auth":
				a.authGen++
			case "generation":
				a.svcGen[in.ID]++
			case "port":
				in.Port++
			case "revision":
				in.ControlRevision++
			case "service":
				in.ID = "fedcba9876543210"
			case "expired":
				next = next.Add(time.Nanosecond)
			case "clock rollback":
				next = now.Add(-time.Second)
			}
			p := a.beginClaimLocked(in, true, next)
			if len(p.requestID) != 24 || (p.requestID == first.requestID) != (change == "none") {
				t.Fatal("request identity reused across a boundary or discarded early")
			}
			if change == "none" && p != first {
				t.Fatal("retry moved original lease deadline or generation")
			}
		})
	}
}

func TestPendingClaimResults(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		keep   bool
	}{
		{"timeout", 0, "", true}, {"http timeout", 408, `{}`, true}, {"unavailable", 503, `{}`, true},
		{"success", 200, `{}`, false}, {"bad request", 400, `{}`, false}, {"unauthorized", 401, `{"code":"DENIED"}`, false},
		{"forbidden", 403, `{}`, false}, {"deleted", 404, `{}`, false}, {"changed", 409, `{"code":"CONFIG_CHANGED"}`, false},
		{"other device", 409, `{"code":"LEASE_CONFLICT"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newRecoveryApp(t)
			defer a.Shutdown()
			in := contract.Input{ID: "0123456789abcdef", Port: 5432, ControlRevision: 7}
			var ids []string
			a.deviceClient.Transport = startTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != "/api/claim" {
					t.Fatalf("unexpected action %s", r.URL.Path)
				}
				var req contract.Input
				dec := json.NewDecoder(r.Body)
				dec.DisallowUnknownFields()
				if err := dec.Decode(&req); err != nil {
					t.Fatal(err)
				}
				ids = append(ids, req.RequestID)
				if len(ids) == 1 {
					return nil, io.ErrUnexpectedEOF
				}
				if tc.status == 0 {
					return nil, context.DeadlineExceeded
				}
				return recoveryResponse(tc.status, tc.body), nil
			})
			_, _ = a.startPublish(t.Context(), in, true)
			first, ok := a.pendingClaims[in.ID]
			if !ok {
				t.Fatal("lost response not retained")
			}
			_, _ = a.startPublish(t.Context(), in, true)
			p, ok := a.pendingClaims[in.ID]
			if ok != tc.keep || (ok && p != first) {
				t.Fatal("incorrect pending lifetime")
			}
			_, _ = a.startPublish(t.Context(), in, true)
			if len(ids) != 3 || ids[0] == "" || ids[0] != ids[1] || (ids[1] == ids[2]) != tc.keep {
				t.Fatal("unexpected manual retry id")
			}
		})
	}
}

func TestPendingClaimSurvivesPause(t *testing.T) {
	for _, reconnect := range []bool{false, true} {
		a := newRecoveryApp(t)
		defer a.Shutdown()
		in := contract.Input{ID: "0123456789abcdef", Port: 5432, ControlRevision: 7}
		first := a.beginClaimLocked(in, true, time.Now())
		a.PauseAll()
		if reconnect {
			a.ReconnectAll()
		} else {
			a.ResumeAll()
		}
		if got := a.beginClaimLocked(in, true, time.Now()); got != first {
			t.Fatal("pause lost pending claim or changed its lifetime")
		}
	}
}

func TestPendingClaimDiscardedByUserActions(t *testing.T) {
	for _, action := range []string{"stop", "delete", "logout", "revoke", "update", "resume"} {
		t.Run(action, func(t *testing.T) {
			a := newRecoveryApp(t)
			defer a.Shutdown()
			in := contract.Input{ID: "0123456789abcdef", Port: 5432, ControlRevision: 7}
			a.beginClaimLocked(in, true, time.Now())
			a.deviceClient.Transport = startTransport(func(r *http.Request) (*http.Response, error) {
				return recoveryResponse(200, `{"ok":true}`), nil
			})
			switch action {
			case "logout":
				a.Logout(t.Context())
			case "revoke":
				a.revokeLocalAuthGen(a.authGen, contract.CodeDeviceRevoked, "revoked")
			default:
				r := postLocalAPI(a, exchangeTicket(t, a), action, in)
				if r.Code != 200 {
					t.Fatalf("%s returned %d", action, r.Code)
				}
			}
			if len(a.pendingClaims) != 0 {
				t.Fatal("kept previous request after user action")
			}
		})
	}
}
