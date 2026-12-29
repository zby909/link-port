package desktop

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linkport/internal/contract"
)

func TestManualConnectBindsDisplayedTarget(t *testing.T) {
	for _, change := range []string{"port", "owner", "protocol", "revision", "unconfirmed"} {
		t.Run(change, func(t *testing.T) {
			a := newRecoveryApp(t)
			defer a.Shutdown()
			a.cfgPath = filepath.Join(t.TempDir(), "config.json")
			s := recoveryService()
			s.Online, s.Active = true, true
			request := map[string]any{"id": s.ID, "bindPort": 15432, "autoStart": true, "expectedOwner": s.Owner, "expectedPort": s.Port, "expectedProtocol": s.Protocol, "expectedControlRevision": s.ControlRevision}
			switch change {
			case "port":
				s.Port++
			case "owner":
				s.Owner = "bob@example.test"
			case "protocol":
				s.Protocol = contract.ProtocolHTTP
			case "revision":
				s.ControlRevision++
			case "unconfirmed":
				delete(request, "expectedPort")
			}
			disconnected := make(chan string, 1)
			var connects int
			a.deviceClient.Transport = startTransport(func(r *http.Request) (*http.Response, error) {
				var in struct {
					ID string `json:"id"`
				}
				dec := json.NewDecoder(r.Body)
				dec.DisallowUnknownFields()
				if err := dec.Decode(&in); err != nil || dec.Decode(new(any)) != io.EOF {
					t.Errorf("desktop-only fields sent to Portal: %v", err)
				}
				switch r.URL.Path {
				case "/api/connect":
					connects++
					if in.ID != s.ID {
						t.Error("wrong service")
					}
					b, _ := json.Marshal(contract.VisitorGrant{Service: s, GrantID: "new-grant", FRPToken: "test", SecretKey: "test"})
					return recoveryResponse(200, string(b)), nil
				case "/api/disconnect":
					disconnected <- in.ID
					return recoveryResponse(200, `{}`), nil
				default:
					t.Errorf("unexpected action %s", r.URL.Path)
					return nil, io.EOF
				}
			})
			w := postLocalAPI(a, exchangeTicket(t, a), "connect", request)
			if w.Code != 409 || parseAPIError(w.Body.Bytes()).Code != contract.CodeConfigChanged || len(a.visitors)+len(a.cfg.ApprovedVisitors) != 0 {
				t.Fatalf("unsafe connect: %d %s", w.Code, w.Body.String())
			}
			if _, err := os.Stat(a.cfgPath); !os.IsNotExist(err) {
				t.Fatal("saved unconfirmed mapping")
			}
			if change == "unconfirmed" {
				if connects != 0 {
					t.Fatal("requested grant without full target")
				}
				return
			}
			if connects != 1 {
				t.Fatalf("connect calls %d", connects)
			}
			select {
			case id := <-disconnected:
				if id != "new-grant" {
					t.Fatalf("released wrong grant %q", id)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("stale grant not released")
			}
		})
	}
}

func TestVisitorApprovalRequiresSameEndpoint(t *testing.T) {
	for _, change := range []string{"legacy", "missing owner", "missing port", "missing protocol", "owner", "port", "protocol", "revision"} {
		t.Run(change, func(t *testing.T) {
			a := newRecoveryApp(t)
			defer a.Shutdown()
			s := recoveryService()
			s.Online, s.Active, s.Shared = true, true, true
			av := a.visitorApprovalLocked(s, 15432)
			switch change {
			case "legacy":
				av.Owner, av.TargetPort, av.Protocol = "", 0, ""
			case "missing owner":
				av.Owner = ""
			case "missing port":
				av.TargetPort = 0
			case "missing protocol":
				av.Protocol = ""
			case "owner":
				s.Owner = "bob@example.test"
			case "port":
				s.Port++
			case "protocol":
				s.Protocol = contract.ProtocolHTTP
			case "revision":
				s.ControlRevision += 2
			}
			a.cfg.ApprovedVisitors[s.ID] = av
			var connects int
			a.deviceClient.Transport = startTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != "/api/connect" {
					t.Errorf("unexpected action %s", r.URL.Path)
				}
				connects++
				return recoveryResponse(503, `{"error":"offline"}`), nil
			})
			a.reconcileOneVisitor(t.Context(), a.authGen, av, 0, a.instanceID, false, map[string]contract.Service{s.ID: s})
			note := a.visNotes[s.ID]
			var snapshot struct {
				Visitors map[string]localVisView `json:"visitors"`
			}
			if err := json.Unmarshal(a.buildLocalSnapshot(), &snapshot); err != nil {
				t.Fatal(err)
			}
			view := snapshot.Visitors[s.ID]
			if change == "revision" {
				if connects != 1 || view.NeedsOK || view.RetryCount != 1 || view.NextRetry == 0 || view.NextRetry != note.NextRetry {
					t.Fatalf("ordinary stop/resume failed to retry: %d, %+v", connects, view)
				}
				return
			}
			if connects != 0 || !note.NeedsOK || note.Code != contract.CodeConfigChanged || note.Phase != "待重新确认" || !view.NeedsOK || view.Error == "" || view.NextRetry != 0 {
				t.Fatalf("unsafe recovery or missing confirmation: connects=%d note=%+v view=%+v", connects, note, view)
			}
			if a.cfg.ApprovedVisitors[s.ID] != av {
				t.Fatal("silently updated approval")
			}
		})
	}
}

func TestVisitorRechecksGrantBeforeFRP(t *testing.T) {
	for _, change := range []string{"id", "invalid", "protocol", "owner", "port", "manual id", "manual invalid", "manual protocol"} {
		t.Run(change, func(t *testing.T) {
			a := newRecoveryApp(t)
			defer a.Shutdown()
			s := recoveryService()
			s.Online, s.Active = true, true
			av := a.visitorApprovalLocked(s, 15432)
			a.cfg.ApprovedVisitors[s.ID] = av
			grant := contract.VisitorGrant{Service: s, GrantID: "grant-test", FRPToken: "test", SecretKey: "test"}
			switch change {
			case "id", "manual id":
				grant.Service.ID = "fedcba9876543210"
			case "invalid", "manual invalid":
				grant.Service.Alias = ""
			case "protocol", "manual protocol":
				grant.Service.Protocol = contract.ProtocolHTTP
			case "owner":
				grant.Service.Owner = "bob@example.test"
			case "port":
				grant.Service.Port++
			}
			released := make(chan string, 1)
			a.deviceClient.Transport = startTransport(func(r *http.Request) (*http.Response, error) {
				var in contract.Input
				d := json.NewDecoder(r.Body)
				d.DisallowUnknownFields()
				if err := d.Decode(&in); err != nil {
					t.Error(err)
				}
				switch r.URL.Path {
				case "/api/connect":
					if in.ID != s.ID {
						t.Error("wrong service requested")
					}
					body, _ := json.Marshal(grant)
					return recoveryResponse(200, string(body)), nil
				case "/api/disconnect":
					released <- in.ID
					return recoveryResponse(200, `{"ok":true}`), nil
				default:
					t.Errorf("unexpected %q", r.URL.Path)
					return nil, io.EOF
				}
			})
			if strings.HasPrefix(change, "manual ") {
				if _, code := a.startVisitor(t.Context(), contract.Input{ID: s.ID, BindPort: av.BindPort}, true); code != 409 {
					t.Fatalf("manual invalid grant returned %d", code)
				}
			} else {
				a.reconcileOneVisitor(t.Context(), a.authGen, av, 0, a.instanceID, false, map[string]contract.Service{s.ID: s})
			}
			select {
			case id := <-released:
				if id != grant.GrantID {
					t.Fatal("wrong grant released")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("grant not released")
			}
			n := a.visNotes[s.ID]
			if n != visitorTargetChanged() || len(a.visitors)+len(a.startingVisPorts) != 0 {
				t.Fatalf("grant mismatch did not fail closed: %+v", n)
			}
		})
	}
}
