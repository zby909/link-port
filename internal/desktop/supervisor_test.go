package desktop

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"linkport/internal/contract"
)

func TestInvalidStateNeverReapsApprovals(t *testing.T) {
	const user = "alice@example.test"
	const id = "0123456789abcdef"
	const prefix = `{"instanceId":"new","me":{"name":"alice@example.test"},`
	const item = `{"id":"fedcba9876543210","owner":"alice@example.test","alias":"db","port":3306,"protocol":"tcp"}`
	for _, services := range []string{
		`{}`, `{"services":[]}`, `{"me":{"name":"other@example.test"},"services":[]}`,
		prefix + `"history":[]}`, prefix + `"services":null}`, prefix + `"services":{}}`,
		prefix + `"Services":[]}`, prefix + `"services":[` + item + `],"services":[]}`,
		prefix + `"services":[null]}`, prefix + `"services":[` + item + `,{}]}`,
		prefix + `"services":[` + item + `,` + item + `]}`,
		prefix + `"services":[` + strings.Replace(item, "3306", "0", 1) + `]}`,
		prefix + `"services":[` + strings.Replace(item, "tcp", "udp", 1) + `]}`,
		prefix + `"services":[` + strings.Replace(item, user, "", 1) + `]}`,
		prefix + `"services":[` + strings.Replace(item, "fedcba9876543210", "bad", 1) + `]}`,
	} {
		t.Run(services, func(t *testing.T) {
			portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/state" {
					t.Errorf("unexpected reconcile action %s", r.URL.Path)
				}
				_, _ = fmt.Fprint(w, services)
			}))
			defer portal.Close()
			app := NewApp(Options{DataDir: t.TempDir(), PortalURL: portal.URL, CredStore: &memCredStore{}})
			defer app.Shutdown()
			app.hasDevice, app.hasDeviceSess, app.user, app.instanceID = true, true, user, "old"
			app.cfg.ApprovedPubs[id] = ApprovedPub{ServiceID: id, Portal: app.portal, Account: user, LocalPort: 8000}
			app.cfg.ApprovedVisitors[id] = ApprovedVisitor{ServiceID: id, Portal: app.portal, Account: user, BindPort: 7000}
			if err := saveConfig(app.cfgPath, app.cfg); err != nil {
				t.Fatal(err)
			}
			app.reconcileOnce(context.Background())
			postLocalAPI(app, exchangeTicket(t, app), "state", contract.Input{})
			disk := loadConfig(app.cfgPath)
			if app.instanceID != "old" || len(app.cfg.ApprovedPubs) != 1 || len(app.cfg.ApprovedVisitors) != 1 || len(disk.ApprovedPubs) != 1 || len(disk.ApprovedVisitors) != 1 || !strings.Contains(strings.Join(app.logger.Recent(10), ""), "快照") {
				t.Fatal("invalid state affected approvals or was not logged")
			}
		})
	}
	for _, array := range []string{"[]", "[" + item + "]"} {
		if _, _, ok := decodeStatusSnapshot([]byte(prefix+`"services":`+array+`}`), user); !ok {
			t.Errorf("rejected valid array %s", array)
		}
	}
}

func TestEmptyInventoryRequiresMatchingInstanceBeforeDeletingApprovals(t *testing.T) {
	for _, tc := range []struct {
		name, metadata string
		remove         bool
	}{
		{"missing", `"allowLegacyInstance":true`, false},
		{"restored", `"instanceId":"other","allowLegacyInstance":true`, false},
		{"same", `"instanceId":"inst"`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newRecoveryApp(t)
			defer a.Shutdown()
			a.cfgPath = filepath.Join(t.TempDir(), "config.json")
			s := recoveryService()
			ap, av := recoveryPub(a, s), a.visitorApprovalLocked(s, 15432)
			a.cfg.ApprovedPubs[s.ID], a.cfg.ApprovedVisitors[s.ID] = ap, av
			if err := saveConfig(a.cfgPath, a.cfg); err != nil {
				t.Fatal(err)
			}
			a.deviceClient.Transport = startTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != "/api/state" {
					t.Errorf("unexpected request %s", r.URL.Path)
				}
				return recoveryResponse(200, `{"me":{"name":"alice@example.test"},"services":[],`+tc.metadata+`}`), nil
			})
			a.reconcileOnce(t.Context())
			disk, err := loadConfigStrict(a.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			for _, cfg := range []Config{a.cfg, disk} {
				if tc.remove {
					if len(cfg.ApprovedPubs)+len(cfg.ApprovedVisitors) != 0 {
						t.Fatal("matching authoritative deletion ignored")
					}
				} else if cfg.ApprovedPubs[s.ID] != ap || cfg.ApprovedVisitors[s.ID] != av {
					t.Fatal("approval removed by unverified instance")
				}
			}
			for _, n := range []runtimeNote{a.pubNotes[s.ID], a.visNotes[s.ID]} {
				if !tc.remove && (!n.NeedsOK || n.Code != contract.CodeConfigChanged) {
					t.Fatalf("missing instance warning %+v", n)
				}
			}
		})
	}
}

func TestAutostartRequiresLocalJobAndVisitorSummary(t *testing.T) {
	app := NewApp(Options{CredStore: &memCredStore{}})
	defer app.Shutdown()
	app.user, app.hasDevice, app.hasDeviceSess = "alice@example.test", true, true
	tok := exchangeTicket(t, app)
	const id = "0123456789abcdef"
	for _, scope := range []string{"visitor", "pub"} {
		for _, on := range []bool{true, false} {
			rec := postLocalAPI(app, tok, "autostart", contract.Input{ID: id, Scope: scope, AutoStart: &on})
			if on && (rec.Code != 409 || !strings.Contains(rec.Body.String(), "本机")) || !on && rec.Code != 200 {
				t.Errorf("scope=%s enable=%v got %d %s", scope, on, rec.Code, rec.Body)
			}
		}
	}
	if app.Summary().Color != TrayGreen {
		t.Fatal("idle console should be green")
	}
	for _, note := range []runtimeNote{{Error: "offline"}, {Blocked: true}, {NeedsOK: true}, {RetryCount: 1}} {
		app.visNotes[id] = note
		if app.Summary().Color != TrayYellow {
			t.Errorf("ignored visitor problem %+v", note)
		}
	}
	delete(app.visNotes, id)
	app.cfg.ApprovedVisitors[id] = ApprovedVisitor{ServiceID: id, Portal: app.portal, Account: app.user, BindPort: 5432}
	if app.Summary().Color != TrayYellow {
		t.Fatal("missing fixed mapping should be yellow")
	}
	app.suppressedVis[id] = true
	if app.Summary().Color != TrayGreen {
		t.Fatal("suppressed mapping is not desired")
	}
	app.PauseAll()
	if app.Summary().Color != TrayGray {
		t.Fatal("paused console should be gray")
	}
}
