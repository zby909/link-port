package desktop

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"linkport/internal/contract"
)

type startTransport func(*http.Request) (*http.Response, error)

func (f startTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Block the real claim/connect code at RoundTrip. The stop action must cancel
// that exact context before returning, even while the transport cannot unwind.
func TestStartingTasksCancelSynchronously(t *testing.T) {
	const id = "0123456789abcdef"
	for _, visitor := range []bool{false, true} {
		kind := "publisher"
		last := "stop"
		if visitor {
			kind, last = "visitor", "disconnect"
		}
		for _, action := range []string{"pause", "shutdown", "logout", "revoke", last, "delete"} {
			t.Run(kind+"/"+action, func(t *testing.T) {
				entered := make(chan context.Context, 1)
				release := make(chan struct{})
				app := NewApp(Options{CredStore: &memCredStore{}})
				defer app.Shutdown()
				unblock := sync.OnceFunc(func() { close(release) })
				defer unblock()
				app.user, app.hasInteractive = "alice@example.test", true
				app.interactiveClient = &http.Client{Transport: startTransport(func(r *http.Request) (*http.Response, error) {
					if r.URL.Path == "/api/claim" || r.URL.Path == "/api/connect" {
						entered <- r.Context()
						<-release
						return nil, context.Canceled
					}
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ok":true}`)), Header: make(http.Header)}, nil
				})}
				token := exchangeTicket(t, app)
				reqCtx, endRequest := context.WithCancel(context.Background())
				defer endRequest()
				done := make(chan int, 1)
				go func() {
					in := contract.Input{ID: id, Port: 3000, BindPort: 4000}
					var code int
					if visitor {
						_, code = app.startVisitor(reqCtx, in, true)
					} else {
						_, code = app.startPublish(reqCtx, in, true)
					}
					done <- code
				}()
				var task context.Context
				select {
				case task = <-entered:
				case <-time.After(3 * time.Second):
					t.Fatal("startup never reached transport")
				}
				endRequest()
				if task.Err() != nil {
					t.Fatal("startup lifetime incorrectly tied to browser request")
				}
				switch action {
				case "pause":
					app.PauseAll()
				case "shutdown":
					app.Shutdown()
				case "logout":
					app.Logout(context.Background())
				case "revoke":
					app.revokeLocalAuthGen(0, contract.CodeDeviceRevoked, "revoked")
				default:
					rec := postLocalAPI(app, token, action, contract.Input{ID: id})
					if rec.Code != 200 {
						t.Fatalf("%s: %d %s", action, rec.Code, rec.Body)
					}
				}
				if task.Err() != context.Canceled {
					t.Fatalf("%s did not synchronously cancel %s", action, kind)
				}
				unblock()
				select {
				case code := <-done:
					if code == 200 {
						t.Fatal("cancelled task committed")
					}
				case <-time.After(3 * time.Second):
					t.Fatal("starter failed to return")
				}
				app.mu.Lock()
				defer app.mu.Unlock()
				if len(app.startingPubCancels)+len(app.startingVisCancels)+len(app.startingPubPorts)+len(app.startingVisPorts)+len(app.pubs)+len(app.visitors)+len(app.pubNotes)+len(app.visNotes) != 0 {
					t.Fatal("stale job, reservation or failure note survived cancellation")
				}
			})
		}
	}
}
