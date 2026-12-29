package tunnel

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestStartupCancellationDuringHandshake(t *testing.T) {
	for _, kind := range []string{"publisher", "visitor"} {
		t.Run(kind, func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			gate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				once.Do(func() { close(entered) })
				<-release
			}))
			defer gate.Close()
			defer close(release)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			result := make(chan error, 1)
			go func() {
				var h *Handle
				var err error
				if kind == "publisher" {
					h, err = StartPublisher(PublishOptions{Context: ctx, PortalURL: gate.URL, ServiceID: "0123456789abcdef", FRPUser: "user", FRPToken: "test", ProxyName: "proxy", LocalPort: 8080, Domain: "test.example.test"})
				} else {
					h, err = StartVisitor(VisitorOptions{Context: ctx, PortalURL: gate.URL, GrantID: "grant", FRPUser: "user", FRPToken: "test", ServerUser: "owner", ServerName: "target", SecretKey: "test"})
				}
				if h != nil {
					h.Stop()
				}
				result <- err
			}()
			select {
			case <-entered:
			case err := <-result:
				t.Fatalf("unexpected result before handshake: %v", err)
			case <-time.After(3 * time.Second):
				t.Fatal("FRP never reached local gateway")
			}
			cancel()
			select {
			case err := <-result:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("unexpected error: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("startup waited for handshake after cancellation")
			}
		})
	}
}

func TestCancelledBeforeStartup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := StartPublisher(PublishOptions{Context: ctx}); !errors.Is(err, context.Canceled) {
		t.Errorf("publisher: %v", err)
	}
	if _, err := StartVisitor(VisitorOptions{Context: ctx}); !errors.Is(err, context.Canceled) {
		t.Errorf("visitor: %v", err)
	}
}
