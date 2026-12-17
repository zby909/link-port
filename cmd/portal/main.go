package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"linkport/internal/contract"
	"linkport/internal/control"
	"linkport/internal/web"
)

// Only the digest of a random, high entropy admin key is provided at build time
// or via LINKPORT_ADMIN_SHA256.
var adminDigest string

func main() {
	if value := os.Getenv("LINKPORT_ADMIN_SHA256"); value != "" {
		adminDigest = value
	}
	data := os.Getenv("LINKPORT_DATA")
	if data == "" {
		data = "/data"
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "3000"
	}
	gate, err := control.New(data+"/state.json", adminDigest)
	if err != nil {
		log.Fatal(err)
	}
	if err := gate.Configure(
		os.Getenv("LINKPORT_BASE"),
		os.Getenv("LINKPORT_DOMAIN_BASE"),
		os.Getenv("LINKPORT_DOMAIN_PREFIX"),
		os.Getenv("LINKPORT_DOMAIN_SUFFIX"),
		os.Getenv("LINKPORT_EDGE_KEY"),
	); err != nil {
		log.Fatal(err)
	}
	if err := gate.StartTunnel(); err != nil {
		log.Fatal(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	expireDone := make(chan struct{})
	go func() {
		defer close(expireDone)
		gate.Expire(ctx)
	}()

	// Do not set WriteTimeout or ReadTimeout here: long-lived FRP wss tunnels,
	// WebSocket connections, and SSE streams must stay open indefinitely.
	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           gate.Entries(web.Handler(gate)),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32768,
	}

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		gate.SetShuttingDown()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		_ = gate.Close()
		<-expireDone
	}()

	log.Printf("LinkPort %s listening on :%s", contract.Version, port)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		stop()
		<-shutdownDone
		log.Fatal(err)
	}
	stop()
	<-shutdownDone
}
