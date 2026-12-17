package web

import (
	"embed"
	"io/fs"
	"net/http"

	"linkport/internal/contract"
)

//go:embed ui/*
var ui embed.FS

func Handler(api http.Handler) http.Handler {
	root, _ := fs.Sub(ui, "ui")
	mux := http.NewServeMux()
	mux.Handle("POST /api/", api)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","app":"LinkPort","version":"` + contract.Version + `"}`))
	})
	mux.Handle("GET /", http.FileServerFS(root))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; base-uri 'none'; object-src 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}
