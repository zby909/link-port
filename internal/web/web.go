package web

import (
	"bytes"
	"embed"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"linkport/internal/contract"
)

//go:embed ui/*
var ui embed.FS

func renderTemplateAsset(name string) []byte {
	raw, err := fs.ReadFile(ui, name)
	if err != nil {
		panic("web: missing embedded asset " + name + ": " + err.Error())
	}
	return []byte(strings.ReplaceAll(string(raw), "{{VERSION}}", contract.Version))
}

func serveStaticBytes(contentType string, body []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(body))
	}
}

func Handler(api http.Handler) http.Handler {
	root, _ := fs.Sub(ui, "ui")
	indexHTML := renderTemplateAsset("ui/index.html")
	appJS := renderTemplateAsset("ui/app.js")
	fileServer := http.FileServerFS(root)

	mux := http.NewServeMux()
	mux.Handle("POST /api/", api)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","app":"LinkPort","version":"` + contract.Version + `"}`))
	})
	mux.HandleFunc("GET /{$}", serveStaticBytes("text/html; charset=utf-8", indexHTML))
	mux.HandleFunc("GET /index.html", serveStaticBytes("text/html; charset=utf-8", indexHTML))
	mux.HandleFunc("GET /qr.js", serveStaticBytes("text/javascript; charset=utf-8", renderTemplateAsset("ui/qr.js")))
	mux.HandleFunc("GET /app.js", serveStaticBytes("text/javascript; charset=utf-8", appJS))
	mux.Handle("GET /", fileServer)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; base-uri 'none'; object-src 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}
