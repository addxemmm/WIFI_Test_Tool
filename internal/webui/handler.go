// Package webui serves the embedded Vue console and forwards /api requests
// to the API handler.
package webui

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:dist
var assets embed.FS

const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'"

// Handler returns the console handler. API requests are dispatched to apiHandler.
func Handler(apiHandler http.Handler) http.Handler {
	dist, err := fs.Sub(assets, "dist")
	if err != nil {
		dist = nil
	}
	var fileServer http.Handler
	if dist != nil {
		fileServer = http.FileServer(http.FS(dist))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			apiHandler.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if dist == nil || !hasIndex(dist) {
			http.Error(w, "frontend not built: run `npm install && npm run build` in web/", http.StatusServiceUnavailable)
			return
		}
		clean := path.Clean("/" + r.URL.Path)
		rel := strings.TrimPrefix(clean, "/")
		if rel != "" && rel != "." {
			if f, err := dist.Open(rel); err == nil {
				info, statErr := f.Stat()
				_ = f.Close()
				if statErr == nil && !info.IsDir() {
					if strings.HasPrefix(rel, "assets/") {
						w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
					}
					if strings.HasSuffix(rel, ".html") {
						setPageHeaders(w)
					}
					fileServer.ServeHTTP(w, r)
					return
				}
			}
		}
		// SPA fallback: serve index.html for client-side routes.
		setPageHeaders(w)
		r.URL.Path = "/"
		fileServer.ServeHTTP(w, r)
	})
}

func setPageHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", contentSecurityPolicy)
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func hasIndex(dist fs.FS) bool {
	f, err := dist.Open("index.html")
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}
