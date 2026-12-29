// Package webui serves the embedded Vue console and forwards /api requests
// to the API handler.
package webui

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
)

//go:embed all:dist
var assets embed.FS

const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'"

type staticEntry struct {
	content     []byte
	contentType string
	etag        string
}

// loadStaticFS precomputes content types and SHA-256 ETags for the given
// console filesystem. It returns nil when the frontend has not been built.
func loadStaticFS(dist fs.FS) map[string]staticEntry {
	if dist == nil {
		return nil
	}
	if _, err := fs.Stat(dist, "index.html"); err != nil {
		return nil
	}
	files := map[string]staticEntry{}
	err := fs.WalkDir(dist, ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		data, readErr := fs.ReadFile(dist, p)
		if readErr != nil {
			return readErr
		}
		sum := sha256.Sum256(data)
		files[p] = staticEntry{
			content:     data,
			contentType: contentTypeFor(p, data),
			etag:        `"` + hex.EncodeToString(sum[:]) + `"`,
		}
		return nil
	})
	if err != nil {
		return nil
	}
	if _, ok := files["index.html"]; !ok {
		return nil
	}
	return files
}

func contentTypeFor(name string, data []byte) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".html":
		return "text/html; charset=utf-8"
	case ".js":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".json":
		return "application/json"
	case ".ico":
		return "image/x-icon"
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".woff2":
		return "font/woff2"
	}
	if ct := mime.TypeByExtension(path.Ext(name)); ct != "" {
		return ct
	}
	return http.DetectContentType(data)
}

// Handler returns the console handler. API requests are dispatched to apiHandler.
func Handler(apiHandler http.Handler) http.Handler {
	dist, err := fs.Sub(assets, "dist")
	if err != nil {
		dist = nil
	}
	return handlerWithFS(dist, apiHandler)
}

func handlerWithFS(dist fs.FS, apiHandler http.Handler) http.Handler {
	files := loadStaticFS(dist)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			apiHandler.ServeHTTP(w, r)
			return
		}
		// Security headers applied to every static response, including assets.
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if files == nil {
			http.Error(w, "frontend not built: run `npm install && npm run build` in web/", http.StatusServiceUnavailable)
			return
		}
		clean := path.Clean("/" + r.URL.Path)
		rel := strings.TrimPrefix(clean, "/")
		if rel != "" && rel != "." {
			if entry, ok := files[rel]; ok {
				if strings.HasPrefix(rel, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				} else if strings.HasSuffix(rel, ".html") {
					setPageHeaders(w)
				}
				serveStatic(w, r, entry)
				return
			}
		}
		if strings.HasPrefix(rel, "assets/") || rel == "assets" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		// SPA fallback: serve index.html for client-side routes.
		setPageHeaders(w)
		req := r.Clone(r.Context())
		req.URL.Path = "/"
		serveStatic(w, req, files["index.html"])
	})
}

func serveStatic(w http.ResponseWriter, r *http.Request, entry staticEntry) {
	h := w.Header()
	h.Set("Content-Type", entry.contentType)
	h.Set("ETag", entry.etag)
	if inm := r.Header.Get("If-None-Match"); inm != "" && etagMatches(inm, entry.etag) {
		h.Del("Content-Type")
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Length", strconv.Itoa(len(entry.content)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(entry.content)
}

func etagMatches(header, etag string) bool {
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "*" {
			return true
		}
		if strings.TrimPrefix(part, "W/") == etag {
			return true
		}
	}
	return false
}

func setPageHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", contentSecurityPolicy)
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
}
