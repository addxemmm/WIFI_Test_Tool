package webui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func testStaticFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html": {
			Data: []byte(`<!doctype html><html><head><title>WiFi Test Tool</title></head><body><div id="app"></div><script type="module" src="/assets/app-abc123.js"></script></body></html>`),
		},
		"assets/app-abc123.js": {
			Data: []byte(`console.log("wifi-test-tool");`),
		},
		"assets/app-abc123.css": {
			Data: []byte(`body{margin:0}`),
		},
	}
}

func newTestHandler() http.Handler {
	return handlerWithFS(testStaticFS(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))
}

func TestStaticETagAndNotModified(t *testing.T) {
	h := newTestHandler()
	for _, target := range []string{"/", "/index.html", "/assets/app-abc123.js"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", target, rec.Code)
		}
		etag := rec.Header().Get("ETag")
		if etag == "" || !strings.HasPrefix(etag, `"`) {
			t.Fatalf("GET %s missing ETag: %q", target, etag)
		}
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("If-None-Match", etag)
		rec304 := httptest.NewRecorder()
		h.ServeHTTP(rec304, req)
		if rec304.Code != http.StatusNotModified {
			t.Fatalf("GET %s with If-None-Match = %d, want 304", target, rec304.Code)
		}
		if rec304.Body.Len() != 0 {
			t.Fatalf("304 response for %s has body %d bytes", target, rec304.Body.Len())
		}
	}
}

func TestStaticSecurityHeadersOnHTMLAndJS(t *testing.T) {
	h := newTestHandler()
	html := httptest.NewRecorder()
	h.ServeHTTP(html, httptest.NewRequest(http.MethodGet, "/", nil))
	if html.Code != http.StatusOK {
		t.Fatalf("GET / = %d", html.Code)
	}
	csp := html.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "frame-ancestors 'self'") {
		t.Fatalf("CSP missing frame-ancestors: %q", csp)
	}
	if html.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("HTML nosniff = %q", html.Header().Get("X-Content-Type-Options"))
	}
	if html.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("HTML referrer policy = %q", html.Header().Get("Referrer-Policy"))
	}

	jsPath := "/assets/app-abc123.js"
	js := httptest.NewRecorder()
	h.ServeHTTP(js, httptest.NewRequest(http.MethodGet, jsPath, nil))
	if js.Code != http.StatusOK {
		t.Fatalf("GET %s = %d", jsPath, js.Code)
	}
	if js.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("JS nosniff = %q", js.Header().Get("X-Content-Type-Options"))
	}
	if js.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("JS referrer policy = %q", js.Header().Get("Referrer-Policy"))
	}
	if ct := js.Header().Get("Content-Type"); !strings.Contains(ct, "javascript") {
		t.Fatalf("JS content type = %q", ct)
	}

	cssPath := "/assets/app-abc123.css"
	css := httptest.NewRecorder()
	h.ServeHTTP(css, httptest.NewRequest(http.MethodGet, cssPath, nil))
	if css.Code != http.StatusOK || css.Header().Get("X-Content-Type-Options") != "nosniff" || css.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("CSS response headers wrong: code=%d headers=%v", css.Code, css.Header())
	}
}

func TestMissingAssetReturns404(t *testing.T) {
	h := newTestHandler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/does-not-exist-12345.js", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing asset status = %d, want 404 (body=%q)", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing asset security headers = %v", rec.Header())
	}
	if strings.Contains(rec.Body.String(), `<div id="app">`) {
		t.Fatal("missing asset served index.html")
	}
}

func TestSPAFallbackAndRequestClone(t *testing.T) {
	h := newTestHandler()
	req := httptest.NewRequest(http.MethodGet, "/jobs/12345/details", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("SPA fallback status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `<div id="app">`) {
		t.Fatalf("SPA fallback body is not index.html")
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'self'") {
		t.Fatalf("SPA fallback CSP = %q", rec.Header().Get("Content-Security-Policy"))
	}
	if req.URL.Path != "/jobs/12345/details" {
		t.Fatalf("request URL was mutated to %q", req.URL.Path)
	}
}

func TestMissingFrontendReturns503(t *testing.T) {
	h := handlerWithFS(fstest.MapFS{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing frontend status = %d, want 503", rec.Code)
	}
}

func TestAPIDelegationUnaffected(t *testing.T) {
	h := newTestHandler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	if rec.Code != http.StatusTeapot {
		t.Fatalf("API delegation status = %d, want 418", rec.Code)
	}
}
