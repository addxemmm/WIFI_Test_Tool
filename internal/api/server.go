// Package api exposes the versioned JSON API of WiFi Test Tool.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/attack"
	"github.com/addxemmm/wifi-test-tool/internal/compliance"
	"github.com/addxemmm/wifi-test-tool/internal/config"
	"github.com/addxemmm/wifi-test-tool/internal/job"
	"github.com/addxemmm/wifi-test-tool/internal/sysop"
	"github.com/addxemmm/wifi-test-tool/internal/system"
	"github.com/addxemmm/wifi-test-tool/internal/wifi"
)

const apiPrefix = "/api/v1"

// Server aggregates all subsystems behind one HTTP handler.
type Server struct {
	cfg        config.Config
	version    string
	jobs       *job.Manager
	ap         *wifi.APManager
	portal     *wifi.PortalManager
	attack     *attack.Service
	compliance *compliance.Service
	sys        *system.Service
	runner     sysop.Runner
	probe      wifi.Probe

	// Optional state hooks used by tests to simulate hotspot activity without
	// spawning hostapd; nil means query the real managers.
	portalActiveFn func() bool
	apRunningFn    func() bool
}

func (s *Server) portalActive() bool {
	if s.portalActiveFn != nil {
		return s.portalActiveFn()
	}
	return s.portal != nil && s.portal.IsActive()
}

func (s *Server) apRunning() bool {
	if s.apRunningFn != nil {
		return s.apRunningFn()
	}
	return s.ap != nil && s.ap.IsRunning()
}

// New constructs the API server.
func New(cfg config.Config, version string, jobs *job.Manager, ap *wifi.APManager, portal *wifi.PortalManager,
	atk *attack.Service, comp *compliance.Service, sys *system.Service, runner sysop.Runner) *Server {
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	return &Server{
		cfg: cfg, version: version, jobs: jobs, ap: ap, portal: portal,
		attack: atk, compliance: comp, sys: sys, runner: runner,
		probe: wifi.Probe{Runner: runner},
	}
}

// Handler returns the fully wired API handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.routes(mux)
	return s.middleware(mux)
}

func (s *Server) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET "+apiPrefix+"/health", s.handleHealth)
	mux.HandleFunc("GET "+apiPrefix+"/system", s.handleSystem)
	mux.HandleFunc("GET "+apiPrefix+"/interfaces", s.handleInterfaces)
	mux.HandleFunc("GET "+apiPrefix+"/tools", s.handleTools)
	mux.HandleFunc("POST "+apiPrefix+"/scan", s.handleScan)
	mux.HandleFunc("POST "+apiPrefix+"/security/evaluate", s.handleEvaluate)

	mux.HandleFunc("GET "+apiPrefix+"/ap", s.handleAPStatus)
	mux.HandleFunc("POST "+apiPrefix+"/ap/start", s.handleAPStart)
	mux.HandleFunc("POST "+apiPrefix+"/ap/stop", s.handleAPStop)

	mux.HandleFunc("GET "+apiPrefix+"/phishing/templates", s.handlePhishingTemplates)
	mux.HandleFunc("GET "+apiPrefix+"/phishing/preview/{id}", s.handlePhishingPreview)
	mux.HandleFunc("GET "+apiPrefix+"/phishing", s.handlePhishingStatus)
	mux.HandleFunc("POST "+apiPrefix+"/phishing/start", s.handlePhishingStart)
	mux.HandleFunc("POST "+apiPrefix+"/phishing/stop", s.handlePhishingStop)

	mux.HandleFunc("POST "+apiPrefix+"/deauth", s.handleDeauth)
	mux.HandleFunc("POST "+apiPrefix+"/capture/handshake", s.handleHandshake)
	mux.HandleFunc("GET "+apiPrefix+"/captures", s.handleCaptures)
	mux.HandleFunc("GET "+apiPrefix+"/captures/{name}", s.handleCaptureDownload)
	mux.HandleFunc("DELETE "+apiPrefix+"/captures/{name}", s.handleCaptureDelete)
	mux.HandleFunc("GET "+apiPrefix+"/wordlists", s.handleWordlists)
	mux.HandleFunc("POST "+apiPrefix+"/wordlists", s.handleWordlistUpload)
	mux.HandleFunc("DELETE "+apiPrefix+"/wordlists/{name}", s.handleWordlistDelete)
	mux.HandleFunc("POST "+apiPrefix+"/crack", s.handleCrack)
	mux.HandleFunc("POST "+apiPrefix+"/plaintext", s.handlePlaintext)
	mux.HandleFunc("POST "+apiPrefix+"/portscan", s.handlePortscan)
	mux.HandleFunc("POST "+apiPrefix+"/analysis/pcap", s.handlePcapAnalyze)
	mux.HandleFunc("POST "+apiPrefix+"/analysis/pcap/upload", s.handlePcapUpload)
	mux.HandleFunc("POST "+apiPrefix+"/wids", s.handleWIDS)

	mux.HandleFunc("GET "+apiPrefix+"/dos/modes", s.handleDoSModes)
	mux.HandleFunc("POST "+apiPrefix+"/dos", s.handleDoS)

	mux.HandleFunc("GET "+apiPrefix+"/compliance/templates", s.handleComplianceTemplates)
	mux.HandleFunc("GET "+apiPrefix+"/compliance/assessments", s.handleComplianceList)
	mux.HandleFunc("POST "+apiPrefix+"/compliance/assessments", s.handleComplianceCreate)
	mux.HandleFunc("GET "+apiPrefix+"/compliance/assessments/{id}", s.handleComplianceGet)
	mux.HandleFunc("PUT "+apiPrefix+"/compliance/assessments/{id}", s.handleComplianceUpdate)
	mux.HandleFunc("DELETE "+apiPrefix+"/compliance/assessments/{id}", s.handleComplianceDelete)
	mux.HandleFunc("PUT "+apiPrefix+"/compliance/assessments/{id}/cases/{caseID}", s.handleComplianceUpdateCase)
	mux.HandleFunc("POST "+apiPrefix+"/compliance/assessments/{id}/auto/{caseID}", s.handleComplianceAuto)
	mux.HandleFunc("POST "+apiPrefix+"/compliance/assessments/{id}/evidence", s.handleComplianceEvidenceUpload)
	mux.HandleFunc("GET "+apiPrefix+"/compliance/assessments/{id}/evidence/{evID}", s.handleComplianceEvidenceDownload)
	mux.HandleFunc("DELETE "+apiPrefix+"/compliance/assessments/{id}/evidence/{evID}", s.handleComplianceEvidenceDelete)
	mux.HandleFunc("GET "+apiPrefix+"/compliance/assessments/{id}/report", s.handleComplianceReport)
	mux.HandleFunc("GET "+apiPrefix+"/compliance/assessments/{id}/export", s.handleComplianceExport)

	mux.HandleFunc("GET "+apiPrefix+"/jobs", s.handleJobs)
	mux.HandleFunc("GET "+apiPrefix+"/jobs/{id}", s.handleJobGet)
	mux.HandleFunc("GET "+apiPrefix+"/jobs/{id}/log", s.handleJobLog)
	mux.HandleFunc("DELETE "+apiPrefix+"/jobs/{id}", s.handleJobStop)

	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "API endpoint not found")
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if !r.wrote {
		r.status = code
		r.wrote = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	r.wrote = true
	return r.ResponseWriter.Write(p)
}

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			if rv := recover(); rv != nil {
				log.Printf("panic serving %s %s: %v\n%s", r.Method, r.URL.Path, rv, debug.Stack())
				if !rec.wrote {
					writeError(rec, http.StatusInternalServerError, "internal server error")
				}
			}
			log.Printf("%s %s -> %d (%s)", r.Method, r.URL.Path, rec.status, time.Since(start).Round(time.Millisecond))
		}()
		if r.URL.Path != "/" && r.URL.Path != "" {
			// Collapse repeated slashes to keep routing predictable.
			cleaned := r.URL.Path
			for strings.Contains(cleaned, "//") {
				cleaned = strings.ReplaceAll(cleaned, "//", "/")
			}
			r.URL.Path = cleaned
		}
		rec.Header().Set("X-Content-Type-Options", "nosniff")
		rec.Header().Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			rec.Header().Set("Cache-Control", "no-store")
			if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions && !sameOrigin(r) {
				writeError(rec, http.StatusForbidden, "cross-origin request blocked")
				return
			}
			if s.cfg.APIToken != "" && strings.HasPrefix(r.URL.Path, apiPrefix+"/") &&
				r.URL.Path != apiPrefix+"/health" && !s.authorized(r) {
				writeError(rec, http.StatusUnauthorized, "unauthorized: missing or invalid API token")
				return
			}
		}
		next.ServeHTTP(rec, r)
	})
}

// authorized reports whether the request carries the configured API token via
// Authorization: Bearer or X-API-Key. Always true when no token is configured.
func (s *Server) authorized(r *http.Request) bool {
	if s.cfg.APIToken == "" {
		return true
	}
	token := ""
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		token = strings.TrimSpace(auth[7:])
	}
	if token == "" {
		token = strings.TrimSpace(r.Header.Get("X-API-Key"))
	}
	if token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(s.cfg.APIToken)) == 1
}

func sameOrigin(r *http.Request) bool {
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "null" {
		return false
	}
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if !strings.EqualFold(u.Host, r.Host) {
		return false
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if xf := r.Header.Get("X-Forwarded-Proto"); xf != "" {
		if i := strings.Index(xf, ","); i >= 0 {
			xf = xf[:i]
		}
		if xf = strings.ToLower(strings.TrimSpace(xf)); xf == "http" || xf == "https" {
			scheme = xf
		}
	}
	return strings.EqualFold(u.Scheme, scheme)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if v == nil {
		return
	}
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("write json response: %v", err)
	}
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{
		"code":    status*100 + 1,
		"message": message,
	})
}

func handleError(w http.ResponseWriter, err error) {
	if err == nil {
		return
	}
	status := http.StatusInternalServerError
	var v *wifi.ValidationError
	var c *wifi.ConflictError
	var u *wifi.UnsupportedError
	switch {
	case errors.As(err, &v):
		status = http.StatusBadRequest
	case errors.As(err, &c):
		status = http.StatusConflict
	case errors.As(err, &u):
		status = http.StatusNotImplemented
	case errors.Is(err, context.Canceled):
		status = http.StatusRequestTimeout
	case errors.Is(err, context.DeadlineExceeded):
		status = http.StatusGatewayTimeout
	case errors.Is(err, os.ErrNotExist):
		status = http.StatusNotFound
	}
	if status == http.StatusInternalServerError {
		log.Printf("api internal error: %v", err)
	}
	if v != nil && v.Field != "" {
		writeJSON(w, status, map[string]any{
			"code":    status*100 + 1,
			"message": err.Error(),
			"field":   v.Field,
		})
		return
	}
	writeError(w, status, err.Error())
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil {
		return &wifi.ValidationError{Message: "request body is required"}
	}
	body := http.MaxBytesReader(w, r.Body, 4<<20)
	defer body.Close()
	dec := json.NewDecoder(body)
	if err := dec.Decode(dst); err != nil {
		return &wifi.ValidationError{Message: "invalid JSON body: " + err.Error()}
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return &wifi.ValidationError{Message: "unexpected trailing JSON data"}
	}
	return nil
}

func requireID(id string, what string) error {
	if strings.TrimSpace(id) == "" {
		return &wifi.ValidationError{Message: fmt.Sprintf("%s is required", what)}
	}
	return nil
}
