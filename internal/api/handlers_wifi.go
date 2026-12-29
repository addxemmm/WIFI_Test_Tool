package api

import (
	"net/http"

	"github.com/addxemmm/wifi-test-tool/internal/wifi"
)

func (s *Server) handleAPStatus(w http.ResponseWriter, r *http.Request) {
	st := s.ap.Status(r.Context())
	if st.Clients == nil {
		st.Clients = []wifi.Client{}
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleAPStart(w http.ResponseWriter, r *http.Request) {
	var cfg wifi.APConfig
	if err := decodeJSON(w, r, &cfg); err != nil {
		handleError(w, err)
		return
	}
	if s.portalActive() {
		handleError(w, &wifi.ConflictError{Message: "captive portal hotspot is running; stop phishing mode first"})
		return
	}
	st, err := s.ap.Start(r.Context(), cfg)
	if err != nil {
		handleError(w, err)
		return
	}
	if st.Clients == nil {
		st.Clients = []wifi.Client{}
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleAPStop(w http.ResponseWriter, r *http.Request) {
	if s.portalActive() {
		handleError(w, &wifi.ConflictError{Message: "captive portal hotspot is running; stop phishing mode first"})
		return
	}
	st := s.ap.Stop(r.Context())
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handlePhishingTemplates(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"templates": wifi.PhishingTemplates})
}

func (s *Server) handlePhishingStatus(w http.ResponseWriter, r *http.Request) {
	st := s.portal.Status(r.Context())
	if st.Clients == nil {
		st.Clients = []wifi.Client{}
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handlePhishingStart(w http.ResponseWriter, r *http.Request) {
	if s.apRunning() && !s.portalActive() {
		handleError(w, &wifi.ConflictError{Message: "normal hotspot is running; stop the access point before starting phishing mode"})
		return
	}
	var req wifi.PhishingRequest
	if err := decodeJSON(w, r, &req); err != nil {
		handleError(w, err)
		return
	}
	st, err := s.portal.Start(r.Context(), req)
	if err != nil {
		handleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handlePhishingStop(w http.ResponseWriter, r *http.Request) {
	st := s.portal.Stop(r.Context())
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handlePhishingPreview(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var tpl *wifi.PhishingTemplate
	for i := range wifi.PhishingTemplates {
		if wifi.PhishingTemplates[i].ID == id {
			tpl = &wifi.PhishingTemplates[i]
			break
		}
	}
	if tpl == nil {
		http.Error(w, "unknown portal template", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; frame-ancestors 'self'; base-uri 'none'")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	_, _ = w.Write([]byte(wifi.RenderPortalPage(tpl.ID, "Free_WiFi", tpl.Name)))
}
