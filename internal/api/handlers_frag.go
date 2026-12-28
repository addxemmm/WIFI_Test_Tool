package api

import (
	"net/http"

	"github.com/addxemmm/wifi-test-tool/internal/fragattacks"
)

func (s *Server) handleFragCatalog(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"cases":         fragattacks.Catalog,
		"default_timeout": int(s.cfg.FragVM.DefaultTimeout.Seconds()),
	})
}

func (s *Server) handleFragStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.frag.Status(r.Context()))
}

func (s *Server) handleFragVMStart(w http.ResponseWriter, r *http.Request) {
	st, err := s.frag.Start(r.Context())
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"code": 40901, "message": err.Error(), "status": st})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleFragVMStop(w http.ResponseWriter, r *http.Request) {
	st := s.frag.Stop(r.Context())
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleFragInterfaces(w http.ResponseWriter, r *http.Request) {
	items, err := s.frag.Interfaces(r.Context())
	if err != nil {
		handleError(w, err)
		return
	}
	if items == nil {
		items = []fragattacks.VMInterface{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"interfaces": items})
}

func (s *Server) handleFragRun(w http.ResponseWriter, r *http.Request) {
	var req fragattacks.TestRequest
	if err := decodeJSON(w, r, &req); err != nil {
		handleError(w, err)
		return
	}
	j, err := s.frag.StartTest(backgroundJobStart(), req)
	if err != nil {
		handleError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, j.Snapshot())
}
