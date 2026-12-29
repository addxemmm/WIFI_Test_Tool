package api

import (
	"io"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/addxemmm/wifi-test-tool/internal/attack"
	"github.com/addxemmm/wifi-test-tool/internal/wifi"
)

func (s *Server) handlePcapAnalyze(w http.ResponseWriter, r *http.Request) {
	var req attack.PcapAnalysisRequest
	if err := decodeJSON(w, r, &req); err != nil {
		handleError(w, err)
		return
	}
	res, err := s.attack.AnalyzeCapture(r.Context(), req.Capture)
	if err != nil {
		handleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handlePcapUpload(w http.ResponseWriter, r *http.Request) {
	ct := r.Header.Get("Content-Type")
	if !strings.HasPrefix(strings.ToLower(ct), "multipart/form-data") {
		handleError(w, &wifi.ValidationError{Field: "file", Message: "multipart/form-data with field 'file' is required"})
		return
	}
	maxUpload := s.cfg.MaxUpload
	if maxUpload <= 0 {
		maxUpload = 64 << 20
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload+(16<<20))
	mr, err := r.MultipartReader()
	if err != nil {
		handleError(w, &wifi.ValidationError{Field: "file", Message: "invalid multipart upload"})
		return
	}
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			handleError(w, &wifi.ValidationError{Field: "file", Message: "failed to read multipart upload: " + err.Error()})
			return
		}
		if part.FormName() != "file" {
			_ = part.Close()
			continue
		}
		name := filepath.Base(part.FileName())
		stored, saveErr := s.attack.SaveCaptureUpload(name, part)
		_ = part.Close()
		if saveErr != nil {
			handleError(w, saveErr)
			return
		}
		res, analyzeErr := s.attack.AnalyzeCapture(r.Context(), stored)
		if analyzeErr != nil {
			handleError(w, analyzeErr)
			return
		}
		writeJSON(w, http.StatusCreated, res)
		return
	}
	handleError(w, &wifi.ValidationError{Field: "file", Message: "multipart field 'file' is required"})
}

func (s *Server) handleWIDS(w http.ResponseWriter, r *http.Request) {
	var req attack.WIDSRequest
	if err := decodeJSON(w, r, &req); err != nil {
		handleError(w, err)
		return
	}
	if err := s.rejectIfAPBusy(r.Context(), req.Interface); err != nil {
		handleError(w, err)
		return
	}
	j, err := s.attack.StartWIDS(backgroundJobStart(), req)
	if err != nil {
		handleError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, j.Snapshot())
}
