package api

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/addxemmm/wifi-test-tool/internal/compliance"
	"github.com/addxemmm/wifi-test-tool/internal/wifi"
)

func (s *Server) handleComplianceTemplates(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"templates": compliance.Templates()})
}

func (s *Server) handleComplianceList(w http.ResponseWriter, r *http.Request) {
	items := s.compliance.List()
	if items == nil {
		items = []compliance.AssessmentSummary{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"assessments": items})
}

func (s *Server) handleComplianceCreate(w http.ResponseWriter, r *http.Request) {
	var req compliance.CreateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		handleError(w, err)
		return
	}
	a, err := s.compliance.Create(req)
	if err != nil {
		handleError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, a)
}

func (s *Server) handleComplianceGet(w http.ResponseWriter, r *http.Request) {
	a, err := s.compliance.Get(r.PathValue("id"))
	if err != nil {
		handleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) handleComplianceUpdate(w http.ResponseWriter, r *http.Request) {
	var req compliance.UpdateMetaRequest
	if err := decodeJSON(w, r, &req); err != nil {
		handleError(w, err)
		return
	}
	a, err := s.compliance.UpdateMeta(r.PathValue("id"), req)
	if err != nil {
		handleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) handleComplianceDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.compliance.Delete(r.PathValue("id")); err != nil {
		handleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleComplianceUpdateCase(w http.ResponseWriter, r *http.Request) {
	var req compliance.UpdateCaseRequest
	if err := decodeJSON(w, r, &req); err != nil {
		handleError(w, err)
		return
	}
	a, err := s.compliance.UpdateCase(r.PathValue("id"), r.PathValue("caseID"), req)
	if err != nil {
		handleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) handleComplianceAuto(w http.ResponseWriter, r *http.Request) {
	var req compliance.AutoRequest
	if err := decodeJSON(w, r, &req); err != nil {
		handleError(w, err)
		return
	}
	a, err := s.compliance.AutoEvaluate(r.Context(), r.PathValue("id"), r.PathValue("caseID"), req)
	if err != nil {
		handleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) handleComplianceEvidenceUpload(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	caseID := strings.TrimSpace(r.URL.Query().Get("case_id"))
	if caseID == "" {
		handleError(w, &wifi.ValidationError{Field: "case_id", Message: "case_id query parameter is required"})
		return
	}
	ct := r.Header.Get("Content-Type")
	if !strings.HasPrefix(strings.ToLower(ct), "multipart/form-data") {
		handleError(w, &wifi.ValidationError{Field: "file", Message: "multipart/form-data with field 'file' is required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 40<<20)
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
		name := filepath.Base(strings.ReplaceAll(part.FileName(), "\\", "/"))
		a, ev, saveErr := s.compliance.UploadEvidence(id, caseID, name, part)
		_ = part.Close()
		if saveErr != nil {
			handleError(w, saveErr)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"assessment": a, "evidence": ev})
		return
	}
	handleError(w, &wifi.ValidationError{Field: "file", Message: "multipart field 'file' is required"})
}

func (s *Server) handleComplianceEvidenceDownload(w http.ResponseWriter, r *http.Request) {
	path, filename, err := s.compliance.EvidencePath(r.PathValue("id"), r.PathValue("evID"))
	if err != nil {
		handleError(w, err)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		handleError(w, err)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		handleError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	http.ServeContent(w, r, filename, info.ModTime(), f)
}

func (s *Server) handleComplianceEvidenceDelete(w http.ResponseWriter, r *http.Request) {
	a, err := s.compliance.DeleteEvidence(r.PathValue("id"), r.PathValue("evID"))
	if err != nil {
		handleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"assessment": a, "deleted": true})
}

func (s *Server) handleComplianceReport(w http.ResponseWriter, r *http.Request) {
	md, err := s.compliance.Report(r.PathValue("id"))
	if err != nil {
		handleError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("inline; filename=%q", "WIFI-Compliance-Report-"+r.PathValue("id")+".md"))
	_, _ = w.Write([]byte(md))
}

func (s *Server) handleComplianceExport(w http.ResponseWriter, r *http.Request) {
	data, filename, err := s.compliance.Export(r.PathValue("id"))
	if err != nil {
		handleError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
	_, _ = w.Write(data)
}
