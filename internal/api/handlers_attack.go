package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/addxemmm/wifi-test-tool/internal/attack"
	"github.com/addxemmm/wifi-test-tool/internal/job"
	"github.com/addxemmm/wifi-test-tool/internal/wifi"
)

// rejectIfAPBusy forbids monitor-mode tests on an interface that currently
// carries the hotspot.
func (s *Server) rejectIfAPBusy(ctx context.Context, iface string) error {
	if st := s.ap.Status(ctx); st.Running && st.Config != nil && st.Config.Interface == iface {
		return &wifi.ConflictError{Message: fmt.Sprintf("interface %s is running as an access point; stop the hotspot before starting a monitor-mode test", iface)}
	}
	return nil
}

// backgroundJobStart returns a fresh background context for job creation:
// request contexts are canceled as soon as the HTTP handler returns, which
// must not terminate background jobs.
func backgroundJobStart() context.Context {
	return context.Background()
}

func (s *Server) handleDeauth(w http.ResponseWriter, r *http.Request) {
	var req attack.DeauthRequest
	if err := decodeJSON(w, r, &req); err != nil {
		handleError(w, err)
		return
	}
	if err := s.rejectIfAPBusy(r.Context(), req.Interface); err != nil {
		handleError(w, err)
		return
	}
	j, err := s.attack.StartDeauth(backgroundJobStart(), req)
	if err != nil {
		handleError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, j.Snapshot())
}

func (s *Server) handleHandshake(w http.ResponseWriter, r *http.Request) {
	var req attack.HandshakeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		handleError(w, err)
		return
	}
	if err := s.rejectIfAPBusy(r.Context(), req.Interface); err != nil {
		handleError(w, err)
		return
	}
	j, err := s.attack.StartHandshake(backgroundJobStart(), req)
	if err != nil {
		handleError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, j.Snapshot())
}

func (s *Server) handleCaptures(w http.ResponseWriter, r *http.Request) {
	items, err := s.attack.ListCaptures()
	if err != nil {
		handleError(w, err)
		return
	}
	if items == nil {
		items = []attack.CaptureFile{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"captures": items})
}

func (s *Server) handleCaptureDownload(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	path, err := s.attack.CapturePath(name)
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
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	http.ServeContent(w, r, name, info.ModTime(), f)
}

func (s *Server) handleCaptureDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.attack.DeleteCapture(r.PathValue("name")); err != nil {
		handleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleWordlists(w http.ResponseWriter, r *http.Request) {
	items := s.attack.ListWordlists()
	if items == nil {
		items = []attack.Wordlist{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"wordlists": items})
}

func (s *Server) handleWordlistUpload(w http.ResponseWriter, r *http.Request) {
	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(strings.ToLower(ct), "multipart/form-data") {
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
				handleError(w, &wifi.ValidationError{Field: "file", Message: "failed to read multipart upload"})
				return
			}
			if part.FormName() == "file" {
				name := filepath.Base(part.FileName())
				wl, saveErr := s.attack.SaveWordlist(name, part)
				_ = part.Close()
				if saveErr != nil {
					handleError(w, saveErr)
					return
				}
				writeJSON(w, http.StatusCreated, wl)
				return
			}
			_ = part.Close()
		}
		handleError(w, &wifi.ValidationError{Field: "file", Message: "multipart field 'file' is required"})
		return
	}
	var req struct {
		Name    string `json:"name"`
		Content string `json:"content"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		handleError(w, err)
		return
	}
	wl, err := s.attack.SaveWordlist(req.Name, strings.NewReader(req.Content))
	if err != nil {
		handleError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, wl)
}

func (s *Server) handleWordlistDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.attack.DeleteWordlist(r.PathValue("name")); err != nil {
		handleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleCrack(w http.ResponseWriter, r *http.Request) {
	var req attack.CrackRequest
	if err := decodeJSON(w, r, &req); err != nil {
		handleError(w, err)
		return
	}
	j, err := s.attack.StartCrack(backgroundJobStart(), req)
	if err != nil {
		handleError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, j.Snapshot())
}

func (s *Server) handlePlaintext(w http.ResponseWriter, r *http.Request) {
	var req attack.PlaintextRequest
	if err := decodeJSON(w, r, &req); err != nil {
		handleError(w, err)
		return
	}
	// tcpdump capture is read-only, so it is allowed on the hotspot interface.
	j, err := s.attack.StartPlaintext(backgroundJobStart(), req)
	if err != nil {
		handleError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, j.Snapshot())
}

func (s *Server) handlePortscan(w http.ResponseWriter, r *http.Request) {
	var req attack.PortScanRequest
	if err := decodeJSON(w, r, &req); err != nil {
		handleError(w, err)
		return
	}
	res, err := s.attack.PortScan(r.Context(), req)
	if err != nil {
		handleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDoSModes(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"modes": attack.DoSModes})
}

func (s *Server) handleDoS(w http.ResponseWriter, r *http.Request) {
	var req attack.DoSRequest
	if err := decodeJSON(w, r, &req); err != nil {
		handleError(w, err)
		return
	}
	if err := s.rejectIfAPBusy(r.Context(), req.Interface); err != nil {
		handleError(w, err)
		return
	}
	j, err := s.attack.StartDoS(backgroundJobStart(), req)
	if err != nil {
		handleError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, j.Snapshot())
}

func (s *Server) handleJobs(w http.ResponseWriter, r *http.Request) {
	items := s.jobs.List(r.URL.Query().Get("kind"))
	if items == nil {
		items = []job.Snapshot{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": items})
}

func (s *Server) handleJobGet(w http.ResponseWriter, r *http.Request) {
	j, ok := s.jobs.Get(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "job not found")
		return
	}
	writeJSON(w, http.StatusOK, j.Snapshot())
}

func (s *Server) handleJobLog(w http.ResponseWriter, r *http.Request) {
	j, ok := s.jobs.Get(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "job not found")
		return
	}
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if offset < 0 {
		offset = 0
	}
	chunk, next := j.LogFrom(offset)
	snap := j.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"offset":      offset,
		"next_offset": next,
		"chunk":       chunk,
		"status":      snap.Status,
		"job":         snap,
	})
}

func (s *Server) handleJobStop(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	j, ok := s.jobs.Get(id)
	if !ok {
		writeError(w, http.StatusNotFound, "job not found")
		return
	}
	s.jobs.Stop(id)
	writeJSON(w, http.StatusOK, map[string]any{"stopping": true, "job": j.Snapshot()})
}
