package api

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/addxemmm/wifi-test-tool/internal/sysop"
)

func TestComplianceEndpoints(t *testing.T) {
	srv, _ := newTestServer(t)
	h := srv.Handler()

	rec := doJSON(t, h, http.MethodGet, "/api/v1/compliance/templates", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"WIFI_COMP_010"`) {
		t.Fatalf("templates = %d %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, h, http.MethodPost, "/api/v1/compliance/assessments", map[string]any{
		"name": "API Assessment", "dut": map[string]any{"vendor": "ACME", "model": "IVI", "mode": "AP"}, "version": "1.0",
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID    string `json:"id"`
		Cases []struct {
			ID string `json:"id"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || len(created.Cases) != 10 || created.ID == "" {
		t.Fatalf("created assessment invalid: %s err=%v", rec.Body.String(), err)
	}
	id := created.ID

	rec = doJSON(t, h, http.MethodPut, "/api/v1/compliance/assessments/"+id+"/cases/WIFI_COMP_002", map[string]any{
		"status": "pass", "risk": "low", "summary": "policy ok",
		"checklist": []map[string]any{{"id": "c002_policy", "checked": true}},
	}, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"pass"`) {
		t.Fatalf("update case = %d %s", rec.Code, rec.Body.String())
	}

	// Automated SBOM/CVE audit (no external command needed).
	rec = doJSON(t, h, http.MethodPost, "/api/v1/compliance/assessments/"+id+"/auto/WIFI_COMP_010", map[string]any{
		"kernel": "6.17.0-29-generic", "hostapd": "2.10", "wpa_supplicant": "2.10", "vendor_proof": true,
	}, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"kind":"sbom"`) {
		t.Fatalf("auto sbom = %d %s", rec.Code, rec.Body.String())
	}

	// Evidence multipart upload.
	var mbuf bytes.Buffer
	mw := multipart.NewWriter(&mbuf)
	part, err := mw.CreateFormFile("file", "scan-report.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write([]byte("evidence-content"))
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/compliance/assessments/"+id+"/evidence?case_id=WIFI_COMP_001", &mbuf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"scan-report.txt"`) {
		t.Fatalf("evidence upload = %d %s", rec.Code, rec.Body.String())
	}
	var up struct {
		Evidence struct {
			ID string `json:"id"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &up)
	if up.Evidence.ID == "" {
		t.Fatal("evidence id missing")
	}

	rec = doJSON(t, h, http.MethodGet, "/api/v1/compliance/assessments/"+id+"/evidence/"+up.Evidence.ID, nil, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != "evidence-content" {
		t.Fatalf("evidence download = %d %q", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, h, http.MethodGet, "/api/v1/compliance/assessments/"+id+"/report", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "WIFI_COMP_010") {
		t.Fatalf("report = %d", rec.Code)
	}

	rec = doJSON(t, h, http.MethodGet, "/api/v1/compliance/assessments/"+id+"/export", nil, nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/zip" || rec.Body.Len() < 300 {
		t.Fatalf("export = %d type=%s size=%d", rec.Code, rec.Header().Get("Content-Type"), rec.Body.Len())
	}

	rec = doJSON(t, h, http.MethodGet, "/api/v1/compliance/assessments", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), id) {
		t.Fatalf("list = %d %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, h, http.MethodDelete, "/api/v1/compliance/assessments/"+id, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete = %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, h, http.MethodGet, "/api/v1/compliance/assessments/"+id, nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("get deleted = %d", rec.Code)
	}
}

func TestAnalysisAndWIDSEndpoints(t *testing.T) {
	srv, runner := newTestServer(t)
	h := srv.Handler()

	// Validation failures.
	rec := doJSON(t, h, http.MethodPost, "/api/v1/analysis/pcap", map[string]any{"capture": "missing.pcap"}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing capture = %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, h, http.MethodPost, "/api/v1/wids", map[string]any{"interface": "bad name;"}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("wids invalid iface = %d %s", rec.Code, rec.Body.String())
	}

	// Fake tshark output for a stored capture.
	runner.Handler = func(name string, args []string) (sysop.Result, error) {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "-e frame.protocols"):
			return sysop.Result{Stdout: "eth:ethertype:ip:tcp:tls\t200\n"}, nil
		case strings.Contains(joined, "tls.handshake.type == 1"):
			return sysop.Result{Stdout: "2\t0x0303\t0x0304\t0x1301\n"}, nil
		case strings.Contains(joined, "http.request"):
			return sysop.Result{Stdout: ""}, nil
		case strings.Contains(joined, "http.authorization"):
			return sysop.Result{Stdout: ""}, nil
		case strings.Contains(joined, "ftp || telnet"):
			return sysop.Result{Stdout: ""}, nil
		default:
			return sysop.Result{ExitCode: 0}, nil
		}
	}
	if err := os.WriteFile(filepath.Join(srv.cfg.CapturesDir, "api.pcap"), []byte("pcap"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec = doJSON(t, h, http.MethodPost, "/api/v1/analysis/pcap", map[string]any{"capture": "api.pcap"}, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"TLS 1.3"`) || !strings.Contains(rec.Body.String(), `"risk":"pass"`) {
		t.Fatalf("pcap analyze = %d %s", rec.Code, rec.Body.String())
	}

	// Multipart pcap upload.
	var mbuf bytes.Buffer
	mw := multipart.NewWriter(&mbuf)
	part, _ := mw.CreateFormFile("file", "upload-test.pcap")
	_, _ = part.Write([]byte("pcap-upload"))
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/analysis/pcap/upload", &mbuf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"capture":"up-`) {
		t.Fatalf("pcap upload = %d %s", rec.Code, rec.Body.String())
	}
}
