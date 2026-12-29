package api

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/job"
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
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing capture = %d %s, want 404", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, h, http.MethodGet, "/api/v1/captures/missing.cap", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing capture download = %d %s, want 404", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, h, http.MethodDelete, "/api/v1/captures/missing.cap", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing capture delete = %d %s, want 404", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, h, http.MethodDelete, "/api/v1/wordlists/missing.txt", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing wordlist delete = %d %s, want 404", rec.Code, rec.Body.String())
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
		case strings.Contains(joined, "tls.handshake.type == 2"):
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

func TestHotspotModeConflicts(t *testing.T) {
	srv, _ := newTestServer(t)
	h := srv.Handler()

	// Captive portal active blocks stopping the AP.
	srv.portalActiveFn = func() bool { return true }
	srv.apRunningFn = func() bool { return true }
	rec := doJSON(t, h, http.MethodPost, "/api/v1/ap/stop", nil, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "phishing") {
		t.Fatalf("ap stop with active portal = %d %s", rec.Code, rec.Body.String())
	}

	// Normal AP running blocks starting phishing mode.
	srv.portalActiveFn = func() bool { return false }
	rec = doJSON(t, h, http.MethodPost, "/api/v1/phishing/start", map[string]any{
		"interface": "wlan0", "ssid": "FreeWiFi", "template": "wifi-auth",
	}, nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("phishing start with active AP = %d %s", rec.Code, rec.Body.String())
	}

	// With portal inactive, AP stop succeeds.
	rec = doJSON(t, h, http.MethodPost, "/api/v1/ap/stop", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("ap stop = %d %s", rec.Code, rec.Body.String())
	}
}

func TestJobStopReportsStoppingFalseForFinishedJob(t *testing.T) {
	srv, _ := newTestServer(t)
	j := srv.jobs.Start(context.Background(), "unit", "done", "", job.Spec{}, func(ctx context.Context, j *job.Job) (map[string]any, error) {
		return map[string]any{"ok": true}, nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, ok := j.Wait(ctx); !ok {
		t.Fatal("job did not finish")
	}
	rec := doJSON(t, srv.Handler(), http.MethodDelete, "/api/v1/jobs/"+j.ID(), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("job stop = %d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Stopping bool `json:"stopping"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Stopping {
		t.Fatalf("stopping = true for finished job: %s", rec.Body.String())
	}
}

func TestSameOriginForwardedProtoAndRejections(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "http://example.com/api/v1/scan", nil)
	r.Header.Set("Origin", "https://example.com")
	if sameOrigin(r) {
		t.Fatal("https origin accepted without X-Forwarded-Proto")
	}
	r.Header.Set("X-Forwarded-Proto", "https")
	if !sameOrigin(r) {
		t.Fatal("X-Forwarded-Proto: https not honored")
	}
	r.Header.Set("X-Forwarded-Proto", "https, http")
	if !sameOrigin(r) {
		t.Fatal("comma-separated X-Forwarded-Proto not honored")
	}
	r.Header.Set("Origin", "null")
	if sameOrigin(r) {
		t.Fatal("Origin: null accepted")
	}
	r.Header.Set("Origin", "https://example.com")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	if sameOrigin(r) {
		t.Fatal("cross-site request accepted")
	}
	r.Header.Del("Sec-Fetch-Site")
	r.Header.Set("Origin", "https://evil.example")
	if sameOrigin(r) {
		t.Fatal("mismatched host accepted")
	}

	// Through the HTTP middleware, a same-host HTTPS origin behind a TLS
	// terminating proxy must be allowed.
	srv, _ := newTestServer(t)
	h := srv.Handler()
	rec := doJSON(t, h, http.MethodPost, "/api/v1/scan", map[string]any{"interface": "bad iface!"}, map[string]string{
		"Origin":            "https://example.com",
		"X-Forwarded-Proto": "https",
	})
	if rec.Code == http.StatusForbidden {
		t.Fatalf("proxied same-origin POST was blocked: %s", rec.Body.String())
	}
	req := httptest.NewRequest(http.MethodPost, "http://example.com/api/v1/scan", strings.NewReader(`{"interface":"wlan0"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://example.com")
	req.Header.Set("X-Forwarded-Proto", "https")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusForbidden {
		t.Fatalf("proxied same-origin POST was blocked: %s", rec.Body.String())
	}
}

func TestWindowsEvidenceFilenameSanitized(t *testing.T) {
	srv, _ := newTestServer(t)
	h := srv.Handler()
	rec := doJSON(t, h, http.MethodPost, "/api/v1/compliance/assessments", map[string]any{
		"name": "Windows Upload", "dut": map[string]any{"mode": "dual"},
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create assessment = %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	var mbuf bytes.Buffer
	mw := multipart.NewWriter(&mbuf)
	part, err := mw.CreateFormFile("file", `C:\Users\alice\report.txt`)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write([]byte("windows-upload"))
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/compliance/assessments/"+created.ID+"/evidence?case_id=WIFI_COMP_001", &mbuf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("evidence upload = %d %s", rec.Code, rec.Body.String())
	}
	var up struct {
		Evidence struct {
			ID       string `json:"id"`
			Filename string `json:"filename"`
		} `json:"evidence"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &up); err != nil {
		t.Fatal(err)
	}
	if up.Evidence.Filename != "report.txt" {
		t.Fatalf("sanitized filename = %q, want report.txt", up.Evidence.Filename)
	}
	if strings.Contains(rec.Body.String(), "C_Users") || strings.Contains(rec.Body.String(), "stored_name") {
		t.Fatalf("upload response leaked path/stored_name: %s", rec.Body.String())
	}
	rec = doJSON(t, h, http.MethodGet, "/api/v1/compliance/assessments/"+created.ID+"/evidence/"+up.Evidence.ID, nil, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != "windows-upload" {
		t.Fatalf("evidence download = %d %q", rec.Code, rec.Body.String())
	}
}
