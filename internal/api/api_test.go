package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/attack"
	"github.com/addxemmm/wifi-test-tool/internal/config"
	"github.com/addxemmm/wifi-test-tool/internal/fragattacks"
	"github.com/addxemmm/wifi-test-tool/internal/job"
	"github.com/addxemmm/wifi-test-tool/internal/sysop"
	"github.com/addxemmm/wifi-test-tool/internal/system"
	"github.com/addxemmm/wifi-test-tool/internal/testutil"
	"github.com/addxemmm/wifi-test-tool/internal/wifi"
)

func newTestServer(t *testing.T) (*Server, *testutil.FakeRunner) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Load()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.RunDir = filepath.Join(dir, "run")
	cfg.CapturesDir = filepath.Join(cfg.DataDir, "captures")
	cfg.UploadDir = filepath.Join(cfg.DataDir, "wordlists")
	cfg.WordlistDirs = []string{cfg.UploadDir}
	cfg.BuiltinWords = filepath.Join(dir, "common.txt")
	cfg.FragVM.Enabled = "0"
	cfg.FragVM.DefaultTimeout = 60 * time.Second
	if err := cfg.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	runner := &testutil.FakeRunner{Paths: map[string]string{"iw": "/usr/sbin/iw"}}
	jobs := job.NewManager(20)
	ap := wifi.NewAPManager(cfg, runner)
	portal := wifi.NewPortalManager(ap, cfg)
	atk := attack.New(cfg, runner, jobs)
	frag := fragattacks.NewManager(cfg.FragVM, runner, jobs)
	sys := system.New(runner)
	srv := New(cfg, "test-version", jobs, ap, portal, atk, frag, sys, runner)
	return srv, runner
}

func doJSON(t *testing.T, h http.Handler, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr *bytes.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(data)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestHealthAndNotFound(t *testing.T) {
	srv, _ := newTestServer(t)
	h := srv.Handler()

	rec := doJSON(t, h, http.MethodGet, "/api/v1/health", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("health status = %d body=%s", rec.Code, rec.Body.String())
	}
	var health map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	if health["status"] != "ok" || health["version"] != "test-version" {
		t.Fatalf("health body = %v", health)
	}

	rec = doJSON(t, h, http.MethodGet, "/api/v1/nope", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown API status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("unknown API content-type = %q", ct)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("API response missing no-store")
	}
}

func TestCrossOriginMutationBlocked(t *testing.T) {
	srv, _ := newTestServer(t)
	h := srv.Handler()
	rec := doJSON(t, h, http.MethodPost, "/api/v1/scan", map[string]any{"interface": "wlan0"}, map[string]string{"Origin": "http://evil.example"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST status = %d, want 403", rec.Code)
	}
	rec = doJSON(t, h, http.MethodPost, "/api/v1/scan", map[string]any{"interface": "wlan0"}, map[string]string{"Sec-Fetch-Site": "cross-site"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST status = %d, want 403", rec.Code)
	}
}

func TestValidationErrorsAreJSON(t *testing.T) {
	srv, _ := newTestServer(t)
	h := srv.Handler()
	rec := doJSON(t, h, http.MethodPost, "/api/v1/scan", map[string]any{"interface": "bad iface!"}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid interface status = %d body=%s", rec.Code, rec.Body.String())
	}
	var errBody struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil || errBody.Message == "" || errBody.Code != 40001 {
		t.Fatalf("error body = %+v err=%v", errBody, err)
	}
	rec = doJSON(t, h, http.MethodPost, "/api/v1/deauth", map[string]any{"interface": "wlan0", "bssid": "nope", "count": 10}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad bssid status = %d", rec.Code)
	}
	rec = doJSON(t, h, http.MethodPost, "/api/v1/dos", map[string]any{"mode": "eapol_start", "interface": "wlan0"}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("dos validation status = %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestSystemAndStaticCatalogEndpoints(t *testing.T) {
	srv, _ := newTestServer(t)
	h := srv.Handler()

	rec := doJSON(t, h, http.MethodGet, "/api/v1/system", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("system status = %d body=%s", rec.Code, rec.Body.String())
	}
	var sys map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &sys); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"version", "host", "interfaces", "tools", "ap", "fragattacks"} {
		if _, ok := sys[key]; !ok {
			t.Errorf("system response missing %q", key)
		}
	}

	rec = doJSON(t, h, http.MethodGet, "/api/v1/dos/modes", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "deauth_flood") {
		t.Fatalf("dos modes = %d %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, h, http.MethodGet, "/api/v1/fragattacks/catalog", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "CVE-2020-24588") {
		t.Fatalf("frag catalog = %d %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, h, http.MethodGet, "/api/v1/phishing/templates", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "wifi-auth") {
		t.Fatalf("phishing templates = %d %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, h, http.MethodGet, "/api/v1/phishing/preview/wifi-auth", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<form") {
		t.Fatalf("phishing preview = %d", rec.Code)
	}
	if rec.Header().Get("X-Frame-Options") != "SAMEORIGIN" {
		t.Fatalf("preview frame header = %q", rec.Header().Get("X-Frame-Options"))
	}
}

func TestJobsEndpoints(t *testing.T) {
	srv, _ := newTestServer(t)
	h := srv.Handler()
	ctx := context.Background()
	j := srv.jobs.Start(ctx, "unit", "unit test", "echo hi", job.Spec{}, func(ctx context.Context, j *job.Job) (map[string]any, error) {
		j.Logf("hello world")
		return map[string]any{"ok": true}, nil
	})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if snap, ok := j.Wait(ctx); ok && snap.Status == job.StatusSucceeded {
			break
		}
	}

	rec := doJSON(t, h, http.MethodGet, "/api/v1/jobs", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), j.ID()) {
		t.Fatalf("jobs list = %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, h, http.MethodGet, "/api/v1/jobs/"+j.ID()+"/log?offset=0", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "hello world") {
		t.Fatalf("job log = %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, h, http.MethodGet, "/api/v1/jobs/missing", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing job status = %d", rec.Code)
	}
	rec = doJSON(t, h, http.MethodDelete, "/api/v1/jobs/"+j.ID(), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("job stop status = %d", rec.Code)
	}
}

func TestAPAndPhishingStoppedStatus(t *testing.T) {
	srv, _ := newTestServer(t)
	h := srv.Handler()
	rec := doJSON(t, h, http.MethodGet, "/api/v1/ap", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("ap status = %d", rec.Code)
	}
	var st wifi.APStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Running || st.State != "stopped" || st.Clients == nil {
		t.Fatalf("ap stopped status = %+v", st)
	}
	rec = doJSON(t, h, http.MethodPost, "/api/v1/ap/start", map[string]any{"interface": "wlan0", "ssid": "", "password": "x"}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid ap start status = %d", rec.Code)
	}
	rec = doJSON(t, h, http.MethodPost, "/api/v1/phishing/start", map[string]any{"interface": "wlan0", "ssid": "Free", "template": "bogus"}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid phishing template status = %d", rec.Code)
	}
}

func TestWordlistUploadEndpoints(t *testing.T) {
	srv, _ := newTestServer(t)
	h := srv.Handler()
	rec := doJSON(t, h, http.MethodPost, "/api/v1/wordlists", map[string]any{"name": "my.txt", "content": "one\ntwo\n"}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("wordlist upload = %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, h, http.MethodGet, "/api/v1/wordlists", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "my.txt") {
		t.Fatalf("wordlist list = %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, h, http.MethodDelete, "/api/v1/wordlists/my.txt", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("wordlist delete = %d %s", rec.Code, rec.Body.String())
	}
}

func TestMiddlewareRecovery(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { panic("boom") })
	wrapped := (&Server{}).middleware(h)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	wrapped.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "internal server error") {
		t.Fatalf("panic response = %d %s", rec.Code, rec.Body.String())
	}
}

var _ sysop.Runner = (*testutil.FakeRunner)(nil)
