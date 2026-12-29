package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/addxemmm/wifi-test-tool/internal/sysop"
	"github.com/addxemmm/wifi-test-tool/internal/wifi"
)

func TestDecodeJSONRejectsTrailingGarbageRound2(t *testing.T) {
	srv, _ := newTestServer(t)
	h := srv.Handler()
	for _, body := range []string{
		`{"interface":"wlan0"} garbage`,
		`{"interface":"wlan0"}{"interface":"wlan0"}`,
		`{"interface":"wlan0"} 123`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/scan", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("body %q -> %d %s, want 400", body, rec.Code, rec.Body.String())
		}
	}
}

func TestAPITokenMiddlewareRound2(t *testing.T) {
	srv, _ := newTestServer(t)
	h := srv.Handler()

	// Inactive when no token is configured.
	rec := doJSON(t, h, http.MethodGet, "/api/v1/tools", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("tools without configured token = %d %s", rec.Code, rec.Body.String())
	}

	srv.cfg.APIToken = "s3cret-token"
	rec = doJSON(t, h, http.MethodGet, "/api/v1/tools", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated tools = %d %s, want 401", rec.Code, rec.Body.String())
	}
	// Health stays reachable without a token.
	rec = doJSON(t, h, http.MethodGet, "/api/v1/health", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("health with token enabled = %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, h, http.MethodGet, "/api/v1/tools", nil, map[string]string{"Authorization": "Bearer s3cret-token"})
	if rec.Code != http.StatusOK {
		t.Fatalf("bearer tools = %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, h, http.MethodGet, "/api/v1/tools", nil, map[string]string{"X-API-Key": "s3cret-token"})
	if rec.Code != http.StatusOK {
		t.Fatalf("x-api-key tools = %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, h, http.MethodGet, "/api/v1/tools", nil, map[string]string{"Authorization": "Bearer wrong-token"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token tools = %d %s, want 401", rec.Code, rec.Body.String())
	}
}

func TestValidationErrorIncludesFieldRound2(t *testing.T) {
	srv, _ := newTestServer(t)
	rec := doJSON(t, srv.Handler(), http.MethodPost, "/api/v1/scan", map[string]any{"interface": "bad iface!"}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("scan invalid iface = %d %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["field"] != "interface" {
		t.Fatalf("field = %v, want interface (body=%s)", body["field"], rec.Body.String())
	}
}

func TestMiddlewareCollapsesRepeatedSlashesRound2(t *testing.T) {
	srv, _ := newTestServer(t)
	h := srv.Handler()
	for _, p := range []string{"/api///v1////health", "/api/v1///health"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("path %q -> %d %s, want 200", p, rec.Code, rec.Body.String())
		}
	}
}

func TestAPStartUsesPortalActiveHookRound2(t *testing.T) {
	srv, _ := newTestServer(t)
	srv.portalActiveFn = func() bool { return true }
	rec := doJSON(t, srv.Handler(), http.MethodPost, "/api/v1/ap/start", map[string]any{
		"interface": "wlan0", "ssid": "TestAP", "password": "password123", "channel": 6, "band": "2.4",
	}, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "phishing") {
		t.Fatalf("ap start with active portal = %d %s", rec.Code, rec.Body.String())
	}
}

func TestScanAndMonitorPHYConflictRound2(t *testing.T) {
	wifi.ResetRadioLocksForTest()
	defer wifi.ResetRadioLocksForTest()
	release, err := wifi.ReservePHY("phy0", "monitor:wlan0")
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	srv, runner := newTestServer(t)
	runner.Handler = func(name string, args []string) (sysop.Result, error) {
		if name == "iw" && strings.Join(args, " ") == "dev wlan0 info" {
			return sysop.Result{Stdout: "wiphy 0\n"}, nil
		}
		return sysop.Result{ExitCode: 0}, nil
	}
	h := srv.Handler()

	rec := doJSON(t, h, http.MethodPost, "/api/v1/scan", map[string]any{"interface": "wlan0"}, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "phy0") {
		t.Fatalf("scan PHY conflict = %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, h, http.MethodPost, "/api/v1/wids", map[string]any{
		"interface": "wlan0", "duration_sec": 5, "force": true,
	}, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "phy0") {
		t.Fatalf("wids PHY conflict = %d %s", rec.Code, rec.Body.String())
	}
}
