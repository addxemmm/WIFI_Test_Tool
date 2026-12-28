package fragattacks

import (
	"strings"
	"testing"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/config"
	"github.com/addxemmm/wifi-test-tool/internal/job"
)

func TestCatalogMapping(t *testing.T) {
	if len(Catalog) != 9 {
		t.Fatalf("catalog has %d cases, want 9", len(Catalog))
	}
	want := map[string]string{
		"CVE-2020-24588": "amsdu-inject",
		"CVE-2020-24587": "ping I,F,BE,AE --pn-per-qos",
		"CVE-2020-24586": "ping I,E,R,AE --full-recon",
		"CVE-2020-26146": "ping I,E,E --inc-pn 2",
		"CVE-2020-26147": "ping I,E,P",
		"CVE-2022-26140": "ping I,P",
		"CVE-2020-26143": "ping I,P,P",
		"CVE-2020-26145": "ping I,D,P --bcast-ra",
		"CVE-2020-26144": "eapol-amsdu I,P",
	}
	for id, command := range want {
		tc, ok := FindTestCase(id)
		if !ok {
			t.Errorf("missing case %s", id)
			continue
		}
		if tc.Command != command {
			t.Errorf("%s command = %q, want %q", id, tc.Command, command)
		}
	}
	if _, ok := FindTestCase("CVE-0000-0000"); ok {
		t.Fatal("unknown CVE resolved")
	}
}

func TestParseVerdict(t *testing.T) {
	vuln := ParseVerdict("[18:32:22] This is FragAttack version 1.3.\nTEST COMPLETED SUCCESSFULLY\n")
	if vuln.Code != "vulnerable" || vuln.Vulnerable == nil || !*vuln.Vulnerable {
		t.Fatalf("vulnerable verdict wrong: %+v", vuln)
	}
	safe := ParseVerdict("Test timed out! Retry to be sure, or manually check result\n")
	if safe.Code != "not_vulnerable" || safe.Vulnerable == nil || *safe.Vulnerable {
		t.Fatalf("not_vulnerable verdict wrong: %+v", safe)
	}
	ap := ParseVerdict("wlx0: interface state UNINITIALIZED->ENABLED\nwlx0: AP-ENABLED\n")
	if ap.Code != "ap_ready" || ap.Vulnerable != nil {
		t.Fatalf("ap_ready verdict wrong: %+v", ap)
	}
	pending := ParseVerdict("Running test...\n")
	if pending.Code != "pending" {
		t.Fatalf("pending verdict wrong: %+v", pending)
	}
	warn := ParseVerdict("[!] You are not running patched drivers, meaning this tool may give incorrect results!\n")
	if !warn.EnvironmentWarning || warn.Code != "environment_warning" {
		t.Fatalf("environment warning not detected: %+v", warn)
	}
	// Successful completion takes precedence over the driver warning.
	both := ParseVerdict("You are not running patched drivers\nTEST COMPLETED SUCCESSFULLY\n")
	if both.Code != "vulnerable" || !both.EnvironmentWarning {
		t.Fatalf("precedence wrong: %+v", both)
	}
}

func TestValidateTestRequest(t *testing.T) {
	cfg := config.FragVMConfig{DefaultTimeout: 180 * time.Second}
	m := NewManager(cfg, nil, job.NewManager(5))

	req := TestRequest{CaseID: "CVE-2020-26147", Interface: "wlx001122334455", Mode: "sta", SSID: "Target", PSK: "12345678"}
	command, tc, err := m.ValidateTestRequest(&req)
	if err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}
	if command != "ping I,E,P" || tc == nil || tc.ID != "CVE-2020-26147" {
		t.Fatalf("command=%q tc=%+v", command, tc)
	}
	if req.TimeoutSec != 180 {
		t.Fatalf("default timeout = %d", req.TimeoutSec)
	}
	if req.SSID != "Target" || req.PSK != "12345678" {
		t.Fatal("sta SSID/PSK should be preserved")
	}

	// AP mode ignores SSID/PSK and accepts case_id with an empty command.
	apReq := TestRequest{CaseID: "CVE-2020-26145", Interface: "wlan0", Mode: "ap", SSID: "x", PSK: "y"}
	command, _, err = m.ValidateTestRequest(&apReq)
	if err != nil || command != "ping I,D,P --bcast-ra" {
		t.Fatalf("ap mode: cmd=%q err=%v", command, err)
	}
	if apReq.SSID != "" || apReq.PSK != "" {
		t.Fatal("ap mode should drop SSID/PSK")
	}

	bad := []TestRequest{
		{CaseID: "CVE-2020-26147", Interface: "bad iface", Mode: "sta", SSID: "T", PSK: "12345678"},
		{CaseID: "CVE-9999-9999", Interface: "wlan0", Mode: "ap"},
		{Interface: "wlan0", Mode: "ap"},
		{Interface: "wlan0", Mode: "bogus", Command: "ping I,P"},
		{Interface: "wlan0", Mode: "ap", Command: "ping; rm -rf /"},
		{Interface: "wlan0", Mode: "ap", Command: "--help"},
		{CaseID: "CVE-2020-26147", Interface: "wlan0", Mode: "sta"},
		{CaseID: "CVE-2020-26147", Interface: "wlan0", Mode: "sta", SSID: "T", PSK: "short"},
		{CaseID: "CVE-2020-26147", Interface: "wlan0", Mode: "sta", SSID: "T", PSK: `12345678"`},
		{CaseID: "CVE-2020-26147", Interface: "wlan0", Mode: "ap", Command: "amsdu-inject", TimeoutSec: 5},
	}
	for i := range bad {
		r := bad[i]
		if _, _, err := m.ValidateTestRequest(&r); err == nil {
			t.Errorf("bad request #%d should fail: %+v", i, r)
		}
	}
}

func TestValidateCommandNormalization(t *testing.T) {
	m := NewManager(config.FragVMConfig{DefaultTimeout: 60 * time.Second}, nil, job.NewManager(5))
	req := TestRequest{Interface: "wlan0", Mode: "ap", Command: "  ping   I,E,P  --bcast-ra "}
	cmd, tc, err := m.ValidateTestRequest(&req)
	if err != nil {
		t.Fatalf("valid command rejected: %v", err)
	}
	if tc != nil || cmd != "ping I,E,P --bcast-ra" {
		t.Fatalf("normalized cmd = %q tc=%v", cmd, tc)
	}
	if strings.ContainsAny(cmd, "\n\r") {
		t.Fatal("command contains control characters")
	}
}
