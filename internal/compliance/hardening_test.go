package compliance

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/addxemmm/wifi-test-tool/internal/attack"
	"github.com/addxemmm/wifi-test-tool/internal/sysop"
	"github.com/addxemmm/wifi-test-tool/internal/testutil"
	"github.com/addxemmm/wifi-test-tool/internal/wifi"
)

func unzipEntries(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("zip reader: %v", err)
	}
	files := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(rc)
		_ = rc.Close()
		files[f.Name] = body
	}
	return files
}

func TestCompliancePersistenceReload(t *testing.T) {
	svc, cfg := complianceTestService(t, nil)
	a, err := svc.Create(CreateRequest{Name: "Persist Me", DUT: DUTInfo{Vendor: "ACME", Model: "X", Mode: "dual"}, Version: "1.0"})
	if err != nil {
		t.Fatal(err)
	}
	if len(a.ID) != 12 {
		t.Fatalf("assessment id length = %d, want 12 hex chars", len(a.ID))
	}
	if _, ev, err := svc.UploadEvidence(a.ID, "WIFI_COMP_001", `C:\Users\alice\evidence.txt`, strings.NewReader("evidence-body")); err != nil {
		t.Fatalf("UploadEvidence: %v", err)
	} else if len(ev.ID) != 12 || ev.Filename != "evidence.txt" {
		t.Fatalf("evidence = %+v", ev)
	}
	if _, err := svc.UpdateCase(a.ID, "WIFI_COMP_002", UpdateCaseRequest{
		Status: "pass", Risk: "low", Summary: "policy ok",
		Checklist: []ChecklistUpdate{{ID: "c002_policy", Checked: true}},
	}); err != nil {
		t.Fatalf("UpdateCase: %v", err)
	}

	diskPath := filepath.Join(cfg.EvidenceDir, a.ID, "assessment.json")
	disk, err := os.ReadFile(diskPath)
	if err != nil {
		t.Fatalf("assessment.json not persisted: %v", err)
	}
	if !strings.Contains(string(disk), `"stored_name"`) {
		t.Fatalf("disk JSON missing stored_name: %s", string(disk))
	}
	got, err := svc.Get(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	apiJSON, _ := json.Marshal(got)
	if strings.Contains(string(apiJSON), "stored_name") {
		t.Fatalf("API JSON leaked stored_name: %s", string(apiJSON))
	}
	ev := got.Cases[0].Evidence[0]
	if ev.StoredName == "" {
		t.Fatal("in-memory evidence lost StoredName")
	}

	// Corrupt sibling file must be skipped without failing startup.
	badDir := filepath.Join(cfg.EvidenceDir, "deadbeef")
	if err := os.MkdirAll(badDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badDir, "assessment.json"), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}

	reloaded := New(cfg, &testutil.FakeRunner{}, nil)
	got2, err := reloaded.Get(a.ID)
	if err != nil {
		t.Fatalf("reloaded Get: %v", err)
	}
	if got2.Name != "Persist Me" || got2.Version != "1.0" {
		t.Fatalf("reloaded metadata = %+v", got2)
	}
	idx := got2.CaseIndex("WIFI_COMP_002")
	if idx < 0 || got2.Cases[idx].Status != "pass" || !got2.Cases[idx].Checklist[0].Checked {
		t.Fatalf("reloaded case = %+v", got2.Cases[idx])
	}
	ev2 := got2.Cases[0].Evidence[0]
	if ev2.ID != ev.ID || ev2.StoredName != ev.StoredName || ev2.Filename != ev.Filename {
		t.Fatalf("reloaded evidence = %+v, want %+v", ev2, ev)
	}
	if _, _, err := reloaded.EvidencePath(a.ID, ev.ID); err != nil {
		t.Fatalf("reloaded EvidencePath: %v", err)
	}
}

func TestExportDuplicateChineseAndMissingEvidence(t *testing.T) {
	svc, cfg := complianceTestService(t, nil)
	a, err := svc.Create(CreateRequest{Name: "Export", DUT: DUTInfo{Mode: "dual"}})
	if err != nil {
		t.Fatal(err)
	}
	_, ev1, err := svc.UploadEvidence(a.ID, "WIFI_COMP_001", "report.txt", strings.NewReader("first"))
	if err != nil {
		t.Fatal(err)
	}
	_, ev2, err := svc.UploadEvidence(a.ID, "WIFI_COMP_001", "report.txt", strings.NewReader("second"))
	if err != nil {
		t.Fatal(err)
	}
	_, ev3, err := svc.UploadEvidence(a.ID, "WIFI_COMP_002", "检测报告.pdf", strings.NewReader("zh-one"))
	if err != nil {
		t.Fatal(err)
	}
	_, ev4, err := svc.UploadEvidence(a.ID, "WIFI_COMP_002", "报告.pdf", strings.NewReader("zh-two"))
	if err != nil {
		t.Fatal(err)
	}
	data, _, err := svc.Export(a.ID)
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	files := unzipEntries(t, data)
	p1 := "02_evidence/WIFI_COMP_001/" + ev1.ID + "_" + ev1.Filename
	p2 := "02_evidence/WIFI_COMP_001/" + ev2.ID + "_" + ev2.Filename
	p3 := "02_evidence/WIFI_COMP_002/" + ev3.ID + "_" + ev3.Filename
	p4 := "02_evidence/WIFI_COMP_002/" + ev4.ID + "_" + ev4.Filename
	if p1 == p2 || p3 == p4 {
		t.Fatalf("duplicate zip entries: %q %q %q %q", p1, p2, p3, p4)
	}
	if string(files[p1]) != "first" || string(files[p2]) != "second" {
		t.Fatalf("duplicate evidence overwritten: p1=%q p2=%q", files[p1], files[p2])
	}
	if string(files[p3]) != "zh-one" || string(files[p4]) != "zh-two" {
		t.Fatalf("chinese evidence overwritten: p3=%q p4=%q", files[p3], files[p4])
	}

	// Missing evidence file must fail export instead of silently skipping.
	if err := os.Remove(filepath.Join(cfg.EvidenceDir, a.ID, ev1.StoredName)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Export(a.ID); err == nil {
		t.Fatal("Export succeeded with missing evidence file")
	}
}

func scanIWOutput(bssid, ssid string, privacy bool, lines ...string) string {
	var b strings.Builder
	b.WriteString("BSS " + bssid + "(on wlan0)\n")
	b.WriteString("\tfreq: 2437\n")
	b.WriteString("\tsignal: -40.00 dBm\n")
	if privacy {
		b.WriteString("\tcapability: ESS Privacy ShortSlotTime (0x0411)\n")
	} else {
		b.WriteString("\tcapability: ESS ShortSlotTime (0x0401)\n")
	}
	b.WriteString("\tSSID: " + ssid + "\n")
	b.WriteString("\tDS Parameter set: channel 6\n")
	for _, l := range lines {
		b.WriteString(l + "\n")
	}
	return b.String()
}

func scanComplianceService(t *testing.T, output string) *Service {
	t.Helper()
	runner := &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		joined := strings.Join(args, " ")
		switch {
		case name == "iw" && joined == "dev":
			return sysop.Result{Stdout: "phy#0\n\tInterface wlan0\n\t\tifindex 3\n\t\ttype managed\n"}, nil
		case name == "iw" && joined == "dev wlan0 scan":
			return sysop.Result{Stdout: output}, nil
		default:
			return sysop.Result{ExitCode: 0}, nil
		}
	}}
	svc, _ := complianceTestService(t, runner)
	return svc
}

func TestEvalScanComplianceScenarios(t *testing.T) {
	const bssid = "00:11:22:33:44:01"
	ctx := context.Background()

	t.Run("TKIP fails WIFI_COMP_001", func(t *testing.T) {
		out := scanIWOutput(bssid, "TkipAP", true,
			"RSN:\t * Version: 1",
			"\t * Group cipher: TKIP",
			"\t * Pairwise ciphers: TKIP",
			"\t * Authentication suites: PSK",
			"\t * Capabilities: MFP-required",
		)
		svc := scanComplianceService(t, out)
		ar, _, err := svc.evalScan(ctx, "WIFI_COMP_001", AutoRequest{Interface: "wlan0", BSSID: bssid})
		if err != nil {
			t.Fatalf("evalScan: %v", err)
		}
		if ar.SuggestedStatus != "fail" {
			t.Fatalf("status = %s, want fail (findings=%+v)", ar.SuggestedStatus, ar.Findings)
		}
		found := false
		for _, f := range ar.Findings {
			if strings.Contains(f.Title, "TKIP") {
				found = true
			}
		}
		if !found {
			t.Fatalf("TKIP finding missing: %+v", ar.Findings)
		}
	})

	t.Run("clean WPA2-PSK passes", func(t *testing.T) {
		out := scanIWOutput(bssid, "CleanAP", true,
			"RSN:\t * Version: 1",
			"\t * Group cipher: CCMP",
			"\t * Pairwise ciphers: CCMP",
			"\t * Authentication suites: PSK",
			"\t * Capabilities: MFP-required",
		)
		svc := scanComplianceService(t, out)
		ar, _, err := svc.evalScan(ctx, "WIFI_COMP_001", AutoRequest{Interface: "wlan0", BSSID: bssid})
		if err != nil {
			t.Fatalf("evalScan: %v", err)
		}
		if ar.SuggestedStatus != "pass" {
			t.Fatalf("status = %s, want pass (findings=%+v)", ar.SuggestedStatus, ar.Findings)
		}
	})

	t.Run("WPA3-SAE passes", func(t *testing.T) {
		out := scanIWOutput(bssid, "SaeAP", true,
			"RSN:\t * Version: 1",
			"\t * Group cipher: CCMP",
			"\t * Pairwise ciphers: CCMP",
			"\t * Authentication suites: SAE",
			"\t * Capabilities: MFP-required",
		)
		svc := scanComplianceService(t, out)
		ar, _, err := svc.evalScan(ctx, "WIFI_COMP_001", AutoRequest{Interface: "wlan0", BSSID: bssid})
		if err != nil {
			t.Fatalf("evalScan: %v", err)
		}
		if ar.SuggestedStatus != "pass" {
			t.Fatalf("status = %s, want pass (findings=%+v)", ar.SuggestedStatus, ar.Findings)
		}
	})

	t.Run("WEP fails", func(t *testing.T) {
		out := scanIWOutput(bssid, "WepAP", true)
		svc := scanComplianceService(t, out)
		ar, _, err := svc.evalScan(ctx, "WIFI_COMP_001", AutoRequest{Interface: "wlan0", BSSID: bssid})
		if err != nil {
			t.Fatal(err)
		}
		if ar.SuggestedStatus != "fail" || ar.SuggestedRisk != "critical" {
			t.Fatalf("WEP result = %s/%s", ar.SuggestedStatus, ar.SuggestedRisk)
		}
	})

	t.Run("WPA1 fails", func(t *testing.T) {
		out := scanIWOutput(bssid, "Wpa1AP", true,
			"WPA:\t * Version: 1",
			"\t * Group cipher: TKIP",
			"\t * Pairwise ciphers: TKIP",
			"\t * Authentication suites: PSK",
		)
		svc := scanComplianceService(t, out)
		ar, _, err := svc.evalScan(ctx, "WIFI_COMP_001", AutoRequest{Interface: "wlan0", BSSID: bssid})
		if err != nil {
			t.Fatal(err)
		}
		if ar.SuggestedStatus != "fail" {
			t.Fatalf("WPA1 result = %s (findings=%+v)", ar.SuggestedStatus, ar.Findings)
		}
	})

	t.Run("transition mode is pending", func(t *testing.T) {
		out := scanIWOutput(bssid, "TransAP", true,
			"RSN:\t * Version: 1",
			"\t * Group cipher: CCMP",
			"\t * Pairwise ciphers: CCMP",
			"\t * Authentication suites: PSK SAE",
			"\t * Capabilities: MFP-required",
		)
		svc := scanComplianceService(t, out)
		ar, _, err := svc.evalScan(ctx, "WIFI_COMP_001", AutoRequest{Interface: "wlan0", BSSID: bssid})
		if err != nil {
			t.Fatal(err)
		}
		if ar.SuggestedStatus != "pending" {
			t.Fatalf("transition result = %s (findings=%+v)", ar.SuggestedStatus, ar.Findings)
		}
	})

	t.Run("WPS enabled is pending", func(t *testing.T) {
		out := scanIWOutput(bssid, "WpsAP", true,
			"RSN:\t * Version: 1",
			"\t * Group cipher: CCMP",
			"\t * Pairwise ciphers: CCMP",
			"\t * Authentication suites: PSK",
			"\t * Capabilities: MFP-required",
			"WPS:\t * Version: 1",
			"\t * Wi-Fi Protected Setup State: 2",
		)
		svc := scanComplianceService(t, out)
		ar, _, err := svc.evalScan(ctx, "WIFI_COMP_001", AutoRequest{Interface: "wlan0", BSSID: bssid})
		if err != nil {
			t.Fatal(err)
		}
		if ar.SuggestedStatus != "pending" {
			t.Fatalf("WPS result = %s (findings=%+v)", ar.SuggestedStatus, ar.Findings)
		}
	})

	t.Run("WIFI_COMP_003 scopes findings without duplicate PMF", func(t *testing.T) {
		out := scanIWOutput(bssid, "MixedAP", true,
			"RSN:\t * Version: 1",
			"\t * Group cipher: TKIP",
			"\t * Pairwise ciphers: TKIP",
			"\t * Authentication suites: PSK",
			"WPA:\t * Version: 1",
			"\t * Group cipher: TKIP",
			"\t * Pairwise ciphers: TKIP",
			"\t * Authentication suites: PSK",
		)
		svc := scanComplianceService(t, out)
		ar, _, err := svc.evalScan(ctx, "WIFI_COMP_003", AutoRequest{Interface: "wlan0", BSSID: bssid})
		if err != nil {
			t.Fatal(err)
		}
		if len(ar.Findings) != 1 {
			t.Fatalf("WIFI_COMP_003 findings = %+v, want only one PMF finding", ar.Findings)
		}
		if !strings.Contains(ar.Findings[0].Title, "PMF") {
			t.Fatalf("unexpected finding: %+v", ar.Findings[0])
		}
	})

	t.Run("WIFI_COMP_003 passes with MFP-required", func(t *testing.T) {
		out := scanIWOutput(bssid, "PmfAP", true,
			"RSN:\t * Version: 1",
			"\t * Group cipher: CCMP",
			"\t * Pairwise ciphers: CCMP",
			"\t * Authentication suites: PSK",
			"\t * Capabilities: MFP-required",
		)
		svc := scanComplianceService(t, out)
		ar, _, err := svc.evalScan(ctx, "WIFI_COMP_003", AutoRequest{Interface: "wlan0", BSSID: bssid})
		if err != nil {
			t.Fatal(err)
		}
		if ar.SuggestedStatus != "pass" {
			t.Fatalf("PMF result = %s", ar.SuggestedStatus)
		}
	})

	t.Run("WIFI_COMP_003 details include BIP group management cipher", func(t *testing.T) {
		out := scanIWOutput(bssid, "Pmf6GHzAP", true,
			"RSN:\t * Version: 1",
			"\t * Group cipher: CCMP",
			"\t * Pairwise ciphers: CCMP",
			"\t * Authentication suites: PSK",
			"\t * Capabilities: MFP-required",
			"\t * Group management cipher: BIP-GMAC-256",
		)
		svc := scanComplianceService(t, out)
		ar, _, err := svc.evalScan(ctx, "WIFI_COMP_003", AutoRequest{Interface: "wlan0", BSSID: bssid})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, d := range ar.Details {
			if d.Value == "BIP-GMAC-256" {
				found = true
			}
		}
		if !found {
			t.Fatalf("BIP group management cipher missing from details: %+v", ar.Details)
		}
	})
}

func TestEvalPcapPendingOnWarningsOrZeroFrames(t *testing.T) {
	runner := &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		if name == "tshark" {
			return sysop.Result{ExitCode: 1, Combined: "tshark failed"}, nil
		}
		return sysop.Result{ExitCode: 0}, nil
	}}
	svc, cfg := complianceTestService(t, runner)
	if _, err := svc.Create(CreateRequest{Name: "Pcap", DUT: DUTInfo{Mode: "dual"}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.CapturesDir, "broken.pcap"), []byte("not-a-pcap"), 0o644); err != nil {
		t.Fatal(err)
	}
	ar, _, err := svc.evalPcap(context.Background(), AutoRequest{Capture: "broken.pcap"})
	if err != nil {
		t.Fatalf("evalPcap broken: %v", err)
	}
	if ar.SuggestedStatus != "pending" {
		t.Fatalf("warnings status = %s, want pending", ar.SuggestedStatus)
	}
	hasWarn := false
	for _, d := range ar.Details {
		if d.Status == "warn" {
			hasWarn = true
		}
	}
	if !hasWarn {
		t.Fatalf("warnings not surfaced in details: %+v", ar.Details)
	}

	// Empty but parseable capture: 0 frames and no warnings still cannot pass.
	runner.Handler = func(name string, args []string) (sysop.Result, error) {
		return sysop.Result{ExitCode: 0}, nil
	}
	if err := os.WriteFile(filepath.Join(cfg.CapturesDir, "empty.pcap"), []byte("empty"), 0o644); err != nil {
		t.Fatal(err)
	}
	ar, _, err = svc.evalPcap(context.Background(), AutoRequest{Capture: "empty.pcap"})
	if err != nil {
		t.Fatalf("evalPcap empty: %v", err)
	}
	if ar.SuggestedStatus != "pending" {
		t.Fatalf("zero-frame status = %s, want pending", ar.SuggestedStatus)
	}
	foundZero := false
	for _, d := range ar.Details {
		if strings.Contains(d.Label, "抓包帧数") && d.Value == "0" && d.Status == "warn" {
			foundZero = true
		}
	}
	if !foundZero {
		t.Fatalf("zero-frame detail missing: %+v", ar.Details)
	}
}

func TestEvalPortsStatusesAndMediumWarn(t *testing.T) {
	svc, _ := complianceTestService(t, nil)
	old := runPortScan
	defer func() { runPortScan = old }()

	var captured attack.PortScanRequest
	runPortScan = func(ctx context.Context, atk *attack.Service, req attack.PortScanRequest) (attack.PortScanResult, error) {
		captured = req
		return attack.EvaluatePortScan(attack.PortScanResult{
			Target: req.Target, Resolved: "10.0.0.1", ScannedPorts: 100,
			OpenPorts: []attack.PortResult{{Port: 443, Service: "https"}},
		}, nil), nil
	}
	ar, _, err := svc.evalPorts(context.Background(), AutoRequest{Target: "10.0.0.1", Preset: "custom", Ports: "443", BaselinePorts: []int{9999}})
	if err != nil {
		t.Fatal(err)
	}
	if ar.SuggestedStatus != "pending" {
		t.Fatalf("no-baseline status = %s, want pending", ar.SuggestedStatus)
	}
	for _, want := range []string{"443", "2375", "5555", "6379", "7547", "9999"} {
		if !strings.Contains(","+captured.Ports+",", ","+want+",") {
			t.Errorf("evalPorts did not include port %s in scan request: %s", want, captured.Ports)
		}
	}

	// Timed-out partial scan with baseline is pending.
	runPortScan = func(ctx context.Context, atk *attack.Service, req attack.PortScanRequest) (attack.PortScanResult, error) {
		// Pass through the real evaluator so the timeout finding (Port == 0)
		// is present and cannot shadow the pending branch.
		return attack.EvaluatePortScan(attack.PortScanResult{
			Target: req.Target, Resolved: "10.0.0.1", ScannedPorts: 5, TimedOut: true,
		}, req.BaselinePorts), nil
	}
	ar, _, err = svc.evalPorts(context.Background(), AutoRequest{Target: "10.0.0.1", BaselinePorts: []int{443}})
	if err != nil {
		t.Fatal(err)
	}
	if ar.SuggestedStatus != "pending" {
		t.Fatalf("timed-out status = %s, want pending", ar.SuggestedStatus)
	}
	foundScanWarn := false
	for _, d := range ar.Details {
		if d.Status == "warn" {
			foundScanWarn = true
		}
	}
	if !foundScanWarn {
		t.Fatalf("timed-out detail warning missing: %+v", ar.Details)
	}

	// Medium finding on an open port is fail and marked "warn" in details.
	runPortScan = func(ctx context.Context, atk *attack.Service, req attack.PortScanRequest) (attack.PortScanResult, error) {
		return attack.EvaluatePortScan(attack.PortScanResult{
			Target: req.Target, Resolved: "10.0.0.1", ScannedPorts: 100,
			OpenPorts: []attack.PortResult{{Port: 22, Service: "ssh"}, {Port: 443, Service: "https"}},
		}, req.BaselinePorts), nil
	}
	ar, _, err = svc.evalPorts(context.Background(), AutoRequest{Target: "10.0.0.1", BaselinePorts: []int{22, 443}})
	if err != nil {
		t.Fatal(err)
	}
	if ar.SuggestedStatus != "fail" {
		t.Fatalf("medium finding status = %s, want fail", ar.SuggestedStatus)
	}
	foundPortWarn := false
	for _, d := range ar.Details {
		if strings.Contains(d.Label, "22") && d.Status == "warn" {
			foundPortWarn = true
		}
	}
	if !foundPortWarn {
		t.Fatalf("medium port detail not marked warn: %+v", ar.Details)
	}

	// Clean scan with baseline passes.
	runPortScan = func(ctx context.Context, atk *attack.Service, req attack.PortScanRequest) (attack.PortScanResult, error) {
		return attack.EvaluatePortScan(attack.PortScanResult{
			Target: req.Target, Resolved: "10.0.0.1", ScannedPorts: 100,
			OpenPorts: []attack.PortResult{{Port: 443, Service: "https"}},
		}, req.BaselinePorts), nil
	}
	ar, _, err = svc.evalPorts(context.Background(), AutoRequest{Target: "10.0.0.1", BaselinePorts: []int{443}})
	if err != nil {
		t.Fatal(err)
	}
	if ar.SuggestedStatus != "pass" {
		t.Fatalf("clean status = %s, want pass", ar.SuggestedStatus)
	}
}

func TestSummarizeHighestRiskOnlyFail(t *testing.T) {
	a := &Assessment{Cases: []Case{
		{Status: "pending", Risk: "critical"},
		{Status: "pass", Risk: "high"},
		{Status: "na", Risk: "critical"},
	}}
	counts, highest := Summarize(a)
	if highest != "" {
		t.Fatalf("0 failures highest = %q, want empty", highest)
	}
	if counts.Pending != 1 || counts.Pass != 1 || counts.NA != 1 {
		t.Fatalf("counts = %+v", counts)
	}
	a.Cases = []Case{{Status: "pass", Risk: "critical"}}
	if _, h := Summarize(a); h != "" {
		t.Fatalf("all-pass highest = %q, want empty", h)
	}
	a.Cases = []Case{{Status: "fail", Risk: "medium"}, {Status: "pending", Risk: "critical"}}
	if _, h := Summarize(a); h != "medium" {
		t.Fatalf("fail+pending highest = %q, want medium", h)
	}
	a.Cases = []Case{{Status: "fail", Risk: "medium"}, {Status: "fail", Risk: "critical"}}
	if _, h := Summarize(a); h != "critical" {
		t.Fatalf("multi-fail highest = %q, want critical", h)
	}
}

func TestCreateModeInapplicableCases(t *testing.T) {
	svc, _ := complianceTestService(t, nil)
	ap, err := svc.Create(CreateRequest{Name: "AP mode", DUT: DUTInfo{Mode: "AP"}})
	if err != nil {
		t.Fatal(err)
	}
	if c := ap.Cases[ap.CaseIndex("WIFI_COMP_009")]; c.Status != "na" {
		t.Errorf("AP mode WIFI_COMP_009 status = %s, want na", c.Status)
	}
	if c := ap.Cases[ap.CaseIndex("WIFI_COMP_002")]; c.Status != "pending" {
		t.Errorf("AP mode WIFI_COMP_002 status = %s, want pending", c.Status)
	}
	sta, err := svc.Create(CreateRequest{Name: "STA mode", DUT: DUTInfo{Mode: "STA"}})
	if err != nil {
		t.Fatal(err)
	}
	if c := sta.Cases[sta.CaseIndex("WIFI_COMP_002")]; c.Status != "na" {
		t.Errorf("STA mode WIFI_COMP_002 status = %s, want na", c.Status)
	}
	if c := sta.Cases[sta.CaseIndex("WIFI_COMP_009")]; c.Status != "pending" {
		t.Errorf("STA mode WIFI_COMP_009 status = %s, want pending", c.Status)
	}
	dual, err := svc.Create(CreateRequest{Name: "Dual mode", DUT: DUTInfo{Mode: "dual"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range dual.Cases {
		if c.Status == "na" {
			t.Errorf("dual mode case %s unexpectedly na", c.ID)
		}
	}
}

func TestUpdateMetaStatusVersionAndClearFindings(t *testing.T) {
	svc, _ := complianceTestService(t, nil)
	a, err := svc.Create(CreateRequest{Name: "Meta", DUT: DUTInfo{Mode: "dual"}})
	if err != nil {
		t.Fatal(err)
	}
	upd, err := svc.UpdateMeta(a.ID, UpdateMetaRequest{Name: "Meta", DUT: DUTInfo{Mode: "dual"}, Status: "completed"})
	if err != nil {
		t.Fatalf("UpdateMeta explicit status: %v", err)
	}
	if upd.Status != "completed" {
		t.Fatalf("explicit status overwritten: %s", upd.Status)
	}
	long := strings.Repeat("v", 65)
	_, err = svc.UpdateMeta(a.ID, UpdateMetaRequest{Name: "Meta", DUT: DUTInfo{Mode: "dual"}, Version: long})
	if err == nil || !wifi.IsValidation(err) {
		t.Fatalf("long version error = %v, want validation error", err)
	}
	upd, err = svc.UpdateMeta(a.ID, UpdateMetaRequest{Name: "Meta", DUT: DUTInfo{Mode: "dual"}})
	if err != nil {
		t.Fatal(err)
	}
	if upd.Status != "in_progress" {
		t.Fatalf("refreshed status = %s, want in_progress", upd.Status)
	}

	idx := a.CaseIndex("WIFI_COMP_001")
	svc.mu.Lock()
	svc.items[a.ID].Cases[idx].Findings = []Finding{{Severity: "high", Title: "stale"}}
	svc.mu.Unlock()
	upd, err = svc.UpdateCase(a.ID, "WIFI_COMP_001", UpdateCaseRequest{Status: "pass", Risk: "low", Summary: "ok"})
	if err != nil {
		t.Fatal(err)
	}
	if len(upd.Cases[idx].Findings) != 1 {
		t.Fatal("UpdateCase without clear_findings dropped findings")
	}
	upd, err = svc.UpdateCase(a.ID, "WIFI_COMP_001", UpdateCaseRequest{Status: "pass", Risk: "low", Summary: "ok", ClearFindings: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(upd.Cases[idx].Findings) != 0 {
		t.Fatalf("clear_findings did not clear: %+v", upd.Cases[idx].Findings)
	}
	svc.mu.Lock()
	svc.items[a.ID].Cases[idx].Findings = []Finding{{Severity: "high", Title: "stale-2"}}
	svc.mu.Unlock()
	upd, err = svc.UpdateCase(a.ID, "WIFI_COMP_001", UpdateCaseRequest{Status: "na", Risk: "low"})
	if err != nil {
		t.Fatal(err)
	}
	if len(upd.Cases[idx].Findings) != 0 {
		t.Fatalf("na transition did not clear findings: %+v", upd.Cases[idx].Findings)
	}
}

func TestRenderReportSectionsAndChecklist(t *testing.T) {
	svc, _ := complianceTestService(t, nil)
	a, err := svc.Create(CreateRequest{Name: "Report", DUT: DUTInfo{Mode: "dual"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdateCase(a.ID, "WIFI_COMP_002", UpdateCaseRequest{
		Status: "pass", Risk: "low", Summary: "policy ok",
		Checklist: []ChecklistUpdate{{ID: "c002_policy", Checked: true}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdateCase(a.ID, "WIFI_COMP_005", UpdateCaseRequest{
		Status: "fail", Risk: "high", Summary: "bad", Remediation: "fix it",
	}); err != nil {
		t.Fatal(err)
	}
	report, err := svc.Report(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(report, "\n### WIFI_COMP_002 ") {
		t.Error("passing manual case without findings/remediation should be excluded from Section 3")
	}
	if !strings.Contains(report, "\n### WIFI_COMP_005 ") {
		t.Error("failing case missing from Section 3")
	}
	if !strings.Contains(report, "进度：1/4") {
		t.Error("checklist progress 1/4 missing from report")
	}
	if !strings.Contains(report, "- [x]") || !strings.Contains(report, "- [ ]") {
		t.Error("itemized checklist status missing from report")
	}
	if !strings.Contains(report, "暂无证据") {
		t.Error("no-evidence placeholder missing from Section 5")
	}
	if _, _, err := svc.UploadEvidence(a.ID, "WIFI_COMP_001", "e.txt", strings.NewReader("body")); err != nil {
		t.Fatal(err)
	}
	report, err = svc.Report(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(report, "暂无证据") {
		t.Error("no-evidence placeholder shown when evidence exists")
	}
}

func containsID(list []string, id string) bool {
	for _, v := range list {
		if v == id {
			return true
		}
	}
	return false
}

func TestCVEVersionAndVendorProofHardening(t *testing.T) {
	cases := []struct {
		version string
		want    string
	}{
		{"5.11.22", "fixed"},
		{"5.11.21", "vulnerable"},
		{"5.11.0", "vulnerable"},
		{"5.15.0-rc1", "unknown"},
		{"5.12.13-devel", "unknown"},
		{"5.12.13-preempt-rt", "fixed"},
		{"5.10.42-device", "fixed"},
		{"5.12.13-rc1", "unknown"},
		{"2020.05", "unknown"},
		{"2020.05.01", "unknown"},
	}
	for _, tc := range cases {
		if got := evalKernelVersion(tc.version); got.Status != tc.want {
			t.Errorf("evalKernelVersion(%q) = %s (%s), want %s", tc.version, got.Status, got.Note, tc.want)
		}
	}
	if got := evalWPAVersion("hostapd", "2.10-devel"); got.Status != "unknown" {
		t.Errorf("evalWPAVersion(2.10-devel) = %s, want unknown", got.Status)
	}
	if got := evalWPAVersion("hostapd", "2.10-device"); got.Status != "fixed" {
		t.Errorf("evalWPAVersion(2.10-device) = %s, want fixed", got.Status)
	}
	if got := evalWPAVersion("hostapd", "2.10-preempt-rt"); got.Status != "fixed" {
		t.Errorf("evalWPAVersion(2.10-preempt-rt) = %s, want fixed", got.Status)
	}
	if got := evalWPAVersion("hostapd", "2.10-rc1"); got.Status != "unknown" {
		t.Errorf("evalWPAVersion(2.10-rc1) = %s, want unknown", got.Status)
	}
	if got := evalWPAVersion("hostapd", "2020.05"); got.Status != "unknown" {
		t.Errorf("evalWPAVersion(2020.05) = %s, want unknown", got.Status)
	}

	// CVE-2020-26144 with unknown kernel must not be marked fixed.
	audit := AuditCVEBaseline(AutoRequest{Kernel: "5.8.0-63-generic", Hostapd: "2.10", WpaSupplicant: "2.10"})
	if audit.SuggestedStatus != "pending" {
		t.Fatalf("unknown-kernel status = %s, want pending", audit.SuggestedStatus)
	}
	if !containsID(audit.Unknown, "CVE-2020-26144") || containsID(audit.Vulnerable, "CVE-2020-26144") {
		t.Fatalf("CVE-2020-26144 should be unknown: v=%v u=%v", audit.Vulnerable, audit.Unknown)
	}

	// Kernel fixed but AP hostapd version missing -> still unknown for CVE-2020-26144.
	audit = AuditCVEBaseline(AutoRequest{Kernel: "6.17.0-29-generic", Hostapd: "", WpaSupplicant: "2.10", Mode: "AP"})
	if !containsID(audit.Unknown, "CVE-2020-26144") {
		t.Fatalf("AP missing hostapd: CVE-2020-26144 unknown=%v v=%v", audit.Unknown, audit.Vulnerable)
	}

	// STA mode only requires wpa_supplicant.
	audit = AuditCVEBaseline(AutoRequest{Kernel: "6.17.0-29-generic", Hostapd: "", WpaSupplicant: "2.10", Mode: "STA"})
	if containsID(audit.Unknown, "CVE-2020-26144") || containsID(audit.Vulnerable, "CVE-2020-26144") {
		t.Fatalf("STA fixed wpa_supplicant: CVE-2020-26144 unknown=%v v=%v", audit.Unknown, audit.Vulnerable)
	}

	// VendorProof actively waives unknown/backport entries and reaches the pass branch.
	audit = AuditCVEBaseline(AutoRequest{Kernel: "5.8.0-63-generic", Hostapd: "2.10", WpaSupplicant: "2.10", VendorProof: true})
	if audit.SuggestedStatus != "pass" || len(audit.Vulnerable) != 0 || len(audit.Unknown) != 0 || len(audit.Waived) == 0 {
		t.Fatalf("vendor-proof audit = status=%s v=%v u=%v w=%v", audit.SuggestedStatus, audit.Vulnerable, audit.Unknown, audit.Waived)
	}
	if !strings.Contains(audit.Summary, "豁免") {
		t.Fatalf("vendor-proof summary missing waiver note: %s", audit.Summary)
	}
}

func TestStoredNameTraversalRejected(t *testing.T) {
	svc, cfg := complianceTestService(t, nil)
	a, err := svc.Create(CreateRequest{Name: "Traversal", DUT: DUTInfo{Mode: "dual"}})
	if err != nil {
		t.Fatal(err)
	}
	ci := a.CaseIndex("WIFI_COMP_001")
	if ci < 0 {
		t.Fatal("WIFI_COMP_001 case missing")
	}
	_, ev, err := svc.UploadEvidence(a.ID, "WIFI_COMP_001", "safe.txt", strings.NewReader("safe"))
	if err != nil {
		t.Fatal(err)
	}

	// In-memory tamper: EvidencePath and Export must reject before disk I/O.
	svc.mu.Lock()
	svc.items[a.ID].Cases[ci].Evidence[0].StoredName = "../escape.txt"
	svc.mu.Unlock()
	if _, _, err := svc.EvidencePath(a.ID, ev.ID); err == nil {
		t.Fatal("EvidencePath accepted traversal stored_name")
	}
	if _, _, err := svc.Export(a.ID); err == nil {
		t.Fatal("Export accepted traversal stored_name")
	}

	// Restore the valid name, place a file outside the assessment dir and
	// tamper with the persisted metadata.
	svc.mu.Lock()
	svc.items[a.ID].Cases[ci].Evidence[0].StoredName = ev.StoredName
	svc.mu.Unlock()
	if err := os.WriteFile(filepath.Join(cfg.EvidenceDir, "escape.txt"), []byte("outside"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskPath := filepath.Join(cfg.EvidenceDir, a.ID, "assessment.json")
	data, err := os.ReadFile(diskPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(data),
		`"stored_name": "`+ev.StoredName+`"`,
		`"stored_name": "../escape.txt"`, 1)
	if tampered == string(data) {
		t.Fatalf("failed to tamper assessment.json: %s", string(data))
	}
	if err := os.WriteFile(diskPath, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}

	reloaded := New(cfg, &testutil.FakeRunner{}, nil)
	if _, err := reloaded.Get(a.ID); err == nil {
		t.Fatal("loadPersisted loaded an assessment with a traversal stored_name")
	}
	if _, _, err := reloaded.EvidencePath(a.ID, ev.ID); err == nil {
		t.Fatal("reloaded EvidencePath resolved traversal stored_name")
	}
	if _, _, err := reloaded.Export(a.ID); err == nil {
		t.Fatal("reloaded Export accepted traversal stored_name")
	}
}
