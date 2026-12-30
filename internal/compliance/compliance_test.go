package compliance

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/addxemmm/wifi-test-tool/internal/attack"
	"github.com/addxemmm/wifi-test-tool/internal/config"
	"github.com/addxemmm/wifi-test-tool/internal/job"
	"github.com/addxemmm/wifi-test-tool/internal/sysop"
	"github.com/addxemmm/wifi-test-tool/internal/testutil"
)

func complianceTestService(t *testing.T, runner sysop.Runner) (*Service, config.Config) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Load()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.RunDir = filepath.Join(dir, "run")
	cfg.CapturesDir = filepath.Join(cfg.DataDir, "captures")
	cfg.EvidenceDir = filepath.Join(cfg.DataDir, "evidence")
	cfg.UploadDir = filepath.Join(cfg.DataDir, "wordlists")
	cfg.WordlistDirs = []string{cfg.UploadDir}
	cfg.BuiltinWords = filepath.Join(dir, "common.txt")
	if err := cfg.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	if runner == nil {
		runner = &testutil.FakeRunner{}
	}
	atk := attack.New(cfg, runner, job.NewManager(5))
	return New(cfg, runner, atk), cfg
}

func TestTemplatesAndAssessmentCRUD(t *testing.T) {
	tpl := Templates()
	if len(tpl) != 10 {
		t.Fatalf("got %d templates, want 10", len(tpl))
	}
	wantIDs := []string{"WIFI_COMP_001", "WIFI_COMP_002", "WIFI_COMP_003", "WIFI_COMP_004", "WIFI_COMP_005", "WIFI_COMP_006", "WIFI_COMP_007", "WIFI_COMP_008", "WIFI_COMP_009", "WIFI_COMP_010"}
	for i, id := range wantIDs {
		if tpl[i].ID != id {
			t.Fatalf("template %d = %s, want %s", i, tpl[i].ID, id)
		}
	}
	svc, _ := complianceTestService(t, nil)
	if _, err := svc.Create(CreateRequest{}); err == nil {
		t.Fatal("empty assessment name accepted")
	}
	a, err := svc.Create(CreateRequest{Name: "IVI-2026-A", DUT: DUTInfo{Vendor: "ACME", Model: "IVI-X", Mode: "dual", Tester: "tester"}, Version: "1.0"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(a.Cases) != 10 || a.Status != "in_progress" {
		t.Fatalf("created assessment wrong: status=%s cases=%d", a.Status, len(a.Cases))
	}
	if _, err := svc.UpdateCase(a.ID, "WIFI_COMP_002", UpdateCaseRequest{
		Status: "pass", Risk: "low", Summary: "口令策略符合要求",
		Checklist: []ChecklistUpdate{{ID: "c002_policy", Checked: true}, {ID: "c002_unique", Checked: true}},
	}); err != nil {
		t.Fatalf("UpdateCase: %v", err)
	}
	got, err := svc.Get(a.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	idx := got.CaseIndex("WIFI_COMP_002")
	if idx < 0 || got.Cases[idx].Status != "pass" || !got.Cases[idx].Checklist[0].Checked {
		t.Fatalf("case update not persisted: %+v", got.Cases[idx])
	}
	if _, err := svc.UpdateCase(a.ID, "WIFI_COMP_002", UpdateCaseRequest{Status: "bogus"}); err == nil {
		t.Fatal("invalid status accepted")
	}
	if _, err := svc.UpdateCase(a.ID, "WIFI_COMP_999", UpdateCaseRequest{Status: "pass"}); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("unknown case error = %v", err)
	}
	if _, err := svc.UpdateMeta(a.ID, UpdateMetaRequest{Name: "Renamed", DUT: DUTInfo{Model: "IVI-Y"}, Notes: "scope note"}); err != nil {
		t.Fatalf("UpdateMeta: %v", err)
	}
	list := svc.List()
	if len(list) != 1 || list[0].Name != "Renamed" || list[0].Counts.Pass != 1 || list[0].Counts.Pending != 9 {
		t.Fatalf("list summary wrong: %+v", list)
	}
	if err := svc.Delete(a.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := svc.Get(a.ID); err == nil {
		t.Fatal("deleted assessment still readable")
	}
}

func TestEvidenceReportExport(t *testing.T) {
	svc, _ := complianceTestService(t, nil)
	a, err := svc.Create(CreateRequest{Name: "Evidence Test", DUT: DUTInfo{Vendor: "ACME", Model: "TBOX-1", Mode: "AP", Firmware: "1.2.3"}, Version: "2.0"})
	if err != nil {
		t.Fatal(err)
	}
	updated, ev, err := svc.UploadEvidence(a.ID, "WIFI_COMP_001", "config-audit.txt", strings.NewReader("hostapd config evidence"))
	if err != nil {
		t.Fatalf("UploadEvidence: %v", err)
	}
	if ev.SHA256 == "" || ev.SizeBytes != int64(len("hostapd config evidence")) {
		t.Fatalf("evidence metadata wrong: %+v", ev)
	}
	if len(updated.Cases[0].Evidence) != 1 {
		t.Fatalf("evidence not attached: %+v", updated.Cases[0].Evidence)
	}
	if path, filename, err := svc.EvidencePath(a.ID, ev.ID); err != nil || filename != "config-audit.txt" || path == "" {
		t.Fatalf("EvidencePath: %q %q %v", path, filename, err)
	}
	// Report must contain template sections and evidence listing.
	report, err := svc.Report(a.ID)
	if err != nil {
		t.Fatalf("Report: %v", err)
	}
	for _, want := range []string{"车端 Wi-Fi 安全合规检测报告", "WIFI_COMP_001", "WIFI_COMP_010", "config-audit.txt", "通过 0 项", "待验证 10 项"} {
		if !strings.Contains(report, want) {
			t.Errorf("report missing %q", want)
		}
	}
	zipData, name, err := svc.Export(a.ID)
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	if !strings.HasSuffix(name, ".zip") {
		t.Fatalf("export filename = %q", name)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil {
		t.Fatalf("zip reader: %v", err)
	}
	files := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(rc)
		_ = rc.Close()
		files[f.Name] = data
	}
	for _, want := range []string{"00_meta/dut_info.json", "00_meta/assessment.json", "00_meta/sha256sums.txt", "03_report/WIFI_Compliance_Report.md", "02_evidence/WIFI_COMP_001/config-audit.txt"} {
		if _, ok := files[want]; !ok {
			t.Errorf("zip missing %s; entries=%v", want, keysOf(files))
		}
	}
	if string(files["02_evidence/WIFI_COMP_001/config-audit.txt"]) != "hostapd config evidence" {
		t.Fatal("evidence content in zip mismatch")
	}
	sums := string(files["00_meta/sha256sums.txt"])
	if !strings.Contains(sums, ev.SHA256+"  02_evidence/WIFI_COMP_001/config-audit.txt") {
		t.Fatalf("sha256sums missing evidence hash: %s", sums)
	}
	// Delete evidence removes file and metadata.
	updated, err = svc.DeleteEvidence(a.ID, ev.ID)
	if err != nil {
		t.Fatalf("DeleteEvidence: %v", err)
	}
	if len(updated.Cases[0].Evidence) != 0 {
		t.Fatal("evidence still listed after delete")
	}
}

func keysOf(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestKernelVersionEvaluation(t *testing.T) {
	cases := []struct {
		version string
		want    string
	}{
		{"6.17.0-29-generic", "fixed"},
		{"5.12.13", "fixed"},
		{"5.12.12", "vulnerable"},
		{"5.10.42", "fixed"},
		{"5.10.41", "vulnerable"},
		{"5.4.124", "fixed"},
		{"5.4.123", "vulnerable"},
		{"4.19.194", "fixed"},
		{"5.8.0-63-generic", "unknown"},
		{"", "unknown"},
		{"not-a-version", "unknown"},
	}
	for _, tc := range cases {
		got := evalKernelVersion(tc.version)
		if got.Status != tc.want {
			t.Errorf("evalKernelVersion(%q) = %s (%s), want %s", tc.version, got.Status, got.Note, tc.want)
		}
	}
}

func TestCVEBaselineAudit(t *testing.T) {
	// Vulnerable hostapd + unknown kernel -> fail with CVE-2020-26144.
	res := AuditCVEBaseline(AutoRequest{Kernel: "5.8.0-63-generic", Hostapd: "2.9", WpaSupplicant: "2.9"})
	if res.SuggestedStatus != "fail" {
		t.Fatalf("status = %s, want fail (summary=%s)", res.SuggestedStatus, res.Summary)
	}
	found26144 := false
	for _, id := range res.Vulnerable {
		if id == "CVE-2020-26144" {
			found26144 = true
		}
	}
	if !found26144 {
		t.Fatalf("CVE-2020-26144 not flagged vulnerable: %+v", res.Vulnerable)
	}
	// Fixed versions but no vendor proof -> pending.
	res = AuditCVEBaseline(AutoRequest{Kernel: "6.17.0-29-generic", Hostapd: "2.10", WpaSupplicant: "2.10"})
	if res.SuggestedStatus != "pending" || len(res.Vulnerable) != 0 || len(res.Unknown) != 0 {
		t.Fatalf("no-proof result wrong: %+v", res)
	}
	// Fixed versions + vendor proof -> pass.
	res = AuditCVEBaseline(AutoRequest{Kernel: "6.17.0-29-generic", Hostapd: "2.10", WpaSupplicant: "2.10", VendorProof: true})
	if res.SuggestedStatus != "pass" || len(res.Vulnerable) != 0 || len(res.Unknown) != 0 {
		t.Fatalf("pass result wrong: %+v", res)
	}
	if len(res.Items) < 9+4 {
		t.Fatalf("audit details too short: %d", len(res.Items))
	}
}

func TestAutoEvaluateSBOMAndPcap(t *testing.T) {
	runner := &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "-e frame.protocols"):
			return sysop.Result{Stdout: "eth:ethertype:ip:tcp:http\t120\n"}, nil
		case strings.Contains(joined, "tls.handshake.type == 1"):
			return sysop.Result{Stdout: ""}, nil
		case strings.Contains(joined, "http.request"):
			return sysop.Result{Stdout: "1700000000\t10.0.0.2\t50000\t10.0.0.1\t80\tGET\texample.com\t/login\n"}, nil
		case strings.Contains(joined, "http.authorization"):
			return sysop.Result{Stdout: ""}, nil
		case strings.Contains(joined, "ftp || telnet"):
			return sysop.Result{Stdout: ""}, nil
		default:
			return sysop.Result{ExitCode: 0}, nil
		}
	}}
	svc, cfg := complianceTestService(t, runner)
	a, err := svc.Create(CreateRequest{Name: "Auto Test", DUT: DUTInfo{Model: "IVI"}})
	if err != nil {
		t.Fatal(err)
	}
	// WIFI_COMP_010 SBOM audit pass.
	upd, err := svc.AutoEvaluate(context.Background(), a.ID, "WIFI_COMP_010", AutoRequest{
		Kernel: "6.17.0-29-generic", Hostapd: "2.10", WpaSupplicant: "2.10", Firmware: "MT7662 v1", VendorProof: true,
	})
	if err != nil {
		t.Fatalf("AutoEvaluate 010: %v", err)
	}
	idx := upd.CaseIndex("WIFI_COMP_010")
	c := upd.Cases[idx]
	if c.Status != "pass" || c.AutoResult == nil || c.AutoResult.Kind != "sbom" || len(c.AutoResult.Details) == 0 {
		t.Fatalf("case 010 after auto wrong: %+v", c)
	}
	if len(c.Evidence) != 1 || !c.Evidence[0].Auto {
		t.Fatalf("auto evidence missing: %+v", c.Evidence)
	}
	if _, err := os.Stat(filepath.Join(cfg.EvidenceDir, a.ID, c.Evidence[0].StoredName)); err != nil {
		t.Fatalf("auto evidence file missing: %v", err)
	}
	// WIFI_COMP_004 pcap analysis fail due to cleartext HTTP.
	if err := os.WriteFile(filepath.Join(cfg.CapturesDir, "auto.pcap"), []byte("pcap"), 0o644); err != nil {
		t.Fatal(err)
	}
	upd, err = svc.AutoEvaluate(context.Background(), a.ID, "WIFI_COMP_004", AutoRequest{Capture: "auto.pcap"})
	if err != nil {
		t.Fatalf("AutoEvaluate 004: %v", err)
	}
	c = upd.Cases[upd.CaseIndex("WIFI_COMP_004")]
	if c.Status != "fail" || c.AutoResult == nil || c.AutoResult.Kind != "pcap" {
		t.Fatalf("case 004 after auto wrong: %+v", c)
	}
	// Re-running auto replaces previous auto evidence rather than accumulating.
	upd, err = svc.AutoEvaluate(context.Background(), a.ID, "WIFI_COMP_004", AutoRequest{Capture: "auto.pcap"})
	if err != nil {
		t.Fatal(err)
	}
	c = upd.Cases[upd.CaseIndex("WIFI_COMP_004")]
	if len(c.Evidence) != 1 {
		t.Fatalf("auto evidence accumulated: %d", len(c.Evidence))
	}
	// Manual-only case must reject automated evaluation.
	if _, err := svc.AutoEvaluate(context.Background(), a.ID, "WIFI_COMP_002", AutoRequest{}); err == nil {
		t.Fatal("manual-only case accepted auto evaluation")
	}
}
