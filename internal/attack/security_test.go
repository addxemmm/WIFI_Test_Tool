package attack

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/addxemmm/wifi-test-tool/internal/job"
	"github.com/addxemmm/wifi-test-tool/internal/sysop"
	"github.com/addxemmm/wifi-test-tool/internal/testutil"
)

func TestEvaluatePortScanBaseline(t *testing.T) {
	base := PortScanResult{
		Target: "192.168.1.10", Resolved: "192.168.1.10",
		OpenPorts: []PortResult{{Port: 22, Service: "ssh"}, {Port: 80, Service: "http"}, {Port: 5555, Service: "adb"}},
	}
	// No baseline: ADB is critical, SSH medium -> fail.
	res := EvaluatePortScan(base, nil)
	if res.Risk != "fail" || !hasPortFinding(res.Findings, 5555, "critical") {
		t.Fatalf("no-baseline result wrong: risk=%s findings=%+v", res.Risk, res.Findings)
	}
	// Baseline includes ADB -> still flagged due to high-risk classification.
	res = EvaluatePortScan(base, []int{22, 80, 5555})
	if res.Risk != "fail" || len(res.UnexpectedPorts) != 0 || !hasPortFinding(res.Findings, 5555, "critical") {
		t.Fatalf("baseline with ADB wrong: %+v", res)
	}
	// Baseline only 22: 80 and 5555 are unexpected; 80 not high risk -> medium; 5555 high.
	res = EvaluatePortScan(base, []int{22})
	if res.Risk != "fail" || len(res.UnexpectedPorts) != 2 || len(res.MissingBaseline) != 0 {
		t.Fatalf("baseline diff wrong: %+v", res)
	}
	// Only SSH open is medium -> warn.
	sshOnly := PortScanResult{OpenPorts: []PortResult{{Port: 22, Service: "ssh"}}}
	res = EvaluatePortScan(sshOnly, nil)
	if res.Risk != "warn" || !hasPortFinding(res.Findings, 22, "medium") {
		t.Fatalf("ssh-only result wrong: %+v", res)
	}
	// Clean match.
	clean := PortScanResult{OpenPorts: []PortResult{{Port: 443, Service: "https"}}}
	res = EvaluatePortScan(clean, []int{443})
	if res.Risk != "pass" || len(res.Findings) != 0 {
		t.Fatalf("clean result wrong: %+v", res)
	}
}

func hasPortFinding(findings []PortFinding, port int, sev string) bool {
	for _, f := range findings {
		if f.Port == port && f.Severity == sev {
			return true
		}
	}
	return false
}

func TestGenerateExpandedWordlist(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.txt")
	outPath := filepath.Join(dir, "out.txt")
	if err := os.WriteFile(basePath, []byte("# comment\npassword\n\n12345678\npassword\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	n, err := GenerateExpandedWordlist(context.Background(), basePath, outPath, 50000)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if n < 1000 {
		t.Fatalf("candidate count too small: %d", n)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != n {
		t.Fatalf("line count %d != reported %d", len(lines), n)
	}
	content := string(data)
	for _, want := range []string{"password\n", "Password\n", "PASSWORD\n", "password0\n", "password1990\n", "password!\n", "p@ssw0rd\n", "12345678\n", "123456780\n"} {
		if !strings.Contains(content, want) {
			t.Errorf("expanded wordlist missing %q", want)
		}
	}
	// Every emitted candidate must satisfy WPA PSK length bounds.
	for _, line := range lines {
		if len(line) < 8 || len(line) > 63 {
			t.Fatalf("candidate %q length %d out of WPA bounds", line, len(line))
		}
	}
}

func TestBuiltInWordlistExpansionExceedsOneMillion(t *testing.T) {
	basePath := filepath.Join("..", "..", "deploy", "wordlists", "common-wifi.txt")
	bases, err := readBaseTokens(basePath, maxWordgenBaseTokens)
	if err != nil {
		t.Fatalf("read built-in wordlist: %v", err)
	}
	if len(bases) < 300 {
		t.Fatalf("built-in wordlist too small: %d", len(bases))
	}
	estimated := 0
	for _, b := range bases {
		variants := wordVariants(b)
		estimated += len(variants) * (1 + wordgenNumericSuffix + 37 + len(wordgenSpecialSuffixes))
	}
	if estimated < 1000000 {
		t.Fatalf("estimated expanded candidate count %d < 1,000,000", estimated)
	}
}

func TestAnalyzeWirelessFrames(t *testing.T) {
	var frames []wlFrame
	// Evil twin: same SSID, one secured, one open.
	frames = append(frames,
		wlFrame{Time: 100.0, Type: 0, Subtype: 0x08, SA: "00:11:22:33:44:01", BSSID: "00:11:22:33:44:01", SSID: "CorpWiFi", Channel: 6, AKMs: []string{"2"}, MFPC: true, MFPR: true},
		wlFrame{Time: 100.1, Type: 0, Subtype: 0x08, SA: "66:11:22:33:44:02", BSSID: "66:11:22:33:44:02", SSID: "CorpWiFi", Channel: 6},
	)
	// Deauth burst from one sender.
	for i := 0; i < 25; i++ {
		frames = append(frames, wlFrame{Time: 100.2 + float64(i)*0.01, Type: 0, Subtype: 0x0c, SA: "aa:bb:cc:dd:ee:01", BSSID: "00:11:22:33:44:01", Reason: 7})
	}
	// Auth flood from multiple sources.
	for i := 0; i < 100; i++ {
		mac := "02:00:00:00:00:" + twoHex(i%40)
		frames = append(frames, wlFrame{Time: 101.0 + float64(i)*0.01, Type: 0, Subtype: 0x0b, SA: mac, BSSID: "00:11:22:33:44:01"})
	}
	// Directed probe request from a random MAC.
	frames = append(frames, wlFrame{Time: 102.0, Type: 0, Subtype: 0x04, SA: "02:aa:bb:cc:dd:ee", SSID: "HomeWiFi"})
	res := AnalyzeWirelessFrames(frames, 3)
	if res.Stats.Deauth != 25 || res.Stats.Auth != 100 || res.Stats.ProbeRequests != 1 || res.Stats.EAPOL != 3 {
		t.Fatalf("stats wrong: %+v", res.Stats)
	}
	if len(res.DeauthSenders) != 1 || res.DeauthSenders[0].Count != 25 || res.DeauthSenders[0].MAC != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("deauth senders wrong: %+v", res.DeauthSenders)
	}
	if len(res.Clients) != 1 || !res.Clients[0].RandomMAC || len(res.Clients[0].DirectedSSIDs) != 1 || res.Clients[0].DirectedSSIDs[0] != "HomeWiFi" {
		t.Fatalf("clients wrong: %+v", res.Clients)
	}
	ids := map[string]PcapFinding{}
	for _, f := range res.Findings {
		ids[f.ID] = f
	}
	for _, want := range []string{"evil_twin_suspect", "deauth_flood", "auth_flood", "probe_ssid_leak"} {
		if _, ok := ids[want]; !ok {
			t.Errorf("missing WIDS finding %s; got %+v", want, res.Findings)
		}
	}
	if ids["evil_twin_suspect"].Severity != "high" {
		t.Errorf("evil_twin severity = %s", ids["evil_twin_suspect"].Severity)
	}
	if res.Risk != "fail" {
		t.Errorf("risk = %s, want fail", res.Risk)
	}
	if res.Stats.DirectedProbes != 1 || res.Stats.RandomMACClients != 1 {
		t.Errorf("probe stats wrong: %+v", res.Stats)
	}
}

func twoHex(n int) string {
	const hex = "0123456789abcdef"
	return string([]byte{hex[(n>>4)&0xf], hex[n&0xf]})
}

func TestTLSNameHelpers(t *testing.T) {
	if v, weak := tlsVersionName("0x0301"); v != "TLS 1.0" || !weak {
		t.Fatalf("TLS1.0 = %s weak=%v", v, weak)
	}
	if v, weak := tlsVersionName("0x0304"); v != "TLS 1.3" || weak {
		t.Fatalf("TLS1.3 = %s weak=%v", v, weak)
	}
	if c, weak := tlsCipherName("0x0005"); !weak || !strings.Contains(c, "RC4") {
		t.Fatalf("RC4 = %s weak=%v", c, weak)
	}
	if c, weak := tlsCipherName("0x1301"); weak || !strings.Contains(c, "AES_128_GCM") {
		t.Fatalf("TLS_AES_128_GCM = %s weak=%v", c, weak)
	}
}

func TestAnalyzeCaptureWithFakeRunner(t *testing.T) {
	cfg := testConfig(t)
	runner := &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "-e frame.protocols"):
			return sysop.Result{Stdout: "eth:ethertype:ip:tcp:http\t120\neth:ethertype:ip:udp:dns\t80\neth:ethertype:ip:tcp:tls\t200\n"}, nil
		case strings.Contains(joined, "tls.handshake.type == 2"):
			return sysop.Result{Stdout: "2\t0x0303\t0x0304\t0x1301\n"}, nil
		case strings.Contains(joined, "http.request"):
			return sysop.Result{Stdout: "1700000000\t10.0.0.2\t50000\t10.0.0.1\t80\tGET\texample.com\t/login\n"}, nil
		case strings.Contains(joined, "http.authorization"):
			return sysop.Result{Stdout: "1700000001\t10.0.0.2\t10.0.0.1\tHTTP\tGET /login Authorization: Basic YWJj\n"}, nil
		case strings.Contains(joined, "ftp || telnet"):
			return sysop.Result{Stdout: ""}, nil
		default:
			return sysop.Result{ExitCode: 0}, nil
		}
	}}
	svc := New(cfg, runner, job.NewManager(5))
	pcapPath := filepath.Join(cfg.CapturesDir, "sample.pcap")
	if err := os.WriteFile(pcapPath, []byte("fake-pcap"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := svc.AnalyzeCapture(context.Background(), "sample.pcap")
	if err != nil {
		t.Fatalf("AnalyzeCapture: %v", err)
	}
	if res.FrameCount != 3 || len(res.HTTPRequests) != 1 || len(res.CleartextCredentials) != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.TLS.Handshakes != 1 || len(res.TLS.Versions) != 1 || res.TLS.Versions[0].Version != "TLS 1.3" || res.TLS.Weak {
		t.Fatalf("TLS stats wrong: %+v", res.TLS)
	}
	if res.Risk != "fail" {
		t.Fatalf("risk = %s, want fail", res.Risk)
	}
	ids := map[string]bool{}
	for _, f := range res.Findings {
		ids[f.ID] = true
	}
	if !ids["cleartext_http"] || !ids["cleartext_credentials"] {
		t.Fatalf("findings missing cleartext: %+v", res.Findings)
	}
}

func TestSaveCaptureUpload(t *testing.T) {
	cfg := testConfig(t)
	svc := New(cfg, nil, job.NewManager(5))
	name, err := svc.SaveCaptureUpload("My Test (1).pcap", strings.NewReader("pcapbytes"))
	if err != nil {
		t.Fatalf("SaveCaptureUpload: %v", err)
	}
	if !strings.HasSuffix(name, ".pcap") || strings.ContainsAny(name, " ()") {
		t.Fatalf("unexpected stored name %q", name)
	}
	if _, err := svc.CapturePath(name); err != nil {
		t.Fatalf("stored capture not resolvable: %v", err)
	}
	if _, err := svc.SaveCaptureUpload("evil.exe", strings.NewReader("x")); err == nil {
		t.Fatal("non-capture upload accepted")
	}
}
