package attack

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/job"
	"github.com/addxemmm/wifi-test-tool/internal/sysop"
	"github.com/addxemmm/wifi-test-tool/internal/testutil"
)

func TestAnalyzeWirelessPcapParsing(t *testing.T) {
	row := func(vals ...string) string { return strings.Join(vals, "\t") }
	rows := []string{
		// Hex-encoded SSID "CorpWiFi", boolean fields rendered as True/False,
		// decimal subtype 8 (beacon).
		row("100.0", "80", "0", "8", "00:11:22:33:44:01", "00:11:22:33:44:01", "436f727057694669", "6", "",
			"2", "True", "False", "True", "", ""),
		// Later sparse frame for the same AP with no AKMs must not downgrade WPA2-PSK to Open.
		row("100.1", "80", "0", "8", "00:11:22:33:44:01", "00:11:22:33:44:01", "00000000", "6", "",
			"", "False", "False", "0", "", ""),
		// WEP AP: privacy set, no RSN/WPA AKMs.
		row("100.2", "80", "0", "8", "00:11:22:33:44:02", "00:11:22:33:44:02", "5765704150", "1", "",
			"", "0", "0", "True", "", ""),
		// WPA1 AP: vendor WPA AKM present.
		row("100.3", "80", "0", "8", "00:11:22:33:44:03", "00:11:22:33:44:03", "5770614150", "11", "",
			"", "0", "0", "1", "2", "1"),
		// Open AP.
		row("100.4", "80", "0", "8", "00:11:22:33:44:04", "00:11:22:33:44:04", "4f70656e4150", "36", "",
			"", "0", "0", "0", "", ""),
		// Hidden SSID (all-zero bytes).
		row("100.5", "80", "0", "8", "00:11:22:33:44:05", "00:11:22:33:44:05", "0000000000000000", "6", "",
			"", "0", "0", "0", "", ""),
		// Plain-text SSID should still be accepted when not valid hex.
		row("100.6", "80", "0", "8", "00:11:22:33:44:06", "00:11:22:33:44:06", "PlainAP", "6", "",
			"", "0", "0", "True", "", ""),
		// Deauth frame with decimal subtype 12.
		row("100.7", "60", "0", "12", "aa:bb:cc:dd:ee:01", "00:11:22:33:44:01", "", "6", "7",
			"", "", "", "", "", ""),
	}
	runner := &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		if name != "tshark" {
			return sysop.Result{ExitCode: 0}, nil
		}
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "-Y eapol") {
			return sysop.Result{Stdout: "1\n2\n"}, nil
		}
		if strings.Contains(joined, "wlan.fc.type_subtype") {
			return sysop.Result{Stdout: strings.Join(rows, "\n") + "\n"}, nil
		}
		return sysop.Result{ExitCode: 0}, nil
	}}
	svc := New(testConfig(t), runner, job.NewManager(5))
	res, err := svc.analyzeWirelessPcap(context.Background(), "sample.pcap")
	if err != nil {
		t.Fatalf("analyzeWirelessPcap: %v", err)
	}
	byBSSID := map[string]APObservation{}
	for _, ap := range res.APs {
		byBSSID[ap.BSSID] = ap
	}
	if ap := byBSSID["00:11:22:33:44:01"]; ap.SSID != "CorpWiFi" || ap.Security != "WPA2-PSK" || ap.PMF != "capable" {
		t.Errorf("CorpWiFi AP = %+v", ap)
	}
	if ap := byBSSID["00:11:22:33:44:02"]; ap.SSID != "WepAP" || ap.Security != "WEP" {
		t.Errorf("WEP AP = %+v", ap)
	}
	if ap := byBSSID["00:11:22:33:44:03"]; ap.Security != "WPA-PSK" {
		t.Errorf("WPA1 AP = %+v", ap)
	}
	if ap := byBSSID["00:11:22:33:44:04"]; ap.Security != "Open" {
		t.Errorf("open AP = %+v", ap)
	}
	if ap := byBSSID["00:11:22:33:44:05"]; ap.SSID != "" {
		t.Errorf("hidden AP SSID = %q, want empty", ap.SSID)
	}
	if ap := byBSSID["00:11:22:33:44:06"]; ap.SSID != "PlainAP" || ap.Security != "WEP" {
		t.Errorf("plain AP = %+v", ap)
	}
	if res.Stats.Deauth != 1 {
		t.Errorf("deauth count = %d, want 1", res.Stats.Deauth)
	}
	if res.Stats.EAPOL != 2 {
		t.Errorf("eapol count = %d, want 2", res.Stats.EAPOL)
	}
}

func TestAnalyzeWirelessPcapFallbackFields(t *testing.T) {
	row := strings.Join([]string{
		"100.0", "80", "0", "0x0008", "00:11:22:33:44:01", "00:11:22:33:44:01",
		"436f727057694669", "6", "", "2", "1", "0",
	}, "\t")
	runner := &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		if name != "tshark" {
			return sysop.Result{ExitCode: 0}, nil
		}
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "wlan.wpa.akms.type") || strings.Contains(joined, "wlan.fixed.capabilities.privacy") {
			return sysop.Result{ExitCode: 1, Stderr: "tshark: Some fields aren't valid"}, nil
		}
		if strings.Contains(joined, "wlan.fc.type_subtype") {
			return sysop.Result{Stdout: row + "\n"}, nil
		}
		return sysop.Result{ExitCode: 0}, nil
	}}
	svc := New(testConfig(t), runner, job.NewManager(5))
	res, err := svc.analyzeWirelessPcap(context.Background(), "sample.pcap")
	if err != nil {
		t.Fatalf("analyzeWirelessPcap fallback: %v", err)
	}
	if len(res.APs) != 1 || res.APs[0].SSID != "CorpWiFi" || res.APs[0].Security != "WPA2-PSK" {
		t.Fatalf("fallback result = %+v", res.APs)
	}
}

func TestDecodeSSIDSubtypeAndBooleans(t *testing.T) {
	specials := map[string]string{
		"436f727057694669":   "CorpWiFi",
		"00000000":           "",
		"0x436f727057694669": "CorpWiFi",
		"My WiFi":            "My WiFi",
		"PlainAP":            "PlainAP",
		"12345678":           "12345678",
	}
	for in, want := range specials {
		if got := decodeSSID(in); got != want {
			t.Errorf("decodeSSID(%q) = %q, want %q", in, got, want)
		}
	}
	if got := parseHexSubtype("0x0c"); got != 12 {
		t.Errorf("parseHexSubtype(0x0c) = %d", got)
	}
	if got := parseHexSubtype("12"); got != 12 {
		t.Errorf("parseHexSubtype(12) = %d", got)
	}
	if got := parseHexSubtype("0x0008"); got != 8 {
		t.Errorf("parseHexSubtype(0x0008) = %d", got)
	}
	if got := parseHexSubtype("nope"); got != -1 {
		t.Errorf("parseHexSubtype(nope) = %d", got)
	}
	for _, v := range []string{"1", "True", "true", "TRUE"} {
		if !parseBoolField(v) {
			t.Errorf("parseBoolField(%q) = false", v)
		}
	}
	for _, v := range []string{"0", "False", "false", ""} {
		if parseBoolField(v) {
			t.Errorf("parseBoolField(%q) = true", v)
		}
	}
}

func TestAnalyzeTLSServerHelloOnlyAndGrease(t *testing.T) {
	runner := &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		if name == "tshark" && strings.Contains(strings.Join(args, " "), "tls.handshake.type == 2") {
			// ClientHello offers legacy weak suites and GREASE; ServerHello negotiates TLS 1.3.
			return sysop.Result{Stdout: "1\t0x0303\t0x0303\t0x0005,0x000a,0x0a0a,0xc007,0x1a1a\n2\t0x0303\t0x0304\t0x1301\n"}, nil
		}
		return sysop.Result{ExitCode: 0}, nil
	}}
	svc := New(testConfig(t), runner, job.NewManager(5))
	var warnings []string
	stats := svc.analyzeTLS(context.Background(), runner, "x.pcap", &warnings)
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if stats.Handshakes != 1 || stats.Weak {
		t.Fatalf("stats = %+v", stats)
	}
	if len(stats.Versions) != 1 || stats.Versions[0].Version != "TLS 1.3" {
		t.Fatalf("versions = %+v", stats.Versions)
	}
	if len(stats.CipherSuites) != 1 || stats.CipherSuites[0].Suite != "TLS_AES_128_GCM_SHA256" {
		t.Fatalf("ciphers = %+v", stats.CipherSuites)
	}

	// A negotiated weak suite must still be flagged.
	weakRunner := &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		return sysop.Result{Stdout: "2\t0x0303\t0x0303\t0x0005\n"}, nil
	}}
	stats = svc.analyzeTLS(context.Background(), weakRunner, "x.pcap", &warnings)
	if !stats.Weak || stats.Handshakes != 1 {
		t.Fatalf("weak stats = %+v", stats)
	}

	if c, weak := tlsCipherName("0x000a"); c != "TLS_RSA_WITH_3DES_EDE_CBC_SHA" || !weak {
		t.Errorf("0x000a = %q weak=%v", c, weak)
	}
	if c, weak := tlsCipherName("0x0009"); c != "TLS_RSA_WITH_DES_CBC_SHA" || !weak {
		t.Errorf("0x0009 = %q weak=%v", c, weak)
	}
	for _, id := range []string{"0xc006", "0xc007", "0xc008", "0xc010", "0xc011", "0xc012", "0x0034", "0x003a"} {
		if c, weak := tlsCipherName(id); !weak || c == "" {
			t.Errorf("tlsCipherName(%s) = %q weak=%v, want weak", id, c, weak)
		}
	}
	for _, id := range []string{"0x0a0a", "0x1a1a", "0x2a2a", "0xfafa"} {
		if c, weak := tlsCipherName(id); c != "" || weak {
			t.Errorf("GREASE cipher %s = %q weak=%v, want skipped", id, c, weak)
		}
		if v, weak := tlsVersionName(id); v != "" || weak {
			t.Errorf("GREASE version %s = %q weak=%v, want skipped", id, v, weak)
		}
	}
}

func TestPortScanHardening(t *testing.T) {
	svc := New(testConfig(t), &testutil.FakeRunner{}, job.NewManager(5))

	// IPv6 literal target is accepted.
	res, err := svc.PortScan(context.Background(), PortScanRequest{Target: "::1", Preset: "custom", Ports: "1", TimeoutMs: 100})
	if err != nil {
		t.Fatalf("IPv6 port scan: %v", err)
	}
	if res.Resolved != "::1" {
		t.Fatalf("IPv6 resolved = %q", res.Resolved)
	}

	// Baseline port outside the preset must be probed too.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	extraPort := ln.Addr().(*net.TCPAddr).Port
	res, err = svc.PortScan(context.Background(), PortScanRequest{
		Target: "127.0.0.1", Preset: "top20", BaselinePorts: []int{extraPort}, TimeoutMs: 300,
	})
	if err != nil {
		t.Fatalf("baseline port scan: %v", err)
	}
	if res.ScannedPorts != len(top20Ports)+1 {
		t.Fatalf("ScannedPorts = %d, want %d", res.ScannedPorts, len(top20Ports)+1)
	}
	found := false
	for _, op := range res.OpenPorts {
		if op.Port == extraPort {
			found = true
		}
	}
	if !found {
		t.Fatalf("baseline-only port %d not probed/reported: %+v", extraPort, res.OpenPorts)
	}

	// Presets include the newly added high-risk ports.
	for _, preset := range []string{"top100", "top1000"} {
		ports, perr := PortsForPreset(preset, "")
		if perr != nil {
			t.Fatal(perr)
		}
		set := map[int]bool{}
		for _, p := range ports {
			set[p] = true
		}
		for _, want := range []int{2375, 5555, 6379, 7547} {
			if !set[want] {
				t.Errorf("preset %s missing port %d", preset, want)
			}
		}
	}

	// Internal timeout marks the scan incomplete and prevents a false "pass".
	oldTimeout, oldDial := portScanTimeout, portDial
	portScanTimeout = 100 * time.Millisecond
	portDial = func(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	defer func() {
		portScanTimeout = oldTimeout
		portDial = oldDial
	}()
	res, err = svc.PortScan(context.Background(), PortScanRequest{Target: "127.0.0.1", Preset: "custom", Ports: "18080,18081", TimeoutMs: 1000})
	if err != nil {
		t.Fatalf("timed-out scan error: %v", err)
	}
	if !res.TimedOut {
		t.Fatalf("TimedOut = false; result %+v", res)
	}
	if res.Risk != "warn" {
		t.Fatalf("timed-out risk = %q, want warn", res.Risk)
	}
	if res.ScannedPorts != 0 {
		t.Fatalf("aborted in-flight dials counted as scanned: ScannedPorts=%d, want 0", res.ScannedPorts)
	}
	foundTimeoutFinding := false
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "超时") {
			foundTimeoutFinding = true
		}
	}
	if !foundTimeoutFinding {
		t.Fatalf("missing timeout finding: %+v", res.Findings)
	}
	if ev := EvaluatePortScan(PortScanResult{TimedOut: true, ScannedPorts: 7, OpenPorts: []PortResult{}}, nil); ev.Risk != "warn" {
		t.Fatalf("EvaluatePortScan timed out risk = %q", ev.Risk)
	}
}

func TestDeauthDoSValidationAndChannelTuning(t *testing.T) {
	newRunner := func(failPhy bool) *testutil.FakeRunner {
		return &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
			joined := strings.Join(args, " ")
			if name == "iw" && joined == "dev wlan0 info" {
				if failPhy {
					return sysop.Result{ExitCode: 1, Stderr: "No such device"}, nil
				}
				return sysop.Result{Stdout: "wiphy 0\n"}, nil
			}
			return sysop.Result{ExitCode: 0}, nil
		}}
	}
	hasChannelCall := func(r *testutil.FakeRunner, channel string) bool {
		for _, c := range r.Calls {
			if c.Name == "iw" && strings.Join(c.Args, " ") == "dev wttmon0 set channel "+channel {
				return true
			}
		}
		return false
	}

	// Deauth channel validation.
	cfg := testConfig(t)
	svc := New(cfg, newRunner(false), job.NewManager(5))
	if _, err := svc.StartDeauth(context.Background(), DeauthRequest{
		Interface: "wlan0", BSSID: "aa:bb:cc:dd:ee:ff", Count: 1, TimeoutSec: 10, Channel: 999,
	}); err == nil {
		t.Fatal("invalid deauth channel accepted")
	}
	if _, err := svc.StartDoS(context.Background(), DoSRequest{
		Mode: "deauth_flood", Interface: "wlan0", DurationSec: 5, Channel: 999,
	}); err == nil {
		t.Fatal("invalid dos channel accepted")
	}
	for _, mode := range DoSModes {
		if !mode.AcceptsChannel {
			t.Errorf("DoS mode %s does not accept a channel", mode.ID)
		}
	}

	// Deauth applies the requested channel to the monitor interface.
	runner := newRunner(false)
	svc = New(cfg, runner, job.NewManager(5))
	j, err := svc.StartDeauth(context.Background(), DeauthRequest{
		Interface: "wlan0", BSSID: "aa:bb:cc:dd:ee:ff", Count: 1, TimeoutSec: 10, Channel: 6, Force: true,
	})
	if err != nil {
		t.Fatalf("StartDeauth: %v", err)
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	j.Wait(waitCtx)
	if !hasChannelCall(runner, "6") {
		t.Fatalf("deauth did not tune monitor to channel 6: %+v", runner.Calls)
	}

	// DoS applies the requested channel to the monitor interface and mdk4 args.
	runner = newRunner(false)
	svc = New(cfg, runner, job.NewManager(5))
	j, err = svc.StartDoS(context.Background(), DoSRequest{
		Mode: "deauth_flood", Interface: "wlan0", BSSID: "aa:bb:cc:dd:ee:ff", DurationSec: 5, Channel: 6,
	})
	if err != nil {
		t.Fatalf("StartDoS: %v", err)
	}
	waitCtx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	j.Wait(waitCtx2)
	if !hasChannelCall(runner, "6") {
		t.Fatalf("dos did not tune monitor to channel 6: %+v", runner.Calls)
	}

	// Pre-flood AcquireMonitor failure must not be reported as SuccessOnTimeout.
	failSvc := New(cfg, newRunner(true), job.NewManager(5))
	j, err = failSvc.StartDoS(context.Background(), DoSRequest{
		Mode: "deauth_flood", Interface: "wlan0", BSSID: "aa:bb:cc:dd:ee:ff", DurationSec: 5,
	})
	if err != nil {
		t.Fatalf("StartDoS: %v", err)
	}
	waitCtx3, cancel3 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel3()
	snap, _ := j.Wait(waitCtx3)
	if snap.Status != job.StatusFailed {
		t.Fatalf("pre-flood failure status = %s, want failed (err=%s)", snap.Status, snap.Error)
	}
}

func TestCaptureAndWordlistNotFoundErrors(t *testing.T) {
	cfg := testConfig(t)
	svc := New(cfg, &testutil.FakeRunner{}, job.NewManager(5))
	if _, err := svc.CapturePath("missing.cap"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("CapturePath missing error = %v, want os.ErrNotExist", err)
	}
	if err := svc.DeleteWordlist("missing.txt"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("DeleteWordlist missing error = %v, want os.ErrNotExist", err)
	}
	// Path traversal/extension validation remains a validation error.
	if _, err := svc.CapturePath("../secret.cap"); err == nil {
		t.Error("expected traversal capture path to fail")
	}
}

func TestGenerateExpandedWordlistCancellation(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.txt")
	outPath := filepath.Join(dir, "out.txt")
	if err := os.WriteFile(basePath, []byte("password\n12345678\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	n, err := GenerateExpandedWordlist(ctx, basePath, outPath, 10000)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if n != 0 {
		t.Fatalf("n = %d, want 0", n)
	}
	if _, statErr := os.Stat(outPath); !os.IsNotExist(statErr) {
		t.Fatalf("partial output file was not removed: %v", statErr)
	}
	if _, statErr := os.Stat(outPath + ".tmp"); !os.IsNotExist(statErr) {
		t.Fatalf("temp output file was not removed: %v", statErr)
	}
}

func TestCrackParserStripsANSI(t *testing.T) {
	p := &crackParser{}
	_, _ = p.Write([]byte("\x1b[32m[00:00:01]\x1b[0m 10/20 keys tested\r\x1b[32mKEY FOUND!\x1b[0m [ my key ]\n"))
	snap := p.snapshot()
	if !snap.found || snap.key != "my key" || snap.tested != 10 || snap.total != 20 {
		t.Fatalf("ANSI parser snapshot = %+v", snap)
	}
}

func TestAnalyzeWirelessPcapTShark362FieldsAndMixedSecurity(t *testing.T) {
	row := func(vals ...string) string { return strings.Join(vals, "\t") }
	rows := []string{
		// WPA2-PSK: RSN AKM 2, privacy set, no WPA1 IE.
		row("200.0", "90", "0", "8", "00:22:33:44:55:01", "00:22:33:44:55:01", "577061324150", "6", "", "2", "1", "0", "1", "", ""),
		// Mixed WPA/WPA2: both RSN and WPA1 vendor IEs present.
		row("200.1", "90", "0", "8", "00:22:33:44:55:02", "00:22:33:44:55:02", "4d697865644150", "6", "", "2", "0", "0", "1", "2", "1"),
		// Later sparse probe response for the mixed AP must not downgrade it.
		row("200.2", "60", "0", "5", "00:22:33:44:55:02", "00:22:33:44:55:02", "4d697865644150", "6", "", "", "0", "0", "0", "", ""),
		// WPA1-only via vendor WPA AKMs (version also present).
		row("200.3", "90", "0", "8", "00:22:33:44:55:03", "00:22:33:44:55:03", "577061314150", "1", "", "", "0", "0", "1", "2", "1"),
		// WPA1 with only wlan.wfa.ie.wpa.version present (no AKMs).
		row("200.4", "90", "0", "8", "00:22:33:44:55:04", "00:22:33:44:55:04", "577061564150", "11", "", "", "0", "0", "1", "", "1"),
		// WEP: privacy only.
		row("200.5", "90", "0", "8", "00:22:33:44:55:05", "00:22:33:44:55:05", "576570324150", "6", "", "", "0", "0", "1", "", ""),
		// Open.
		row("200.6", "90", "0", "8", "00:22:33:44:55:06", "00:22:33:44:55:06", "4f70656e324150", "6", "", "", "0", "0", "0", "", ""),
	}
	runner := &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		if name != "tshark" {
			return sysop.Result{ExitCode: 0}, nil
		}
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "-Y eapol") {
			return sysop.Result{Stdout: ""}, nil
		}
		if strings.Contains(joined, "wlan.fc.type_subtype") {
			return sysop.Result{Stdout: strings.Join(rows, "\n") + "\n"}, nil
		}
		return sysop.Result{ExitCode: 0}, nil
	}}
	svc := New(testConfig(t), runner, job.NewManager(5))
	res, err := svc.analyzeWirelessPcap(context.Background(), "tshark362.pcap")
	if err != nil {
		t.Fatalf("analyzeWirelessPcap: %v", err)
	}
	var requested string
	for _, c := range runner.Calls {
		joined := strings.Join(c.Args, " ")
		if c.Name == "tshark" && strings.Contains(joined, "wlan.fc.type_subtype") {
			requested = joined
		}
	}
	for _, want := range []string{"wlan.fixed.capabilities.privacy", "wlan.wfa.ie.wpa.akms.type", "wlan.wfa.ie.wpa.version"} {
		if !strings.Contains(requested, want) {
			t.Errorf("tshark fields missing %s: %s", want, requested)
		}
	}
	for _, banned := range []string{"wlan.wpa.akms.type", "wlan.tag.vendor.oui.type"} {
		if strings.Contains(requested, banned) {
			t.Errorf("tshark fields still request broken field %s: %s", banned, requested)
		}
	}
	byBSSID := map[string]APObservation{}
	for _, ap := range res.APs {
		byBSSID[ap.BSSID] = ap
	}
	wantSec := map[string]string{
		"00:22:33:44:55:01": "WPA2-PSK",
		"00:22:33:44:55:02": "WPA/WPA2-PSK",
		"00:22:33:44:55:03": "WPA-PSK",
		"00:22:33:44:55:04": "WPA",
		"00:22:33:44:55:05": "WEP",
		"00:22:33:44:55:06": "Open",
	}
	for bssid, want := range wantSec {
		if got := byBSSID[bssid].Security; got != want {
			t.Errorf("%s security = %q, want %q", bssid, got, want)
		}
	}
	if got := byBSSID["00:22:33:44:55:02"].SSID; got != "MixedAP" {
		t.Errorf("mixed AP SSID = %q, want MixedAP", got)
	}
}

func TestWirelessAKMSelectorsRound2(t *testing.T) {
	cases := []struct {
		akms []string
		want string
	}{
		{[]string{"11"}, "WPA2/3-Enterprise"},
		{[]string{"12"}, "WPA2-PSK"},
		{[]string{"13"}, "WPA2/3-Enterprise"},
		{[]string{"24"}, "WPA3-SAE"},
		{[]string{"25"}, "WPA3-SAE"},
		{[]string{"12", "24"}, "WPA2/WPA3 (PSK+SAE)"},
	}
	for _, tc := range cases {
		if sec, _ := wirelessSecurity(wlFrame{AKMs: tc.akms}); sec != tc.want {
			t.Errorf("wirelessSecurity(AKMs=%v) = %q, want %q", tc.akms, sec, tc.want)
		}
	}
}

func TestDecodeSSIDNumericAndHexSafetyRound2(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"2026", "2026"},
		{"4142", "4142"},
		{"41424344", "41424344"},
		{"0x41424344", "ABCD"},
		{"436f727057694669", "CorpWiFi"},
		{"0000000000000000", ""},
	}
	for _, tc := range cases {
		if got := decodeSSID(tc.raw); got != tc.want {
			t.Errorf("decodeSSID(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
	if got := decodeSSIDMode("41424344", 1); got != "ABCD" {
		t.Errorf("tshark 3.6 hex decode = %q, want ABCD", got)
	}
	if got := decodeSSIDMode("32303236", 1); got != "2026" {
		t.Errorf("tshark 3.6 numeric SSID decode = %q, want 2026", got)
	}
	if got := decodeSSIDMode("2026", 0); got != "2026" {
		t.Errorf("tshark 4.x plain numeric SSID = %q, want 2026", got)
	}

	v36 := &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		return sysop.Result{Stdout: "TShark (Wireshark) 3.6.2 (Git v3.6.2 packaged as 3.6.2-2)\n"}, nil
	}}
	if hexMode, known := tsharkHexSSID(context.Background(), v36); !known || !hexMode {
		t.Errorf("tshark 3.6 detection = hex:%v known:%v, want true,true", hexMode, known)
	}
	v42 := &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		return sysop.Result{Stdout: "TShark (Wireshark) 4.2.2 (Git v4.2.2)\n"}, nil
	}}
	if hexMode, known := tsharkHexSSID(context.Background(), v42); !known || hexMode {
		t.Errorf("tshark 4.2 detection = hex:%v known:%v, want false,true", hexMode, known)
	}
}

func TestAnalyzeTLSRound2CoalescedServerHello(t *testing.T) {
	runner := &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		if name == "tshark" && strings.Contains(strings.Join(args, " "), "tls.handshake.type == 2") {
			return sysop.Result{Stdout: strings.Join([]string{
				"2,11,12,14\t0x0303\t0x0303\t0x1301",
				"1,2\t0x0303\t0x0303\t0x000a",
			}, "\n") + "\n"}, nil
		}
		return sysop.Result{ExitCode: 0}, nil
	}}
	svc := New(testConfig(t), runner, job.NewManager(5))
	var warnings []string
	stats := svc.analyzeTLS(context.Background(), runner, "x.pcap", &warnings)
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if stats.Handshakes != 1 {
		t.Fatalf("Handshakes = %d, want 1 (coalesced ServerHello only)", stats.Handshakes)
	}
	if stats.Weak {
		t.Fatalf("coalesced TLS 1.3 handshake marked weak: %+v", stats)
	}
	if len(stats.CipherSuites) != 1 || stats.CipherSuites[0].Suite != "TLS_AES_128_GCM_SHA256" || stats.CipherSuites[0].Count != 1 {
		t.Fatalf("cipher suites = %+v", stats.CipherSuites)
	}
}

func TestTLSCipherNamesRound2(t *testing.T) {
	cases := []struct {
		id   string
		name string
		weak bool
	}{
		{"0x0033", "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", false},
		{"0x0034", "TLS_DH_anon_WITH_AES_128_CBC_SHA", true},
		{"0x0039", "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", false},
		{"0x003a", "TLS_DH_anon_WITH_AES_256_CBC_SHA", true},
		{"0xc015", "TLS_ECDH_anon_WITH_NULL_SHA", true},
		{"0xc016", "TLS_ECDH_anon_WITH_RC4_128_SHA", true},
		{"0xc017", "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA", true},
		{"0xc018", "TLS_ECDH_anon_WITH_AES_128_CBC_SHA", true},
		{"0xc019", "TLS_ECDH_anon_WITH_AES_256_CBC_SHA", true},
	}
	for _, tc := range cases {
		name, weak := tlsCipherName(tc.id)
		if name != tc.name || weak != tc.weak {
			t.Errorf("tlsCipherName(%s) = %q weak=%v, want %q weak=%v", tc.id, name, weak, tc.name, tc.weak)
		}
	}
}

func TestAnalyzeCaptureCorruptPcapReturnsWarn(t *testing.T) {
	cfg := testConfig(t)
	if err := os.WriteFile(filepath.Join(cfg.CapturesDir, "corrupt.pcap"), []byte("not-a-pcap"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Every tshark query fails on the corrupt capture.
	failing := &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		if name == "tshark" {
			return sysop.Result{ExitCode: 1, Stderr: "tshark: The file appears to be damaged or corrupt"}, nil
		}
		return sysop.Result{ExitCode: 0}, nil
	}}
	svc := New(cfg, failing, job.NewManager(5))
	res, err := svc.AnalyzeCapture(context.Background(), "corrupt.pcap")
	if err != nil {
		t.Fatalf("AnalyzeCapture corrupt: %v", err)
	}
	if res.Risk != "warn" {
		t.Fatalf("corrupt pcap risk = %q, want warn (warnings=%v)", res.Risk, res.Warnings)
	}
	if res.FrameCount != 0 || len(res.Warnings) == 0 {
		t.Fatalf("corrupt pcap result = frames:%d warnings:%v", res.FrameCount, res.Warnings)
	}
	// Zero frames without any warnings must also never be "pass".
	empty := &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		return sysop.Result{ExitCode: 0}, nil
	}}
	svc2 := New(cfg, empty, job.NewManager(5))
	res2, err := svc2.AnalyzeCapture(context.Background(), "corrupt.pcap")
	if err != nil {
		t.Fatalf("AnalyzeCapture empty: %v", err)
	}
	if res2.Risk != "warn" || res2.FrameCount != 0 {
		t.Fatalf("zero-frame pcap risk=%q frames=%d, want warn/0", res2.Risk, res2.FrameCount)
	}
}

func TestHandshakeWatcherStripsANSI(t *testing.T) {
	w := newHandshakeWatcher()
	_, _ = w.Write([]byte("\x1b[32mWPA\x1b[0m handshake: \x1b[1mAA:BB:CC:DD:EE:FF\x1b[0m\n"))
	if !w.Seen() {
		t.Fatal("ANSI-wrapped WPA handshake not detected")
	}
	if strings.Contains(w.buf, "\x1b") {
		t.Fatalf("ANSI escape retained in watcher buffer: %q", w.buf)
	}
	w2 := newHandshakeWatcher()
	_, _ = w2.Write([]byte("\x1b[32mWPA hand"))
	if w2.Seen() {
		t.Fatal("premature handshake match before marker complete")
	}
	_, _ = w2.Write([]byte("shake:\x1b[0m 00:11:22:33:44:55\n"))
	if !w2.Seen() {
		t.Fatal("split ANSI handshake not detected")
	}
}

func TestCrackParserIncrementalChunks(t *testing.T) {
	p := &crackParser{}
	_, _ = p.Write([]byte("\x1b[32m[00:00:01]\x1b[0m 100/1000 keys tested\r"))
	_, _ = p.Write([]byte("\x1b[0mKEY FOUND! [ p"))
	_, _ = p.Write([]byte("ass1234 ]\n"))
	snap := p.snapshot()
	if !snap.found || snap.key != "pass1234" || snap.tested != 100 || snap.total != 1000 {
		t.Fatalf("incremental parser snapshot = %+v", snap)
	}
	for range 100 {
		_, _ = p.Write([]byte(strings.Repeat("x", 1024)))
	}
	if len(p.buf) > crackParserWindow {
		t.Fatalf("parser buffer grew to %d, want <= %d", len(p.buf), crackParserWindow)
	}
	if !p.snapshot().found {
		t.Fatal("parser lost found state after large writes")
	}
}

func TestWordgenSuffixDedupAndUnicode(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range wordgenSpecialSuffixes {
		if seen[s] {
			t.Fatalf("duplicate special suffix %q", s)
		}
		seen[s] = true
	}
	for _, dup := range []string{"123", "888", "520"} {
		if seen[dup] {
			t.Errorf("special suffix %q duplicates numeric suffix space", dup)
		}
	}
	variants := wordVariants("café")
	found := false
	for _, v := range variants {
		if v == "Café" {
			found = true
		}
	}
	if !found {
		t.Fatalf("rune-safe capitalization missing from %v", variants)
	}
}
