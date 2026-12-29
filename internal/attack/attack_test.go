package attack

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/config"
	"github.com/addxemmm/wifi-test-tool/internal/job"
	"github.com/addxemmm/wifi-test-tool/internal/sysop"
	"github.com/addxemmm/wifi-test-tool/internal/testutil"
	"github.com/addxemmm/wifi-test-tool/internal/wifi"
)

func testConfig(t *testing.T) config.Config {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Load()
	cfg.RunDir = filepath.Join(dir, "run")
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.CapturesDir = filepath.Join(cfg.DataDir, "captures")
	cfg.EvidenceDir = filepath.Join(cfg.DataDir, "evidence")
	cfg.UploadDir = filepath.Join(cfg.DataDir, "wordlists")
	cfg.WordlistDirs = []string{filepath.Join(cfg.DataDir, "builtin"), cfg.UploadDir}
	cfg.BuiltinWords = filepath.Join(cfg.DataDir, "builtin", "common.txt")
	if err := cfg.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(cfg.BuiltinWords), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.BuiltinWords, []byte("password\n12345678\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestParsePortSpec(t *testing.T) {
	ports, err := ParsePortSpec("22,80,8000-8002")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	want := []int{22, 80, 8000, 8001, 8002}
	if len(ports) != len(want) {
		t.Fatalf("ports = %v, want %v", ports, want)
	}
	for i := range want {
		if ports[i] != want[i] {
			t.Fatalf("ports = %v, want %v", ports, want)
		}
	}
	for _, bad := range []string{"", "0", "70000", "90-80", "abc", "1-5000"} {
		if _, err := ParsePortSpec(bad); err == nil {
			t.Errorf("spec %q should fail", bad)
		}
	}
	if err := wifi.IsValidation(func() error { _, err := ParsePortSpec("bad"); return err }()); !err {
		t.Fatal("parse error should be a validation error")
	}
}

func TestPortsForPreset(t *testing.T) {
	for _, preset := range []string{"top20", "top100", "top1000"} {
		ports, err := PortsForPreset(preset, "")
		if err != nil || len(ports) == 0 {
			t.Fatalf("preset %s failed: %v", preset, err)
		}
	}
	ports, err := PortsForPreset("custom", "443,8443")
	if err != nil || len(ports) != 2 {
		t.Fatalf("custom preset: %v %v", ports, err)
	}
	if _, err := PortsForPreset("bogus", ""); err == nil {
		t.Fatal("unknown preset accepted")
	}
	if _, err := PortsForPreset("", "8080"); err != nil {
		t.Fatalf("empty preset with custom ports: %v", err)
	}
}

func TestPortScanOpenPort(t *testing.T) {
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
	port := ln.Addr().(*net.TCPAddr).Port
	svc := New(testConfig(t), nil, job.NewManager(5))
	res, err := svc.PortScan(context.Background(), PortScanRequest{
		Target: "127.0.0.1", Preset: "custom", Ports: "1," + itoa(port), TimeoutMs: 800,
	})
	if err != nil {
		t.Fatalf("PortScan: %v", err)
	}
	if res.Resolved != "127.0.0.1" || res.ScannedPorts != 2 {
		t.Fatalf("result = %+v", res)
	}
	found := false
	for _, p := range res.OpenPorts {
		if p.Port == port {
			found = true
		}
	}
	if !found {
		t.Fatalf("listening port %d not reported open: %+v", port, res.OpenPorts)
	}
	if _, err := svc.PortScan(context.Background(), PortScanRequest{Target: "bad target!", Preset: "top20"}); err == nil {
		t.Fatal("invalid target accepted")
	}
}

func itoa(v int) string { return strconv.Itoa(v) }

func TestCrackParser(t *testing.T) {
	p := &crackParser{}
	_, _ = p.Write([]byte("\r[00:00:01] 100/1000 keys tested (500 k/s)\r"))
	snap := p.snapshot()
	if snap.tested != 100 || snap.total != 1000 {
		t.Fatalf("progress = %d/%d", snap.tested, snap.total)
	}
	_, _ = p.Write([]byte("\r                           KEY FOUND! [ 12345678 ]\r\n"))
	snap = p.snapshot()
	if !snap.found || snap.key != "12345678" {
		t.Fatalf("key parse wrong: %+v", snap)
	}

	p2 := &crackParser{}
	_, _ = p2.Write([]byte("3/3 keys tested\n\n                                KEY NOT FOUND\n"))
	if s := p2.snapshot(); !s.notFound || s.found {
		t.Fatalf("not found parse wrong: %+v", s)
	}

	p3 := &crackParser{}
	_, _ = p3.Write([]byte("Packets contained no EAPOL data; unable to process this AP.\n"))
	if s := p3.snapshot(); !s.noEAPOL {
		t.Fatalf("no EAPOL not detected: %+v", s)
	}

	p4 := &crackParser{}
	_, _ = p4.Write([]byte("No valid WPA handshakes found\n"))
	if s := p4.snapshot(); !s.noHandshake {
		t.Fatalf("no handshake not detected: %+v", s)
	}

	// Pattern split across writes must still be found.
	p5 := &crackParser{}
	_, _ = p5.Write([]byte("KEY FOUND! [ sec"))
	_, _ = p5.Write([]byte("ret-123 ]\n"))
	if s := p5.snapshot(); !s.found || s.key != "secret-123" {
		t.Fatalf("split write parse wrong: %+v", s)
	}
}

func TestEAPOLMessagesAndHandshakeHelpers(t *testing.T) {
	runner := &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		if name == "tshark" {
			return sysop.Result{Stdout: "1\n2\n3\n4\n\n1\n"}, nil
		}
		return sysop.Result{ExitCode: 127}, nil
	}}
	msgs, err := EAPOLMessages(context.Background(), runner, "x.cap")
	if err != nil {
		t.Fatalf("EAPOLMessages: %v", err)
	}
	if len(msgs) != 4 || msgs[0] != 1 || msgs[3] != 4 {
		t.Fatalf("msgs = %v", msgs)
	}
	if !hasCompleteHandshake(msgs) {
		t.Fatal("complete handshake not recognized")
	}
	if !hasCompleteHandshake([]int{1, 2}) || !hasCompleteHandshake([]int{2, 3}) || !hasCompleteHandshake([]int{1, 2, 3}) {
		t.Fatal("crackable EAPOL pair not recognized as complete")
	}
	if hasCompleteHandshake([]int{1, 3}) || hasCompleteHandshake([]int{2}) || hasCompleteHandshake(nil) {
		t.Fatal("non-crackable handshake recognized as complete")
	}

	csvPath := filepath.Join(t.TempDir(), "dump-01.csv")
	csv := "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\n" +
		"AA:BB:CC:DD:EE:01, 2024-01-01 00:00:00, 2024-01-01 00:00:01, 6, 54, WPA2, CCMP, PSK, -40, 10, 0, 0, 8, TestAP, \n\n" +
		"Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs\n" +
		"11:22:33:44:55:66, 2024-01-01 00:00:00, 2024-01-01 00:00:01, -50, 3, aa:bb:cc:dd:ee:01, TestAP\n" +
		"99:88:77:66:55:44, 2024-01-01 00:00:00, 2024-01-01 00:00:01, -60, 1, aa:bb:cc:dd:ee:02, Other\n"
	if err := os.WriteFile(csvPath, []byte(csv), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := firstClientFromCSV(csvPath, "aa:bb:cc:dd:ee:01"); got != "11:22:33:44:55:66" {
		t.Fatalf("firstClientFromCSV = %q", got)
	}
	if got := firstClientFromCSV(csvPath, "aa:bb:cc:dd:ee:09"); got != "" {
		t.Fatalf("unexpected client for unrelated BSSID: %q", got)
	}
}

func TestBuildDoSMdk4Args(t *testing.T) {
	cases := []struct {
		req  DoSRequest
		want string
	}{
		{DoSRequest{Mode: "deauth_flood", BSSID: "aa:bb:cc:dd:ee:ff", Client: "11:22:33:44:55:66", PPS: 100}, "wttmon0 d -B aa:bb:cc:dd:ee:ff -S 11:22:33:44:55:66 -s 100"},
		{DoSRequest{Mode: "deauth_flood", BSSID: "aa:bb:cc:dd:ee:ff", Channel: 6, PPS: 100}, "wttmon0 d -B aa:bb:cc:dd:ee:ff -c 6 -s 100"},
		{DoSRequest{Mode: "auth_flood", BSSID: "aa:bb:cc:dd:ee:ff"}, "wttmon0 a -a aa:bb:cc:dd:ee:ff -m"},
		{DoSRequest{Mode: "beacon_flood", SSID: "FreeWiFi", Channel: 6, PPS: 50}, "wttmon0 b -n FreeWiFi -c 6 -s 50"},
		{DoSRequest{Mode: "probe_flood", SSID: "Corp", BSSID: "aa:bb:cc:dd:ee:ff", PPS: 300}, "wttmon0 p -e Corp -t aa:bb:cc:dd:ee:ff -s 300"},
		{DoSRequest{Mode: "eapol_start", BSSID: "aa:bb:cc:dd:ee:ff"}, "wttmon0 e -t aa:bb:cc:dd:ee:ff"},
		{DoSRequest{Mode: "eapol_logoff", BSSID: "aa:bb:cc:dd:ee:ff", PPS: 200}, "wttmon0 e -l -t aa:bb:cc:dd:ee:ff -s 200"},
		{DoSRequest{Mode: "tkip_michael", BSSID: "aa:bb:cc:dd:ee:ff"}, "wttmon0 m -j -t aa:bb:cc:dd:ee:ff"},
	}
	for _, tc := range cases {
		got := strings.Join(buildDoSMdk4Args(tc.req, "wttmon0"), " ")
		if got != tc.want {
			t.Errorf("mode %s:\n got %q\nwant %q", tc.req.Mode, got, tc.want)
		}
	}
}

func TestDoSValidation(t *testing.T) {
	cfg := testConfig(t)
	svc := New(cfg, &testutil.FakeRunner{}, job.NewManager(5))
	bg := context.Background()
	if _, err := svc.StartDoS(bg, DoSRequest{Mode: "nope", Interface: "wlan0"}); err == nil {
		t.Fatal("unknown mode accepted")
	}
	if _, err := svc.StartDoS(bg, DoSRequest{Mode: "eapol_start", Interface: "wlan0"}); err == nil {
		t.Fatal("missing required BSSID accepted")
	}
	if _, err := svc.StartDoS(bg, DoSRequest{Mode: "probe_flood", Interface: "wlan0"}); err == nil {
		t.Fatal("missing required SSID accepted")
	}
	if _, err := svc.StartDoS(bg, DoSRequest{Mode: "deauth_flood", Interface: "wlan0", DurationSec: 1}); err == nil {
		t.Fatal("out-of-range duration accepted")
	}
}

func TestWordlistAndCaptureStore(t *testing.T) {
	cfg := testConfig(t)
	svc := New(cfg, &testutil.FakeRunner{}, job.NewManager(5))
	list := svc.ListWordlists()
	if len(list) != 1 || !list[0].Builtin || list[0].Name != "common.txt" {
		t.Fatalf("initial wordlists = %+v", list)
	}
	if _, err := svc.SaveWordlist("common.txt", strings.NewReader("x\n")); err == nil {
		t.Fatal("overwriting builtin wordlist should fail")
	}
	if _, err := svc.SaveWordlist("../evil.txt", strings.NewReader("x\n")); err == nil {
		t.Fatal("path traversal wordlist name accepted")
	}
	wl, err := svc.SaveWordlist("custom.txt", strings.NewReader("alpha\nbeta\n"))
	if err != nil {
		t.Fatalf("SaveWordlist: %v", err)
	}
	if wl.SizeBytes != 11 || wl.Builtin {
		t.Fatalf("uploaded wordlist = %+v", wl)
	}
	list = svc.ListWordlists()
	if len(list) != 2 || list[0].Name != "common.txt" || list[1].Name != "custom.txt" {
		t.Fatalf("wordlists after upload = %+v", list)
	}
	if _, err := svc.ResolveWordlist("custom.txt"); err != nil {
		t.Fatalf("ResolveWordlist: %v", err)
	}
	if err := svc.DeleteWordlist("custom.txt"); err != nil {
		t.Fatalf("DeleteWordlist: %v", err)
	}
	if err := svc.DeleteWordlist("common.txt"); err == nil {
		t.Fatal("deleting builtin wordlist should fail")
	}

	// Captures.
	capName := "hs-test-01.cap"
	capPath := filepath.Join(cfg.CapturesDir, capName)
	if err := os.WriteFile(capPath, []byte("pcap"), 0o644); err != nil {
		t.Fatal(err)
	}
	captures, err := svc.ListCaptures()
	if err != nil || len(captures) != 1 || captures[0].Name != capName || captures[0].SizeBytes != 4 {
		t.Fatalf("captures = %+v err=%v", captures, err)
	}
	if _, err := svc.CapturePath("../secret.cap"); err == nil {
		t.Fatal("traversal capture path accepted")
	}
	if _, err := svc.CapturePath("notes.txt"); err == nil {
		t.Fatal("non-pcap capture accepted")
	}
	if err := svc.DeleteCapture(capName); err != nil {
		t.Fatalf("DeleteCapture: %v", err)
	}
}

func TestCrackValidation(t *testing.T) {
	cfg := testConfig(t)
	svc := New(cfg, &testutil.FakeRunner{}, job.NewManager(5))
	if err := os.WriteFile(filepath.Join(cfg.CapturesDir, "handshake.cap"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	bg := context.Background()
	if _, err := svc.StartCrack(bg, CrackRequest{Capture: "missing.cap", BSSID: "aa:bb:cc:dd:ee:ff", Wordlist: "common.txt"}); err == nil {
		t.Fatal("missing capture accepted")
	}
	if _, err := svc.StartCrack(bg, CrackRequest{Capture: "handshake.cap", BSSID: "bad", Wordlist: "common.txt"}); err == nil {
		t.Fatal("bad BSSID accepted")
	}
	if _, err := svc.StartCrack(bg, CrackRequest{Capture: "handshake.cap", BSSID: "aa:bb:cc:dd:ee:ff"}); err == nil {
		t.Fatal("missing wordlist and words accepted")
	}
	if _, err := svc.StartCrack(bg, CrackRequest{Capture: "handshake.cap", BSSID: "aa:bb:cc:dd:ee:ff", Wordlist: "common.txt", Words: "x"}); err == nil {
		t.Fatal("both wordlist and words accepted")
	}
	if _, err := svc.StartCrack(bg, CrackRequest{Capture: "handshake.cap", BSSID: "aa:bb:cc:dd:ee:ff", Wordlist: "nope.txt"}); err == nil {
		t.Fatal("unknown wordlist accepted")
	}
	j, err := svc.StartCrack(bg, CrackRequest{Capture: "handshake.cap", BSSID: "aa:bb:cc:dd:ee:ff", Words: "123456\n"})
	if err != nil {
		t.Fatalf("valid custom words rejected: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	j.Wait(ctx)
}
