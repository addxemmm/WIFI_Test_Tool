package wifi

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/addxemmm/wifi-test-tool/internal/sysop"
	"github.com/addxemmm/wifi-test-tool/internal/testutil"
)

const sampleIWScan = `BSS 9e:40:88:1a:71:2a(on wlx30b49ec22c32)
	last seen: 1204.123s [boottime]
	TSF: 123456789 usec (0d, 00:02:03)
	freq: 2437.0
	beacon interval: 100 TUs
	capability: ESS Privacy ShortSlotTime (0x0411)
	signal: -42.00 dBm
	last seen: 0 ms ago
	Information elements from Probe Response frame:
	SSID: Office-AP
	Supported rates: 6.0* 9.0 12.0* 18.0 24.0* 36.0 48.0 54.0 
	DS Parameter set: channel 6
	RSN:	 * Version: 1
		 * Group cipher: CCMP
		 * Pairwise ciphers: CCMP
		 * Authentication suites: PSK
		 * Capabilities: 16-PTKSA-RC 1-GTKSA-RC (0x000c)
	HT capabilities:
		Capabilities: 0x2de
	HT Operation:
		 * primary channel: 6
	WPS:	 * Version: 1.0
		 * Wi-Fi Protected Setup State: 2 (Configured)
BSS aa:bb:cc:dd:ee:01(on wlx30b49ec22c32)
	freq: 5180.0
	capability: ESS Privacy (0x0401)
	signal: -55.00 dBm
	SSID: 
	RSN:	 * Version: 1
		 * Group cipher: CCMP
		 * Pairwise ciphers: CCMP
		 * Authentication suites: PSK SAE
		 * Capabilities: 16-PTKSA-RC 1-GTKSA-RC MFP-required (0x00cc)
	VHT capabilities:
		VHT Capabilities (0x0f8259b2):
BSS aa:bb:cc:dd:ee:02(on wlx30b49ec22c32)
	freq: 5745.0
	capability: ESS (0x0401)
	signal: -60.00 dBm
	SSID: GuestOpen
	HT capabilities:
		Capabilities: 0x2de
BSS aa:bb:cc:dd:ee:03(on wlx30b49ec22c32)
	freq: 2412.0
	capability: ESS Privacy (0x0401)
	signal: -70.00 dBm
	SSID: OldWPA
	DS Parameter set: channel 1
	WPA:	 * Version: 1
		 * Group cipher: TKIP
		 * Pairwise ciphers: TKIP
		 * Authentication suites: PSK
	RSN:	 * Version: 1
		 * Group cipher: TKIP
		 * Pairwise ciphers: CCMP TKIP
		 * Authentication suites: PSK
BSS aa:bb:cc:dd:ee:04(on wlx30b49ec22c32)
	freq: 2462.0
	capability: ESS Privacy ShortPreamble (0x0401)
	signal: -80.00 dBm
	SSID: WepNet
BSS aa:bb:cc:dd:ee:05(on wlx30b49ec22c32)
	freq: 2437.0
	capability: ESS Privacy (0x0401)
	signal: -35.00 dBm
	SSID: Stronger
	RSN:	 * Version: 1
		 * Group cipher: CCMP
		 * Pairwise ciphers: CCMP
		 * Authentication suites: PSK
BSS aa:bb:cc:dd:ee:05(on wlx30b49ec22c32)
	freq: 2437.0
	capability: ESS Privacy (0x0401)
	signal: -75.00 dBm
	SSID: Stronger
	RSN:	 * Version: 1
		 * Group cipher: CCMP
		 * Pairwise ciphers: CCMP
		 * Authentication suites: PSK
`

func TestParseIWScan(t *testing.T) {
	nets := ParseIWScan(sampleIWScan)
	if len(nets) != 6 {
		t.Fatalf("got %d networks, want 6 (dedup strongest)", len(nets))
	}
	byBSSID := map[string]Network{}
	for _, n := range nets {
		byBSSID[n.BSSID] = n
	}
	office, ok := byBSSID["9e:40:88:1a:71:2a"]
	if !ok {
		t.Fatal("missing Office-AP")
	}
	if office.SSID != "Office-AP" || office.Channel != 6 || office.FreqMHz != 2437 || office.Band != "2.4 GHz" {
		t.Fatalf("office parse wrong: %+v", office)
	}
	if office.SignalDBm != -42 || office.SignalPercent != 100 {
		t.Fatalf("office signal wrong: %d/%d", office.SignalDBm, office.SignalPercent)
	}
	if !office.Privacy || office.RSN == nil || office.RSN.GroupCipher != "CCMP" {
		t.Fatalf("office RSN wrong: %+v", office.RSN)
	}
	if len(office.RSN.AuthSuites) != 1 || office.RSN.AuthSuites[0] != "PSK" {
		t.Fatalf("auth suites = %v", office.RSN.AuthSuites)
	}
	if !office.WPS || office.Generation != "Wi-Fi 4 (HT)" {
		t.Fatalf("wps=%v gen=%s", office.WPS, office.Generation)
	}
	if office.WPSInfo == nil || office.WPSInfo.Version != "1.0" || office.WPSInfo.State != "Configured" {
		t.Fatalf("WPS info wrong: %+v", office.WPSInfo)
	}
	if office.Security.Level != "warn" {
		t.Fatalf("office security level = %s, want warn (WPS/PMF)", office.Security.Level)
	}

	hidden := byBSSID["aa:bb:cc:dd:ee:01"]
	if !hidden.Hidden || hidden.SSID != "" {
		t.Fatalf("hidden parse wrong: %+v", hidden)
	}
	if hidden.Channel != 36 || hidden.Band != "5 GHz" || hidden.Generation != "Wi-Fi 5 (VHT)" {
		t.Fatalf("5GHz parse wrong: ch=%d band=%s gen=%s", hidden.Channel, hidden.Band, hidden.Generation)
	}
	if hidden.RSN == nil || hidden.RSN.MFP != "required" {
		t.Fatalf("MFP parse wrong: %+v", hidden.RSN)
	}
	if hidden.Security.Level != "warn" || hidden.Security.Protocol != "WPA2/WPA3 (PSK+SAE)" {
		t.Fatalf("hidden security = %s / %s", hidden.Security.Level, hidden.Security.Protocol)
	}

	open := byBSSID["aa:bb:cc:dd:ee:02"]
	if open.Security.Level != "fail" || open.Security.Protocol != "Open" {
		t.Fatalf("open security = %+v", open.Security)
	}
	if open.Channel != 149 {
		t.Fatalf("5GHz channel from freq = %d, want 149", open.Channel)
	}

	legacy := byBSSID["aa:bb:cc:dd:ee:03"]
	if legacy.Security.Level != "warn" || legacy.Security.Protocol != "WPA/WPA2-PSK" {
		t.Fatalf("mixed WPA security = %s / %s", legacy.Security.Level, legacy.Security.Protocol)
	}
	if legacy.WPA == nil || legacy.WPA.GroupCipher != "TKIP" {
		t.Fatalf("WPA IE parse wrong: %+v", legacy.WPA)
	}
	foundTKIP := false
	for _, f := range legacy.Security.Findings {
		if f.ID == "tkip_cipher" {
			foundTKIP = true
		}
	}
	if !foundTKIP {
		t.Fatalf("expected tkip finding, got %+v", legacy.Security.Findings)
	}

	wep := byBSSID["aa:bb:cc:dd:ee:04"]
	if wep.Security.Level != "fail" || wep.Security.Protocol != "WEP" {
		t.Fatalf("wep security = %s / %s", wep.Security.Level, wep.Security.Protocol)
	}

	strong := byBSSID["aa:bb:cc:dd:ee:05"]
	if strong.SignalDBm != -35 {
		t.Fatalf("dedupe kept signal %d, want -35", strong.SignalDBm)
	}
	if nets[0].BSSID != "aa:bb:cc:dd:ee:05" {
		t.Fatalf("networks not sorted by signal desc: first=%s", nets[0].SSID)
	}
}

func TestEvaluateNetworkRules(t *testing.T) {
	cases := []struct {
		name     string
		network  Network
		level    string
		protocol string
	}{
		{
			name:     "wpa2 psk ccmp",
			network:  Network{SSID: "a", Privacy: true, RSN: &RSNInfo{Present: true, GroupCipher: "CCMP", PairwiseCiphers: []string{"CCMP"}, AuthSuites: []string{"PSK"}, MFP: "capable"}},
			level:    "pass",
			protocol: "WPA2-PSK",
		},
		{
			name:     "wpa3 sae",
			network:  Network{SSID: "a", Privacy: true, RSN: &RSNInfo{Present: true, GroupCipher: "CCMP", PairwiseCiphers: []string{"CCMP"}, AuthSuites: []string{"SAE"}, MFP: "required"}},
			level:    "pass",
			protocol: "WPA3-SAE",
		},
		{
			name:     "wpa1 only",
			network:  Network{SSID: "a", Privacy: true, WPA: &RSNInfo{Present: true, GroupCipher: "TKIP", PairwiseCiphers: []string{"TKIP"}, AuthSuites: []string{"PSK"}}},
			level:    "fail",
			protocol: "WPA-PSK",
		},
		{
			name:     "wpa2 tkip",
			network:  Network{SSID: "a", Privacy: true, RSN: &RSNInfo{Present: true, GroupCipher: "TKIP", PairwiseCiphers: []string{"CCMP", "TKIP"}, AuthSuites: []string{"PSK"}}},
			level:    "warn",
			protocol: "WPA2-PSK",
		},
		{
			name:     "wpa3 transitional",
			network:  Network{SSID: "a", Privacy: true, RSN: &RSNInfo{Present: true, GroupCipher: "CCMP", PairwiseCiphers: []string{"CCMP"}, AuthSuites: []string{"PSK", "SAE"}, MFP: "required"}},
			level:    "warn",
			protocol: "WPA2/WPA3 (PSK+SAE)",
		},
		{
			name:     "enterprise",
			network:  Network{SSID: "a", Privacy: true, RSN: &RSNInfo{Present: true, GroupCipher: "CCMP", PairwiseCiphers: []string{"CCMP"}, AuthSuites: []string{"802.1X"}, MFP: "required"}},
			level:    "pass",
			protocol: "WPA2/3-Enterprise",
		},
		{
			name:     "open",
			network:  Network{SSID: "a"},
			level:    "fail",
			protocol: "Open",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluateNetwork(tc.network)
			if got.Level != tc.level || got.Protocol != tc.protocol {
				t.Fatalf("got level=%s protocol=%s, want level=%s protocol=%s (findings=%+v)", got.Level, got.Protocol, tc.level, tc.protocol, got.Findings)
			}
			if got.Level != "pass" && len(got.Findings) == 0 {
				t.Fatal("failing/warning assessment must include findings")
			}
		})
	}
}

func TestEvaluateScanFindings(t *testing.T) {
	networks := []Network{
		{SSID: "Office-AP", BSSID: "10:00:00:00:00:01", Channel: 6, Privacy: true, WPS: true, WPSInfo: &WPSInfo{State: "Configured"}, RSN: &RSNInfo{Present: true, GroupCipher: "CCMP", PairwiseCiphers: []string{"CCMP"}, AuthSuites: []string{"PSK"}, MFP: "capable"}},
		{SSID: "Office-AP", BSSID: "10:00:00:00:00:02", Channel: 6, RSN: nil},
		{SSID: "LegacyWEP", BSSID: "10:00:00:00:00:03", Channel: 1, Privacy: true},
		{SSID: "TP-LINK_1234", BSSID: "20:00:00:00:00:04", Channel: 11, Privacy: true, RSN: &RSNInfo{Present: true, GroupCipher: "CCMP", PairwiseCiphers: []string{"CCMP"}, AuthSuites: []string{"PSK", "SAE"}, MFP: "required"}},
		{SSID: "DupNet", BSSID: "30:00:00:00:00:05", Channel: 3, Privacy: true, RSN: &RSNInfo{Present: true, GroupCipher: "CCMP", PairwiseCiphers: []string{"CCMP"}, AuthSuites: []string{"PSK"}, MFP: "required"}},
		{SSID: "DupNet", BSSID: "40:00:00:00:00:06", Channel: 3, Privacy: true, RSN: &RSNInfo{Present: true, GroupCipher: "CCMP", PairwiseCiphers: []string{"CCMP"}, AuthSuites: []string{"PSK"}, MFP: "required"}},
		{SSID: "", BSSID: "50:00:00:00:00:07", Channel: 44, Privacy: true, RSN: &RSNInfo{Present: true, AuthSuites: []string{"SAE"}, MFP: "required"}},
	}
	for i := range networks {
		networks[i].Hidden = networks[i].SSID == ""
		networks[i].Security = EvaluateNetwork(networks[i])
	}
	findings := EvaluateScan(networks)
	byID := map[string]ScanFinding{}
	for _, f := range findings {
		byID[f.ID] = f
	}
	if f, ok := byID["ssid_security_mismatch"]; !ok || f.Severity != "high" || len(f.Evidence) == 0 {
		t.Fatalf("mismatch finding wrong: %+v", f)
	}
	if _, ok := byID["deprecated_security"]; !ok {
		t.Fatal("missing deprecated_security finding")
	}
	if _, ok := byID["wps_exposed"]; !ok {
		t.Fatal("missing wps_exposed finding")
	}
	if _, ok := byID["wpa3_transition"]; !ok {
		t.Fatal("missing wpa3_transition finding")
	}
	if _, ok := byID["evil_twin_suspect"]; !ok {
		t.Fatal("missing evil_twin_suspect finding")
	}
	if _, ok := byID["vendor_default_ssid"]; !ok {
		t.Fatal("missing vendor_default_ssid finding")
	}
	if _, ok := byID["pmf_not_required"]; !ok {
		t.Fatal("missing pmf_not_required finding")
	}
	if _, ok := byID["hidden_ssid_present"]; !ok {
		t.Fatal("missing hidden_ssid_present finding")
	}
}

func TestValidationHelpers(t *testing.T) {
	if err := ValidateInterfaceName("wlx30b49ec22c32"); err != nil {
		t.Fatalf("valid iface rejected: %v", err)
	}
	for _, bad := range []string{"", "a b", "too-long-interface-name", "eth0;rm", "wlan0\n"} {
		if ValidateInterfaceName(bad) == nil {
			t.Errorf("iface %q should be rejected", bad)
		}
	}
	if err := ValidateMAC("AA:BB:CC:DD:EE:FF"); err != nil {
		t.Fatalf("valid mac rejected: %v", err)
	}
	if ValidateMAC("aa:bb:cc:dd:ee") == nil || ValidateMAC("zz:bb:cc:dd:ee:ff") == nil {
		t.Fatal("invalid MAC accepted")
	}
	if err := ValidateSSID("Test AP 中文"); err != nil {
		t.Fatalf("valid ssid rejected: %v", err)
	}
	if ValidateSSID("") == nil || ValidateSSID("123456789012345678901234567890123") == nil || ValidateSSID("bad\nssid") == nil {
		t.Fatal("invalid SSID accepted")
	}
	if ValidateWifiPassword("short") == nil || ValidateWifiPassword("has space and ok") != nil || ValidateWifiPassword("") != nil {
		t.Fatal("password validation wrong")
	}
	if ValidateWifiPassword("bad\npass123") == nil {
		t.Fatal("newline password accepted")
	}

	band, ch, mode, err := NormalizeAPBandChannel("auto", 0)
	if err != nil || band != "2.4" || ch != 6 || mode != "g" {
		t.Fatalf("auto defaults = %s %d %s %v", band, ch, mode, err)
	}
	band, ch, mode, err = NormalizeAPBandChannel("5", 0)
	if err != nil || band != "5" || ch != 36 || mode != "a" {
		t.Fatalf("5GHz defaults = %s %d %s %v", band, ch, mode, err)
	}
	if _, _, _, err := NormalizeAPBandChannel("2.4", 149); err == nil {
		t.Fatal("2.4GHz with 5GHz channel accepted")
	}
	if _, _, _, err := NormalizeAPBandChannel("auto", 999); err == nil {
		t.Fatal("invalid channel accepted")
	}
	if ChannelFromFreq(2412) != 1 || ChannelFromFreq(2437) != 6 || ChannelFromFreq(5180) != 36 || ChannelFromFreq(5745) != 149 {
		t.Fatal("channel from freq wrong")
	}
	if SignalPercent(-42) != 100 || SignalPercent(-80) != 40 || SignalPercent(-120) != 0 {
		t.Fatal("signal percent wrong")
	}
}

func TestParseIWDev(t *testing.T) {
	out := `phy#3
	Interface wlx30b49ec22c32
		ifindex 181
		wdev 0x300000001
		addr 30:b4:9e:c2:2c:32
		type managed
		txpower 20.00 dBm
phy#0
	Interface wlp3s0
		ifindex 3
		wdev 0x1
		addr 60:e9:aa:0b:53:d1
		ssid spark-537-1_5G
		type managed
		channel 40 (5200 MHz), width: 80 MHz, center1: 5210 MHz
		txpower 20.00 dBm
`
	list := ParseIWDev(out)
	if len(list) != 2 {
		t.Fatalf("got %d interfaces", len(list))
	}
	if list[0].Name != "wlx30b49ec22c32" || list[0].MAC != "30:b4:9e:c2:2c:32" || list[0].Type != "managed" || list[0].PHY != "phy#3" {
		t.Fatalf("first interface wrong: %+v", list[0])
	}
	if list[1].SSID != "spark-537-1_5G" || list[1].Channel != 40 || list[1].FreqMHz != 5200 || list[1].Band != "5 GHz" || list[1].Width != "80 MHz" {
		t.Fatalf("second interface wrong: %+v", list[1])
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestProbeListWithSysfs(t *testing.T) {
	root := t.TempDir()
	sysRoot := filepath.Join(root, "sys")
	procRoot := filepath.Join(root, "proc")
	// External USB adapter (down, no IP).
	writeFile(t, filepath.Join(sysRoot, "class", "net", "wlx30b49ec22c32", "address"), "30:b4:9e:c2:2c:32\n")
	writeFile(t, filepath.Join(sysRoot, "class", "net", "wlx30b49ec22c32", "operstate"), "down\n")
	writeFile(t, filepath.Join(sysRoot, "class", "net", "wlx30b49ec22c32", "device", "idVendor"), "2357\n")
	writeFile(t, filepath.Join(sysRoot, "class", "net", "wlx30b49ec22c32", "device", "idProduct"), "0106\n")
	writeFile(t, filepath.Join(sysRoot, "class", "net", "wlx30b49ec22c32", "device", "product"), "TP-Link Archer T9UH\n")
	_ = os.MkdirAll(filepath.Join(sysRoot, "class", "net", "wlx30b49ec22c32", "wireless"), 0o755)
	// Built-in uplink interface.
	writeFile(t, filepath.Join(sysRoot, "class", "net", "wlp3s0", "address"), "60:e9:aa:0b:53:d1\n")
	writeFile(t, filepath.Join(sysRoot, "class", "net", "wlp3s0", "operstate"), "up\n")
	_ = os.MkdirAll(filepath.Join(sysRoot, "class", "net", "wlp3s0", "wireless"), 0o755)
	writeFile(t, filepath.Join(procRoot, "net", "route"), "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\nwlp3s0\t00000000\t010064C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n")
	// USB adapter sysfs entry.
	writeFile(t, filepath.Join(sysRoot, "bus", "usb", "devices", "2-4", "idVendor"), "2357\n")
	writeFile(t, filepath.Join(sysRoot, "bus", "usb", "devices", "2-4", "idProduct"), "0106\n")
	writeFile(t, filepath.Join(sysRoot, "bus", "usb", "devices", "2-4", "product"), "TP-Link Archer T9UH\n")
	_ = os.MkdirAll(filepath.Join(sysRoot, "bus", "usb", "devices", "2-4:1.0", "net", "wlx30b49ec22c32", "wireless"), 0o755)

	runner := &testutil.FakeRunner{Responses: map[string]sysop.Result{
		"iw dev": {Stdout: "phy#3\n\tInterface wlx30b49ec22c32\n\t\taddr 30:b4:9e:c2:2c:32\n\t\ttype managed\nphy#0\n\tInterface wlp3s0\n\t\taddr 60:e9:aa:0b:53:d1\n\t\ttype managed\n\t\tchannel 40 (5200 MHz), width: 80 MHz\n"},
	}}
	probe := Probe{Runner: runner, SysRoot: sysRoot, ProcRoot: procRoot}
	res, err := probe.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(res.Interfaces) != 2 {
		t.Fatalf("got %d interfaces: %+v", len(res.Interfaces), res.Interfaces)
	}
	if res.Recommended != "wlx30b49ec22c32" {
		t.Fatalf("recommended = %q, want USB adapter", res.Recommended)
	}
	first := res.Interfaces[0]
	if first.Name != "wlx30b49ec22c32" || first.IsUplink || first.USB == nil || first.USB.VID != "2357" || first.USB.PID != "0106" {
		t.Fatalf("first interface wrong: %+v usb=%+v", first, first.USB)
	}
	if first.State != "down" {
		t.Fatalf("state = %q", first.State)
	}
	var uplink *Interface
	for i := range res.Interfaces {
		if res.Interfaces[i].Name == "wlp3s0" {
			uplink = &res.Interfaces[i]
		}
	}
	if uplink == nil || !uplink.IsUplink || uplink.Channel != 40 || uplink.Band != "5 GHz" {
		t.Fatalf("uplink interface wrong: %+v", uplink)
	}
	// sysfs USB interface directory names contain ':' (e.g. 2-4:1.0), which
	// cannot be created on Windows; the scan itself is verified on Linux.
	if runtime.GOOS != "windows" {
		adapters := ListUSBAdapters(sysRoot)
		if len(adapters) != 1 || adapters[0].VID != "2357" || adapters[0].PID != "0106" || len(adapters[0].Interfaces) != 1 {
			t.Fatalf("USB adapters = %+v", adapters)
		}
	}
	if _, err := probe.GetInterface(context.Background(), "doesnotexist"); err == nil {
		t.Fatal("GetInterface accepted unknown interface")
	}
}

func withProbeRoots(t *testing.T, sysRoot, procRoot string) {
	t.Helper()
	oldSys, oldProc := defaultSysRoot, defaultProcRoot
	defaultSysRoot, defaultProcRoot = sysRoot, procRoot
	t.Cleanup(func() {
		defaultSysRoot, defaultProcRoot = oldSys, oldProc
	})
}

func TestParseIWScanEmptyRSNVersionNoPanic(t *testing.T) {
	out := `BSS aa:bb:cc:dd:ee:20(on wlan0)
	freq: 2437.0
	signal: -55.00 dBm
	SSID: WeirdRSN
	RSN:	 * Version: 
		* Group cipher: CCMP
	* Version:
		* Pairwise ciphers: CCMP
`
	var nets []Network
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("ParseIWScan panicked: %v", r)
			}
		}()
		nets = ParseIWScan(out)
	}()
	if len(nets) != 1 {
		t.Fatalf("networks = %d, want 1", len(nets))
	}
	if nets[0].RSN == nil || nets[0].RSN.Version != 0 || nets[0].RSN.GroupCipher != "CCMP" {
		t.Fatalf("RSN = %+v", nets[0].RSN)
	}
}

func TestParseIWScanUnescapesSSIDAndHiddenZeros(t *testing.T) {
	out := "BSS aa:bb:cc:dd:ee:21(on wlan0)\n" +
		"\tfreq: 2437.0\n\tsignal: -50.00 dBm\n\tSSID: \\x00\\x00\\x00\\x00\\x00\\x00\n" +
		"BSS aa:bb:cc:dd:ee:22(on wlan0)\n" +
		"\tfreq: 5180.0\n\tsignal: -60.00 dBm\n\tSSID: Office\\x2dAP\n" +
		"BSS aa:bb:cc:dd:ee:23(on wlan0)\n" +
		"\tfreq: 5180.0\n\tsignal: -65.00 dBm\n\tSSID: \\xe4\\xb8\\xad\\xe6\\x96\\x87\n"
	nets := ParseIWScan(out)
	byBSSID := map[string]Network{}
	for _, n := range nets {
		byBSSID[n.BSSID] = n
	}
	hidden := byBSSID["aa:bb:cc:dd:ee:21"]
	if !hidden.Hidden || hidden.SSID != "" {
		t.Fatalf("all-NUL SSID should be hidden, got hidden=%v ssid=%q", hidden.Hidden, hidden.SSID)
	}
	office := byBSSID["aa:bb:cc:dd:ee:22"]
	if office.SSID != "Office-AP" || office.Hidden {
		t.Fatalf("escaped SSID = %q hidden=%v", office.SSID, office.Hidden)
	}
	utf8 := byBSSID["aa:bb:cc:dd:ee:23"]
	if utf8.SSID != "中文" {
		t.Fatalf("utf8 escaped SSID = %q", utf8.SSID)
	}
}

func TestParseIWScanMissingSignalDoesNotBeatRealSignal(t *testing.T) {
	out := `BSS aa:bb:cc:dd:ee:30(on wlan0)
	freq: 2437.0
	SSID: NoSignalFirst
BSS aa:bb:cc:dd:ee:30(on wlan0)
	freq: 2437.0
	signal: -70.00 dBm
	SSID: NoSignalFirst
BSS aa:bb:cc:dd:ee:31(on wlan0)
	freq: 2412.0
	SSID: MissingOnly
BSS aa:bb:cc:dd:ee:32(on wlan0)
	freq: 2437.0
	signal: -75.00 dBm
	SSID: RealWeak
BSS aa:bb:cc:dd:ee:32(on wlan0)
	freq: 2437.0
	SSID: RealWeak
`
	nets := ParseIWScan(out)
	if len(nets) != 3 {
		t.Fatalf("networks = %d, want 3", len(nets))
	}
	byBSSID := map[string]Network{}
	for _, n := range nets {
		byBSSID[n.BSSID] = n
	}
	dedup := byBSSID["aa:bb:cc:dd:ee:30"]
	if dedup.SignalDBm != -70 || dedup.SignalPercent != SignalPercent(-70) {
		t.Fatalf("dedupe kept signal %d/%d, want -70/%d", dedup.SignalDBm, dedup.SignalPercent, SignalPercent(-70))
	}
	missing := byBSSID["aa:bb:cc:dd:ee:31"]
	if missing.SignalPercent != 0 {
		t.Fatalf("missing signal percent = %d, want 0 (not 100)", missing.SignalPercent)
	}
	weak := byBSSID["aa:bb:cc:dd:ee:32"]
	if weak.SignalDBm != -75 || weak.SignalPercent != SignalPercent(-75) {
		t.Fatalf("real weak signal replaced by missing signal: %+v", weak)
	}
	if nets[len(nets)-1].hasSignal {
		t.Fatalf("missing-signal network sorted before real-signal networks: %+v", nets)
	}
}

func TestRejectIfUplink(t *testing.T) {
	root := t.TempDir()
	sysRoot := filepath.Join(root, "sys")
	procRoot := filepath.Join(root, "proc")
	writeFile(t, filepath.Join(sysRoot, "class", "net", "wlx30b49ec22c32", "address"), "30:b4:9e:c2:2c:32\n")
	_ = os.MkdirAll(filepath.Join(sysRoot, "class", "net", "wlx30b49ec22c32", "wireless"), 0o755)
	writeFile(t, filepath.Join(sysRoot, "class", "net", "wlp3s0", "address"), "60:e9:aa:0b:53:d1\n")
	_ = os.MkdirAll(filepath.Join(sysRoot, "class", "net", "wlp3s0", "phy80211"), 0o755)
	writeFile(t, filepath.Join(procRoot, "net", "route"), "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\nwlp3s0\t00000000\t010064C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n")
	withProbeRoots(t, sysRoot, procRoot)
	runner := &testutil.FakeRunner{}

	err := RejectIfUplink(context.Background(), runner, "wlp3s0", false)
	if !IsConflict(err) {
		t.Fatalf("uplink reject err = %v, want ConflictError", err)
	}
	if !strings.Contains(err.Error(), "force=true") {
		t.Fatalf("uplink reject message missing force=true: %v", err)
	}
	if err := RejectIfUplink(context.Background(), runner, "wlp3s0", true); err != nil {
		t.Fatalf("force=true should bypass: %v", err)
	}
	if err := RejectIfUplink(context.Background(), runner, "wlx30b49ec22c32", false); err != nil {
		t.Fatalf("non-uplink rejected: %v", err)
	}

	res, err := Probe{Runner: runner}.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if res.Recommended == "wlp3s0" {
		t.Fatalf("Recommended must never be the uplink interface")
	}
	if res.Recommended != "wlx30b49ec22c32" {
		t.Fatalf("Recommended = %q, want non-uplink adapter", res.Recommended)
	}

	// phy80211-only interface is discovered as wireless.
	writeFile(t, filepath.Join(sysRoot, "class", "net", "wlxphyonly", "address"), "aa:bb:cc:dd:ee:ff\n")
	_ = os.MkdirAll(filepath.Join(sysRoot, "class", "net", "wlxphyonly", "phy80211"), 0o755)
	res, err = Probe{Runner: runner}.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	found := false
	for _, it := range res.Interfaces {
		if it.Name == "wlxphyonly" {
			found = true
		}
	}
	if !found {
		t.Fatalf("wirelessNames missed phy80211-only interface: %+v", res.Interfaces)
	}

	// With only the uplink interface present, Recommended stays empty.
	onlyUplink := filepath.Join(root, "only-sys")
	writeFile(t, filepath.Join(onlyUplink, "class", "net", "wlp3s0", "address"), "60:e9:aa:0b:53:d1\n")
	_ = os.MkdirAll(filepath.Join(onlyUplink, "class", "net", "wlp3s0", "wireless"), 0o755)
	withProbeRoots(t, onlyUplink, procRoot)
	withRootsProbe := Probe{Runner: runner}
	res, err = withRootsProbe.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if res.Recommended != "" {
		t.Fatalf("Recommended fell back to uplink %q", res.Recommended)
	}
}

func TestDefaultRouteInterfaceMetricAndRTFUp(t *testing.T) {
	root := t.TempDir()
	procRoot := filepath.Join(root, "proc")
	route := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
		"eth0\t00000000\t0100A8C0\t0002\t0\t0\t10\t00000000\t0\t0\t0\n" + // gateway but not RTF_UP
		"wlan0\t00000000\t0100A8C0\t0003\t0\t0\t200\t00000000\t0\t0\t0\n" +
		"wlan1\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"wlan2\t0000A8C0\t00000000\t0001\t0\t0\t1\t00FFFFFF\t0\t0\t0\n" // not default route
	writeFile(t, filepath.Join(procRoot, "net", "route"), route)
	probe := Probe{ProcRoot: procRoot}
	if got := probe.DefaultRouteInterface(); got != "wlan1" {
		t.Fatalf("DefaultRouteInterface = %q, want wlan1 (lowest metric with RTF_UP)", got)
	}

	writeFile(t, filepath.Join(procRoot, "net", "route"), "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\neth0\t00000000\t0100A8C0\t0002\t0\t0\t10\t00000000\t0\t0\t0\n")
	if got := probe.DefaultRouteInterface(); got != "" {
		t.Fatalf("DefaultRouteInterface = %q without RTF_UP, want empty", got)
	}
}

func TestValidChannelAndHopChannels(t *testing.T) {
	for _, ch := range []int{1, 6, 11, 14, 36, 48, 100, 144, 149, 165} {
		if !ValidChannel(ch) {
			t.Errorf("ValidChannel(%d) = false, want true", ch)
		}
	}
	for _, ch := range []int{-1, 0, 15, 35, 37, 95, 166, 200} {
		if ValidChannel(ch) {
			t.Errorf("ValidChannel(%d) = true, want false", ch)
		}
	}

	iwOutput := "Band 1:\n" +
		"\t* 2412 MHz [1] (20.0 dBm)\n" +
		"\t* 2437 MHz [6] (20.0 dBm)\n" +
		"\t* 2472 MHz [13] (20.0 dBm)\n" +
		"\t* 2484 MHz [14] (20.0 dBm)\n" +
		"\t* 2490 MHz [15] (disabled)\n" +
		"Band 2:\n" +
		"\t* 5180 MHz [36] (20.0 dBm)\n" +
		"\t* 5260 MHz [52] (20.0 dBm) (no IR, radar detection)\n" +
		"\t* 5500 MHz [100] (20.0 dBm) (disabled)\n" +
		"\t* 5700 MHz [140] (20.0 dBm)\n" +
		"\t* 5825 MHz [165] (20.0 dBm)\n" +
		"\t* 6100 MHz [200] (20.0 dBm)\n" +
		"Band 4:\n" +
		"\t* 5975 MHz [5] (20.0 dBm)\n" +
		"\t* 5955 MHz [1] (20.0 dBm)\n" +
		"\t* 6135 MHz [37] (20.0 dBm)\n"
	runner := &testutil.FakeRunner{Responses: map[string]sysop.Result{
		"iw phy phy0 channels": {Stdout: iwOutput},
	}}
	got := HopChannels(context.Background(), runner, "phy0")
	want := []int{1, 6, 13, 14, 36, 52, 140, 165}
	if len(got) != len(want) {
		t.Fatalf("HopChannels = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("HopChannels = %v, want %v", got, want)
		}
	}

	fallback := []int{1, 6, 11, 36, 40, 44, 48, 149, 153, 157, 161}
	for _, phy := range []string{"", "phy9"} {
		got := HopChannels(context.Background(), &testutil.FakeRunner{}, phy)
		if len(got) != len(fallback) {
			t.Fatalf("fallback HopChannels(%q) = %v", phy, got)
		}
		for i := range fallback {
			if got[i] != fallback[i] {
				t.Fatalf("fallback HopChannels(%q) = %v, want %v", phy, got, fallback)
			}
		}
	}
}

func TestParseIWScanGroupMgmtCipherAndGenerations(t *testing.T) {
	out := `BSS aa:bb:cc:dd:ee:40(on wlan0)
	freq: 5955.0
	signal: -50.00 dBm
	capability: ESS Privacy (0x0401)
	SSID: SixE
	HE capabilities:
		HE Operation:
	RSN:	 * Version: 1
		 * Group cipher: CCMP
		 * Group management cipher: BIP-GMAC-256
		 * Pairwise ciphers: CCMP
		 * Authentication suites: SAE
		 * Capabilities: 16-PTKSA-RC 1-GTKSA-RC MFP-required (0x00cc)
BSS aa:bb:cc:dd:ee:41(on wlan0)
	freq: 5180.0
	signal: -45.00 dBm
	capability: ESS Privacy (0x0401)
	SSID: Seven
	EHT capabilities:
		EHT Operation:
	RSN:	 * Version: 1
		 * Group cipher: CCMP
		 * Group management cipher: BIP-CMAC-128
		 * Pairwise ciphers: CCMP
		 * Authentication suites: SAE
		 * Capabilities: MFP-required (0x00cc)
`
	nets := ParseIWScan(out)
	byBSSID := map[string]Network{}
	for _, n := range nets {
		byBSSID[n.BSSID] = n
	}
	sixE, ok := byBSSID["aa:bb:cc:dd:ee:40"]
	if !ok {
		t.Fatal("missing Wi-Fi 6E network")
	}
	if sixE.Band != "6 GHz" || sixE.Generation != "Wi-Fi 6E (HE)" || sixE.Security.Level != "pass" {
		t.Fatalf("Wi-Fi 6E parse = band=%s gen=%s security=%+v", sixE.Band, sixE.Generation, sixE.Security)
	}
	if sixE.RSN == nil || sixE.RSN.GroupMgmtCipher != "BIP-GMAC-256" {
		t.Fatalf("Wi-Fi 6E GroupMgmtCipher = %+v", sixE.RSN)
	}
	seven, ok := byBSSID["aa:bb:cc:dd:ee:41"]
	if !ok {
		t.Fatal("missing Wi-Fi 7 network")
	}
	if seven.Generation != "Wi-Fi 7 (EHT)" || seven.Security.Level != "pass" {
		t.Fatalf("Wi-Fi 7 parse = gen=%s security=%+v", seven.Generation, seven.Security)
	}
	if seven.RSN == nil || seven.RSN.GroupMgmtCipher != "BIP-CMAC-128" {
		t.Fatalf("Wi-Fi 7 GroupMgmtCipher = %+v", seven.RSN)
	}
}

func findingByID(list []Finding, id string) (Finding, bool) {
	for _, f := range list {
		if f.ID == id {
			return f, true
		}
	}
	return Finding{}, false
}

func TestEvaluateNetworkWPA3SixGHzAndWPSRules(t *testing.T) {
	saeRSN := func(mfp string) *RSNInfo {
		return &RSNInfo{Present: true, GroupCipher: "CCMP", PairwiseCiphers: []string{"CCMP"}, AuthSuites: []string{"SAE"}, MFP: mfp}
	}
	// WPA3-SAE without MFP-required must fail (high).
	a := EvaluateNetwork(Network{SSID: "sae", Privacy: true, Band: "5 GHz", FreqMHz: 5180, Channel: 36, RSN: saeRSN("")})
	if a.Level != "fail" {
		t.Fatalf("WPA3-SAE without PMF level = %s, want fail", a.Level)
	}
	if f, ok := findingByID(a.Findings, "pmf_not_required"); !ok || f.Severity != "high" {
		t.Fatalf("WPA3-SAE without PMF finding = %+v", f)
	}
	if a := EvaluateNetwork(Network{SSID: "sae", Privacy: true, RSN: saeRSN("required")}); a.Level != "pass" {
		t.Fatalf("WPA3-SAE with PMF level = %s, want pass", a.Level)
	}
	// 6 GHz networks without SAE/OWE/Enterprise fail even with PMF required.
	rsnPSK := &RSNInfo{Present: true, GroupCipher: "CCMP", PairwiseCiphers: []string{"CCMP"}, AuthSuites: []string{"PSK"}, MFP: "required"}
	a6 := EvaluateNetwork(Network{SSID: "six", Privacy: true, Band: "6 GHz", FreqMHz: 5955, Channel: 1, RSN: rsnPSK})
	if a6.Level != "fail" {
		t.Fatalf("6 GHz PSK-only level = %s, want fail", a6.Level)
	}
	if f, ok := findingByID(a6.Findings, "pmf_not_required"); !ok || f.Severity != "high" {
		t.Fatalf("6 GHz PSK-only finding = %+v", f)
	}
	if a := EvaluateNetwork(Network{SSID: "six-sae", Privacy: true, Band: "6 GHz", FreqMHz: 5955, Channel: 1, RSN: saeRSN("required")}); a.Level != "pass" {
		t.Fatalf("6 GHz WPA3-SAE with PMF level = %s, want pass", a.Level)
	}

	// WPS severity differentiates active registrar / unlocked / locked.
	makeNet := func(info *WPSInfo) Network {
		return Network{SSID: "wps", Privacy: true, WPS: true, WPSInfo: info, RSN: rsnPSK}
	}
	locked := EvaluateNetwork(makeNet(&WPSInfo{State: "Configured", Locked: true}))
	if f, ok := findingByID(locked.Findings, "wps_enabled"); !ok || f.Severity != "low" {
		t.Fatalf("locked WPS finding = %+v", f)
	}
	if locked.Level != "pass" {
		t.Fatalf("locked WPS level = %s, want pass", locked.Level)
	}
	unlocked := EvaluateNetwork(makeNet(&WPSInfo{State: "Configured"}))
	if f, ok := findingByID(unlocked.Findings, "wps_enabled"); !ok || f.Severity != "medium" {
		t.Fatalf("unlocked WPS finding = %+v", f)
	}
	if unlocked.Level != "warn" {
		t.Fatalf("unlocked WPS level = %s, want warn", unlocked.Level)
	}
	registrar := EvaluateNetwork(makeNet(&WPSInfo{State: "Configured", SelectedRegistrar: true}))
	if f, ok := findingByID(registrar.Findings, "wps_enabled"); !ok || f.Severity != "high" {
		t.Fatalf("registrar WPS finding = %+v", f)
	}
	if registrar.Level != "fail" {
		t.Fatalf("registrar WPS level = %s, want fail", registrar.Level)
	}

	// Broad "guest"/"wifi"/"wlan" SSIDs are no longer vendor-default findings.
	for _, ssid := range []string{"Guest", "Guest-WiFi", "Corp-WiFi", "Office-WLAN"} {
		net := Network{SSID: ssid, BSSID: "aa:bb:cc:dd:ee:50", Privacy: true, RSN: rsnPSK}
		net.Security = EvaluateNetwork(net)
		for _, f := range EvaluateScan([]Network{net}) {
			if f.ID == "vendor_default_ssid" {
				t.Fatalf("SSID %q falsely flagged as vendor default", ssid)
			}
		}
	}
}

func TestScanReservesPHY(t *testing.T) {
	ResetRadioLocksForTest()
	defer ResetRadioLocksForTest()

	root := t.TempDir()
	sysRoot := filepath.Join(root, "sys")
	procRoot := filepath.Join(root, "proc")
	writeFile(t, filepath.Join(sysRoot, "class", "net", "wlxscan", "address"), "aa:bb:cc:dd:ee:60\n")
	if err := os.MkdirAll(filepath.Join(sysRoot, "class", "net", "wlxscan", "wireless"), 0o755); err != nil {
		t.Fatal(err)
	}
	withProbeRoots(t, sysRoot, procRoot)

	var scanCalls atomic.Int32
	runner := &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		switch {
		case name == "iw" && len(args) >= 3 && args[0] == "dev" && args[1] == "wlxscan" && args[2] == "info":
			return sysop.Result{Stdout: "Interface wlxscan\n\twiphy 5\n\ttype managed\n"}, nil
		case name == "iw" && len(args) >= 3 && args[0] == "dev" && args[1] == "wlxscan" && args[2] == "scan":
			scanCalls.Add(1)
			return sysop.Result{Stdout: sampleIWScan}, nil
		default:
			return sysop.Result{ExitCode: 0}, nil
		}
	}}

	release, err := ReservePHY("phy5", "monitor:wlxmon")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Scan(context.Background(), runner, Probe{}, "wlxscan"); !IsConflict(err) {
		t.Fatalf("Scan while PHY busy err = %v, want ConflictError", err)
	} else if !strings.Contains(err.Error(), "monitor:wlxmon") {
		t.Fatalf("Scan conflict missing owner: %v", err)
	}
	if scanCalls.Load() != 0 {
		t.Fatal("Scan ran iw scan despite PHY conflict")
	}
	release()

	res, err := Scan(context.Background(), runner, Probe{}, "wlxscan")
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if scanCalls.Load() != 1 || res.Count == 0 {
		t.Fatalf("scanCalls=%d count=%d", scanCalls.Load(), res.Count)
	}
	if owner, ok := PHYOwner("phy5"); ok {
		t.Fatalf("scan leaked PHY lease: %q", owner)
	}
}

func TestProbeListBusyByAndP2PRecommendation(t *testing.T) {
	ResetRadioLocksForTest()
	defer ResetRadioLocksForTest()
	release, err := ReservePHY("phy3", "ap:wlan0")
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	root := t.TempDir()
	sysRoot := filepath.Join(root, "sys")
	procRoot := filepath.Join(root, "proc")
	writeFile(t, filepath.Join(sysRoot, "class", "net", "wlxbusy", "address"), "30:b4:9e:c2:2c:32\n")
	if err := os.MkdirAll(filepath.Join(sysRoot, "class", "net", "wlxbusy", "wireless"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(sysRoot, "class", "net", "p2p-dev-1", "address"), "32:b4:9e:c2:2c:33\n")
	if err := os.MkdirAll(filepath.Join(sysRoot, "class", "net", "p2p-dev-1", "wireless"), 0o755); err != nil {
		t.Fatal(err)
	}
	runner := &testutil.FakeRunner{Responses: map[string]sysop.Result{
		"iw dev": {Stdout: "phy#3\n\tInterface p2p-dev-1\n\t\taddr 32:b4:9e:c2:2c:33\n\t\ttype P2P-device\nphy#3\n\tInterface wlxbusy\n\t\taddr 30:b4:9e:c2:2c:32\n\t\ttype managed\n"},
	}}
	res, err := Probe{Runner: runner, SysRoot: sysRoot, ProcRoot: procRoot}.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	var busy *Interface
	for i := range res.Interfaces {
		if res.Interfaces[i].Name == "wlxbusy" {
			busy = &res.Interfaces[i]
		}
	}
	if busy == nil || busy.BusyBy != "ap:wlan0" {
		t.Fatalf("BusyBy not populated: %+v", busy)
	}
	if res.Recommended != "wlxbusy" {
		t.Fatalf("Recommended = %q, want wlxbusy (skip P2P-device)", res.Recommended)
	}
}
