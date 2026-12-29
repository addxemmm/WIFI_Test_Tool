package wifi

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/config"
	"github.com/addxemmm/wifi-test-tool/internal/sysop"
	"github.com/addxemmm/wifi-test-tool/internal/testutil"
)

func assertArgs(t *testing.T, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("args = %q, want %q", got, want)
	}
}

func TestIptablesArgsShapes(t *testing.T) {
	nat := natRule{table: "nat", chain: "POSTROUTING", spec: []string{"-s", "192.168.12.0/24", "-o", "eth0", "-j", "MASQUERADE"}}
	assertArgs(t, iptablesArgs("-A", nat), []string{"-w", "-t", "nat", "-A", "POSTROUTING", "-s", "192.168.12.0/24", "-o", "eth0", "-j", "MASQUERADE"})
	assertArgs(t, iptablesArgs("-C", nat), []string{"-w", "-t", "nat", "-C", "POSTROUTING", "-s", "192.168.12.0/24", "-o", "eth0", "-j", "MASQUERADE"})
	assertArgs(t, iptablesArgs("-D", nat), []string{"-w", "-t", "nat", "-D", "POSTROUTING", "-s", "192.168.12.0/24", "-o", "eth0", "-j", "MASQUERADE"})

	filter := natRule{chain: "INPUT", spec: []string{"-i", "wlan0", "-p", "tcp", "--dport", "18080", "-j", "DROP"}}
	assertArgs(t, iptablesArgs("-A", filter), []string{"-w", "-A", "INPUT", "-i", "wlan0", "-p", "tcp", "--dport", "18080", "-j", "DROP"})
	assertArgs(t, iptablesArgs("-D", filter), []string{"-w", "-D", "INPUT", "-i", "wlan0", "-p", "tcp", "--dport", "18080", "-j", "DROP"})

	ins := natRule{chain: "INPUT", insert: true, spec: []string{"-i", "wlan0", "-p", "tcp", "--dport", "18080", "-j", "DROP"}}
	assertArgs(t, iptablesArgs("-I", ins), []string{"-w", "-I", "INPUT", "1", "-i", "wlan0", "-p", "tcp", "--dport", "18080", "-j", "DROP"})
	assertArgs(t, iptablesArgs("-A", ins), []string{"-w", "-I", "INPUT", "1", "-i", "wlan0", "-p", "tcp", "--dport", "18080", "-j", "DROP"})
	assertArgs(t, iptablesArgs("-C", ins), []string{"-w", "-C", "INPUT", "-i", "wlan0", "-p", "tcp", "--dport", "18080", "-j", "DROP"})
	assertArgs(t, iptablesArgs("-D", ins), []string{"-w", "-D", "INPUT", "-i", "wlan0", "-p", "tcp", "--dport", "18080", "-j", "DROP"})
}

func TestNeedsIPv6ControlRule(t *testing.T) {
	cases := map[string]bool{
		"0.0.0.0:18080": true,
		":18080":        true,
		"[::]:18080":    true,
		"127.0.0.1:80":  false,
		"10.0.0.5:8080": false,
		"":              false,
		"bad":           false,
	}
	for addr, want := range cases {
		if got := needsIPv6ControlRule(addr); got != want {
			t.Errorf("needsIPv6ControlRule(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestListenPortFromAddr(t *testing.T) {
	cases := map[string]int{
		"0.0.0.0:18080": 18080,
		":80":           80,
		"127.0.0.1:1":   1,
		"":              0,
		"localhost":     0,
		"0.0.0.0:0":     0,
		"0.0.0.0:70000": 0,
		"0.0.0.0:abc":   0,
	}
	for addr, want := range cases {
		if got := listenPortFromAddr(addr); got != want {
			t.Errorf("listenPortFromAddr(%q) = %d, want %d", addr, got, want)
		}
	}
}

func newRuleRunner(existing bool) *testutil.FakeRunner {
	return &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		if name == "iptables" && slices.Contains(args, "-C") {
			if existing {
				return sysop.Result{ExitCode: 0}, nil
			}
			return sysop.Result{ExitCode: 1}, nil
		}
		return sysop.Result{ExitCode: 0}, nil
	}}
}

func TestApplyAndCleanupNATArgShapes(t *testing.T) {
	runner := newRuleRunner(false)
	s := &apSession{
		cfg:        APConfig{Interface: "wlan0", ShareInterface: "eth0"},
		subnet:     "192.168.12.0/24",
		listenPort: 18080,
		runner:     runner,
	}
	_ = s.applyNAT(context.Background())

	controlCheck := []string{"-w", "-C", "INPUT", "-i", "wlan0", "-p", "tcp", "--dport", "18080", "-j", "DROP"}
	controlAdd := []string{"-w", "-I", "INPUT", "1", "-i", "wlan0", "-p", "tcp", "--dport", "18080", "-j", "DROP"}
	natCheck := []string{"-w", "-t", "nat", "-C", "POSTROUTING", "-s", "192.168.12.0/24", "-o", "eth0", "-j", "MASQUERADE"}
	natAdd := []string{"-w", "-t", "nat", "-A", "POSTROUTING", "-s", "192.168.12.0/24", "-o", "eth0", "-j", "MASQUERADE"}
	fwdInCheck := []string{"-w", "-C", "FORWARD", "-i", "wlan0", "-o", "eth0", "-j", "ACCEPT"}
	fwdInAdd := []string{"-w", "-I", "FORWARD", "1", "-i", "wlan0", "-o", "eth0", "-j", "ACCEPT"}
	fwdOutCheck := []string{"-w", "-C", "FORWARD", "-i", "eth0", "-o", "wlan0", "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"}
	fwdOutAdd := []string{"-w", "-I", "FORWARD", "1", "-i", "eth0", "-o", "wlan0", "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"}
	expected := [][]string{
		controlCheck, controlAdd,
		natCheck, natAdd,
		fwdInCheck, fwdInAdd,
		fwdOutCheck, fwdOutAdd,
	}
	if len(runner.Calls) != len(expected) {
		t.Fatalf("iptables calls = %d, want %d: %+v", len(runner.Calls), len(expected), runner.Calls)
	}
	for i, want := range expected {
		call := runner.Calls[i]
		if call.Name != "iptables" {
			t.Fatalf("call %d name = %q", i, call.Name)
		}
		assertArgs(t, call.Args, want)
	}

	before := len(runner.Calls)
	s.cleanupNAT(context.Background())
	expectedDel := [][]string{
		{"-w", "-D", "INPUT", "-i", "wlan0", "-p", "tcp", "--dport", "18080", "-j", "DROP"},
		{"-w", "-t", "nat", "-D", "POSTROUTING", "-s", "192.168.12.0/24", "-o", "eth0", "-j", "MASQUERADE"},
		{"-w", "-D", "FORWARD", "-i", "wlan0", "-o", "eth0", "-j", "ACCEPT"},
		{"-w", "-D", "FORWARD", "-i", "eth0", "-o", "wlan0", "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
	}
	added := runner.Calls[before:]
	if len(added) != len(expectedDel) {
		t.Fatalf("cleanup calls = %d, want %d: %+v", len(added), len(expectedDel), added)
	}
	for i, want := range expectedDel {
		assertArgs(t, added[i].Args, want)
	}
	if len(s.rules) != 0 {
		t.Fatalf("tracked rules not cleared: %+v", s.rules)
	}

	// Second cleanup must not delete rules twice.
	after := len(runner.Calls)
	s.cleanupNAT(context.Background())
	if len(runner.Calls) != after {
		t.Fatalf("cleanupNAT repeated deletion")
	}
}

func TestApplyNATControlRuleWithoutShareAndPreexisting(t *testing.T) {
	runner := newRuleRunner(false)
	s := &apSession{cfg: APConfig{Interface: "wlan0"}, listenPort: 18080, runner: runner}
	_ = s.applyNAT(context.Background())
	if len(runner.Calls) != 2 {
		t.Fatalf("calls = %d, want 2 (control rule check+add): %+v", len(runner.Calls), runner.Calls)
	}
	assertArgs(t, runner.Calls[0].Args, []string{"-w", "-C", "INPUT", "-i", "wlan0", "-p", "tcp", "--dport", "18080", "-j", "DROP"})
	assertArgs(t, runner.Calls[1].Args, []string{"-w", "-I", "INPUT", "1", "-i", "wlan0", "-p", "tcp", "--dport", "18080", "-j", "DROP"})
	s.cleanupNAT(context.Background())
	if len(runner.Calls) != 3 {
		t.Fatalf("calls after cleanup = %d, want 3", len(runner.Calls))
	}
	assertArgs(t, runner.Calls[2].Args, []string{"-w", "-D", "INPUT", "-i", "wlan0", "-p", "tcp", "--dport", "18080", "-j", "DROP"})

	// Rule already present: do not track it and do not delete it on cleanup.
	existing := newRuleRunner(true)
	s2 := &apSession{cfg: APConfig{Interface: "wlan0"}, listenPort: 18080, runner: existing}
	_ = s2.applyNAT(context.Background())
	if len(existing.Calls) != 1 {
		t.Fatalf("preexisting rule calls = %d, want 1 check only: %+v", len(existing.Calls), existing.Calls)
	}
	s2.cleanupNAT(context.Background())
	if len(existing.Calls) != 1 {
		t.Fatalf("preexisting rule was deleted: %+v", existing.Calls)
	}

	// No listen port: no control-plane rule at all.
	noPort := newRuleRunner(false)
	s3 := &apSession{cfg: APConfig{Interface: "wlan0"}, runner: noPort}
	_ = s3.applyNAT(context.Background())
	if len(noPort.Calls) != 0 {
		t.Fatalf("no-port calls = %+v", noPort.Calls)
	}
}

func TestApplyNATIPv6BestEffortRule(t *testing.T) {
	// ip6tables unavailable: no warning, no crash, ipv4 rule still applied.
	unavailable := &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		if name == "ip6tables" {
			return sysop.Result{ExitCode: 127, Combined: "ip6tables: not found"}, nil
		}
		if slices.Contains(args, "-C") {
			return sysop.Result{ExitCode: 1}, nil
		}
		return sysop.Result{ExitCode: 0}, nil
	}}
	s := &apSession{cfg: APConfig{Interface: "wlan0"}, listenPort: 18080, ipv6Guard: true, runner: unavailable}
	warnings := s.applyNAT(context.Background())
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings for best-effort ip6tables: %v", warnings)
	}
	spec := []string{"-i", "wlan0", "-p", "tcp", "--dport", "18080", "-j", "DROP"}
	wantCalls := [][]string{
		append([]string{"-w", "-C", "INPUT"}, spec...),
		append([]string{"-w", "-I", "INPUT", "1"}, spec...),
		append([]string{"-w", "-C", "INPUT"}, spec...),
		append([]string{"-w", "-I", "INPUT", "1"}, spec...),
	}
	if len(unavailable.Calls) != len(wantCalls) {
		t.Fatalf("calls = %d, want %d: %+v", len(unavailable.Calls), len(wantCalls), unavailable.Calls)
	}
	for i, want := range wantCalls {
		assertArgs(t, unavailable.Calls[i].Args, want)
		if wantName := map[int]string{0: "iptables", 1: "iptables", 2: "ip6tables", 3: "ip6tables"}[i]; unavailable.Calls[i].Name != wantName {
			t.Fatalf("call %d binary = %q, want %q", i, unavailable.Calls[i].Name, wantName)
		}
	}
	before := len(unavailable.Calls)
	s.cleanupNAT(context.Background())
	if len(unavailable.Calls) != before+1 {
		t.Fatalf("cleanup should only delete tracked ipv4 rule, got %+v", unavailable.Calls[before:])
	}

	// ip6tables available: rule is tracked and removed on cleanup.
	available := &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		if slices.Contains(args, "-C") {
			return sysop.Result{ExitCode: 1}, nil
		}
		return sysop.Result{ExitCode: 0}, nil
	}}
	s2 := &apSession{cfg: APConfig{Interface: "wlan0"}, listenPort: 18080, ipv6Guard: true, runner: available}
	_ = s2.applyNAT(context.Background())
	s2.cleanupNAT(context.Background())
	if len(available.Calls) != 6 {
		t.Fatalf("calls = %d, want 6: %+v", len(available.Calls), available.Calls)
	}
	if available.Calls[4].Name != "iptables" || !slices.Equal(available.Calls[4].Args, append([]string{"-w", "-D", "INPUT"}, spec...)) {
		t.Fatalf("iptables cleanup call wrong: %+v", available.Calls[4])
	}
	if available.Calls[5].Name != "ip6tables" || !slices.Equal(available.Calls[5].Args, append([]string{"-w", "-D", "INPUT"}, spec...)) {
		t.Fatalf("ip6tables cleanup call wrong: %+v", available.Calls[5])
	}
}

func TestCleanupInterfaceResetsManagedWhenDown(t *testing.T) {
	runner := &testutil.FakeRunner{}
	s := &apSession{cfg: APConfig{Interface: "wlxusb"}, origState: "down", runner: runner}
	s.cleanupInterface(context.Background())
	want := []struct {
		name string
		args []string
	}{
		{"ip", []string{"addr", "flush", "dev", "wlxusb"}},
		{"ip", []string{"link", "set", "dev", "wlxusb", "down"}},
		{"iw", []string{"dev", "wlxusb", "set", "type", "managed"}},
	}
	if len(runner.Calls) != len(want) {
		t.Fatalf("down cleanup calls = %d, want %d: %+v", len(runner.Calls), len(want), runner.Calls)
	}
	for i, w := range want {
		if runner.Calls[i].Name != w.name {
			t.Fatalf("call %d name = %q, want %q", i, runner.Calls[i].Name, w.name)
		}
		assertArgs(t, runner.Calls[i].Args, w.args)
	}

	upRunner := &testutil.FakeRunner{}
	sUp := &apSession{cfg: APConfig{Interface: "wlxusb"}, origState: "up", runner: upRunner}
	sUp.cleanupInterface(context.Background())
	if len(upRunner.Calls) != 4 || upRunner.Calls[3].Name != "ip" ||
		!slices.Equal(upRunner.Calls[3].Args, []string{"link", "set", "dev", "wlxusb", "up"}) {
		t.Fatalf("up cleanup calls wrong: %+v", upRunner.Calls)
	}
}

func TestConfigureInterfaceBestEffortSteps(t *testing.T) {
	runner := &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		switch {
		case name == "iw" && slices.Contains(args, "managed"):
			return sysop.Result{ExitCode: 2, Combined: "iw: invalid argument"}, nil
		case name == "ip" && slices.Contains(args, "flush"):
			return sysop.Result{ExitCode: 2, Combined: "ip: cannot flush"}, nil
		default:
			return sysop.Result{ExitCode: 0}, nil
		}
	}}
	m := NewAPManager(config.Config{}, runner)
	if err := m.configureInterface(context.Background(), "wlan0", "192.168.12.1/24"); err != nil {
		t.Fatalf("configureInterface failed on best-effort step: %v", err)
	}
	want := [][]string{
		{"link", "set", "dev", "wlan0", "down"},
		{"dev", "wlan0", "set", "type", "managed"},
		{"addr", "flush", "dev", "wlan0"},
		{"addr", "add", "192.168.12.1/24", "dev", "wlan0"},
		{"link", "set", "dev", "wlan0", "up"},
	}
	if len(runner.Calls) != len(want) {
		t.Fatalf("calls = %d, want %d: %+v", len(runner.Calls), len(want), runner.Calls)
	}
	for i, w := range want {
		assertArgs(t, runner.Calls[i].Args, w)
	}

	// Required step failure must abort with an error.
	failing := &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		if name == "ip" && slices.Contains(args, "add") {
			return sysop.Result{ExitCode: 2, Combined: "ip: RTNETLINK answers: File exists"}, nil
		}
		return sysop.Result{ExitCode: 0}, nil
	}}
	m2 := NewAPManager(config.Config{}, failing)
	err := m2.configureInterface(context.Background(), "wlan0", "192.168.12.1/24")
	if err == nil || !strings.Contains(err.Error(), "ip addr add") {
		t.Fatalf("required step failure err = %v", err)
	}
}

func TestPortalStartDoesNotKillNormalAP(t *testing.T) {
	runner := &testutil.FakeRunner{}
	ap := NewAPManager(config.Config{}, runner)
	sess := &apSession{
		cfg:         APConfig{Interface: "wlxnormal", SSID: "NormalAP"},
		hostapd:     &exec.Cmd{},
		hostapdDone: make(chan struct{}),
		dnsmasqDone: make(chan struct{}),
	}
	ap.cur = sess
	if !ap.IsRunning() || !ap.Running() || ap.CurrentInterface() != "wlxnormal" {
		t.Fatalf("fabricated AP session not running: running=%v iface=%q", ap.Running(), ap.CurrentInterface())
	}
	portal := NewPortalManager(ap, config.Config{})
	if portal.IsActive() {
		t.Fatal("new portal manager must not be active")
	}
	req := PhishingRequest{Interface: "wlan0", SSID: "FreeWiFi", Template: "wifi-auth", Band: "2.4", Channel: 6}
	_, err := portal.Start(context.Background(), req)
	if !IsConflict(err) {
		t.Fatalf("Start err = %v, want ConflictError", err)
	}
	if !ap.IsRunning() || ap.cur != sess {
		t.Fatal("normal AP was stopped by portal Start")
	}
	sess.mu.Lock()
	stopping := sess.stopping
	sess.mu.Unlock()
	if stopping {
		t.Fatal("normal AP session was marked stopping")
	}
	if portal.IsActive() {
		t.Fatal("failed portal start marked itself active")
	}
}

func TestPortalStatusLockedPreservesError(t *testing.T) {
	ap := NewAPManager(config.Config{}, &testutil.FakeRunner{})
	req := PhishingRequest{Interface: "wlan0", SSID: "FreeWiFi", Template: "wifi-auth", Band: "2.4", Channel: 6}
	p := &PortalManager{
		ap:  ap,
		req: &req,
		srv: &http.Server{},
		url: "http://192.168.12.1",
		at:  time.Now(),
	}
	st := p.status(context.Background())
	if st.State != "error" || st.Running {
		t.Fatalf("status after AP exit = %+v, want state=error", st)
	}
	if st.Error == "" {
		t.Fatal("error message missing")
	}
	if p.srv != nil {
		t.Fatal("portal server not closed after AP exit")
	}
	st = p.status(context.Background())
	if st.State != "error" || st.Error == "" {
		t.Fatalf("error state not preserved: %+v", st)
	}
}

func TestPortalIsActiveReconcilesDeadAP(t *testing.T) {
	ap := NewAPManager(config.Config{}, &testutil.FakeRunner{})
	req := PhishingRequest{Interface: "wlan0", SSID: "FreeWiFi", Template: "wifi-auth", Band: "2.4", Channel: 6}
	p := &PortalManager{
		ap:     ap,
		active: true,
		req:    &req,
		srv:    &http.Server{},
		url:    "http://192.168.12.1",
		at:     time.Now(),
	}
	if p.IsActive() {
		t.Fatal("IsActive should reconcile to false when AP is not running")
	}
	if p.active || p.srv != nil {
		t.Fatalf("IsActive did not release state: active=%v srv=%v", p.active, p.srv)
	}
	st := p.status(context.Background())
	if st.State != "error" || st.Error == "" {
		t.Fatalf("status after IsActive reconcile = %+v", st)
	}
}

func TestRenderPortalPageHeadingFallback(t *testing.T) {
	page := RenderPortalPage("wifi-auth", "TestNet", "")
	if !strings.Contains(page, "<h1>Wi-Fi 认证</h1>") {
		t.Fatalf("h1 fallback missing: %s", page)
	}
	if !strings.Contains(page, "<title>Wi-Fi 认证</title>") {
		t.Fatalf("title fallback missing: %s", page)
	}
	if strings.Contains(page, "<h1></h1>") {
		t.Fatal("empty h1 rendered")
	}
	page = RenderPortalPage("firmware-upgrade", "TestNet", "Router <Upgrade>")
	if !strings.Contains(page, "<h1>Router &lt;Upgrade&gt;</h1>") {
		t.Fatalf("escaped custom heading missing: %s", page)
	}
	if strings.Contains(page, "<h1>Router <Upgrade></h1>") {
		t.Fatal("custom heading was not escaped")
	}
	page = RenderPortalPage("unknown-template", "TestNet", "")
	if !strings.Contains(page, "<h1>Wi-Fi 认证</h1>") {
		t.Fatalf("unknown template heading fallback missing: %s", page)
	}
}

func TestReservePHYConflictAndIdempotentRelease(t *testing.T) {
	ResetRadioLocksForTest()
	defer ResetRadioLocksForTest()

	release, err := ReservePHY("phy0", "ap:wlan0")
	if err != nil {
		t.Fatalf("ReservePHY: %v", err)
	}
	if owner, ok := PHYOwner("phy0"); !ok || owner != "ap:wlan0" {
		t.Fatalf("PHYOwner = %q,%v", owner, ok)
	}
	if _, err := ReservePHY("phy0", "monitor:wlan0"); !IsConflict(err) {
		t.Fatalf("conflicting ReservePHY err = %v, want ConflictError", err)
	} else if !strings.Contains(err.Error(), "ap:wlan0") {
		t.Fatalf("conflict message missing current owner: %v", err)
	}
	release()
	release()
	if owner, ok := PHYOwner("phy0"); ok {
		t.Fatalf("lease not released: owner=%q", owner)
	}
	if _, err := ReservePHY("", "x"); !IsUnsupported(err) {
		t.Fatalf("empty phy err = %v, want UnsupportedError", err)
	}
	release2, err := ReservePHY("phy0", "monitor:wlan0")
	if err != nil {
		t.Fatalf("ReservePHY after release: %v", err)
	}
	if owner, ok := PHYOwner("phy0"); !ok || owner != "monitor:wlan0" {
		t.Fatalf("PHYOwner after re-reserve = %q,%v", owner, ok)
	}
	release2()
	if _, ok := PHYOwner("phy0"); ok {
		t.Fatal("second lease not released")
	}
}

func TestResolvePHYFallbackAndErrors(t *testing.T) {
	runner := &testutil.FakeRunner{Responses: map[string]sysop.Result{
		"iw dev wlxtest0 info": {Stdout: "Interface wlxtest0\n\twiphy 3\n\ttype managed\n"},
	}}
	phy, err := ResolvePHY(context.Background(), runner, "wlxtest0")
	if err != nil || phy != "phy3" {
		t.Fatalf("ResolvePHY = %q,%v want phy3", phy, err)
	}
	bad := &testutil.FakeRunner{Responses: map[string]sysop.Result{
		"iw dev wlxtest0 info": {ExitCode: 1, Combined: "command failed: No such device (-19)"},
	}}
	if _, err := ResolvePHY(context.Background(), bad, "wlxtest0"); !IsUnsupported(err) {
		t.Fatalf("ResolvePHY err = %v, want UnsupportedError", err)
	}
}

func TestAcquireMonitorLeaseAndCloseOnce(t *testing.T) {
	ResetRadioLocksForTest()
	defer ResetRadioLocksForTest()

	runner := &testutil.FakeRunner{Handler: func(name string, args []string) (sysop.Result, error) {
		if name == "iw" && len(args) >= 3 && args[0] == "dev" && args[2] == "info" {
			return sysop.Result{Stdout: "Interface " + args[1] + "\n\twiphy 7\n"}, nil
		}
		return sysop.Result{ExitCode: 0}, nil
	}}
	mon, err := AcquireMonitor(context.Background(), runner, "wlxmon")
	if err != nil {
		t.Fatalf("AcquireMonitor: %v", err)
	}
	if mon.Phy != "phy7" || mon.Base != "wlxmon" || mon.Name == "" {
		t.Fatalf("monitor = %+v", mon)
	}
	if owner, ok := PHYOwner("phy7"); !ok || owner != "monitor:wlxmon" {
		t.Fatalf("PHYOwner = %q,%v", owner, ok)
	}
	mon.Close()
	mon.Close()
	if owner, ok := PHYOwner("phy7"); ok {
		t.Fatalf("monitor close leaked PHY lease: owner=%q", owner)
	}
	delCalls := 0
	for _, c := range runner.Calls {
		if c.Name == "iw" && len(c.Args) >= 3 && c.Args[0] == "dev" && c.Args[2] == "del" {
			delCalls++
		}
	}
	if delCalls != 1 {
		t.Fatalf("monitor interface deleted %d times, want 1", delCalls)
	}
}

// startBlockingRunner blocks the first interface-down step until its context
// is canceled, emulating a slow configure step during Start.
type startBlockingRunner struct {
	mu      sync.Mutex
	calls   []string
	signal  chan struct{}
	once    sync.Once
	reached bool
}

func (r *startBlockingRunner) LookPath(name string) (string, error) { return "/usr/bin/" + name, nil }

func (r *startBlockingRunner) Run(ctx context.Context, timeout time.Duration, env []string, name string, args ...string) (sysop.Result, error) {
	joined := name + " " + strings.Join(args, " ")
	r.mu.Lock()
	r.calls = append(r.calls, joined)
	r.mu.Unlock()
	if name == "iw" && len(args) >= 3 && args[0] == "dev" && args[1] == "wlxrace" && args[2] == "info" {
		return sysop.Result{Stdout: "Interface wlxrace\n\twiphy 0\n"}, nil
	}
	if name == "ip" && strings.Join(args, " ") == "link set dev wlxrace down" {
		r.once.Do(func() {
			r.reached = true
			close(r.signal)
		})
		select {
		case <-ctx.Done():
			return sysop.Result{ExitCode: -1}, ctx.Err()
		default:
			return sysop.Result{ExitCode: 0}, nil
		}
	}
	return sysop.Result{ExitCode: 0}, nil
}

func TestAPStartShutdownRaceSafety(t *testing.T) {
	ResetRadioLocksForTest()
	defer ResetRadioLocksForTest()

	root := t.TempDir()
	sysRoot := filepath.Join(root, "sys")
	procRoot := filepath.Join(root, "proc")
	writeFile(t, filepath.Join(sysRoot, "class", "net", "wlxrace", "address"), "aa:bb:cc:dd:ee:ff\n")
	if err := os.MkdirAll(filepath.Join(sysRoot, "class", "net", "wlxrace", "wireless"), 0o755); err != nil {
		t.Fatal(err)
	}
	withProbeRoots(t, sysRoot, procRoot)

	cfg := config.Config{
		RunDir:        filepath.Join(root, "run"),
		ListenAddr:    "127.0.0.1:18080",
		HostapdBin:    "hostapd",
		DnsmasqBin:    "dnsmasq",
		HostapdCliBin: "hostapd_cli",
		APNet: config.APNetConfig{
			IP:        "192.168.12.1",
			Prefix:    24,
			Netmask:   "255.255.255.0",
			DHCPStart: "192.168.12.10",
			DHCPEnd:   "192.168.12.200",
		},
	}
	runner := &startBlockingRunner{signal: make(chan struct{})}
	ap := NewAPManager(cfg, runner)

	errCh := make(chan error, 1)
	go func() {
		_, err := ap.Start(context.Background(), APConfig{
			Interface: "wlxrace",
			SSID:      "RaceAP",
			Band:      "2.4",
			Channel:   6,
			Force:     true,
		})
		errCh <- err
	}()
	select {
	case <-runner.signal:
	case <-time.After(3 * time.Second):
		t.Fatal("Start did not reach interface configuration")
	}
	if owner, ok := PHYOwner("phy0"); !ok || owner != "ap:wlxrace" {
		t.Fatalf("expected PHY lease held during start, got %q,%v", owner, ok)
	}

	shutdownDone := make(chan struct{})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		ap.Shutdown(ctx)
		close(shutdownDone)
	}()
	select {
	case <-shutdownDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Shutdown hung waiting for in-flight Start")
	}
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("in-flight Start should fail after Shutdown")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Start did not return after Shutdown")
	}
	if owner, ok := PHYOwner("phy0"); ok {
		t.Fatalf("PHY lease leaked after aborted start: owner=%q", owner)
	}
	if ap.IsRunning() {
		t.Fatal("AP reported running after aborted start")
	}
}
