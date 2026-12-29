package wifi

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/config"
	"github.com/addxemmm/wifi-test-tool/internal/sysop"
)

// APConfig describes a hotspot request.
type APConfig struct {
	Interface      string `json:"interface"`
	SSID           string `json:"ssid"`
	Password       string `json:"password,omitempty"`
	Channel        int    `json:"channel"`
	Band           string `json:"band"`
	Hidden         bool   `json:"hidden"`
	Isolate        bool   `json:"isolate"`
	ShareInterface string `json:"share_interface,omitempty"`
	Force          bool   `json:"force,omitempty"`
}

// APConfigPublic is the sanitized hotspot configuration (no password).
type APConfigPublic struct {
	Interface      string `json:"interface"`
	SSID           string `json:"ssid"`
	Channel        int    `json:"channel"`
	Band           string `json:"band"`
	Hidden         bool   `json:"hidden"`
	Isolate        bool   `json:"isolate"`
	ShareInterface string `json:"share_interface,omitempty"`
	HasPassword    bool   `json:"has_password"`
}

// Client is a station associated to the hotspot.
type Client struct {
	MAC              string `json:"mac"`
	IP               string `json:"ip,omitempty"`
	Hostname         string `json:"hostname,omitempty"`
	Signal           int    `json:"signal,omitempty"`
	ConnectedSeconds int    `json:"connected_seconds,omitempty"`
	Flags            string `json:"flags,omitempty"`
}

// APStatus is the observable state of the hotspot engine.
type APStatus struct {
	Running  bool            `json:"running"`
	State    string          `json:"state"` // stopped | running | error
	Config   *APConfigPublic `json:"config,omitempty"`
	BSSID    string          `json:"bssid,omitempty"`
	Since    *time.Time      `json:"since,omitempty"`
	Clients  []Client        `json:"clients"`
	Warnings []string        `json:"warnings,omitempty"`
	Error    string          `json:"error,omitempty"`
	LogTail  string          `json:"log_tail,omitempty"`
}

// APManager owns the single hotspot session of this process.
type APManager struct {
	cfg         config.Config
	runner      sysop.Runner
	probe       Probe
	mu          sync.Mutex
	cur         *apSession
	starting    bool
	closed      bool
	startDone   chan struct{}
	startCancel context.CancelFunc
}

// natRule is one structured iptables rule. An empty table means the default
// filter table. insert puts the rule at the head of the chain (-I <chain> 1)
// instead of appending (-A <chain>) so UFW/Docker rules cannot bypass it.
type natRule struct {
	bin        string // "iptables" (default) or "ip6tables"
	table      string
	chain      string
	spec       []string
	insert     bool
	bestEffort bool
}

func (r natRule) binary() string {
	if r.bin != "" {
		return r.bin
	}
	return "iptables"
}

// iptablesArgs builds the argument vector for an iptables operation. Check
// (-C) and delete (-D) never include the insert position index.
func iptablesArgs(op string, r natRule) []string {
	args := []string{"-w"}
	if r.table != "" {
		args = append(args, "-t", r.table)
	}
	switch op {
	case "-I":
		args = append(args, "-I", r.chain, "1")
	case "-A":
		if r.insert {
			args = append(args, "-I", r.chain, "1")
		} else {
			args = append(args, "-A", r.chain)
		}
	default:
		args = append(args, op, r.chain)
	}
	args = append(args, r.spec...)
	return args
}

// needsIPv6ControlRule reports whether ListenAddr may accept IPv6 connections
// and therefore needs an ip6tables guard too. A specific non-wildcard IPv4
// host is strictly IPv4-only; empty, 0.0.0.0, :: and [::] are treated as
// reachable over IPv6.
func needsIPv6ControlRule(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		return ip.Equal(net.IPv4zero)
	}
	return true
}

// listenPortFromAddr extracts a numeric TCP port from a host:port listen
// address. It returns 0 when the address has no usable port.
func listenPortFromAddr(addr string) int {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return 0
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return 0
	}
	return port
}

// NewAPManager creates a hotspot manager.
func NewAPManager(cfg config.Config, runner sysop.Runner) *APManager {
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	return &APManager{cfg: cfg, runner: runner, probe: Probe{Runner: runner}}
}

type apSession struct {
	cfg           APConfig
	resolvedBand  string
	channel       int
	subnet        string
	bssid         string
	origState     string
	runDir        string
	hostapdConf   string
	dnsmasqConf   string
	hostapdLog    string
	dnsmasqLog    string
	hostapdCliBin string
	hostapd       *exec.Cmd
	dnsmasq       *exec.Cmd
	hostapdDone   chan struct{}
	dnsmasqDone   chan struct{}
	started       time.Time
	runner        sysop.Runner
	warnings      []string
	listenPort    int
	ipv6Guard     bool
	rules         []natRule
	releasePHY    func()
	cleanupOnce   sync.Once

	mu       sync.Mutex
	stopping bool
	exited   bool
	errMsg   string
	cleaned  bool
	logFiles []*os.File
}

var (
	signalRe        = regexp.MustCompile(`signal=\s*(-?\d+)`)
	connectedTimeRe = regexp.MustCompile(`connected_time=(\d+)`)
)

// Start launches a standard hotspot (WPA2-PSK when password is set, else open).
func (m *APManager) Start(ctx context.Context, cfg APConfig) (APStatus, error) {
	return m.start(ctx, cfg, "")
}

// StartCaptive launches an open hotspot whose DNS redirects all names to the
// hotspot IP, for captive-portal based phishing tests.
func (m *APManager) StartCaptive(ctx context.Context, cfg APConfig) (APStatus, error) {
	cfg.Password = ""
	return m.start(ctx, cfg, m.cfg.APNet.IP)
}

func (m *APManager) start(ctx context.Context, cfg APConfig, wildcardIP string) (APStatus, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return APStatus{}, &ConflictError{Message: "hotspot manager is shutting down"}
	}
	if m.starting {
		m.mu.Unlock()
		return APStatus{}, &ConflictError{Message: "a hotspot start is already in progress"}
	}
	var old *apSession
	if m.cur != nil {
		if m.cur.alive() {
			iface := m.cur.cfg.Interface
			m.mu.Unlock()
			return APStatus{}, &ConflictError{Message: fmt.Sprintf("a hotspot is already running on %s", iface)}
		}
		old = m.cur
		m.cur = nil
	}
	startCtx, startCancel := context.WithCancel(ctx)
	startDone := make(chan struct{})
	m.starting = true
	m.startCancel = startCancel
	m.startDone = startDone
	m.mu.Unlock()
	defer func() {
		startCancel()
		m.mu.Lock()
		m.starting = false
		m.startDone = nil
		m.startCancel = nil
		close(startDone)
		m.mu.Unlock()
	}()
	if old != nil {
		old.stop(context.Background())
	}
	canceled := func() error {
		if err := startCtx.Err(); err != nil {
			return err
		}
		m.mu.Lock()
		closed := m.closed
		m.mu.Unlock()
		if closed {
			return &ConflictError{Message: "hotspot manager is shutting down"}
		}
		return nil
	}
	if err := canceled(); err != nil {
		return APStatus{}, err
	}
	if err := ValidateAPConfigForStart(cfg, wildcardIP != ""); err != nil {
		return APStatus{}, err
	}
	band, channel, hwMode, err := NormalizeAPBandChannel(cfg.Band, cfg.Channel)
	if err != nil {
		return APStatus{}, err
	}
	cfg.Band, cfg.Channel = band, channel
	if cfg.ShareInterface != "" {
		if err := ValidateInterfaceName(cfg.ShareInterface); err != nil {
			return APStatus{}, &ValidationError{Field: "share_interface", Message: "invalid uplink interface name"}
		}
		if cfg.ShareInterface == cfg.Interface {
			return APStatus{}, &ValidationError{Field: "share_interface", Message: "uplink interface must differ from hotspot interface"}
		}
	}
	info, err := m.probe.GetInterface(startCtx, cfg.Interface)
	if err != nil {
		return APStatus{}, err
	}
	if info.IsUplink && !cfg.Force {
		return APStatus{}, &ConflictError{Message: fmt.Sprintf("interface %s carries the default route; switching it to AP mode may drop the management connection (set force=true to override)", cfg.Interface)}
	}

	if err := canceled(); err != nil {
		return APStatus{}, err
	}
	phy, err := ResolvePHY(startCtx, m.runner, cfg.Interface)
	if err != nil {
		return APStatus{}, err
	}
	owner := "ap:" + cfg.Interface
	if wildcardIP != "" {
		owner = "phishing:" + cfg.Interface
	}
	releasePHY, err := ReservePHY(phy, owner)
	if err != nil {
		return APStatus{}, err
	}
	started := false
	defer func() {
		if !started {
			releasePHY()
		}
	}()

	runDir := filepath.Join(m.cfg.RunDir, "ap")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		return APStatus{}, fmt.Errorf("create runtime dir: %w", err)
	}
	_ = os.RemoveAll(filepath.Join(runDir, "hostapd"))
	_ = os.Remove(filepath.Join(runDir, "dnsmasq.leases"))
	_ = os.Remove(filepath.Join(runDir, "dnsmasq.pid"))

	hostapdConf := filepath.Join(runDir, "hostapd.conf")
	dnsmasqConf := filepath.Join(runDir, "dnsmasq.conf")
	if err := os.WriteFile(hostapdConf, []byte(renderHostapdConfig(cfg, hwMode, runDir)), 0o644); err != nil {
		return APStatus{}, fmt.Errorf("write hostapd.conf: %w", err)
	}
	if err := os.WriteFile(dnsmasqConf, []byte(renderDnsmasqConfig(cfg, m.cfg.APNet, wildcardIP, runDir)), 0o644); err != nil {
		return APStatus{}, fmt.Errorf("write dnsmasq.conf: %w", err)
	}

	if err := canceled(); err != nil {
		return APStatus{}, err
	}
	ipCIDR := fmt.Sprintf("%s/%d", m.cfg.APNet.IP, m.cfg.APNet.Prefix)
	if err := m.configureInterface(startCtx, cfg.Interface, ipCIDR); err != nil {
		m.restoreInterface(context.Background(), cfg.Interface, info.State, ipCIDR)
		return APStatus{}, err
	}
	if err := canceled(); err != nil {
		m.restoreInterface(context.Background(), cfg.Interface, info.State, ipCIDR)
		return APStatus{}, err
	}

	port := listenPortFromAddr(m.cfg.ListenAddr)
	sess := &apSession{
		cfg:           cfg,
		resolvedBand:  band,
		channel:       channel,
		subnet:        apNetworkCIDR(m.cfg.APNet.IP, m.cfg.APNet.Prefix),
		bssid:         info.MAC,
		origState:     info.State,
		runDir:        runDir,
		hostapdConf:   hostapdConf,
		dnsmasqConf:   dnsmasqConf,
		hostapdLog:    filepath.Join(runDir, "hostapd.log"),
		dnsmasqLog:    filepath.Join(runDir, "dnsmasq.log"),
		hostapdCliBin: m.cfg.HostapdCliBin,
		started:       time.Now(),
		runner:        m.runner,
		listenPort:    port,
		ipv6Guard:     port > 0 && needsIPv6ControlRule(m.cfg.ListenAddr),
		releasePHY:    releasePHY,
	}

	fail := func(cause error) (APStatus, error) {
		sess.stop(context.Background())
		return APStatus{State: "error", Error: cause.Error(), Clients: []Client{}}, cause
	}

	hpLog, err := os.OpenFile(sess.hostapdLog, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return fail(fmt.Errorf("open hostapd log: %w", err))
	}
	sess.mu.Lock()
	sess.logFiles = append(sess.logFiles, hpLog)
	sess.mu.Unlock()
	hp := sysop.NewManagedCommand(m.cfg.HostapdBin, hostapdConf)
	hp.Env = append(os.Environ(), "TERM=dumb")
	hp.Stdout, hp.Stderr = hpLog, hpLog
	if err := hp.Start(); err != nil {
		return fail(fmt.Errorf("start hostapd: %w", err))
	}
	hpDone := make(chan struct{})
	sess.mu.Lock()
	sess.hostapd = hp
	sess.hostapdDone = hpDone
	sess.mu.Unlock()
	go func() {
		waitErr := hp.Wait()
		close(hpDone)
		sess.markExited("hostapd", waitErr)
	}()

	if err := sess.waitHostapd(startCtx, 10*time.Second); err != nil {
		return fail(err)
	}

	dsLog, err := os.OpenFile(sess.dnsmasqLog, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return fail(fmt.Errorf("open dnsmasq log: %w", err))
	}
	sess.mu.Lock()
	sess.logFiles = append(sess.logFiles, dsLog)
	sess.mu.Unlock()
	ds := sysop.NewManagedCommand(m.cfg.DnsmasqBin, "--conf-file="+dnsmasqConf, "--keep-in-foreground")
	ds.Stdout, ds.Stderr = dsLog, dsLog
	if err := ds.Start(); err != nil {
		return fail(fmt.Errorf("start dnsmasq: %w", err))
	}
	dsDone := make(chan struct{})
	sess.mu.Lock()
	sess.dnsmasq = ds
	sess.dnsmasqDone = dsDone
	sess.mu.Unlock()
	go func() {
		waitErr := ds.Wait()
		close(dsDone)
		sess.markExited("dnsmasq", waitErr)
	}()
	select {
	case <-dsDone:
		return fail(fmt.Errorf("dnsmasq exited during startup: %s", sess.tail()))
	case <-time.After(350 * time.Millisecond):
	case <-startCtx.Done():
		return fail(startCtx.Err())
	}

	if err := canceled(); err != nil {
		return fail(err)
	}
	warnings := sess.applyNAT(context.Background())
	sess.mu.Lock()
	sess.warnings = append(sess.warnings, warnings...)
	sess.mu.Unlock()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return fail(&ConflictError{Message: "hotspot manager is shutting down"})
	}
	if startCtx.Err() != nil {
		err := startCtx.Err()
		m.mu.Unlock()
		return fail(err)
	}
	m.cur = sess
	started = true
	m.mu.Unlock()
	return sess.status(context.Background()), nil
}

type ifaceStep struct {
	args       []string
	bestEffort bool
}

func (m *APManager) configureInterface(ctx context.Context, iface, ipCIDR string) error {
	steps := []ifaceStep{
		{args: []string{"ip", "link", "set", "dev", iface, "down"}},
		// Switching the interface back to managed and flushing addresses are
		// best-effort: some drivers refuse type changes while down.
		{args: []string{"iw", "dev", iface, "set", "type", "managed"}, bestEffort: true},
		{args: []string{"ip", "addr", "flush", "dev", iface}, bestEffort: true},
		{args: []string{"ip", "addr", "add", ipCIDR, "dev", iface}},
		{args: []string{"ip", "link", "set", "dev", iface, "up"}},
	}
	for _, step := range steps {
		cmdStr := sysop.FormatCommand(step.args[0], step.args[1:]...)
		res, err := m.runner.Run(ctx, 5*time.Second, nil, step.args[0], step.args[1:]...)
		if err != nil {
			if step.bestEffort {
				continue
			}
			return fmt.Errorf("configure interface %s (%s): %w", iface, cmdStr, err)
		}
		if res.OK() || step.bestEffort {
			continue
		}
		return fmt.Errorf("configure interface %s (%s): %s", iface, cmdStr, strings.TrimSpace(sysop.TailLines(res.Combined, 3)))
	}
	return nil
}

// waitForStart waits for an in-flight start() to finish, or until ctx ends.
func (m *APManager) waitForStart(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		m.mu.Lock()
		done := m.startDone
		m.mu.Unlock()
		if done == nil {
			return
		}
		select {
		case <-done:
		case <-ctx.Done():
			return
		}
	}
}

// Stop terminates the active hotspot (no-op when stopped). It cancels and
// waits for any in-flight start before stopping the published session.
func (m *APManager) Stop(ctx context.Context) APStatus {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	cancelStart := m.startCancel
	m.mu.Unlock()
	if cancelStart != nil {
		cancelStart()
	}
	m.waitForStart(ctx)
	m.mu.Lock()
	s := m.cur
	m.cur = nil
	m.mu.Unlock()
	if s != nil {
		s.stop(ctx)
	}
	return APStatus{State: "stopped", Clients: []Client{}}
}

// Shutdown stops any active hotspot and rejects future starts. Any in-flight
// start observes the cancellation, cleans up and finishes before return.
func (m *APManager) Shutdown(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	m.closed = true
	cancelStart := m.startCancel
	m.mu.Unlock()
	if cancelStart != nil {
		cancelStart()
	}
	m.waitForStart(ctx)
	m.mu.Lock()
	s := m.cur
	m.cur = nil
	m.mu.Unlock()
	if s != nil {
		s.stop(ctx)
	}
}

// Status returns the current hotspot state.
func (m *APManager) Status(ctx context.Context) APStatus {
	m.mu.Lock()
	s := m.cur
	if s == nil {
		m.mu.Unlock()
		return APStatus{State: "stopped", Clients: []Client{}}
	}
	m.mu.Unlock()
	return s.status(ctx)
}

// Running reports whether a hotspot session is alive. It is lock-only and
// never forks hostapd_cli.
func (m *APManager) Running() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cur != nil && m.cur.alive()
}

// IsRunning is a fast lock-only running check for callers such as the portal
// manager. It never forks hostapd_cli.
func (m *APManager) IsRunning() bool { return m.Running() }

// CurrentInterface returns the interface used by the active hotspot, if any.
// It is lock-only and never forks hostapd_cli.
func (m *APManager) CurrentInterface() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cur != nil && m.cur.alive() {
		return m.cur.cfg.Interface
	}
	return ""
}

// ValidateAPConfigForStart validates hotspot configuration fields.
func ValidateAPConfigForStart(cfg APConfig, openOnly bool) error {
	if err := ValidateInterfaceName(cfg.Interface); err != nil {
		return err
	}
	if err := ValidateSSID(cfg.SSID); err != nil {
		return err
	}
	if openOnly {
		if cfg.Password != "" {
			return &ValidationError{Field: "password", Message: "captive portal hotspot is open; password is not supported"}
		}
	} else if err := ValidateWifiPassword(cfg.Password); err != nil {
		return err
	}
	if cfg.ShareInterface != "" {
		if err := ValidateInterfaceName(cfg.ShareInterface); err != nil {
			return &ValidationError{Field: "share_interface", Message: "invalid uplink interface name"}
		}
	}
	_, _, _, err := NormalizeAPBandChannel(cfg.Band, cfg.Channel)
	return err
}

func renderHostapdConfig(cfg APConfig, hwMode, runDir string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "interface=%s\n", cfg.Interface)
	b.WriteString("driver=nl80211\n")
	fmt.Fprintf(&b, "ctrl_interface=%s\n", filepath.Join(runDir, "hostapd"))
	b.WriteString("ctrl_interface_group=0\n")
	fmt.Fprintf(&b, "ssid=%s\n", cfg.SSID)
	b.WriteString("utf8_ssid=1\n")
	b.WriteString("wmm_enabled=1\n")
	b.WriteString("macaddr_acl=0\n")
	b.WriteString("auth_algs=1\n")
	fmt.Fprintf(&b, "ignore_broadcast_ssid=%d\n", boolInt(cfg.Hidden))
	fmt.Fprintf(&b, "ap_isolate=%d\n", boolInt(cfg.Isolate))
	fmt.Fprintf(&b, "hw_mode=%s\n", hwMode)
	fmt.Fprintf(&b, "channel=%d\n", cfg.Channel)
	b.WriteString("ieee80211n=1\n")
	if cfg.Password != "" {
		b.WriteString("wpa=2\n")
		b.WriteString("wpa_key_mgmt=WPA-PSK\n")
		b.WriteString("rsn_pairwise=CCMP\n")
		fmt.Fprintf(&b, "wpa_passphrase=%s\n", cfg.Password)
	}
	return b.String()
}

func renderDnsmasqConfig(cfg APConfig, netCfg config.APNetConfig, wildcardIP, runDir string) string {
	var b strings.Builder
	b.WriteString("bind-interfaces\n")
	fmt.Fprintf(&b, "interface=%s\n", cfg.Interface)
	fmt.Fprintf(&b, "listen-address=%s\n", netCfg.IP)
	fmt.Fprintf(&b, "dhcp-range=%s,%s,%s,12h\n", netCfg.DHCPStart, netCfg.DHCPEnd, netCfg.Netmask)
	fmt.Fprintf(&b, "dhcp-option=3,%s\n", netCfg.IP)
	fmt.Fprintf(&b, "dhcp-option=6,%s\n", netCfg.IP)
	fmt.Fprintf(&b, "dhcp-leasefile=%s\n", filepath.Join(runDir, "dnsmasq.leases"))
	fmt.Fprintf(&b, "pid-file=%s\n", filepath.Join(runDir, "dnsmasq.pid"))
	b.WriteString("no-resolv\n")
	b.WriteString("no-hosts\n")
	if wildcardIP != "" {
		fmt.Fprintf(&b, "address=/#/%s\n", wildcardIP)
	} else {
		b.WriteString("server=223.5.5.5\n")
		b.WriteString("server=8.8.8.8\n")
	}
	return b.String()
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func apNetworkCIDR(ip string, prefix int) string {
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() == nil {
		return "192.168.12.0/24"
	}
	mask := net.CIDRMask(prefix, 32)
	return (&net.IPNet{IP: parsed.To4().Mask(mask), Mask: mask}).String()
}

func (s *apSession) waitHostapd(ctx context.Context, timeout time.Duration) error {
	sockPath := filepath.Join(s.runDir, "hostapd", s.cfg.Interface)
	s.mu.Lock()
	hostapdDone := s.hostapdDone
	s.mu.Unlock()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-hostapdDone:
			msg := s.tail()
			if msg != "" {
				return fmt.Errorf("hostapd exited during startup: %s", msg)
			}
			return errors.New("hostapd exited during startup")
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("hostapd did not become ready within %s: %s", timeout, s.tail())
		case <-ticker.C:
			if _, err := os.Stat(sockPath); err == nil {
				return nil
			}
		}
	}
}

func (s *apSession) markExited(proc string, waitErr error) {
	s.mu.Lock()
	if s.exited || s.stopping {
		s.mu.Unlock()
		return
	}
	s.exited = true
	msg := fmt.Sprintf("%s exited unexpectedly", proc)
	if waitErr != nil {
		msg = fmt.Sprintf("%s exited unexpectedly: %v", proc, waitErr)
	}
	s.mu.Unlock()
	if tail := s.tail(); tail != "" {
		msg += ": " + tail
	}
	s.mu.Lock()
	s.errMsg = msg
	s.mu.Unlock()
	// Tear down the sibling process and all session resources so an
	// unexpected exit does not leak a monitor/AP interface or firewall rules.
	s.killProcesses()
	s.waitProcesses(500*time.Millisecond, nil)
	s.cleanup()
}

// killProcesses kills both child process groups, reading fields under s.mu.
func (s *apSession) killProcesses() {
	s.mu.Lock()
	hp, ds := s.hostapd, s.dnsmasq
	s.mu.Unlock()
	sysop.KillProcess(hp)
	sysop.KillProcess(ds)
}

func (s *apSession) doneChannels() (<-chan struct{}, <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hostapdDone, s.dnsmasqDone
}

func (s *apSession) alive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.exited && !s.stopping && s.hostapd != nil
}

func (s *apSession) tail() string {
	var parts []string
	for _, name := range []string{s.hostapdLog, s.dnsmasqLog} {
		data, err := os.ReadFile(name)
		if err != nil || len(data) == 0 {
			continue
		}
		text := strings.TrimSpace(string(data))
		if len(text) > 1200 {
			text = text[len(text)-1200:]
		}
		if text != "" {
			parts = append(parts, filepath.Base(name)+": "+text)
		}
	}
	return strings.Join(parts, " | ")
}

func channelClosed(ch <-chan struct{}) bool {
	if ch == nil {
		return true
	}
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func (s *apSession) stop(ctx context.Context) {
	s.mu.Lock()
	if s.stopping {
		s.mu.Unlock()
		return
	}
	s.stopping = true
	hp, ds := s.hostapd, s.dnsmasq
	s.mu.Unlock()

	if hp != nil {
		sysop.InterruptProcess(hp)
	}
	if ds != nil {
		sysop.InterruptProcess(ds)
	}
	// Give the processes a chance to flush and exit gracefully.
	s.waitProcesses(2200*time.Millisecond, ctx)
	s.killProcesses()
	s.waitProcesses(1500*time.Millisecond, ctx)
	s.cleanup()
}

// waitProcesses waits until both child processes have been reaped or the
// bounded timeout (or ctx) expires.
func (s *apSession) waitProcesses(timeout time.Duration, ctx context.Context) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		hpDone, dsDone := s.doneChannels()
		if channelClosed(hpDone) && channelClosed(dsDone) {
			return
		}
		if ctx != nil && ctx.Err() != nil {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// cleanup removes all firewall rules, restores the interface, closes log
// files and releases the PHY lease exactly once.
func (s *apSession) cleanup() {
	s.cleanupOnce.Do(func() {
		s.cleanupNAT(context.Background())
		s.cleanupInterface(context.Background())
		s.mu.Lock()
		for _, f := range s.logFiles {
			_ = f.Close()
		}
		s.logFiles = nil
		s.mu.Unlock()
		if s.releasePHY != nil {
			s.releasePHY()
		}
	})
}

func (m *APManager) restoreInterface(ctx context.Context, iface, origState, ipCIDR string) {
	m.runner.Run(ctx, 4*time.Second, nil, "ip", "addr", "del", ipCIDR, "dev", iface)
	m.runner.Run(ctx, 4*time.Second, nil, "ip", "link", "set", "dev", iface, "down")
	m.runner.Run(ctx, 4*time.Second, nil, "iw", "dev", iface, "set", "type", "managed")
	if origState != "down" {
		m.runner.Run(ctx, 4*time.Second, nil, "ip", "link", "set", "dev", iface, "up")
	}
}

func (s *apSession) cleanupInterface(ctx context.Context) {
	runner := s.runner
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	iface := s.cfg.Interface
	runner.Run(ctx, 4*time.Second, nil, "ip", "addr", "flush", "dev", iface)
	// Always reset the interface type while the link is down, even when the
	// adapter started down (idle USB adapters are down by default).
	runner.Run(ctx, 4*time.Second, nil, "ip", "link", "set", "dev", iface, "down")
	runner.Run(ctx, 4*time.Second, nil, "iw", "dev", iface, "set", "type", "managed")
	if s.origState != "down" {
		runner.Run(ctx, 4*time.Second, nil, "ip", "link", "set", "dev", iface, "up")
	}
}

// applyRule installs one iptables rule if it is not already present, tracking
// any rule this session actually added so cleanup removes exactly those.
func (s *apSession) applyRule(ctx context.Context, runner sysop.Runner, r natRule, label string, warnings []string) []string {
	bin := r.binary()
	if res, err := runner.Run(ctx, 4*time.Second, nil, bin, iptablesArgs("-C", r)...); err == nil && res.OK() {
		return warnings
	}
	op := "-A"
	if r.insert {
		op = "-I"
	}
	res, err := runner.Run(ctx, 4*time.Second, nil, bin, iptablesArgs(op, r)...)
	if err != nil || !res.OK() {
		if r.bestEffort {
			return warnings
		}
		msg := ""
		if err != nil {
			msg = err.Error()
		} else {
			msg = strings.TrimSpace(sysop.TailLines(res.Combined, 2))
		}
		return append(warnings, label+": "+msg)
	}
	s.mu.Lock()
	if s.cleaned {
		s.mu.Unlock()
		_, _ = runner.Run(ctx, 3*time.Second, nil, bin, iptablesArgs("-D", r)...)
		return warnings
	}
	s.rules = append(s.rules, r)
	s.mu.Unlock()
	return warnings
}

func (s *apSession) applyNAT(ctx context.Context) []string {
	runner := s.runner
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	var warnings []string
	// Block clients on the test AP from reaching the unauthenticated control
	// console HTTP port.
	if s.listenPort > 0 {
		control := natRule{
			chain:  "INPUT",
			insert: true,
			spec:   []string{"-i", s.cfg.Interface, "-p", "tcp", "--dport", strconv.Itoa(s.listenPort), "-j", "DROP"},
		}
		warnings = s.applyRule(ctx, runner, control, "control-plane rule failed", warnings)
		if s.ipv6Guard {
			v6 := control
			v6.bin = "ip6tables"
			v6.bestEffort = true
			warnings = s.applyRule(ctx, runner, v6, "IPv6 control-plane rule failed", warnings)
		}
	}
	share := s.cfg.ShareInterface
	if share == "" {
		return warnings
	}
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644); err != nil {
		warnings = append(warnings, "IPv4 forwarding could not be enabled: "+err.Error())
	}
	rules := []natRule{
		{table: "nat", chain: "POSTROUTING", spec: []string{"-s", s.subnet, "-o", share, "-j", "MASQUERADE"}},
		{chain: "FORWARD", insert: true, spec: []string{"-i", s.cfg.Interface, "-o", share, "-j", "ACCEPT"}},
		{chain: "FORWARD", insert: true, spec: []string{"-i", share, "-o", s.cfg.Interface, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"}},
	}
	for _, rule := range rules {
		warnings = s.applyRule(ctx, runner, rule, "NAT rule failed", warnings)
	}
	return warnings
}

func (s *apSession) cleanupNAT(ctx context.Context) {
	runner := s.runner
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	s.mu.Lock()
	rules := append([]natRule(nil), s.rules...)
	s.rules = nil
	s.cleaned = true
	s.mu.Unlock()
	for _, rule := range rules {
		args := iptablesArgs("-D", rule)
		res, err := runner.Run(ctx, 3*time.Second, nil, rule.binary(), args...)
		if err != nil {
			log.Printf("wifi: remove iptables rule %s failed: %v", strings.Join(args, " "), err)
			continue
		}
		if !res.OK() {
			log.Printf("wifi: remove iptables rule %s failed: %s", strings.Join(args, " "), strings.TrimSpace(sysop.TailLines(res.Combined, 2)))
		}
	}
}

func (s *apSession) status(ctx context.Context) APStatus {
	s.mu.Lock()
	alive := !s.exited && !s.stopping && s.hostapd != nil
	errMsg := s.errMsg
	warnings := append([]string(nil), s.warnings...)
	s.mu.Unlock()
	started := s.started
	st := APStatus{
		Config: &APConfigPublic{
			Interface:      s.cfg.Interface,
			SSID:           s.cfg.SSID,
			Channel:        s.channel,
			Band:           s.resolvedBand,
			Hidden:         s.cfg.Hidden,
			Isolate:        s.cfg.Isolate,
			ShareInterface: s.cfg.ShareInterface,
			HasPassword:    s.cfg.Password != "",
		},
		BSSID:    s.bssid,
		Since:    &started,
		Warnings: warnings,
		Clients:  []Client{},
	}
	if !alive {
		st.Running = false
		st.State = "stopped"
		if errMsg != "" {
			st.State = "error"
			st.Error = errMsg
			st.LogTail = s.tail()
		}
		return st
	}
	st.Running = true
	st.State = "running"
	st.Clients = s.clients(ctx)
	return st
}

func (s *apSession) clients(ctx context.Context) []Client {
	runner := s.runner
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	clients := map[string]*Client{}
	res, err := runner.Run(ctx, 3*time.Second, nil, s.hostapdCliBin, "-p", filepath.Join(s.runDir, "hostapd"), "-i", s.cfg.Interface, "all_sta")
	if err == nil && res.OK() {
		var cur *Client
		for _, raw := range strings.Split(res.Stdout, "\n") {
			line := strings.TrimSpace(raw)
			if line == "" {
				cur = nil
				continue
			}
			if ValidateMAC(line) == nil {
				mac := strings.ToLower(line)
				cur = &Client{MAC: mac}
				clients[mac] = cur
				continue
			}
			if cur == nil {
				continue
			}
			if strings.HasPrefix(line, "flags=") {
				cur.Flags = strings.TrimPrefix(line, "flags=")
			}
			if m := signalRe.FindStringSubmatch(line); m != nil {
				if v, err := strconv.Atoi(m[1]); err == nil {
					cur.Signal = v
				}
			}
			if m := connectedTimeRe.FindStringSubmatch(line); m != nil {
				if v, err := strconv.Atoi(m[1]); err == nil {
					cur.ConnectedSeconds = v
				}
			}
		}
	}
	if leases, err := os.ReadFile(filepath.Join(s.runDir, "dnsmasq.leases")); err == nil {
		for _, line := range strings.Split(string(leases), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 5 {
				continue
			}
			mac := strings.ToLower(fields[1])
			c, ok := clients[mac]
			if !ok {
				continue
			}
			c.IP = fields[2]
			if fields[3] != "*" {
				c.Hostname = fields[3]
			}
		}
	}
	out := make([]Client, 0, len(clients))
	for _, c := range clients {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IP != out[j].IP {
			return out[i].IP < out[j].IP
		}
		return out[i].MAC < out[j].MAC
	})
	return out
}
