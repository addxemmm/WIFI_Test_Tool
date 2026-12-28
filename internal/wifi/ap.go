package wifi

import (
	"context"
	"errors"
	"fmt"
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
	cfg    config.Config
	runner sysop.Runner
	probe  Probe
	mu     sync.Mutex
	cur    *apSession
	closed bool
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
	hwMode        string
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
	cancel        context.CancelFunc
	started       time.Time
	runner        sysop.Runner
	warnings      []string
	natRules      [][]string

	mu       sync.Mutex
	stopping bool
	exited   bool
	errMsg   string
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
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return APStatus{}, &ConflictError{Message: "hotspot manager is shutting down"}
	}
	if m.cur != nil {
		if m.cur.alive() {
			return APStatus{}, &ConflictError{Message: fmt.Sprintf("a hotspot is already running on %s", m.cur.cfg.Interface)}
		}
		m.cur.stop(context.Background())
		m.cur = nil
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
	info, err := m.probe.GetInterface(ctx, cfg.Interface)
	if err != nil {
		return APStatus{}, err
	}
	if info.IsUplink && !cfg.Force {
		return APStatus{}, &ConflictError{Message: fmt.Sprintf("interface %s carries the default route; switching it to AP mode may drop the management connection (set force=true to override)", cfg.Interface)}
	}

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

	ipCIDR := fmt.Sprintf("%s/%d", m.cfg.APNet.IP, m.cfg.APNet.Prefix)
	if err := m.configureInterface(ctx, cfg.Interface, ipCIDR); err != nil {
		m.restoreInterface(context.Background(), cfg.Interface, info.State, ipCIDR)
		return APStatus{}, err
	}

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
	}
	sessCtx, cancel := context.WithCancel(context.Background())
	sess.cancel = cancel

	fail := func(cause error) (APStatus, error) {
		sess.stop(context.Background())
		return APStatus{State: "error", Error: cause.Error(), Clients: []Client{}}, cause
	}

	hpLog, err := os.OpenFile(sess.hostapdLog, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return fail(fmt.Errorf("open hostapd log: %w", err))
	}
	sess.logFiles = append(sess.logFiles, hpLog)
	hp := sysop.NewCommand(sessCtx, []string{"TERM=dumb"}, m.cfg.HostapdBin, hostapdConf)
	hp.Stdout, hp.Stderr = hpLog, hpLog
	if err := hp.Start(); err != nil {
		return fail(fmt.Errorf("start hostapd: %w", err))
	}
	sess.hostapd = hp
	sess.hostapdDone = make(chan struct{})
	go func(done chan struct{}) {
		waitErr := hp.Wait()
		close(done)
		sess.markExited("hostapd", waitErr)
	}(sess.hostapdDone)

	if err := sess.waitHostapd(ctx, 10*time.Second); err != nil {
		return fail(err)
	}

	dsLog, err := os.OpenFile(sess.dnsmasqLog, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return fail(fmt.Errorf("open dnsmasq log: %w", err))
	}
	sess.logFiles = append(sess.logFiles, dsLog)
	ds := sysop.NewCommand(sessCtx, nil, m.cfg.DnsmasqBin, "--conf-file="+dnsmasqConf, "--keep-in-foreground")
	ds.Stdout, ds.Stderr = dsLog, dsLog
	if err := ds.Start(); err != nil {
		return fail(fmt.Errorf("start dnsmasq: %w", err))
	}
	sess.dnsmasq = ds
	sess.dnsmasqDone = make(chan struct{})
	go func(done chan struct{}) {
		waitErr := ds.Wait()
		close(done)
		sess.markExited("dnsmasq", waitErr)
	}(sess.dnsmasqDone)
	select {
	case <-sess.dnsmasqDone:
		return fail(fmt.Errorf("dnsmasq exited during startup: %s", sess.tail()))
	case <-time.After(350 * time.Millisecond):
	}

	if cfg.ShareInterface != "" {
		sess.warnings = append(sess.warnings, sess.applyNAT(context.Background())...)
	}
	m.cur = sess
	return sess.status(context.Background()), nil
}

func (m *APManager) configureInterface(ctx context.Context, iface, ipCIDR string) error {
	steps := [][]string{
		{"ip", "link", "set", "dev", iface, "down"},
		{"iw", "dev", iface, "set", "type", "managed"},
		{"ip", "addr", "flush", "dev", iface},
		{"ip", "addr", "add", ipCIDR, "dev", iface},
		{"ip", "link", "set", "dev", iface, "up"},
	}
	for _, step := range steps {
		res, err := m.runner.Run(ctx, 5*time.Second, nil, step[0], step[1:]...)
		if err != nil {
			return fmt.Errorf("configure interface %s (%s): %w", iface, sysop.FormatCommand(step[0], step[1:]...), err)
		}
		if res.OK() {
			continue
		}
		// Switching type and flushing addresses are best-effort.
		if (len(step) >= 5 && step[2] == "dev" && step[3] == iface && step[4] == "managed") ||
			(len(step) >= 4 && step[1] == "addr" && step[2] == "flush") {
			continue
		}
		return fmt.Errorf("configure interface %s (%s): %s", iface, sysop.FormatCommand(step[0], step[1:]...), strings.TrimSpace(sysop.TailLines(res.Combined, 3)))
	}
	return nil
}

// Stop terminates the active hotspot (no-op when stopped).
func (m *APManager) Stop(ctx context.Context) APStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cur != nil {
		m.cur.stop(ctx)
		m.cur = nil
	}
	return APStatus{State: "stopped", Clients: []Client{}}
}

// Shutdown stops any active hotspot and rejects future starts.
func (m *APManager) Shutdown(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	if m.cur != nil {
		m.cur.stop(ctx)
		m.cur = nil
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

// Running reports whether a hotspot session is alive.
func (m *APManager) Running() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cur != nil && m.cur.alive()
}

// CurrentInterface returns the interface used by the active hotspot, if any.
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
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-s.hostapdDone:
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
	if s.cancel != nil {
		s.cancel()
	}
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

func channelClosed(ch chan struct{}) bool {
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
	s.mu.Unlock()

	if s.hostapd != nil {
		sysop.InterruptProcess(s.hostapd)
	}
	if s.dnsmasq != nil {
		sysop.InterruptProcess(s.dnsmasq)
	}
	deadline := time.Now().Add(2200 * time.Millisecond)
	for time.Now().Before(deadline) {
		if channelClosed(s.hostapdDone) && channelClosed(s.dnsmasqDone) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if s.cancel != nil {
		s.cancel()
	}
	sysop.KillProcess(s.hostapd)
	sysop.KillProcess(s.dnsmasq)

	s.cleanupNAT(context.Background())
	s.cleanupInterface(context.Background())
	s.mu.Lock()
	for _, f := range s.logFiles {
		_ = f.Close()
	}
	s.logFiles = nil
	s.mu.Unlock()
}

func (m *APManager) restoreInterface(ctx context.Context, iface, origState, ipCIDR string) {
	m.runner.Run(ctx, 4*time.Second, nil, "ip", "addr", "del", ipCIDR, "dev", iface)
	if origState == "down" {
		m.runner.Run(ctx, 4*time.Second, nil, "ip", "link", "set", "dev", iface, "down")
		return
	}
	if t, err := InterfaceType(ctx, m.runner, iface); err == nil && t != "" && t != "managed" {
		m.runner.Run(ctx, 4*time.Second, nil, "ip", "link", "set", "dev", iface, "down")
		m.runner.Run(ctx, 4*time.Second, nil, "iw", "dev", iface, "set", "type", "managed")
		m.runner.Run(ctx, 4*time.Second, nil, "ip", "link", "set", "dev", iface, "up")
	}
}

func (s *apSession) cleanupInterface(ctx context.Context) {
	runner := s.runner
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	runner.Run(ctx, 4*time.Second, nil, "ip", "addr", "flush", "dev", s.cfg.Interface)
	if s.origState == "down" {
		runner.Run(ctx, 4*time.Second, nil, "ip", "link", "set", "dev", s.cfg.Interface, "down")
		return
	}
	if t, err := InterfaceType(ctx, runner, s.cfg.Interface); err == nil && t != "" && t != "managed" {
		runner.Run(ctx, 4*time.Second, nil, "ip", "link", "set", "dev", s.cfg.Interface, "down")
		runner.Run(ctx, 4*time.Second, nil, "iw", "dev", s.cfg.Interface, "set", "type", "managed")
		runner.Run(ctx, 4*time.Second, nil, "ip", "link", "set", "dev", s.cfg.Interface, "up")
	}
}

func (s *apSession) applyNAT(ctx context.Context) []string {
	share := s.cfg.ShareInterface
	if share == "" {
		return nil
	}
	var warnings []string
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644); err != nil {
		warnings = append(warnings, "IPv4 forwarding could not be enabled: "+err.Error())
	}
	rules := [][]string{
		{"-t", "nat", "-A", "POSTROUTING", "-s", s.subnet, "-o", share, "-j", "MASQUERADE"},
		{"-A", "FORWARD", "-i", s.cfg.Interface, "-o", share, "-j", "ACCEPT"},
		{"-A", "FORWARD", "-i", share, "-o", s.cfg.Interface, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
	}
	runner := s.runner
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	for _, rule := range rules {
		check := append([]string{"-w", "-C"}, rule...)
		if res, err := runner.Run(ctx, 4*time.Second, nil, "iptables", check...); err == nil && res.OK() {
			continue
		}
		add := append([]string{"-w"}, rule...)
		if res, err := runner.Run(ctx, 4*time.Second, nil, "iptables", add...); err != nil || !res.OK() {
			msg := ""
			if err != nil {
				msg = err.Error()
			} else {
				msg = strings.TrimSpace(sysop.TailLines(res.Combined, 2))
			}
			warnings = append(warnings, "NAT rule failed: "+msg)
			continue
		}
		s.natRules = append(s.natRules, rule)
	}
	return warnings
}

func (s *apSession) cleanupNAT(ctx context.Context) {
	runner := s.runner
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	for _, rule := range s.natRules {
		del := append([]string{"-w", "-D"}, rule...)
		runner.Run(ctx, 3*time.Second, nil, "iptables", del...)
	}
	s.natRules = nil
}

func (s *apSession) status(ctx context.Context) APStatus {
	s.mu.Lock()
	alive := !s.exited && !s.stopping && s.hostapd != nil
	errMsg := s.errMsg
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
		Warnings: append([]string(nil), s.warnings...),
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
