package fragattacks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/config"
	"github.com/addxemmm/wifi-test-tool/internal/job"
	"github.com/addxemmm/wifi-test-tool/internal/sysop"
	"github.com/addxemmm/wifi-test-tool/internal/wifi"
)

// VMStatus is the observable state of the FragAttacks VM.
type VMStatus struct {
	Available      bool              `json:"available"`
	Enabled        bool              `json:"enabled"`
	State          string            `json:"state"` // unavailable | stopped | starting | running | error
	Running        bool              `json:"running"`
	Reason         string            `json:"reason,omitempty"`
	PID            int               `json:"pid,omitempty"`
	AgentReachable bool              `json:"agent_reachable"`
	AgentURL       string            `json:"agent_url,omitempty"`
	Kernel         string            `json:"kernel,omitempty"`
	AgentVersion   string            `json:"agent_version,omitempty"`
	FragAttack     bool              `json:"fragattack,omitempty"`
	KVM            bool              `json:"kvm"`
	DiskBytes      int64             `json:"disk_bytes,omitempty"`
	USBDevices     []wifi.USBAdapter  `json:"usb_devices,omitempty"`
	AttachedUSB    []string          `json:"attached_usb,omitempty"`
	StartedAt      *time.Time        `json:"started_at,omitempty"`
	Error          string            `json:"error,omitempty"`
	SerialTail     string            `json:"serial_tail,omitempty"`
}

// VMInterface is a wireless interface discovered inside the VM.
type VMInterface struct {
	Name   string `json:"name"`
	MAC    string `json:"mac,omitempty"`
	Driver string `json:"driver,omitempty"`
	Type   string `json:"type,omitempty"`
}

// AgentHealth is the VM agent health response.
type AgentHealth struct {
	OK         bool   `json:"ok"`
	Kernel     string `json:"kernel"`
	Version    string `json:"version"`
	FragAttack bool   `json:"fragattack"`
}

type detachedIface struct {
	driver  string
	ifaceID string
}

// Manager controls the QEMU FragAttacks VM and its in-guest agent.
type Manager struct {
	cfg    config.FragVMConfig
	runner sysop.Runner
	sysRoot string
	jobs   *job.Manager

	mu            sync.Mutex
	cmd           *exec.Cmd
	done          chan struct{}
	stopping      bool
	state         string
	errMsg        string
	startedAt     time.Time
	attached      []string
	selected      []wifi.USBAdapter
	detached      []detachedIface
}

// NewManager creates a FragAttacks VM manager.
func NewManager(cfg config.FragVMConfig, runner sysop.Runner, jobs *job.Manager) *Manager {
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	return &Manager{cfg: cfg, runner: runner, sysRoot: "/sys", jobs: jobs, state: "stopped"}
}

func (m *Manager) agentURL() string {
	return fmt.Sprintf("http://127.0.0.1:%d", m.cfg.AgentPort)
}

func (m *Manager) availability() (bool, string) {
	switch strings.ToLower(strings.TrimSpace(m.cfg.Enabled)) {
	case "0", "false", "no", "off", "disabled":
		return false, "FragAttacks VM 已被 WIFI_FRAG_VM=0 禁用"
	}
	if _, err := os.Stat("/dev/kvm"); err != nil {
		return false, "缺少 /dev/kvm（启动容器时需映射 --device /dev/kvm 并赋予权限）"
	}
	if _, err := m.runner.LookPath(m.cfg.QEMU); err != nil {
		return false, fmt.Sprintf("未找到 QEMU 可执行文件 %q", m.cfg.QEMU)
	}
	checks := []struct{ name, path string }{
		{"kernel", m.cfg.Kernel},
		{"initrd", m.cfg.Initrd},
		{"disk image", m.cfg.Disk},
	}
	for _, c := range checks {
		if st, err := os.Stat(c.path); err != nil || st.IsDir() || st.Size() == 0 {
			return false, fmt.Sprintf("FragAttacks VM %s 不存在: %s（构建镜像前需加载旧版 fragattacks:1.0 基础镜像）", c.name, c.path)
		}
	}
	return true, ""
}

func (m *Manager) runningLocked() bool {
	if m.cmd == nil {
		return false
	}
	select {
	case <-m.done:
		return false
	default:
		return true
	}
}

func (m *Manager) serialTail() string {
	data, err := os.ReadFile(m.cfg.SerialLog)
	if err != nil {
		return ""
	}
	text := strings.TrimSpace(string(data))
	if len(text) > 2000 {
		text = text[len(text)-2000:]
	}
	return text
}

// Status returns the current VM state and (if running) agent health.
func (m *Manager) Status(ctx context.Context) VMStatus {
	m.mu.Lock()
	avail, reason := m.availability()
	st := VMStatus{
		Available:   avail,
		Enabled:     avail,
		KVM:         fileExists("/dev/kvm"),
		AgentURL:    m.agentURL(),
		DiskBytes:   fileSize(m.cfg.Disk),
		USBDevices:  m.visibleAdaptersLocked(),
		AttachedUSB: append([]string(nil), m.attached...),
	}
	if !avail {
		st.State = "unavailable"
		st.Reason = reason
		m.mu.Unlock()
		return st
	}
	running := m.runningLocked()
	if !running {
		st.State = "stopped"
		if m.state == "error" {
			st.State = "error"
			st.Error = m.errMsg
			st.SerialTail = m.serialTail()
		} else if m.state == "starting" {
			st.State = "starting"
		}
		m.mu.Unlock()
		return st
	}
	st.Running = true
	st.State = "running"
	if m.cmd != nil && m.cmd.Process != nil {
		st.PID = m.cmd.Process.Pid
	}
	if !m.startedAt.IsZero() {
		t := m.startedAt
		st.StartedAt = &t
	}
	m.mu.Unlock()

	healthCtx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()
	if health, ok := m.fetchHealth(healthCtx); ok {
		st.AgentReachable = true
		st.Kernel = health.Kernel
		st.AgentVersion = health.Version
		st.FragAttack = health.FragAttack
	}
	return st
}

func (m *Manager) fetchHealth(ctx context.Context) (AgentHealth, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.agentURL()+"/health", nil)
	if err != nil {
		return AgentHealth{}, false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return AgentHealth{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return AgentHealth{}, false
	}
	var h AgentHealth
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&h); err != nil {
		return AgentHealth{}, false
	}
	return h, h.OK
}

// Start boots the VM and waits for the guest agent.
func (m *Manager) Start(ctx context.Context) (VMStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if avail, reason := m.availability(); !avail {
		return m.statusBriefLocked(), &wifi.UnsupportedError{Message: reason}
	}
	if m.runningLocked() {
		st := m.statusBriefLocked()
		healthCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		if health, ok := m.fetchHealth(healthCtx); ok {
			st.AgentReachable = true
			st.Kernel = health.Kernel
			st.AgentVersion = health.Version
			st.FragAttack = health.FragAttack
		}
		cancel()
		return st, nil
	}
	if m.cmd != nil {
		m.killLocked()
	}
	if err := os.MkdirAll(filepath.Dir(m.cfg.SerialLog), 0o755); err != nil {
		return m.statusBriefLocked(), fmt.Errorf("create serial log dir: %w", err)
	}
	m.errMsg = ""
	m.state = "starting"
	m.stopping = false
	m.attached = nil
	m.detached = nil

	adapters, err := m.selectUSBAdapters()
	if err != nil {
		m.state = "error"
		m.errMsg = err.Error()
		return m.statusBriefLocked(), err
	}
	// Detach each adapter's USB interface from the host driver so QEMU can
	// claim it. The driver module is untouched; binding is restored on stop.
	detached, warnings := m.detachAdapters(adapters)
	m.detached = detached
	m.selected = append([]wifi.USBAdapter(nil), adapters...)
	for _, a := range adapters {
		m.attached = append(m.attached, a.USBIDString())
	}

	args := []string{
		"-name", "fragattacks-vm",
		"-enable-kvm",
		"-cpu", "host",
		"-smp", strconv.Itoa(m.cfg.CPUs),
		"-m", strconv.Itoa(m.cfg.MemoryMB),
		"-kernel", m.cfg.Kernel,
		"-initrd", m.cfg.Initrd,
		"-append", "root=/dev/vda rw console=ttyS0 net.ifnames=0 quiet init=/init",
		"-drive", fmt.Sprintf("file=%s,if=virtio,format=qcow2,snapshot=on", m.cfg.Disk),
		"-netdev", fmt.Sprintf("user,id=net0,hostfwd=tcp:127.0.0.1:%d-:9000", m.cfg.AgentPort),
		"-device", "virtio-net-pci,netdev=net0",
		"-display", "none",
		"-monitor", "none",
		"-no-reboot",
		"-serial", "file:" + m.cfg.SerialLog,
	}
	if len(adapters) > 0 {
		args = append(args, "-device", "qemu-xhci,id=xhci")
		for _, a := range adapters {
			args = append(args, "-device", fmt.Sprintf("usb-host,bus=xhci.0,vendorid=0x%s,productid=0x%s", a.VID, a.PID))
		}
	}

	cmd := exec.Command(m.cfg.QEMU, args...)
	sysop.ConfigureProcess(cmd)
	if err := cmd.Start(); err != nil {
		m.bindDetachedLocked()
		m.state = "error"
		m.errMsg = fmt.Sprintf("start qemu: %v", err)
		return m.statusBriefLocked(), fmt.Errorf("start qemu: %w", err)
	}
	m.cmd = cmd
	m.done = make(chan struct{})
	done := m.done
	go func() {
		waitErr := cmd.Wait()
		close(done)
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.stopping {
			return
		}
		msg := "FragAttacks VM exited unexpectedly"
		if waitErr != nil {
			msg += ": " + waitErr.Error()
		}
		if len(warnings) > 0 {
			msg += " (" + strings.Join(warnings, "; ") + ")"
		}
		if tail := m.serialTail(); tail != "" {
			msg += " — serial: " + tail
		}
		m.errMsg = msg
		m.state = "error"
		m.cmd = nil
		m.bindDetachedLocked()
	}()

	// Wait for guest agent readiness.
	deadline := time.NewTimer(90 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			err := m.errMsg
			if err == "" {
				err = "FragAttacks VM exited during boot"
			}
			return m.statusBriefLocked(), fmt.Errorf("%s", err)
		case <-ctx.Done():
			m.killLocked()
			return m.statusBriefLocked(), ctx.Err()
		case <-deadline.C:
			tail := m.serialTail()
			m.killLocked()
			return m.statusBriefLocked(), fmt.Errorf("FragAttacks VM agent did not become ready within 90s: %s", tail)
		case <-ticker.C:
			healthCtx, cancel := context.WithTimeout(ctx, 1000*time.Millisecond)
			health, ok := m.fetchHealth(healthCtx)
			cancel()
			if ok && health.OK {
				m.state = "running"
				m.startedAt = time.Now()
				st := m.statusBriefLocked()
				st.AgentReachable = true
				st.Kernel = health.Kernel
				st.AgentVersion = health.Version
				st.FragAttack = health.FragAttack
				return st, nil
			}
		}
	}
}

// EnsureStarted starts the VM if needed.
func (m *Manager) EnsureStarted(ctx context.Context) error {
	m.mu.Lock()
	running := m.runningLocked()
	m.mu.Unlock()
	if running {
		return nil
	}
	_, err := m.Start(ctx)
	return err
}

// Stop shuts down the VM and restores any detached USB drivers.
func (m *Manager) Stop(ctx context.Context) VMStatus {
	m.mu.Lock()
	if m.cmd != nil {
		m.killLocked()
	}
	st := m.statusBriefLocked()
	m.mu.Unlock()
	if st.Available {
		st.USBDevices = wifi.ListUSBAdapters(m.sysRoot)
	}
	return st
}

func (m *Manager) killLocked() {
	if m.cmd == nil {
		m.state = "stopped"
		return
	}
	cmd := m.cmd
	done := m.done
	m.stopping = true
	m.attached = nil
	if cmd.Process != nil {
		sysop.InterruptProcess(cmd)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			sysop.KillProcess(cmd)
			select {
			case <-done:
			case <-time.After(2 * time.Second):
			}
		}
	}
	m.cmd = nil
	m.state = "stopped"
	m.errMsg = ""
	m.bindDetachedLocked()
	m.selected = nil
}

// visibleAdaptersLocked returns host USB adapters plus adapters currently
// handed over to the VM (which disappear from the host driver list while
// attached).
func (m *Manager) visibleAdaptersLocked() []wifi.USBAdapter {
	current := wifi.ListUSBAdapters(m.sysRoot)
	if len(m.selected) == 0 {
		return current
	}
	present := map[string]bool{}
	for _, a := range current {
		present[a.USBIDString()] = true
	}
	for _, a := range m.selected {
		if present[a.USBIDString()] {
			continue
		}
		ghost := a
		ghost.Driver = "usbfs"
		current = append(current, ghost)
	}
	return current
}

func (m *Manager) statusBriefLocked() VMStatus {
	st := VMStatus{
		AgentURL:    m.agentURL(),
		KVM:         fileExists("/dev/kvm"),
		DiskBytes:   fileSize(m.cfg.Disk),
		USBDevices:  m.visibleAdaptersLocked(),
		AttachedUSB: append([]string(nil), m.attached...),
	}
	if avail, reason := m.availability(); avail {
		st.Available = true
		st.Enabled = true
		if m.runningLocked() {
			st.Running = true
			st.State = "running"
			if m.cmd != nil && m.cmd.Process != nil {
				st.PID = m.cmd.Process.Pid
			}
			if !m.startedAt.IsZero() {
				t := m.startedAt
				st.StartedAt = &t
			}
		} else {
			st.State = "stopped"
			if m.state == "error" {
				st.State = "error"
				st.Error = m.errMsg
				st.SerialTail = m.serialTail()
			} else if m.state == "starting" {
				st.State = "starting"
			}
		}
	} else {
		st.State = "unavailable"
		st.Reason = reason
	}
	return st
}

func (m *Manager) selectUSBAdapters() ([]wifi.USBAdapter, error) {
	if len(m.cfg.USBIDs) > 0 {
		explicitNone := false
		for _, id := range m.cfg.USBIDs {
			if strings.EqualFold(id, "none") || strings.EqualFold(id, "off") {
				explicitNone = true
			}
		}
		if explicitNone {
			return nil, nil
		}
	}
	adapters := wifi.ListUSBAdapters(m.sysRoot)
	uplink := wifi.Probe{SysRoot: m.sysRoot}.DefaultRouteInterface()
	var selected []wifi.USBAdapter
	for _, a := range adapters {
		if len(m.cfg.USBIDs) > 0 {
			wanted := false
			for _, id := range m.cfg.USBIDs {
				if strings.EqualFold(id, a.USBIDString()) {
					wanted = true
					break
				}
			}
			if !wanted {
				continue
			}
		}
		skip := false
		for _, iface := range a.Interfaces {
			if iface == uplink {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		selected = append(selected, a)
	}
	if len(m.cfg.USBIDs) > 0 && len(selected) == 0 {
		return nil, &wifi.ConflictError{Message: fmt.Sprintf("no USB Wi-Fi adapter matching WIFI_FRAG_USB_IDS=%s is available", strings.Join(m.cfg.USBIDs, ","))}
	}
	return selected, nil
}

func (m *Manager) detachAdapters(adapters []wifi.USBAdapter) ([]detachedIface, []string) {
	var detached []detachedIface
	var warnings []string
	base := filepath.Join(m.sysRoot, "bus", "usb", "devices")
	for _, a := range adapters {
		entries, err := os.ReadDir(base)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("read sysfs: %v", err))
			return detached, warnings
		}
		for _, e := range entries {
			name := e.Name()
			if !strings.HasPrefix(name, a.BusPath+":") {
				continue
			}
			driverLink, err := filepath.EvalSymlinks(filepath.Join(base, name, "driver"))
			if err != nil {
				continue // already unbound
			}
			driver := filepath.Base(driverLink)
			unbind := filepath.Join(m.sysRoot, "bus", "usb", "drivers", driver, "unbind")
			if err := os.WriteFile(unbind, []byte(name), 0o200); err != nil {
				warnings = append(warnings, fmt.Sprintf("unbind %s from %s: %v", name, driver, err))
				continue
			}
			detached = append(detached, detachedIface{driver: driver, ifaceID: name})
		}
	}
	return detached, warnings
}

func (m *Manager) bindDetachedLocked() {
	for _, d := range m.detached {
		bind := filepath.Join(m.sysRoot, "bus", "usb", "drivers", d.driver, "bind")
		_ = os.WriteFile(bind, []byte(d.ifaceID), 0o200)
	}
	m.detached = nil
}

func (m *Manager) agentRequest(ctx context.Context, method, path string, body any, out any, timeout time.Duration) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, method, m.agentURL()+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("agent returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if out != nil {
		return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out)
	}
	return nil
}

// Interfaces lists wireless interfaces exposed inside the VM.
func (m *Manager) Interfaces(ctx context.Context) ([]VMInterface, error) {
	m.mu.Lock()
	running := m.runningLocked()
	m.mu.Unlock()
	if !running {
		return nil, &wifi.ConflictError{Message: "FragAttacks VM is not running; start it first"}
	}
	var resp struct {
		Interfaces []VMInterface `json:"interfaces"`
	}
	if err := m.agentRequest(ctx, http.MethodGet, "/interfaces", nil, &resp, 8*time.Second); err != nil {
		return nil, err
	}
	if resp.Interfaces == nil {
		resp.Interfaces = []VMInterface{}
	}
	return resp.Interfaces, nil
}

// TestRequest configures one FragAttacks verification run.
type TestRequest struct {
	CaseID     string `json:"case_id"`
	Interface  string `json:"interface"`
	Mode       string `json:"mode"` // ap (test client) | sta (test AP)
	Command    string `json:"command,omitempty"`
	SSID       string `json:"ssid,omitempty"`
	PSK        string `json:"psk,omitempty"`
	TimeoutSec int    `json:"timeout_sec,omitempty"`
}

var (
	cmdTokenRe  = regexp.MustCompile(`^[A-Za-z0-9_,.\-]+$`)
	cmdNameRe   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)
)

// ValidateTestRequest validates and normalizes a verification request.
func (m *Manager) ValidateTestRequest(req *TestRequest) (command string, testCase *TestCase, err error) {
	if err := wifi.ValidateInterfaceName(req.Interface); err != nil {
		return "", nil, err
	}
	req.Mode = strings.ToLower(strings.TrimSpace(req.Mode))
	if req.Mode != "ap" && req.Mode != "sta" {
		return "", nil, &wifi.ValidationError{Field: "mode", Message: "mode must be ap (test client) or sta (test AP)"}
	}
	command = strings.TrimSpace(req.Command)
	if strings.TrimSpace(req.CaseID) != "" {
		tc, ok := FindTestCase(strings.TrimSpace(req.CaseID))
		if !ok {
			return "", nil, &wifi.ValidationError{Field: "case_id", Message: "unknown CVE case id"}
		}
		testCase = &tc
		if command == "" {
			command = tc.Command
		}
	}
	if command == "" {
		return "", nil, &wifi.ValidationError{Field: "command", Message: "a FragAttacks command or case_id is required"}
	}
	tokens := strings.Fields(command)
	if len(tokens) == 0 || len(tokens) > 20 || len(command) > 200 {
		return "", nil, &wifi.ValidationError{Field: "command", Message: "invalid FragAttacks command"}
	}
	if !cmdNameRe.MatchString(tokens[0]) {
		return "", nil, &wifi.ValidationError{Field: "command", Message: "invalid FragAttacks command name"}
	}
	for _, tok := range tokens[1:] {
		if !cmdTokenRe.MatchString(tok) {
			return "", nil, &wifi.ValidationError{Field: "command", Message: "invalid token in FragAttacks command: " + tok}
		}
	}
	command = strings.Join(tokens, " ")
	if req.Mode == "sta" {
		if err := wifi.ValidateSSID(req.SSID); err != nil {
			return "", nil, &wifi.ValidationError{Field: "ssid", Message: "STA mode requires a target SSID"}
		}
		if req.PSK == "" {
			return "", nil, &wifi.ValidationError{Field: "psk", Message: "STA mode requires the target Wi-Fi password"}
		}
		if err := wifi.ValidateWifiPassword(req.PSK); err != nil {
			return "", nil, &wifi.ValidationError{Field: "psk", Message: "PSK must be 8-63 printable ASCII characters"}
		}
		if strings.ContainsAny(req.SSID, "\"\\\n\r") || strings.ContainsAny(req.PSK, "\"\\\n\r") {
			return "", nil, &wifi.ValidationError{Field: "ssid", Message: "SSID/PSK must not contain quotes, backslashes or newlines"}
		}
	} else {
		req.SSID, req.PSK = "", ""
	}
	if req.TimeoutSec == 0 {
		req.TimeoutSec = int(m.cfg.DefaultTimeout.Seconds())
		if req.TimeoutSec <= 0 {
			req.TimeoutSec = 180
		}
	}
	if req.TimeoutSec < 20 || req.TimeoutSec > 900 {
		return "", nil, &wifi.ValidationError{Field: "timeout_sec", Message: "timeout_sec must be between 20 and 900"}
	}
	return command, testCase, nil
}

// StartTest queues an asynchronous FragAttacks verification job.
func (m *Manager) StartTest(ctx context.Context, req TestRequest) (*job.Job, error) {
	command, tc, err := m.ValidateTestRequest(&req)
	if err != nil {
		return nil, err
	}
	if m.jobs == nil {
		return nil, fmt.Errorf("job manager is not configured")
	}
	label := req.CaseID
	if label == "" {
		label = command
	}
	title := fmt.Sprintf("FragAttacks %s [%s]", label, strings.ToUpper(req.Mode))
	spec := job.Spec{Timeout: time.Duration(req.TimeoutSec+150) * time.Second}
	return m.jobs.Start(ctx, "fragattacks", title, "", spec, func(runCtx context.Context, j *job.Job) (map[string]any, error) {
		j.Logf("[*] 启动 FragAttacks 隔离虚拟机（内部运行 Linux 5.8 + 补丁驱动，不修改宿主机内核）...")
		status, err := m.Start(runCtx)
		if err != nil {
			return nil, fmt.Errorf("start FragAttacks VM: %w", err)
		}
		j.Logf("[*] VM 就绪: kernel=%s agent=%s fragattack=%v", status.Kernel, status.AgentVersion, status.FragAttack)
		body := map[string]any{
			"interface":   req.Interface,
			"mode":        req.Mode,
			"command":     command,
			"timeout_sec": req.TimeoutSec,
		}
		if req.Mode == "sta" {
			body["ssid"] = req.SSID
			body["psk"] = req.PSK
		}
		var started struct {
			ID string `json:"id"`
		}
		if err := m.agentRequest(runCtx, http.MethodPost, "/run", body, &started, 15*time.Second); err != nil {
			return nil, fmt.Errorf("start VM agent job: %w", err)
		}
		agentID := started.ID
		flag := ""
		if req.Mode == "ap" {
			flag = " --ap"
		}
		j.Logf("$ fragattack.py %s%s %s", req.Interface, flag, command)
		result := map[string]any{
			"case_id": req.CaseID,
			"mode":    req.Mode,
			"command": command,
			"interface": req.Interface,
			"timeout_sec": req.TimeoutSec,
			"agent_job": agentID,
		}
		if tc != nil {
			result["name"] = tc.Name
			result["name_en"] = tc.NameEn
		}
		j.UpdateResult(result)

		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		offset := 0
		output := strings.Builder{}
		failures := 0
		for {
			select {
			case <-runCtx.Done():
				stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				_ = m.agentRequest(stopCtx, http.MethodPost, "/jobs/"+agentID+"/stop", nil, nil, 3*time.Second)
				cancel()
				return result, runCtx.Err()
			case <-ticker.C:
				var st struct {
					Status   string `json:"status"`
					ExitCode int    `json:"exit_code"`
					Offset   int    `json:"offset"`
					Chunk    string `json:"chunk"`
					Error    string `json:"error,omitempty"`
				}
				err := m.agentRequest(runCtx, http.MethodGet, fmt.Sprintf("/jobs/%s?offset=%d", agentID, offset), nil, &st, 8*time.Second)
				if err != nil {
					if runCtx.Err() != nil {
						return result, runCtx.Err()
					}
					failures++
					if failures >= 8 {
						return result, fmt.Errorf("VM agent unreachable: %w", err)
					}
					continue
				}
				failures = 0
				if st.Chunk != "" {
					_, _ = j.Write([]byte(st.Chunk))
					if output.Len() < 1<<20 {
						output.WriteString(st.Chunk)
					}
				}
				if st.Offset > offset {
					offset = st.Offset
				}
				verdict := ParseVerdict(output.String())
				live := map[string]any{"verdict": verdict, "agent_status": st.Status}
				j.UpdateResult(live)
				if st.Status != "running" {
					result["verdict"] = verdict
					result["agent_status"] = st.Status
					result["exit_code"] = st.ExitCode
					if st.Error != "" {
						result["agent_error"] = st.Error
					}
					if verdict.Vulnerable != nil {
						result["vulnerable"] = *verdict.Vulnerable
					}
					j.UpdateResult(result)
					j.Logf("[*] FragAttacks 判定: %s", verdict.Summary)
					return result, nil
				}
			}
		}
	}), nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func fileSize(path string) int64 {
	if path == "" {
		return 0
	}
	st, err := os.Stat(path)
	if err != nil || st.IsDir() {
		return 0
	}
	return st.Size()
}
