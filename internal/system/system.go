// Package system reports host/runtime metadata and availability of the
// external tools packaged in the container.
package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/sysop"
)

// ToolStatus describes one external tool.
type ToolStatus struct {
	Name        string `json:"name"`
	Binary      string `json:"binary"`
	Path        string `json:"path,omitempty"`
	Available   bool   `json:"available"`
	Version     string `json:"version,omitempty"`
	Description string `json:"description"`
	Category    string `json:"category"`
}

// HostInfo summarises the runtime environment.
type HostInfo struct {
	Hostname    string `json:"hostname"`
	Kernel      string `json:"kernel"`
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	CPUs        int    `json:"cpus"`
	MemoryMB    int    `json:"memory_mb,omitempty"`
	UptimeSec   int64  `json:"uptime_sec,omitempty"`
	InContainer bool   `json:"in_container"`
	GoVersion   string `json:"go_version"`
	BootTime    string `json:"boot_time,omitempty"`
}

type toolSpec struct {
	name, binary, description, category string
	versionArgs                         []string
}

var toolSpecs = []toolSpec{
	{"aircrack-ng", "aircrack-ng", "WPA/WPA2 握手包离线字典破解", "attack", []string{"--help"}},
	{"aireplay-ng", "aireplay-ng", "DeAuth 帧注入 / 握手重放", "attack", []string{"--help"}},
	{"airodump-ng", "airodump-ng", "802.11 抓包与 4 次握手捕获", "attack", []string{"--help"}},
	{"mdk4", "mdk4", "Beacon/Auth/DeAuth/Probe/EAPOL 泛洪测试", "dos", []string{"--help"}},
	{"hostapd", "hostapd", "热点 (AP) 引擎", "core", []string{"-v"}},
	{"hostapd_cli", "hostapd_cli", "热点状态与客户端查询", "core", []string{"-v"}},
	{"dnsmasq", "dnsmasq", "DHCP/DNS 服务（热点与钓鱼门户）", "core", []string{"--version"}},
	{"iw", "iw", "nl80211 接口扫描 / 监控模式控制", "core", []string{"--version"}},
	{"ip", "ip", "网络接口与路由配置 (iproute2)", "core", []string{"-V"}},
	{"tcpdump", "tcpdump", "数据包捕获", "analysis", []string{"--version"}},
	{"tshark", "tshark", "数据包解析（握手识别/明文流量分析）", "analysis", []string{"-v"}},
	{"macchanger", "macchanger", "MAC 地址查询/修改", "core", []string{"--version"}},
	{"iptables", "iptables", "防火墙/NAT 规则（AP 共享与门户控制面隔离）", "core", []string{"--version"}},
	{"usb_modeswitch", "usb_modeswitch", "USB 上网卡模式切换", "core", []string{"--version"}},
}

var versionRe = regexp.MustCompile(`(?i)(\d+\.\d+(?:\.\d+)?)`)

// Service provides cached host and tool metadata.
type Service struct {
	runner sysop.Runner

	mu           sync.Mutex
	tools        []ToolStatus
	toolsAt      time.Time
	cacheTTL     time.Duration
	probeTimeout time.Duration
	inFlight     chan struct{}
}

// New creates a system Service.
func New(runner sysop.Runner) *Service {
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	return &Service{runner: runner, cacheTTL: 20 * time.Second, probeTimeout: 10 * time.Second}
}

// HostInfo collects runtime metadata.
func (s *Service) HostInfo() HostInfo {
	host, _ := os.Hostname()
	info := HostInfo{
		Hostname:    host,
		Kernel:      readFirstLine("/proc/sys/kernel/osrelease"),
		OS:          osPrettyName(),
		Arch:        runtime.GOARCH,
		CPUs:        runtime.NumCPU(),
		MemoryMB:    memoryTotalMB(),
		UptimeSec:   uptimeSeconds(),
		InContainer: fileExists("/.dockerenv"),
		GoVersion:   runtime.Version(),
	}
	if up := info.UptimeSec; up > 0 {
		info.BootTime = time.Now().Add(-time.Duration(up) * time.Second).Format(time.RFC3339)
	}
	return info
}

// Tools reports availability and versions of packaged tools (cached). Probes
// run concurrently under a detached, bounded timeout context so a cancelled
// request context cannot poison the cache with partial results.
func (s *Service) Tools(ctx context.Context) []ToolStatus {
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		s.mu.Lock()
		if s.tools != nil && time.Since(s.toolsAt) < s.cacheTTL {
			cached := append([]ToolStatus(nil), s.tools...)
			s.mu.Unlock()
			return cached
		}
		if wait := s.inFlight; wait != nil {
			s.mu.Unlock()
			// Wait for the leader's detached probe to finish; even a canceled
			// request context should get the completed result.
			<-wait
			continue
		}
		ch := make(chan struct{})
		s.inFlight = ch
		timeout := s.probeTimeout
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		s.mu.Unlock()

		out, complete := s.probeTools(ctx, timeout)

		s.mu.Lock()
		if complete {
			s.tools = append([]ToolStatus(nil), out...)
			s.toolsAt = time.Now()
		}
		if s.inFlight == ch {
			s.inFlight = nil
		}
		close(ch)
		s.mu.Unlock()
		return out
	}
}

// probeTools probes all tools concurrently under a detached, bounded timeout
// context. complete is false when any probe was cut short and must not be
// cached.
func (s *Service) probeTools(ctx context.Context, timeout time.Duration) ([]ToolStatus, bool) {
	probeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()

	out := make([]ToolStatus, len(toolSpecs))
	var wg sync.WaitGroup
	var incomplete atomic.Bool
	for i, spec := range toolSpecs {
		wg.Add(1)
		go func(i int, spec toolSpec) {
			defer wg.Done()
			status := ToolStatus{
				Name:        spec.name,
				Binary:      spec.binary,
				Description: spec.description,
				Category:    spec.category,
			}
			if path, err := s.runner.LookPath(spec.binary); err == nil {
				status.Path = path
				status.Available = true
				version, complete := s.probeVersion(probeCtx, spec)
				status.Version = version
				if !complete {
					incomplete.Store(true)
				}
			}
			out[i] = status
		}(i, spec)
	}
	wg.Wait()
	return out, probeCtx.Err() == nil && !incomplete.Load()
}

// probeVersion returns the tool version and whether the probe completed
// without hitting a context deadline (an incomplete probe must not be cached).
func (s *Service) probeVersion(ctx context.Context, spec toolSpec) (string, bool) {
	res, err := s.runner.Run(ctx, 3*time.Second, []string{"TERM=dumb"}, spec.binary, spec.versionArgs...)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || ctx.Err() != nil {
			return "", false
		}
		return "", true
	}
	text := res.Combined
	if strings.TrimSpace(text) == "" {
		return "", true
	}
	if m := versionRe.FindStringSubmatch(text); m != nil {
		return m[1], true
	}
	line := strings.TrimSpace(strings.Split(strings.TrimSpace(text), "\n")[0])
	if len(line) > 60 {
		line = line[:60]
	}
	return line, true
}

func readFirstLine(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(strings.SplitN(string(data), "\n", 2)[0])
	return line
}

func osPrettyName() string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return runtime.GOOS
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
		}
	}
	return runtime.GOOS
}

func memoryTotalMB() int {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.Atoi(fields[1]); err == nil {
					return kb / 1024
				}
			}
		}
	}
	return 0
}

func uptimeSeconds() int64 {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0
	}
	f, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	return int64(f)
}

func fileExists(path string) bool {
	_, err := os.Stat(filepath.Clean(path))
	return err == nil
}
