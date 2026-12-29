package attack

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/wifi"
)

// PortScanRequest configures a TCP connect scan of one host.
type PortScanRequest struct {
	Target        string `json:"target"`
	Preset        string `json:"preset,omitempty"` // top20 | top100 | top1000 | custom
	Ports         string `json:"ports,omitempty"`  // custom port list, e.g. "22,80,8000-8010"
	TimeoutMs     int    `json:"timeout_ms,omitempty"`
	BaselinePorts []int  `json:"baseline_ports,omitempty"` // declared/legal open ports baseline
}

// PortResult is one open TCP port.
type PortResult struct {
	Port      int    `json:"port"`
	Service   string `json:"service,omitempty"`
	LatencyMs int64  `json:"latency_ms"`
}

// PortFinding is one port exposure finding (high-risk service or baseline diff).
type PortFinding struct {
	Port           int    `json:"port,omitempty"`
	Service        string `json:"service,omitempty"`
	Severity       string `json:"severity"` // critical | high | medium | low
	Title          string `json:"title"`
	Detail         string `json:"detail"`
	Recommendation string `json:"recommendation,omitempty"`
}

// PortScanResult is the outcome of a scan.
type PortScanResult struct {
	Target           string        `json:"target"`
	Resolved         string        `json:"resolved"`
	Preset           string        `json:"preset"`
	ScannedPorts     int           `json:"scanned_ports"`
	OpenPorts        []PortResult  `json:"open_ports"`
	DurationMs       int64         `json:"duration_ms"`
	BaselineProvided bool          `json:"baseline_provided"`
	BaselinePorts    []int         `json:"baseline_ports,omitempty"`
	UnexpectedPorts  []PortResult  `json:"unexpected_ports"`
	MissingBaseline  []int         `json:"missing_baseline_ports,omitempty"`
	Findings         []PortFinding `json:"findings"`
	Risk             string        `json:"risk"` // pass | warn | fail
	TimedOut         bool          `json:"timed_out,omitempty"`
}

const maxScanPorts = 2048

// portScanTimeout bounds one scan; tests may shorten it.
var portScanTimeout = 60 * time.Second

// portDial opens one TCP connect probe; tests may substitute it.
var portDial = func(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
	return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, addr)
}

var top20Ports = []int{21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 1723, 3306, 3389}

var top100Ports = []int{
	7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135,
	139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554,
	587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723,
	1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009,
	5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000,
	8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155,
	49156, 49157, 2375, 5555, 6379, 7547,
}

var serviceNames = map[int]string{
	7: "echo", 9: "discard", 20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
	37: "time", 53: "domain", 67: "dhcp-server", 68: "dhcp-client", 69: "tftp", 80: "http",
	88: "kerberos", 110: "pop3", 111: "rpcbind", 119: "nntp", 123: "ntp", 135: "msrpc",
	137: "netbios-ns", 138: "netbios-dgm", 139: "netbios-ssn", 143: "imap", 161: "snmp",
	162: "snmptrap", 179: "bgp", 389: "ldap", 443: "https", 445: "microsoft-ds", 465: "smtps",
	500: "isakmp", 514: "syslog", 515: "printer", 548: "afp", 554: "rtsp", 587: "submission",
	631: "ipp", 636: "ldaps", 873: "rsync", 902: "vmware", 993: "imaps", 995: "pop3s",
	1080: "socks", 1194: "openvpn", 1433: "ms-sql", 1521: "oracle", 1723: "pptp", 1883: "mqtt",
	2049: "nfs", 2375: "docker", 2376: "docker-tls", 3000: "http-alt", 3306: "mysql",
	3389: "ms-wbt", 5000: "upnp", 5353: "mdns", 5432: "postgresql", 5672: "amqp", 5900: "vnc",
	5985: "winrm", 6379: "redis", 7001: "weblogic", 8000: "http-alt", 8008: "http-alt",
	8080: "http-proxy", 8081: "http-alt", 8443: "https-alt", 8888: "http-alt", 9000: "http-alt",
	9090: "http-alt", 9200: "elasticsearch", 11211: "memcached", 27017: "mongodb",
	5555: "adb", 7547: "tr-069", 5986: "winrm-tls", 5040: "windows-cdpsvc",
}

type highRiskPort struct {
	Severity       string
	Title          string
	Detail         string
	Recommendation string
}

// highRiskPorts highlights classic debug, management and plaintext services
// that should not be exposed on production Wi-Fi interfaces.
var highRiskPorts = map[int]highRiskPort{
	21:    {"high", "FTP 明文服务", "FTP 凭据与数据均明文传输，易被嗅探与利用。", "关闭 FTP，改用 SFTP/FTPS，或限制源地址。"},
	22:    {"medium", "SSH 管理端口", "SSH 运维/调试端口暴露在 Wi-Fi 网络，可能被爆破或利用弱凭据登录。", "仅在受控管理网开放并限制源地址，使用密钥认证，量产版本关闭调试 SSH。"},
	23:    {"critical", "Telnet 明文管理", "Telnet 明文传输凭据，且常为量产遗留调试接口。", "立即关闭 Telnet 服务与端口。"},
	135:   {"medium", "Microsoft RPC", "Windows/RPC 服务暴露可扩大横向攻击面。", "通过防火墙限制来源，关闭非必要 RPC 服务。"},
	139:   {"medium", "NetBIOS Session", "NetBIOS 会话服务暴露可泄露主机与共享信息。", "关闭 NetBIOS over TCP/IP。"},
	445:   {"high", "SMB 文件共享", "SMB 暴露可能导致未授权文件访问或漏洞利用（如 EternalBlue）。", "关闭 SMB 或限制访问来源。"},
	1433:  {"high", "Microsoft SQL Server", "数据库端口不应暴露在 Wi-Fi 接入网段。", "限制数据库仅监听内部接口或通过受控网关访问。"},
	1521:  {"high", "Oracle Database", "数据库端口暴露扩大核心数据面攻击面。", "限制监听地址并配置防火墙白名单。"},
	2375:  {"high", "Docker Engine API (明文)", "未认证 Docker API 可导致容器/宿主机接管。", "关闭 TCP Docker API，改用本地 Unix Socket 或 TLS+认证。"},
	3306:  {"high", "MySQL", "数据库端口暴露在 Wi-Fi 接入网段。", "限制数据库访问来源，使用强口令并关闭远程 root。"},
	3389:  {"high", "RDP 远程桌面", "RDP 暴露在 Wi-Fi 网段易受暴力破解/漏洞利用。", "关闭 RDP 或通过 VPN/跳板机访问并启用 NLA。"},
	5432:  {"high", "PostgreSQL", "数据库端口不应暴露在 Wi-Fi 接入网段。", "限制监听地址与 pg_hba 来源。"},
	5555:  {"critical", "Android ADB 调试端口", "ADB 5555 在未授权情况下可执行命令/安装应用，量产设备必须关闭。", "在量产固件中关闭 ADB 网络调试，移除调试接口。"},
	5900:  {"high", "VNC 远程桌面", "VNC 常使用弱口令且明文/弱加密，暴露风险高。", "关闭 VNC 或限制到受控管理网并启用强认证。"},
	5985:  {"high", "WinRM HTTP", "WinRM 明文管理接口暴露，可能被用于远程执行。", "关闭 WinRM 或改用 HTTPS + 受限来源。"},
	5986:  {"high", "WinRM HTTPS", "WinRM 管理接口暴露，可能被用于远程执行。", "限制管理来源，使用强认证。"},
	6379:  {"high", "Redis", "未认证 Redis 可导致配置写入/命令执行。", "绑定本地或受控网段，启用认证并禁用危险命令。"},
	7547:  {"high", "TR-069 管理接口", "TR-069 (CWMP) 服务暴露存在已知被利用案例，量产设备风险高。", "关闭公网/无线侧 TR-069 访问或限制 ACS 来源。"},
	9200:  {"high", "Elasticsearch", "Elasticsearch HTTP 接口常无认证，易泄露/篡改数据。", "启用认证与 TLS 并限制来源。"},
	11211: {"high", "Memcached", "Memcached 未认证可导致数据泄露与放大攻击。", "绑定本地接口或启用 SASL 认证。"},
	27017: {"high", "MongoDB", "MongoDB 监听暴露可能被未授权访问。", "启用认证与访问控制，限制监听地址。"},
}

// EvaluatePortScan applies high-risk classification and optional baseline diff.
func EvaluatePortScan(result PortScanResult, baseline []int) PortScanResult {
	result.Findings = []PortFinding{}
	result.UnexpectedPorts = []PortResult{}
	result.MissingBaseline = []int{}
	result.BaselineProvided = len(baseline) > 0
	baseSet := map[int]bool{}
	if len(baseline) > 0 {
		seen := map[int]bool{}
		for _, p := range baseline {
			if p >= 1 && p <= 65535 && !seen[p] {
				seen[p] = true
				baseSet[p] = true
				result.BaselinePorts = append(result.BaselinePorts, p)
			}
		}
		sort.Ints(result.BaselinePorts)
		if len(result.BaselinePorts) == 0 {
			result.BaselineProvided = false
			baseSet = map[int]bool{}
		}
	}
	openSet := map[int]bool{}
	highByPort := map[int]bool{}
	for _, op := range result.OpenPorts {
		openSet[op.Port] = true
		if hr, risky := highRiskPorts[op.Port]; risky {
			svc := op.Service
			if svc == "" {
				svc = ServiceName(op.Port)
			}
			result.Findings = append(result.Findings, PortFinding{
				Port: op.Port, Service: svc, Severity: hr.Severity,
				Title:  fmt.Sprintf("开放高风险端口 %d (%s)", op.Port, svc),
				Detail: hr.Detail, Recommendation: hr.Recommendation,
			})
			if hr.Severity == "high" || hr.Severity == "critical" {
				highByPort[op.Port] = true
			}
		}
		if result.BaselineProvided && !baseSet[op.Port] {
			result.UnexpectedPorts = append(result.UnexpectedPorts, op)
		}
	}
	if result.BaselineProvided {
		for _, p := range result.BaselinePorts {
			if !openSet[p] {
				result.MissingBaseline = append(result.MissingBaseline, p)
			}
		}
		for _, op := range result.UnexpectedPorts {
			sev := "medium"
			if highByPort[op.Port] {
				sev = "high"
			}
			result.Findings = append(result.Findings, PortFinding{
				Port: op.Port, Service: op.Service, Severity: sev,
				Title:          fmt.Sprintf("清单外开放端口 %d (%s)", op.Port, op.Service),
				Detail:         "该端口不在供应商声明的合法开放端口基线中，属于非预期暴露面。",
				Recommendation: "确认业务必要性并关闭非必要端口；如属合法业务请更新端口基线清单后复测。",
			})
		}
	}
	result.Risk = "pass"
	for _, f := range result.Findings {
		switch f.Severity {
		case "critical", "high":
			result.Risk = "fail"
		case "medium":
			if result.Risk == "pass" {
				result.Risk = "warn"
			}
		}
	}
	if result.TimedOut {
		result.Findings = append(result.Findings, PortFinding{
			Severity:       "medium",
			Title:          "端口扫描超时未完成",
			Detail:         fmt.Sprintf("扫描超时前仅完成 %d 个端口，结果可能遗漏开放端口，不能作为合规通过依据。", result.ScannedPorts),
			Recommendation: "缩小端口范围或提高单端口超时后重新完整扫描。",
		})
	}
	if result.Risk == "pass" && len(result.Findings) > 0 {
		result.Risk = "warn"
	}
	return result
}

// HighRiskPorts returns the sorted list of ports tracked by the high-risk
// service table so callers can ensure they are always scanned.
func HighRiskPorts() []int {
	out := make([]int, 0, len(highRiskPorts))
	for p := range highRiskPorts {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// ServiceName returns a well-known service label for a TCP port.
func ServiceName(port int) string { return serviceNames[port] }

var targetRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

func unionPorts(base, extra []int) []int {
	seen := make(map[int]bool, len(base)+len(extra))
	out := make([]int, 0, len(base)+len(extra))
	for _, list := range [][]int{base, extra} {
		for _, p := range list {
			if p >= 1 && p <= 65535 && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Ints(out)
	return out
}

// ParsePortSpec parses expressions like "22,80,8000-8010".
func ParsePortSpec(spec string) ([]int, error) {
	seen := map[int]bool{}
	for _, token := range strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if lo, hi, ok := strings.Cut(token, "-"); ok {
			a, errA := strconv.Atoi(strings.TrimSpace(lo))
			b, errB := strconv.Atoi(strings.TrimSpace(hi))
			if errA != nil || errB != nil || a < 1 || b > 65535 || a > b {
				return nil, &wifi.ValidationError{Field: "ports", Message: "invalid port range: " + token}
			}
			if b-a+1 > maxScanPorts {
				return nil, &wifi.ValidationError{Field: "ports", Message: "port range exceeds the 2048-port scan limit"}
			}
			for p := a; p <= b; p++ {
				seen[p] = true
			}
			continue
		}
		p, err := strconv.Atoi(token)
		if err != nil || p < 1 || p > 65535 {
			return nil, &wifi.ValidationError{Field: "ports", Message: "invalid port: " + token}
		}
		seen[p] = true
	}
	if len(seen) == 0 {
		return nil, &wifi.ValidationError{Field: "ports", Message: "no ports specified"}
	}
	if len(seen) > maxScanPorts {
		return nil, &wifi.ValidationError{Field: "ports", Message: "too many ports (max 2048)"}
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

// PortsForPreset resolves the requested preset.
func PortsForPreset(preset, custom string) ([]int, error) {
	preset = strings.ToLower(strings.TrimSpace(preset))
	if preset == "" {
		if strings.TrimSpace(custom) != "" {
			preset = "custom"
		} else {
			preset = "top100"
		}
	}
	switch preset {
	case "top20":
		return append([]int(nil), top20Ports...), nil
	case "top100":
		return append([]int(nil), top100Ports...), nil
	case "top1000":
		seen := make(map[int]bool, 1100)
		ports := make([]int, 0, 1100)
		add := func(p int) {
			if p >= 1 && p <= 65535 && !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
		for p := 1; p <= 1024; p++ {
			add(p)
		}
		for _, p := range top100Ports {
			add(p)
		}
		for p := range highRiskPorts {
			add(p)
		}
		sort.Ints(ports)
		return ports, nil
	case "custom":
		return ParsePortSpec(custom)
	default:
		return nil, &wifi.ValidationError{Field: "preset", Message: "preset must be top20, top100, top1000 or custom"}
	}
}

// PortScan performs a concurrent TCP connect scan of one host.
func (s *Service) PortScan(ctx context.Context, req PortScanRequest) (PortScanResult, error) {
	result := PortScanResult{Target: strings.TrimSpace(req.Target), OpenPorts: []PortResult{}}
	if result.Target == "" || (net.ParseIP(result.Target) == nil && !targetRe.MatchString(result.Target)) {
		return result, &wifi.ValidationError{Field: "target", Message: "invalid target IP or hostname"}
	}
	if len(req.BaselinePorts) > maxScanPorts {
		return result, &wifi.ValidationError{Field: "baseline_ports", Message: "too many baseline ports (max 2048)"}
	}
	for _, p := range req.BaselinePorts {
		if p < 1 || p > 65535 {
			return result, &wifi.ValidationError{Field: "baseline_ports", Message: fmt.Sprintf("invalid baseline port %d", p)}
		}
	}
	ports, err := PortsForPreset(req.Preset, req.Ports)
	if err != nil {
		return result, err
	}
	ports = unionPorts(ports, req.BaselinePorts)
	if len(ports) > maxScanPorts {
		return result, &wifi.ValidationError{Field: "ports", Message: fmt.Sprintf("combined port set exceeds the %d-port scan limit", maxScanPorts)}
	}
	result.Preset = strings.ToLower(strings.TrimSpace(req.Preset))
	if result.Preset == "" {
		if strings.TrimSpace(req.Ports) != "" {
			result.Preset = "custom"
		} else {
			result.Preset = "top100"
		}
	}
	perPort := time.Duration(req.TimeoutMs) * time.Millisecond
	if perPort == 0 {
		perPort = 400 * time.Millisecond
	}
	if perPort < 50*time.Millisecond || perPort > 3*time.Second {
		return result, &wifi.ValidationError{Field: "timeout_ms", Message: "timeout_ms must be between 50 and 3000"}
	}

	ip := net.ParseIP(result.Target)
	if ip == nil {
		lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		ips, lookupErr := net.DefaultResolver.LookupIPAddr(lookupCtx, result.Target)
		cancel()
		if lookupErr != nil || len(ips) == 0 {
			return result, &wifi.ValidationError{Field: "target", Message: "cannot resolve target hostname"}
		}
		for _, cand := range ips {
			if cand.IP.To4() != nil {
				ip = cand.IP
				break
			}
		}
		if ip == nil {
			ip = ips[0].IP
		}
	}
	result.Resolved = ip.String()

	scanCtx, cancel := context.WithTimeout(ctx, portScanTimeout)
	defer cancel()
	start := time.Now()
	workers := 256
	if len(ports) < workers {
		workers = len(ports)
	}
	portCh := make(chan int)
	var mu sync.Mutex
	var scanned atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range portCh {
				if scanCtx.Err() != nil {
					continue
				}
				t0 := time.Now()
				conn, dialErr := portDial(scanCtx, "tcp", net.JoinHostPort(result.Resolved, strconv.Itoa(port)), perPort)
				if dialErr != nil {
					// A dial aborted by the scan timeout never completed and
					// must not be counted as a scanned port.
					if scanCtx.Err() != nil {
						continue
					}
					scanned.Add(1)
					continue
				}
				scanned.Add(1)
				_ = conn.Close()
				pr := PortResult{Port: port, Service: ServiceName(port), LatencyMs: time.Since(t0).Milliseconds()}
				mu.Lock()
				result.OpenPorts = append(result.OpenPorts, pr)
				mu.Unlock()
			}
		}()
	}
produce:
	for _, p := range ports {
		select {
		case portCh <- p:
		case <-scanCtx.Done():
			break produce
		}
	}
	close(portCh)
	wg.Wait()
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	sort.Slice(result.OpenPorts, func(i, j int) bool { return result.OpenPorts[i].Port < result.OpenPorts[j].Port })
	result.ScannedPorts = int(scanned.Load())
	if scanCtx.Err() != nil {
		result.TimedOut = true
	}
	result.DurationMs = time.Since(start).Milliseconds()
	result = EvaluatePortScan(result, req.BaselinePorts)
	return result, nil
}
