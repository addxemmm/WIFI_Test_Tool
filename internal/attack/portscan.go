package attack

import (
	"context"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/wifi"
)

// PortScanRequest configures a TCP connect scan of one host.
type PortScanRequest struct {
	Target    string `json:"target"`
	Preset    string `json:"preset,omitempty"` // top20 | top100 | top1000 | custom
	Ports     string `json:"ports,omitempty"`  // custom port list, e.g. "22,80,8000-8010"
	TimeoutMs int    `json:"timeout_ms,omitempty"`
}

// PortResult is one open TCP port.
type PortResult struct {
	Port      int    `json:"port"`
	Service   string `json:"service,omitempty"`
	LatencyMs int64  `json:"latency_ms"`
}

// PortScanResult is the outcome of a scan.
type PortScanResult struct {
	Target       string       `json:"target"`
	Resolved     string       `json:"resolved"`
	Preset       string       `json:"preset"`
	ScannedPorts int          `json:"scanned_ports"`
	OpenPorts    []PortResult `json:"open_ports"`
	DurationMs   int64        `json:"duration_ms"`
}

const maxScanPorts = 2048

var top20Ports = []int{21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 1723, 3306, 3389}

var top100Ports = []int{
	7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135,
	139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554,
	587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723,
	1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009,
	5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000,
	8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155,
	49156, 49157,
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
}

// ServiceName returns a well-known service label for a TCP port.
func ServiceName(port int) string { return serviceNames[port] }

var targetRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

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
		ports := make([]int, 0, 1024)
		for p := 1; p <= 1024; p++ {
			ports = append(ports, p)
		}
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
	if result.Target == "" || !targetRe.MatchString(result.Target) {
		return result, &wifi.ValidationError{Field: "target", Message: "invalid target IP or hostname"}
	}
	ports, err := PortsForPreset(req.Preset, req.Ports)
	if err != nil {
		return result, err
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

	scanCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	start := time.Now()
	workers := 256
	if len(ports) < workers {
		workers = len(ports)
	}
	portCh := make(chan int)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dialer := &net.Dialer{Timeout: perPort}
			for port := range portCh {
				if scanCtx.Err() != nil {
					continue
				}
				t0 := time.Now()
				conn, dialErr := dialer.DialContext(scanCtx, "tcp", net.JoinHostPort(result.Resolved, strconv.Itoa(port)))
				if dialErr != nil {
					continue
				}
				_ = conn.Close()
				pr := PortResult{Port: port, Service: ServiceName(port), LatencyMs: time.Since(t0).Milliseconds()}
				mu.Lock()
				result.OpenPorts = append(result.OpenPorts, pr)
				mu.Unlock()
			}
		}()
	}
	for _, p := range ports {
		if scanCtx.Err() != nil {
			break
		}
		portCh <- p
	}
	close(portCh)
	wg.Wait()
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	sort.Slice(result.OpenPorts, func(i, j int) bool { return result.OpenPorts[i].Port < result.OpenPorts[j].Port })
	result.ScannedPorts = len(ports)
	result.DurationMs = time.Since(start).Milliseconds()
	return result, nil
}
