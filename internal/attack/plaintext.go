package attack

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/job"
	"github.com/addxemmm/wifi-test-tool/internal/sysop"
	"github.com/addxemmm/wifi-test-tool/internal/wifi"
)

// PlaintextRequest configures a tcpdump/tshark cleartext traffic test.
type PlaintextRequest struct {
	Interface   string `json:"interface"`
	DurationSec int    `json:"duration_sec"`
}

// HTTPRequest is one captured cleartext HTTP request.
type HTTPRequest struct {
	Time    string `json:"time"`
	SrcIP   string `json:"src_ip"`
	SrcPort string `json:"src_port,omitempty"`
	DstIP   string `json:"dst_ip"`
	DstPort string `json:"dst_port,omitempty"`
	Method  string `json:"method"`
	Host    string `json:"host"`
	URI     string `json:"uri"`
}

// CleartextCredential is an observed credentials-bearing plaintext exchange.
type CleartextCredential struct {
	Time     string `json:"time"`
	SrcIP    string `json:"src_ip"`
	DstIP    string `json:"dst_ip"`
	Protocol string `json:"protocol"`
	Info     string `json:"info"`
}

// ProtocolCount aggregates legacy cleartext protocols.
type ProtocolCount struct {
	Protocol string `json:"protocol"`
	Count    int    `json:"count"`
}

// StartPlaintext queues a capture-and-analyze job.
func (s *Service) StartPlaintext(ctx context.Context, req PlaintextRequest) (*job.Job, error) {
	if err := wifi.ValidateInterfaceName(req.Interface); err != nil {
		return nil, err
	}
	duration := req.DurationSec
	if duration == 0 {
		duration = 30
	}
	if duration < 5 || duration > 600 {
		return nil, &wifi.ValidationError{Field: "duration_sec", Message: "duration_sec must be between 5 and 600"}
	}
	title := fmt.Sprintf("明文传输检测 %s (%ds)", req.Interface, duration)
	spec := job.Spec{Timeout: time.Duration(duration+90) * time.Second}
	return s.jobs.Start(ctx, "plaintext", title, "", spec, func(runCtx context.Context, j *job.Job) (map[string]any, error) {
		return s.runPlaintext(runCtx, j, req, duration)
	}), nil
}

func (s *Service) runPlaintext(runCtx context.Context, j *job.Job, req PlaintextRequest, duration int) (map[string]any, error) {
	if err := os.MkdirAll(s.cfg.CapturesDir, 0o755); err != nil {
		return nil, fmt.Errorf("create captures dir: %w", err)
	}
	name := fmt.Sprintf("plain-%s-%s-%s.pcap", req.Interface, time.Now().Format("20060102-150405"), captureSuffix(j))
	pcapPath := filepath.Join(s.cfg.CapturesDir, name)
	args := []string{"-i", req.Interface, "-U", "-s", "0", "-w", pcapPath}
	j.Logf("$ %s", sysop.FormatCommand("tcpdump", args...))
	cmd := sysop.NewManagedCommand("tcpdump", args...)
	cmd.Env = append(os.Environ(), "TERM=dumb")
	cmd.Stdout = j
	cmd.Stderr = j
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start tcpdump: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	var earlyErr error
	timer := time.NewTimer(time.Duration(duration) * time.Second)
	select {
	case earlyErr = <-done:
		j.Logf("tcpdump exited early: %v", earlyErr)
	case <-timer.C:
		sysop.InterruptProcess(cmd)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			sysop.KillProcess(cmd)
			<-done
		}
	case <-runCtx.Done():
		sysop.InterruptProcess(cmd)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			sysop.KillProcess(cmd)
			<-done
		}
		return map[string]any{"interface": req.Interface, "pcap": name}, runCtx.Err()
	}
	timer.Stop()

	info, statErr := os.Stat(pcapPath)
	if statErr != nil || info.Size() == 0 || (earlyErr != nil && info.Size() <= 24) {
		if earlyErr != nil {
			return nil, fmt.Errorf("tcpdump failed: %v — %s", earlyErr, strings.TrimSpace(sysop.TailLines(j.LogString(), 3)))
		}
		return nil, fmt.Errorf("tcpdump produced no data on interface %s: %s", req.Interface, strings.TrimSpace(sysop.TailLines(j.LogString(), 3)))
	}
	j.Logf("[*] capture complete: %s (%d bytes), analyzing with tshark...", name, info.Size())

	reqs, creds, protos, warnings, truncated := s.analyzePcapData(runCtx, pcapPath)
	risk := "pass"
	if len(reqs) > 0 || len(creds) > 0 || len(protos) > 0 {
		risk = "fail"
	}
	for _, w := range warnings {
		j.Logf("[warn] %s", w)
	}
	j.Logf("[*] HTTP requests: %d, cleartext credential events: %d, legacy cleartext protocols: %d", len(reqs), len(creds), len(protos))
	if risk == "fail" {
		j.Logf("[!] 发现明文传输流量，不满足加密传输要求")
	} else {
		j.Logf("[+] 未发现明文应用层流量")
	}
	return map[string]any{
		"interface":               req.Interface,
		"duration_sec":            duration,
		"pcap":                    name,
		"pcap_bytes":              info.Size(),
		"http_requests":           reqs,
		"http_requests_truncated": truncated,
		"cleartext_credentials":   creds,
		"protocols":               protos,
		"risk":                    risk,
		"warnings":                warnings,
	}, nil
}

func (s *Service) analyzePcapData(ctx context.Context, pcapPath string) ([]HTTPRequest, []CleartextCredential, []ProtocolCount, []string, bool) {
	reqs := []HTTPRequest{}
	creds := []CleartextCredential{}
	protos := []ProtocolCount{}
	warnings := []string{}
	truncated := false

	httpRes, err := s.runner.Run(ctx, 30*time.Second, nil, "tshark", "-r", pcapPath, "-Y", "http.request", "-T", "fields", "-E", "separator=\t",
		"-e", "frame.time_epoch", "-e", "ip.src", "-e", "tcp.srcport", "-e", "ip.dst", "-e", "tcp.dstport",
		"-e", "http.request.method", "-e", "http.host", "-e", "http.request.uri", "-e", "ipv6.src", "-e", "ipv6.dst")
	if err != nil || !httpRes.OK() {
		msg := "tshark HTTP analysis failed"
		if err != nil {
			msg += ": " + err.Error()
		} else if t := strings.TrimSpace(sysop.TailLines(httpRes.Combined, 2)); t != "" {
			msg += ": " + t
		}
		warnings = append(warnings, msg)
	} else {
		for _, line := range strings.Split(httpRes.Stdout, "\n") {
			line = strings.TrimRight(line, "\r")
			if strings.TrimSpace(line) == "" {
				continue
			}
			fields := strings.Split(line, "\t")
			if len(fields) < 8 {
				continue
			}
			for len(fields) < 10 {
				fields = append(fields, "")
			}
			if len(reqs) >= 200 {
				truncated = true
				break
			}
			srcIP := fields[1]
			if srcIP == "" {
				srcIP = fields[8]
			}
			dstIP := fields[3]
			if dstIP == "" {
				dstIP = fields[9]
			}
			reqs = append(reqs, HTTPRequest{
				Time:    formatEpoch(fields[0]),
				SrcIP:   srcIP,
				SrcPort: fields[2],
				DstIP:   dstIP,
				DstPort: fields[4],
				Method:  fields[5],
				Host:    fields[6],
				URI:     fields[7],
			})
		}
	}

	const credFilter = `http.authorization || ftp.request.command == "PASS" || pop.request.command == "PASS" || imap.request.command == "LOGIN"`
	credRes, credErr := s.runner.Run(ctx, 30*time.Second, nil, "tshark", "-r", pcapPath, "-Y", credFilter, "-T", "fields", "-E", "separator=\t",
		"-e", "frame.time_epoch", "-e", "ip.src", "-e", "ip.dst", "-e", "_ws.col.Protocol", "-e", "_ws.col.Info",
		"-e", "ipv6.src", "-e", "ipv6.dst")
	hasCred := credErr == nil && credRes.OK()
	if !hasCred {
		// Fallback to the HTTP-only filter in case protocol fields differ.
		credRes, credErr = s.runner.Run(ctx, 30*time.Second, nil, "tshark", "-r", pcapPath, "-Y", "http.authorization", "-T", "fields", "-E", "separator=\t",
			"-e", "frame.time_epoch", "-e", "ip.src", "-e", "ip.dst", "-e", "_ws.col.Protocol", "-e", "_ws.col.Info",
			"-e", "ipv6.src", "-e", "ipv6.dst")
		hasCred = credErr == nil && credRes.OK()
		if !hasCred {
			warnings = append(warnings, "tshark credential analysis failed")
		}
	}
	if hasCred {
		for _, line := range strings.Split(credRes.Stdout, "\n") {
			line = strings.TrimRight(line, "\r")
			if strings.TrimSpace(line) == "" {
				continue
			}
			fields := strings.Split(line, "\t")
			for len(fields) < 7 {
				fields = append(fields, "")
			}
			if len(creds) >= 100 {
				break
			}
			srcIP := fields[1]
			if srcIP == "" {
				srcIP = fields[5]
			}
			dstIP := fields[2]
			if dstIP == "" {
				dstIP = fields[6]
			}
			creds = append(creds, CleartextCredential{
				Time:     formatEpoch(fields[0]),
				SrcIP:    srcIP,
				DstIP:    dstIP,
				Protocol: fields[3],
				Info:     fields[4],
			})
		}
	}

	protoRes, err := s.runner.Run(ctx, 30*time.Second, nil, "tshark", "-r", pcapPath, "-Y", "ftp || telnet || pop || imap || smtp || mqtt", "-T", "fields", "-e", "_ws.col.Protocol")
	if err == nil && protoRes.OK() {
		counts := map[string]int{}
		for _, line := range strings.Split(protoRes.Stdout, "\n") {
			v := strings.TrimSpace(line)
			if v != "" {
				counts[v]++
			}
		}
		for proto, count := range counts {
			protos = append(protos, ProtocolCount{Protocol: proto, Count: count})
		}
		sort.Slice(protos, func(i, j int) bool {
			if protos[i].Count != protos[j].Count {
				return protos[i].Count > protos[j].Count
			}
			return protos[i].Protocol < protos[j].Protocol
		})
	} else if err != nil || !protoRes.OK() {
		warnings = append(warnings, "tshark legacy protocol analysis failed")
	}

	return reqs, creds, protos, warnings, truncated
}

func formatEpoch(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return v
	}
	sec := int64(f)
	return time.Unix(sec, 0).Format("2006-01-02 15:04:05")
}
