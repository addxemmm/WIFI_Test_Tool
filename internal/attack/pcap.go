package attack

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/sysop"
	"github.com/addxemmm/wifi-test-tool/internal/wifi"
)

// PcapAnalysisRequest selects a stored capture for analysis.
type PcapAnalysisRequest struct {
	Capture string `json:"capture"`
}

// ProtocolStat aggregates frame counts and payload size per protocol token.
type ProtocolStat struct {
	Protocol string  `json:"protocol"`
	Frames   int     `json:"frames"`
	Bytes    int64   `json:"bytes"`
	Share    float64 `json:"share"`
}

// TLSVersionStat counts observed TLS handshake versions.
type TLSVersionStat struct {
	Version string `json:"version"`
	Count   int    `json:"count"`
	Weak    bool   `json:"weak"`
}

// TLSCipherStat counts observed TLS cipher suites.
type TLSCipherStat struct {
	Suite string `json:"suite"`
	Count int    `json:"count"`
	Weak  bool   `json:"weak"`
}

// TLSStats summarises TLS handshake versions and cipher suites.
type TLSStats struct {
	Handshakes   int              `json:"handshakes"`
	Versions     []TLSVersionStat `json:"versions"`
	CipherSuites []TLSCipherStat  `json:"cipher_suites"`
	Weak         bool             `json:"weak"`
}

// PcapAnalysisResult is the outcome of analyzing a pcap/pcapng capture.
type PcapAnalysisResult struct {
	Capture               string                `json:"capture"`
	SHA256                string                `json:"sha256"`
	SizeBytes             int64                 `json:"size_bytes"`
	AnalyzedAt            time.Time             `json:"analyzed_at"`
	FrameCount            int                   `json:"frame_count"`
	ProtocolStats         []ProtocolStat        `json:"protocol_stats"`
	HTTPRequests          []HTTPRequest         `json:"http_requests"`
	HTTPRequestsTruncated bool                  `json:"http_requests_truncated"`
	CleartextCredentials  []CleartextCredential `json:"cleartext_credentials"`
	LegacyProtocols       []ProtocolCount       `json:"legacy_protocols"`
	TLS                   TLSStats              `json:"tls"`
	Wireless              *WIDSResult           `json:"wireless,omitempty"`
	Findings              []PcapFinding         `json:"findings"`
	Risk                  string                `json:"risk"` // pass | warn | fail
	Warnings              []string              `json:"warnings"`
}

var captureBaseSanitizeRe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// SaveCaptureUpload stores an uploaded pcap/pcapng in the captures directory.
func (s *Service) SaveCaptureUpload(origName string, r io.Reader) (string, error) {
	ext := strings.ToLower(filepath.Ext(origName))
	if ext != ".pcap" && ext != ".pcapng" && ext != ".cap" {
		return "", &wifi.ValidationError{Field: "file", Message: "only .pcap, .pcapng or .cap captures are accepted"}
	}
	if s.cfg.CapturesDir == "" {
		return "", fmt.Errorf("captures directory is not configured")
	}
	if err := os.MkdirAll(s.cfg.CapturesDir, 0o755); err != nil {
		return "", fmt.Errorf("create captures dir: %w", err)
	}
	base := strings.TrimSuffix(filepath.Base(origName), filepath.Ext(origName))
	base = strings.Trim(captureBaseSanitizeRe.ReplaceAllString(base, "_"), "._-")
	if base == "" {
		base = "upload"
	}
	if len(base) > 60 {
		base = base[:60]
	}
	name := fmt.Sprintf("up-%s-%s-%s%s", time.Now().Format("20060102-150405"), randHex(4), base, ext)
	if !fileNameRe.MatchString(name) || strings.Contains(name, "..") {
		return "", &wifi.ValidationError{Field: "file", Message: "invalid capture file name"}
	}
	tmp, err := os.CreateTemp(s.cfg.CapturesDir, ".upload-pcap-*")
	if err != nil {
		return "", fmt.Errorf("create upload file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	limit := s.cfg.MaxUpload
	if limit <= 0 {
		limit = 64 << 20
	}
	written, copyErr := io.Copy(tmp, io.LimitReader(r, limit+1))
	closeErr := tmp.Close()
	if copyErr != nil {
		return "", fmt.Errorf("save capture upload: %w", copyErr)
	}
	if closeErr != nil {
		return "", fmt.Errorf("save capture upload: %w", closeErr)
	}
	if written > limit {
		return "", &wifi.ValidationError{Field: "file", Message: fmt.Sprintf("file exceeds the %d MiB limit", limit>>20)}
	}
	if written == 0 {
		return "", &wifi.ValidationError{Field: "file", Message: "uploaded capture is empty"}
	}
	if err := os.Rename(tmpName, filepath.Join(s.cfg.CapturesDir, name)); err != nil {
		return "", fmt.Errorf("store capture upload: %w", err)
	}
	return name, nil
}

// AnalyzeCapture runs protocol, cleartext, TLS and 802.11 analysis on a stored capture.
func (s *Service) AnalyzeCapture(ctx context.Context, name string) (PcapAnalysisResult, error) {
	path, err := s.CapturePath(name)
	if err != nil {
		return PcapAnalysisResult{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return PcapAnalysisResult{}, fmt.Errorf("stat capture: %w", err)
	}
	digest, err := sha256File(path)
	if err != nil {
		return PcapAnalysisResult{}, err
	}
	runner := s.runner
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	res := PcapAnalysisResult{
		Capture:              name,
		SHA256:               digest,
		SizeBytes:            info.Size(),
		AnalyzedAt:           time.Now(),
		ProtocolStats:        []ProtocolStat{},
		HTTPRequests:         []HTTPRequest{},
		CleartextCredentials: []CleartextCredential{},
		LegacyProtocols:      []ProtocolCount{},
		Findings:             []PcapFinding{},
		Warnings:             []string{},
	}

	// Protocol hierarchy / byte distribution.
	protoRes, perr := runner.Run(ctx, 60*time.Second, nil, "tshark", "-r", path, "-T", "fields", "-E", "separator=\t",
		"-e", "frame.protocols", "-e", "frame.len")
	wirelessSeen := false
	if perr != nil || !protoRes.OK() {
		res.Warnings = append(res.Warnings, "tshark protocol analysis failed: "+tsharkErr(perr, protoRes))
	} else {
		counts := map[string]int{}
		bytesBy := map[string]int64{}
		frames := 0
		for _, line := range strings.Split(protoRes.Stdout, "\n") {
			line = strings.TrimRight(line, "\r")
			if strings.TrimSpace(line) == "" {
				continue
			}
			cols := strings.Split(line, "\t")
			length := parseInt(cols[len(cols)-1])
			frames++
			seen := map[string]bool{}
			for _, tok := range strings.Split(cols[0], ":") {
				tok = strings.ToLower(strings.TrimSpace(tok))
				if tok == "" || seen[tok] {
					continue
				}
				seen[tok] = true
				counts[tok]++
				bytesBy[tok] += int64(length)
				if tok == "wlan" || tok == "wlan_radio" || tok == "radiotap" {
					wirelessSeen = true
				}
			}
		}
		res.FrameCount = frames
		for proto, n := range counts {
			share := 0.0
			if frames > 0 {
				share = float64(n) / float64(frames)
			}
			res.ProtocolStats = append(res.ProtocolStats, ProtocolStat{Protocol: proto, Frames: n, Bytes: bytesBy[proto], Share: share})
		}
		sort.Slice(res.ProtocolStats, func(i, j int) bool {
			if res.ProtocolStats[i].Frames != res.ProtocolStats[j].Frames {
				return res.ProtocolStats[i].Frames > res.ProtocolStats[j].Frames
			}
			return res.ProtocolStats[i].Protocol < res.ProtocolStats[j].Protocol
		})
	}

	// Cleartext application data (reuse live-capture analyzer).
	reqs, creds, protos, warnings, truncated := s.analyzePcapData(ctx, path)
	res.HTTPRequests = reqs
	res.CleartextCredentials = creds
	res.LegacyProtocols = protos
	res.HTTPRequestsTruncated = truncated
	res.Warnings = append(res.Warnings, warnings...)

	// TLS handshake versions and cipher suites.
	res.TLS = s.analyzeTLS(ctx, runner, path, &res.Warnings)

	// 802.11 frames (WIDS) when present.
	if wirelessSeen {
		if wres, werr := s.analyzeWirelessPcap(ctx, path); werr == nil {
			res.Wireless = &wres
		} else {
			res.Warnings = append(res.Warnings, "802.11 analysis failed: "+werr.Error())
		}
	}

	res.Findings = buildPcapFindings(&res)
	res.Risk = riskFromFindings(res.Findings)
	if res.Risk != "fail" && (res.FrameCount == 0 || len(res.Warnings) > 0) {
		// Corrupt, unreadable or empty captures must never report "pass".
		res.Risk = "warn"
	}
	if res.Findings == nil {
		res.Findings = []PcapFinding{}
	}
	return res, nil
}

func (s *Service) analyzeTLS(ctx context.Context, runner sysop.Runner, path string, warnings *[]string) TLSStats {
	stats := TLSStats{Versions: []TLSVersionStat{}, CipherSuites: []TLSCipherStat{}}
	res, err := runner.Run(ctx, 60*time.Second, nil, "tshark", "-r", path,
		"-Y", "tls.handshake.type == 2", "-T", "fields", "-E", "separator=\t",
		"-e", "tls.handshake.type", "-e", "tls.handshake.version", "-e", "tls.handshake.extensions.supported_version", "-e", "tls.handshake.ciphersuite")
	if err != nil || !res.OK() {
		*warnings = append(*warnings, "tshark TLS analysis failed: "+tsharkErr(err, res))
		return stats
	}
	verCounts := map[string]int{}
	verWeak := map[string]bool{}
	cipherCounts := map[string]int{}
	cipherWeak := map[string]bool{}
	for _, line := range strings.Split(res.Stdout, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		for len(cols) < 4 {
			cols = append(cols, "")
		}
		// Only ServerHello (handshake type 2) selects the negotiated
		// version and cipher suite. Real captures coalesce several handshake
		// messages in one frame (e.g. "2,11,12,14"), so check membership of
		// type 2 while excluding any ClientHello (type 1) in the same row.
		hasServerHello, hasClientHello := false, false
		for _, t := range splitNonEmpty(cols[0]) {
			switch t {
			case "2":
				hasServerHello = true
			case "1":
				hasClientHello = true
			}
		}
		if !hasServerHello || hasClientHello {
			continue
		}
		stats.Handshakes++
		rawVersions := strings.TrimSpace(cols[2])
		if rawVersions == "" {
			rawVersions = strings.TrimSpace(cols[1])
		}
		for _, tok := range splitNonEmpty(rawVersions) {
			name, weak := tlsVersionName(tok)
			if name == "" {
				continue
			}
			verCounts[name]++
			if weak {
				verWeak[name] = true
			}
		}
		for _, tok := range splitNonEmpty(cols[3]) {
			name, weak := tlsCipherName(tok)
			if name == "" {
				continue
			}
			cipherCounts[name]++
			if weak {
				cipherWeak[name] = true
			}
		}
	}
	for v, n := range verCounts {
		stats.Versions = append(stats.Versions, TLSVersionStat{Version: v, Count: n, Weak: verWeak[v]})
		if verWeak[v] {
			stats.Weak = true
		}
	}
	sort.Slice(stats.Versions, func(i, j int) bool { return stats.Versions[i].Count > stats.Versions[j].Count })
	for c, n := range cipherCounts {
		stats.CipherSuites = append(stats.CipherSuites, TLSCipherStat{Suite: c, Count: n, Weak: cipherWeak[c]})
		if cipherWeak[c] {
			stats.Weak = true
		}
	}
	sort.Slice(stats.CipherSuites, func(i, j int) bool { return stats.CipherSuites[i].Count > stats.CipherSuites[j].Count })
	return stats
}

func buildPcapFindings(res *PcapAnalysisResult) []PcapFinding {
	findings := []PcapFinding{}
	if len(res.CleartextCredentials) > 0 {
		ev := []string{}
		for _, c := range res.CleartextCredentials {
			if len(ev) >= 5 {
				break
			}
			ev = append(ev, fmt.Sprintf("%s %s → %s: %s", c.Protocol, c.SrcIP, c.DstIP, c.Info))
		}
		findings = append(findings, PcapFinding{
			ID: "cleartext_credentials", Severity: "critical",
			Title:          fmt.Sprintf("发现 %d 条明文凭据传输", len(res.CleartextCredentials)),
			Detail:         "抓包中存在 HTTP Authorization、FTP/POP/IMAP PASS 等明文认证信息，可被同网段直接窃取。",
			Recommendation: "全面启用 TLS/SSH/SFTP 等加密协议，禁止明文认证与管理协议。",
			Evidence:       ev, Compliance: []string{"WIFI_COMP_004"},
		})
	}
	if len(res.HTTPRequests) > 0 {
		ev := []string{}
		for _, h := range res.HTTPRequests {
			if len(ev) >= 5 {
				break
			}
			ev = append(ev, fmt.Sprintf("%s %s%s (%s)", h.Method, h.Host, h.URI, h.SrcIP))
		}
		findings = append(findings, PcapFinding{
			ID: "cleartext_http", Severity: "high",
			Title:          fmt.Sprintf("发现 %d 条明文 HTTP 请求", len(res.HTTPRequests)),
			Detail:         "明文 HTTP 流量可被劫持、篡改与窃听，不满足传输机密性要求。",
			Recommendation: "启用 HTTPS (TLS 1.2+) 并强制 HSTS，关闭明文 HTTP。",
			Evidence:       ev, Compliance: []string{"WIFI_COMP_004"},
		})
	}
	if len(res.LegacyProtocols) > 0 {
		ev := []string{}
		for _, p := range res.LegacyProtocols {
			if len(ev) >= 8 {
				break
			}
			ev = append(ev, fmt.Sprintf("%s × %d", p.Protocol, p.Count))
		}
		findings = append(findings, PcapFinding{
			ID: "legacy_cleartext_protocol", Severity: "high",
			Title:          "发现明文遗留协议流量",
			Detail:         "抓包中包含 FTP/Telnet/POP/IMAP/SMTP 等明文协议，凭据与数据可能明文传输。",
			Recommendation: "替换为 SFTP/FTPS/SSH/IMAPS/SMTPS/TLS 等加密协议并禁用明文服务。",
			Evidence:       ev, Compliance: []string{"WIFI_COMP_004"},
		})
	}
	if res.TLS.Weak {
		ev := []string{}
		for _, v := range res.TLS.Versions {
			if v.Weak {
				ev = append(ev, fmt.Sprintf("%s × %d", v.Version, v.Count))
			}
		}
		for _, c := range res.TLS.CipherSuites {
			if c.Weak {
				ev = append(ev, fmt.Sprintf("弱套件 %s × %d", c.Suite, c.Count))
				if len(ev) >= 8 {
					break
				}
			}
		}
		findings = append(findings, PcapFinding{
			ID: "weak_tls", Severity: "high",
			Title:          "发现过时 TLS 版本或弱密码套件",
			Detail:         "TLS 握手使用了 SSLv3/TLS1.0/TLS1.1 或 RC4/3DES/NULL/EXPORT 等弱套件，易受降级与解密攻击。",
			Recommendation: "仅启用 TLS 1.2/1.3 与 AEAD 套件（AES-GCM/ChaCha20-Poly1305），禁用 SSLv3/TLS1.0/1.1 与弱套件。",
			Evidence:       ev, Compliance: []string{"WIFI_COMP_004"},
		})
	}
	if res.Wireless != nil {
		findings = append(findings, res.Wireless.Findings...)
	}
	sort.SliceStable(findings, func(i, j int) bool {
		return pcapSeverityRank(findings[i].Severity) < pcapSeverityRank(findings[j].Severity)
	})
	if findings == nil {
		findings = []PcapFinding{}
	}
	return findings
}

func tlsVersionName(raw string) (string, bool) {
	v := strings.ToLower(strings.TrimSpace(raw))
	v = strings.TrimPrefix(v, "0x")
	if v == "" {
		return "", false
	}
	n, err := strconv.ParseUint(v, 16, 16)
	if err != nil {
		return raw, false
	}
	if isGrease(n) {
		return "", false
	}
	switch n {
	case 0x0300:
		return "SSLv3", true
	case 0x0301:
		return "TLS 1.0", true
	case 0x0302:
		return "TLS 1.1", true
	case 0x0303:
		return "TLS 1.2", false
	case 0x0304:
		return "TLS 1.3", false
	default:
		return raw, false
	}
}

// isGrease reports whether v is an RFC 8701 GREASE value
// (0x0a0a, 0x1a1a, ..., 0xfafa).
func isGrease(v uint64) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func tlsCipherName(raw string) (string, bool) {
	v := strings.ToLower(strings.TrimSpace(raw))
	v = strings.TrimPrefix(v, "0x")
	if v == "" {
		return "", false
	}
	n, err := strconv.ParseUint(v, 16, 16)
	if err != nil {
		return raw, false
	}
	if isGrease(n) {
		return "", false
	}
	switch n {
	case 0x0000:
		return "TLS_NULL_WITH_NULL_NULL", true
	case 0x0001:
		return "TLS_RSA_WITH_NULL_MD5", true
	case 0x0002:
		return "TLS_RSA_WITH_NULL_SHA", true
	case 0x0003:
		return "TLS_RSA_EXPORT_WITH_RC4_40_MD5", true
	case 0x0004:
		return "TLS_RSA_WITH_RC4_128_MD5", true
	case 0x0005:
		return "TLS_RSA_WITH_RC4_128_SHA", true
	case 0x0006:
		return "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5", true
	case 0x0007:
		return "TLS_RSA_WITH_IDEA_CBC_SHA", true
	case 0x0008:
		return "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", true
	case 0x0009:
		return "TLS_RSA_WITH_DES_CBC_SHA", true
	case 0x000a:
		return "TLS_RSA_WITH_3DES_EDE_CBC_SHA", true
	case 0x000b:
		return "TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA", true
	case 0x000c:
		return "TLS_DH_DSS_WITH_DES_CBC_SHA", true
	case 0x000d:
		return "TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA", true
	case 0x000e:
		return "TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA", true
	case 0x000f:
		return "TLS_DH_RSA_WITH_DES_CBC_SHA", true
	case 0x0010:
		return "TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA", true
	case 0x0011:
		return "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA", true
	case 0x0012:
		return "TLS_DHE_DSS_WITH_DES_CBC_SHA", true
	case 0x0013:
		return "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA", true
	case 0x0014:
		return "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", true
	case 0x0015:
		return "TLS_DHE_RSA_WITH_DES_CBC_SHA", true
	case 0x0016:
		return "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", true
	case 0x0017:
		return "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5", true
	case 0x0018:
		return "TLS_DH_anon_WITH_RC4_128_MD5", true
	case 0x0019:
		return "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA", true
	case 0x001a:
		return "TLS_DH_anon_WITH_DES_CBC_SHA", true
	case 0x001b:
		return "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA", true
	case 0x002f:
		return "TLS_RSA_WITH_AES_128_CBC_SHA", false
	case 0x0033:
		return "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", false
	case 0x0034:
		return "TLS_DH_anon_WITH_AES_128_CBC_SHA", true
	case 0x0035:
		return "TLS_RSA_WITH_AES_256_CBC_SHA", false
	case 0x0039:
		return "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", false
	case 0x003a:
		return "TLS_DH_anon_WITH_AES_256_CBC_SHA", true
	case 0x003c:
		return "TLS_RSA_WITH_AES_128_CBC_SHA256", false
	case 0x003d:
		return "TLS_RSA_WITH_AES_256_CBC_SHA256", false
	case 0x009c:
		return "TLS_RSA_WITH_AES_128_GCM_SHA256", false
	case 0x009d:
		return "TLS_RSA_WITH_AES_256_GCM_SHA384", false
	case 0x1301:
		return "TLS_AES_128_GCM_SHA256", false
	case 0x1302:
		return "TLS_AES_256_GCM_SHA384", false
	case 0x1303:
		return "TLS_CHACHA20_POLY1305_SHA256", false
	case 0xc001:
		return "TLS_ECDH_ECDSA_WITH_NULL_SHA", true
	case 0xc002:
		return "TLS_ECDH_ECDSA_WITH_RC4_128_SHA", true
	case 0xc003:
		return "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA", true
	case 0xc006:
		return "TLS_ECDHE_ECDSA_WITH_NULL_SHA", true
	case 0xc007:
		return "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", true
	case 0xc008:
		return "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", true
	case 0xc00b:
		return "TLS_ECDH_RSA_WITH_NULL_SHA", true
	case 0xc00c:
		return "TLS_ECDH_RSA_WITH_RC4_128_SHA", true
	case 0xc00d:
		return "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA", true
	case 0xc010:
		return "TLS_ECDHE_RSA_WITH_NULL_SHA", true
	case 0xc011:
		return "TLS_ECDHE_RSA_WITH_RC4_128_SHA", true
	case 0xc012:
		return "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", true
	case 0xc02f:
		return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", false
	case 0xc030:
		return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", false
	case 0xc02b:
		return "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", false
	case 0xc02c:
		return "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", false
	case 0xcca8:
		return "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", false
	case 0xcca9:
		return "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", false
	case 0xc013:
		return "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", false
	case 0xc014:
		return "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", false
	case 0xc015:
		return "TLS_ECDH_anon_WITH_NULL_SHA", true
	case 0xc016:
		return "TLS_ECDH_anon_WITH_RC4_128_SHA", true
	case 0xc017:
		return "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA", true
	case 0xc018:
		return "TLS_ECDH_anon_WITH_AES_128_CBC_SHA", true
	case 0xc019:
		return "TLS_ECDH_anon_WITH_AES_256_CBC_SHA", true
	case 0xc009:
		return "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", false
	case 0xc00a:
		return "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", false
	default:
		return "0x" + v, false
	}
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open capture: %w", err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash capture: %w", err)
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func tsharkErr(err error, res sysop.Result) string {
	if err != nil {
		return err.Error()
	}
	if t := strings.TrimSpace(sysop.TailLines(res.Combined, 2)); t != "" {
		return t
	}
	return fmt.Sprintf("exit code %d", res.ExitCode)
}
