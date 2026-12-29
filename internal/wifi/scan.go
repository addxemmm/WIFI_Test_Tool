package wifi

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/sysop"
)

// RSNInfo captures security information elements from an RSN or vendor WPA IE.
type RSNInfo struct {
	Present         bool     `json:"present"`
	Version         int      `json:"version,omitempty"`
	GroupCipher     string   `json:"group_cipher,omitempty"`
	GroupMgmtCipher string   `json:"group_mgmt_cipher,omitempty"`
	PairwiseCiphers []string `json:"pairwise_ciphers,omitempty"`
	AuthSuites      []string `json:"auth_suites,omitempty"`
	MFP             string   `json:"mfp,omitempty"` // required | capable
}

// WPSInfo captures decoded WSC information elements printed by iw scan.
type WPSInfo struct {
	Version           string `json:"version,omitempty"`
	State             string `json:"state,omitempty"`
	Locked            bool   `json:"locked"`
	SelectedRegistrar bool   `json:"selected_registrar,omitempty"`
	ConfigMethods     string `json:"config_methods,omitempty"`
	DeviceName        string `json:"device_name,omitempty"`
	Manufacturer      string `json:"manufacturer,omitempty"`
	ModelName         string `json:"model_name,omitempty"`
	ModelNumber       string `json:"model_number,omitempty"`
}

// ScanFinding is a scan-wide observation (rogue AP, deprecated security,
// exposed WPS, missing PMF, etc.) tied to compliance requirements.
type ScanFinding struct {
	ID             string   `json:"id"`
	Severity       string   `json:"severity"` // critical | high | medium | low | info
	Title          string   `json:"title"`
	Detail         string   `json:"detail"`
	Recommendation string   `json:"recommendation,omitempty"`
	Evidence       []string `json:"evidence,omitempty"`
	Compliance     []string `json:"compliance,omitempty"`
}

// Network is one discovered BSS.
type Network struct {
	SSID          string `json:"ssid"`
	BSSID         string `json:"bssid"`
	Hidden        bool   `json:"hidden"`
	Channel       int    `json:"channel"`
	FreqMHz       int    `json:"freq_mhz"`
	Band          string `json:"band"`
	SignalDBm     int    `json:"signal_dbm"`
	SignalPercent int    `json:"signal_percent"`
	hasSignal     bool
	Privacy       bool               `json:"privacy"`
	Capability    string             `json:"capability,omitempty"`
	RSN           *RSNInfo           `json:"rsn,omitempty"`
	WPA           *RSNInfo           `json:"wpa,omitempty"`
	WPS           bool               `json:"wps"`
	WPSInfo       *WPSInfo           `json:"wps_info,omitempty"`
	Generation    string             `json:"generation,omitempty"`
	Security      SecurityAssessment `json:"security"`
}

// ScanResult is the response of a Wi-Fi scan.
type ScanResult struct {
	Interface  string        `json:"interface"`
	ScannedAt  time.Time     `json:"scanned_at"`
	DurationMs int64         `json:"duration_ms"`
	Count      int           `json:"count"`
	Networks   []Network     `json:"networks"`
	Findings   []ScanFinding `json:"findings"`
}

var bssLineRe = regexp.MustCompile(`^BSS ([0-9a-fA-F:]{17})`)

// ParseIWScan parses `iw dev <iface> scan` output into structured networks.
func ParseIWScan(output string) []Network {
	var nets []Network
	var cur *Network
	var rsn, wpa *RSNInfo
	var wps *WPSInfo
	section := ""
	ht, vht, he, eht := false, false, false, false

	finalize := func() {
		if cur == nil {
			return
		}
		if cur.FreqMHz > 0 {
			if cur.Channel == 0 {
				cur.Channel = ChannelFromFreq(cur.FreqMHz)
			}
			cur.Band = BandFromFreq(cur.FreqMHz)
		}
		cur.Hidden = cur.SSID == ""
		if cur.hasSignal {
			cur.SignalPercent = SignalPercent(cur.SignalDBm)
		} else {
			cur.SignalPercent = 0
		}
		cur.RSN = rsn
		cur.WPA = wpa
		cur.WPSInfo = wps
		if wps != nil {
			cur.WPS = true
		}
		switch {
		case eht:
			cur.Generation = "Wi-Fi 7 (EHT)"
		case he:
			if cur.Band == "6 GHz" || cur.FreqMHz >= 5925 {
				cur.Generation = "Wi-Fi 6E (HE)"
			} else {
				cur.Generation = "Wi-Fi 6 (HE)"
			}
		case vht:
			cur.Generation = "Wi-Fi 5 (VHT)"
		case ht:
			cur.Generation = "Wi-Fi 4 (HT)"
		default:
			cur.Generation = "Legacy"
		}
		cur.Security = EvaluateNetwork(*cur)
		nets = append(nets, *cur)
		cur, rsn, wpa, wps, section = nil, nil, nil, nil, ""
		ht, vht, he, eht = false, false, false, false
	}

	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if m := bssLineRe.FindStringSubmatch(trimmed); m != nil {
			finalize()
			cur = &Network{BSSID: strings.ToLower(m[1])}
			continue
		}
		if cur == nil {
			continue
		}
		switch {
		case strings.HasPrefix(trimmed, "freq:"):
			cur.FreqMHz = parseLeadingFloatInt(strings.TrimPrefix(trimmed, "freq:"))
			section = ""
		case strings.HasPrefix(trimmed, "signal:"):
			cur.SignalDBm = parseLeadingFloatInt(strings.TrimPrefix(trimmed, "signal:"))
			cur.hasSignal = true
			section = ""
		case strings.HasPrefix(trimmed, "capability:"):
			cap := strings.TrimSpace(strings.TrimPrefix(trimmed, "capability:"))
			if i := strings.Index(cap, "(0x"); i > 0 {
				cap = strings.TrimSpace(cap[:i])
			}
			cur.Capability = cap
			cur.Privacy = strings.Contains(cap, "Privacy")
			section = ""
		case strings.HasPrefix(trimmed, "SSID:"):
			val := unescapeIWSSID(strings.TrimSpace(strings.TrimPrefix(trimmed, "SSID:")))
			if val != "" {
				if cur.SSID == "" {
					cur.SSID = val
				}
			}
			section = ""
		case strings.HasPrefix(trimmed, "DS Parameter set:"):
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "DS Parameter set:"))
			rest = strings.TrimPrefix(rest, "channel")
			if fields := strings.Fields(strings.TrimSpace(rest)); len(fields) > 0 {
				if n, err := strconv.Atoi(fields[0]); err == nil {
					cur.Channel = n
				}
			}
			section = ""
		case strings.HasPrefix(trimmed, "RSN:"):
			rsn = &RSNInfo{Present: true}
			section = "RSN"
			parseRSNLine(rsn, strings.TrimSpace(strings.TrimPrefix(trimmed, "RSN:")))
		case strings.HasPrefix(trimmed, "WPA:"):
			wpa = &RSNInfo{Present: true}
			section = "WPA"
			parseRSNLine(wpa, strings.TrimSpace(strings.TrimPrefix(trimmed, "WPA:")))
		case strings.HasPrefix(trimmed, "WPS:"):
			cur.WPS = true
			wps = &WPSInfo{}
			parseWPSLine(wps, strings.TrimSpace(strings.TrimPrefix(trimmed, "WPS:")))
			section = "WPS"
		case strings.HasPrefix(trimmed, "HT capabilities") || strings.HasPrefix(trimmed, "HT Operation"):
			ht = true
			section = ""
		case strings.HasPrefix(trimmed, "VHT capabilities") || strings.HasPrefix(trimmed, "VHT Operation"):
			vht = true
			section = ""
		case strings.HasPrefix(trimmed, "HE capabilities") || strings.HasPrefix(trimmed, "HE Operation") || strings.HasPrefix(trimmed, "HE IEs"):
			he = true
			section = ""
		case strings.HasPrefix(trimmed, "EHT capabilities") || strings.HasPrefix(trimmed, "EHT Operation") || strings.HasPrefix(trimmed, "EHT IEs"):
			eht = true
			section = ""
		case strings.HasPrefix(trimmed, "*"):
			switch section {
			case "RSN":
				if rsn == nil {
					rsn = &RSNInfo{Present: true}
				}
				parseRSNLine(rsn, trimmed)
			case "WPA":
				if wpa == nil {
					wpa = &RSNInfo{Present: true}
				}
				parseRSNLine(wpa, trimmed)
			case "WPS":
				if wps == nil {
					wps = &WPSInfo{}
				}
				parseWPSLine(wps, trimmed)
			}
		default:
			// Non-"*" field lines end multi-line IE sections. Continuation
			// lines (deeply indented) are left alone.
			if !strings.HasPrefix(line, "\t\t\t") {
				section = ""
			}
		}
	}
	finalize()

	// Keep the strongest observation per BSSID.
	best := map[string]int{}
	out := make([]Network, 0, len(nets))
	for _, n := range nets {
		if idx, ok := best[n.BSSID]; ok {
			if strongerSignal(n, out[idx]) {
				out[idx] = n
			}
			continue
		}
		best[n.BSSID] = len(out)
		out = append(out, n)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.hasSignal != b.hasSignal {
			return a.hasSignal
		}
		if a.SignalDBm != b.SignalDBm {
			return a.SignalDBm > b.SignalDBm
		}
		return a.SSID < b.SSID
	})
	return out
}

// strongerSignal reports whether candidate should replace current for the
// same BSSID. An observation with a real signal always beats one without.
func strongerSignal(candidate, current Network) bool {
	if candidate.hasSignal != current.hasSignal {
		return candidate.hasSignal
	}
	if !candidate.hasSignal {
		return false
	}
	return candidate.SignalDBm > current.SignalDBm
}

// unescapeIWSSID decodes the \xNN escapes printed by iw for non-printable
// SSID bytes. An SSID made only of NUL bytes is treated as hidden ("").
func unescapeIWSSID(raw string) string {
	if !strings.Contains(raw, `\x`) {
		return raw
	}
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' && i+3 < len(raw) && raw[i+1] == 'x' {
			if hi, ok1 := hexVal(raw[i+2]); ok1 {
				if lo, ok2 := hexVal(raw[i+3]); ok2 {
					out = append(out, hi<<4|lo)
					i += 3
					continue
				}
			}
		}
		out = append(out, raw[i])
	}
	if len(out) > 0 {
		allZero := true
		for _, b := range out {
			if b != 0 {
				allZero = false
				break
			}
		}
		if allZero {
			return ""
		}
	}
	return string(out)
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func parseWPSLine(info *WPSInfo, text string) {
	if info == nil {
		return
	}
	text = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(text), "*"))
	key, value, ok := strings.Cut(text, ":")
	if !ok {
		return
	}
	key = strings.TrimSpace(key)
	value = strings.TrimSpace(value)
	switch key {
	case "Version":
		info.Version = value
	case "Wi-Fi Protected Setup State":
		info.State = normalizeWPSState(value)
	case "AP Setup Locked":
		info.Locked = wpsBool(value)
	case "Selected Registrar":
		info.SelectedRegistrar = wpsBool(value)
	case "Config Methods":
		info.ConfigMethods = value
	case "Device Name":
		info.DeviceName = value
	case "Manufacturer":
		info.Manufacturer = value
	case "Model":
		info.ModelName = value
	case "Model Number":
		info.ModelNumber = value
	}
}

func normalizeWPSState(v string) string {
	if i := strings.Index(v, "("); i >= 0 {
		if j := strings.LastIndex(v, ")"); j > i {
			return strings.TrimSpace(v[i+1 : j])
		}
	}
	return strings.TrimSpace(v)
}

func wpsBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "configured":
		return true
	default:
		return false
	}
}

func parseRSNLine(info *RSNInfo, text string) {
	text = strings.TrimSpace(text)
	text = strings.TrimPrefix(text, "*")
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	key, value, ok := strings.Cut(text, ":")
	if !ok {
		return
	}
	key = strings.TrimSpace(key)
	value = strings.TrimSpace(value)
	switch key {
	case "Version":
		if fields := strings.Fields(value); len(fields) > 0 {
			info.Version, _ = strconv.Atoi(fields[0])
		}
	case "Group cipher":
		fields := strings.Fields(value)
		if len(fields) > 0 {
			info.GroupCipher = fields[0]
		}
	case "Group management cipher":
		fields := strings.Fields(value)
		if len(fields) > 0 {
			info.GroupMgmtCipher = fields[0]
		}
	case "Pairwise ciphers":
		for _, f := range strings.Fields(value) {
			info.PairwiseCiphers = appendUnique(info.PairwiseCiphers, f)
		}
	case "Authentication suites":
		norm := strings.ReplaceAll(value, "IEEE 802.1X", "802.1X")
		for _, f := range strings.Fields(norm) {
			info.AuthSuites = appendUnique(info.AuthSuites, f)
		}
	case "Capabilities":
		switch {
		case strings.Contains(value, "MFP-required"):
			info.MFP = "required"
		case strings.Contains(value, "MFP-capable"):
			if info.MFP == "" {
				info.MFP = "capable"
			}
		}
	}
}

func appendUnique(list []string, v string) []string {
	for _, existing := range list {
		if strings.EqualFold(existing, v) {
			return list
		}
	}
	return append(list, v)
}

func parseLeadingFloatInt(v string) int {
	fields := strings.Fields(strings.TrimSpace(v))
	if len(fields) == 0 {
		return 0
	}
	f, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	return int(f)
}

// SignalPercent maps dBm to a 0-100 quality estimate.
func SignalPercent(dbm int) int {
	pct := 2 * (dbm + 100)
	switch {
	case pct < 0:
		return 0
	case pct > 100:
		return 100
	default:
		return pct
	}
}

// Scan triggers an active scan on a managed wireless interface.
func Scan(ctx context.Context, runner sysop.Runner, probe Probe, iface string) (ScanResult, error) {
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	probe.Runner = runner
	info, err := probe.GetInterface(ctx, iface)
	if err != nil {
		return ScanResult{}, err
	}
	if info.Type == "monitor" {
		return ScanResult{}, &ConflictError{Message: fmt.Sprintf("interface %s is in monitor mode; switch it to managed mode before scanning", iface)}
	}
	if info.Type == "AP" || info.Type == "ap" {
		return ScanResult{}, &ConflictError{Message: fmt.Sprintf("interface %s is running as an access point; stop the hotspot before scanning", iface)}
	}
	// Hold the PHY lease while scanning so a scan never clobbers an active
	// monitor/WIDS/handshake/DoS job on the same radio. Resolution is
	// best-effort to stay compatible with minimal test runners.
	if phy, phyErr := ResolvePHY(ctx, runner, iface); phyErr == nil && phy != "" {
		release, resErr := ReservePHY(phy, "scan:"+iface)
		if resErr != nil {
			return ScanResult{}, resErr
		}
		defer release()
	}
	if err := EnsureUp(ctx, runner, iface); err != nil {
		return ScanResult{}, err
	}
	start := time.Now()
	res, err := runner.Run(ctx, 30*time.Second, nil, "iw", "dev", iface, "scan")
	duration := time.Since(start)
	if err != nil {
		return ScanResult{}, fmt.Errorf("iw scan: %w", err)
	}
	if !res.OK() {
		msg := strings.TrimSpace(sysop.TailLines(res.Combined, 4))
		lower := strings.ToLower(msg)
		if strings.Contains(lower, "resource busy") || strings.Contains(lower, "(-16)") {
			return ScanResult{}, &ConflictError{Message: "wireless interface is busy (a scan or hotspot is already using it)"}
		}
		return ScanResult{}, fmt.Errorf("iw scan failed: %s", msg)
	}
	networks := ParseIWScan(res.Stdout)
	findings := EvaluateScan(networks)
	if findings == nil {
		findings = []ScanFinding{}
	}
	return ScanResult{
		Interface:  iface,
		ScannedAt:  time.Now(),
		DurationMs: duration.Milliseconds(),
		Count:      len(networks),
		Networks:   networks,
		Findings:   findings,
	}, nil
}
