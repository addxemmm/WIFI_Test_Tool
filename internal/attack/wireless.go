package attack

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/addxemmm/wifi-test-tool/internal/job"
	"github.com/addxemmm/wifi-test-tool/internal/sysop"
	"github.com/addxemmm/wifi-test-tool/internal/wifi"
)

// WIDSRequest configures a passive wireless intrusion detection capture.
type WIDSRequest struct {
	Interface   string `json:"interface"`
	DurationSec int    `json:"duration_sec"`
	Channel     int    `json:"channel,omitempty"`
	Force       bool   `json:"force,omitempty"`
}

// PcapFinding is a traffic/security finding shared by PCAP analysis and WIDS.
type PcapFinding struct {
	ID             string   `json:"id"`
	Severity       string   `json:"severity"` // critical | high | medium | low | info
	Title          string   `json:"title"`
	Detail         string   `json:"detail"`
	Recommendation string   `json:"recommendation,omitempty"`
	Evidence       []string `json:"evidence,omitempty"`
	Compliance     []string `json:"compliance,omitempty"`
}

// APObservation is one BSS observed in a passive capture.
type APObservation struct {
	SSID     string `json:"ssid,omitempty"`
	BSSID    string `json:"bssid"`
	Channels []int  `json:"channels,omitempty"`
	Security string `json:"security"`
	PMF      string `json:"pmf,omitempty"`
	Beacons  int    `json:"beacons"`
}

// ClientObservation summarises probe-request activity of a client STA.
type ClientObservation struct {
	MAC           string   `json:"mac"`
	Packets       int      `json:"packets"`
	DirectedSSIDs []string `json:"directed_ssids,omitempty"`
	RandomMAC     bool     `json:"random_mac"`
}

// SenderCount counts management frames by transmitter.
type SenderCount struct {
	MAC   string `json:"mac"`
	Count int    `json:"count"`
}

// WIDSStats aggregates observed 802.11 management frame counters.
type WIDSStats struct {
	Frames           int     `json:"frames"`
	Management       int     `json:"management"`
	Data             int     `json:"data"`
	Control          int     `json:"control"`
	Beacons          int     `json:"beacons"`
	ProbeRequests    int     `json:"probe_requests"`
	ProbeResponses   int     `json:"probe_responses"`
	Auth             int     `json:"auth"`
	Deauth           int     `json:"deauth"`
	Disassoc         int     `json:"disassoc"`
	EAPOL            int     `json:"eapol"`
	UniqueAPs        int     `json:"unique_aps"`
	UniqueClients    int     `json:"unique_clients"`
	DirectedProbes   int     `json:"directed_probes"`
	RandomMACClients int     `json:"random_mac_clients"`
	DurationSec      float64 `json:"duration_sec,omitempty"`
}

// WIDSResult is the outcome of passive wireless analysis.
type WIDSResult struct {
	Interface       string              `json:"interface,omitempty"`
	DurationSec     float64             `json:"duration_sec,omitempty"`
	Pcap            string              `json:"pcap,omitempty"`
	PcapBytes       int64               `json:"pcap_bytes,omitempty"`
	Stats           WIDSStats           `json:"stats"`
	APs             []APObservation     `json:"aps"`
	Clients         []ClientObservation `json:"clients"`
	DeauthSenders   []SenderCount       `json:"deauth_senders"`
	DisassocSenders []SenderCount       `json:"disassoc_senders"`
	ReasonCodes     map[string]int      `json:"reason_codes,omitempty"`
	Findings        []PcapFinding       `json:"findings"`
	Risk            string              `json:"risk"` // pass | warn | fail
	Warnings        []string            `json:"warnings,omitempty"`
}

type wlFrame struct {
	Time       float64
	Length     int
	Type       int
	Subtype    int
	SA         string
	BSSID      string
	SSID       string
	Channel    int
	Reason     int
	AKMs       []string
	MFPC       bool
	MFPR       bool
	Privacy    bool
	WPAKMs     []string
	WPAVersion string
}

// StartWIDS queues a passive monitor-mode intrusion detection job.
func (s *Service) StartWIDS(ctx context.Context, req WIDSRequest) (*job.Job, error) {
	if err := wifi.ValidateInterfaceName(req.Interface); err != nil {
		return nil, err
	}
	duration := req.DurationSec
	if duration == 0 {
		duration = 20
	}
	if duration < 5 || duration > 120 {
		return nil, &wifi.ValidationError{Field: "duration_sec", Message: "duration_sec must be between 5 and 120"}
	}
	if req.Channel < 0 || (req.Channel > 0 && !wifi.ValidChannel(req.Channel)) {
		return nil, &wifi.ValidationError{Field: "channel", Message: "channel must be 0 (hop all channels) or a supported Wi-Fi channel"}
	}
	if err := wifi.RejectIfUplink(ctx, s.runner, req.Interface, req.Force); err != nil {
		return nil, err
	}
	title := fmt.Sprintf("无线入侵检测 WIDS %s (%ds)", req.Interface, duration)
	spec := job.Spec{Timeout: time.Duration(duration+120) * time.Second}
	return s.jobs.Start(ctx, "wids", title, "", spec, func(runCtx context.Context, j *job.Job) (map[string]any, error) {
		return s.runWIDS(runCtx, j, req, duration)
	}), nil
}

func (s *Service) runWIDS(runCtx context.Context, j *job.Job, req WIDSRequest, duration int) (map[string]any, error) {
	if err := os.MkdirAll(s.cfg.CapturesDir, 0o755); err != nil {
		return nil, fmt.Errorf("create captures dir: %w", err)
	}
	mon, err := wifi.AcquireMonitor(runCtx, s.runner, req.Interface)
	if err != nil {
		return nil, err
	}
	defer mon.Close()
	if req.Channel > 0 {
		if err := wifi.SetMonitorChannel(runCtx, s.runner, mon.Name, req.Channel); err != nil {
			j.Logf("[warn] set monitor channel %d: %v", req.Channel, err)
		}
	}
	name := fmt.Sprintf("wids-%s-%s-%s.pcap", req.Interface, time.Now().Format("20060102-150405"), captureSuffix(j))
	pcapPath := filepath.Join(s.cfg.CapturesDir, name)
	args := []string{"-i", mon.Name, "-U", "-s", "0", "-w", pcapPath}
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

	var hopCancel context.CancelFunc
	var hopWG sync.WaitGroup
	if req.Channel == 0 {
		hopCtx, cancel := context.WithCancel(runCtx)
		hopCancel = cancel
		hopWG.Add(1)
		go func() {
			defer hopWG.Done()
			channels := wifi.HopChannels(hopCtx, s.runner, mon.Phy)
			if len(channels) == 0 {
				return
			}
			idx := 0
			hop := func() {
				_ = wifi.SetMonitorChannel(hopCtx, s.runner, mon.Name, channels[idx%len(channels)])
				idx++
			}
			hop()
			ticker := time.NewTicker(450 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-hopCtx.Done():
					return
				case <-ticker.C:
					hop()
				}
			}
		}()
	}
	stopHopping := func() {
		if hopCancel != nil {
			hopCancel()
			hopWG.Wait()
		}
	}
	defer stopHopping()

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
	// Release the monitor interface and its radio lease before the potentially
	// long offline tshark analysis. Deferred calls remain as idempotent safety nets.
	stopHopping()
	mon.Close()

	info, statErr := os.Stat(pcapPath)
	if statErr != nil || info.Size() == 0 || (earlyErr != nil && info.Size() <= 24) {
		if earlyErr != nil {
			return nil, fmt.Errorf("tcpdump failed: %v — %s", earlyErr, strings.TrimSpace(sysop.TailLines(j.LogString(), 3)))
		}
		return nil, fmt.Errorf("tcpdump produced no data on %s: %s", mon.Name, strings.TrimSpace(sysop.TailLines(j.LogString(), 3)))
	}
	j.Logf("[*] capture complete: %s (%d bytes), analyzing 802.11 frames...", name, info.Size())
	res, err := s.analyzeWirelessPcap(runCtx, pcapPath)
	if err != nil {
		return nil, err
	}
	res.Interface = req.Interface
	res.Pcap = name
	res.PcapBytes = info.Size()
	res.DurationSec = float64(duration)
	for _, w := range res.Warnings {
		j.Logf("[warn] %s", w)
	}
	st := res.Stats
	j.Logf("[*] frames=%d mgmt=%d APs=%d clients=%d beacons=%d probeReq=%d deauth=%d disassoc=%d auth=%d eapol=%d",
		st.Frames, st.Management, st.UniqueAPs, st.UniqueClients, st.Beacons, st.ProbeRequests, st.Deauth, st.Disassoc, st.Auth, st.EAPOL)
	for _, f := range res.Findings {
		j.Logf("[%s] %s — %s", strings.ToUpper(f.Severity), f.Title, f.Detail)
	}
	out := make(map[string]any)
	raw, _ := json.Marshal(res)
	_ = json.Unmarshal(raw, &out)
	out["interface"] = req.Interface
	out["pcap"] = name
	return out, nil
}

func (s *Service) analyzeWirelessPcap(ctx context.Context, pcapPath string) (WIDSResult, error) {
	warnings := []string{}
	baseFields := []string{
		"frame.time_epoch", "frame.len", "wlan.fc.type", "wlan.fc.type_subtype",
		"wlan.sa", "wlan.bssid", "wlan.ssid", "wlan_radio.channel",
		"wlan.fixed.reason_code", "wlan.rsn.akms.type",
		"wlan.rsn.capabilities.mfpc", "wlan.rsn.capabilities.mfpr",
	}
	// Fields verified against tshark 3.6.2 (Ubuntu 22.04). wlan.wpa.akms.type
	// does not exist there and used to make the whole extended query fail.
	extFields := []string{
		"wlan.fixed.capabilities.privacy", "wlan.wfa.ie.wpa.akms.type", "wlan.wfa.ie.wpa.version",
	}
	runFields := func(fields []string) (sysop.Result, error) {
		args := []string{"-r", pcapPath, "-Y", "wlan", "-T", "fields", "-E", "separator=\t", "-E", "aggregator=,"}
		for _, f := range fields {
			args = append(args, "-e", f)
		}
		return s.runner.Run(ctx, 60*time.Second, nil, "tshark", args...)
	}
	fields := append(append([]string{}, baseFields...), extFields...)
	res, err := runFields(fields)
	if err != nil {
		return WIDSResult{}, fmt.Errorf("tshark wireless analysis: %w", err)
	}
	if !res.OK() {
		// Older/newer tshark builds may not know every optional field; retry
		// with the core columns rather than failing the whole analysis.
		retry, rerr := runFields(baseFields)
		if rerr != nil {
			return WIDSResult{}, fmt.Errorf("tshark wireless analysis: %w", rerr)
		}
		if retry.OK() {
			fields = baseFields
			res = retry
		} else {
			return WIDSResult{}, fmt.Errorf("tshark wireless analysis failed: %s", strings.TrimSpace(sysop.TailLines(res.Combined, 3)))
		}
	}
	col := func(cols []string, i int) string {
		if i < len(cols) {
			return cols[i]
		}
		return ""
	}
	ssidMode := -1 // unknown: decide from the capture-wide heuristic below
	if hexMode, known := tsharkHexSSID(ctx, s.runner); known {
		if hexMode {
			ssidMode = 1
		} else {
			ssidMode = 0
		}
	}
	var frames []wlFrame
	for _, line := range strings.Split(res.Stdout, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 12 {
			continue
		}
		fr := wlFrame{
			Time:       parseFloat(cols[0]),
			Length:     parseInt(cols[1]),
			Type:       parseInt(cols[2]),
			Subtype:    parseHexSubtype(cols[3]),
			SA:         strings.ToLower(strings.TrimSpace(cols[4])),
			BSSID:      strings.ToLower(strings.TrimSpace(cols[5])),
			SSID:       strings.TrimSpace(cols[6]), // decoded after the loop
			Channel:    parseInt(cols[7]),
			Reason:     parseInt(cols[8]),
			AKMs:       splitNonEmpty(cols[9]),
			MFPC:       parseBoolField(cols[10]),
			MFPR:       parseBoolField(cols[11]),
			Privacy:    false,
			WPAKMs:     nil,
			WPAVersion: "",
		}
		if len(fields) >= 13 {
			fr.Privacy = parseBoolField(col(cols, 12))
		}
		if len(fields) >= 14 {
			fr.WPAKMs = splitNonEmpty(col(cols, 13))
		}
		if len(fields) >= 15 {
			fr.WPAVersion = strings.TrimSpace(col(cols, 14))
		}
		frames = append(frames, fr)
	}
	if ssidMode < 0 {
		// Capture-wide heuristic: tshark 3.x always renders SSIDs as hex, so
		// one unambiguous hex-encoded SSID marks the whole capture as hex.
		ssidMode = 0
		for _, fr := range frames {
			if hexEncodedSSIDSignal(fr.SSID) {
				ssidMode = 1
				break
			}
		}
	}
	for i := range frames {
		frames[i].SSID = decodeSSIDMode(frames[i].SSID, ssidMode)
	}
	eapolCount := 0
	if er, eerr := s.runner.Run(ctx, 30*time.Second, nil, "tshark", "-r", pcapPath, "-Y", "eapol", "-T", "fields", "-e", "frame.number"); eerr == nil && er.OK() {
		for _, line := range strings.Split(er.Stdout, "\n") {
			if strings.TrimSpace(line) != "" {
				eapolCount++
			}
		}
	} else {
		warnings = append(warnings, "tshark EAPOL count failed")
	}
	result := AnalyzeWirelessFrames(frames, eapolCount)
	result.Warnings = append(result.Warnings, warnings...)
	return result, nil
}

// AnalyzeWirelessFrames aggregates observed 802.11 frames into WIDS findings.
func AnalyzeWirelessFrames(frames []wlFrame, eapolCount int) WIDSResult {
	res := WIDSResult{
		APs:             []APObservation{},
		Clients:         []ClientObservation{},
		DeauthSenders:   []SenderCount{},
		DisassocSenders: []SenderCount{},
		Findings:        []PcapFinding{},
		ReasonCodes:     map[string]int{},
		Risk:            "pass",
	}
	apByBSSID := map[string]*APObservation{}
	clientByMAC := map[string]*ClientObservation{}
	deauthSenders := map[string]int{}
	disassocSenders := map[string]int{}
	authSenders := map[string]int{}
	directedProbes := map[string]map[string]bool{}
	minT, maxT := 0.0, 0.0
	ssidSet := map[string]bool{}

	for _, f := range frames {
		res.Stats.Frames++
		if f.Time > 0 {
			if minT == 0 || f.Time < minT {
				minT = f.Time
			}
			if f.Time > maxT {
				maxT = f.Time
			}
		}
		switch f.Type {
		case 0:
			res.Stats.Management++
		case 1:
			res.Stats.Control++
		case 2:
			res.Stats.Data++
		}
		if f.Type != 0 {
			continue
		}
		switch f.Subtype {
		case 0x08, 0x05: // beacon, probe response
			if f.Subtype == 0x08 {
				res.Stats.Beacons++
			} else {
				res.Stats.ProbeResponses++
			}
			bssid := f.BSSID
			if bssid == "" {
				bssid = f.SA
			}
			if bssid == "" {
				continue
			}
			ap := apByBSSID[bssid]
			if ap == nil {
				ap = &APObservation{BSSID: bssid}
				apByBSSID[bssid] = ap
			}
			ap.Beacons++
			if f.SSID != "" {
				ap.SSID = f.SSID
				ssidSet[f.SSID] = true
			}
			if f.Channel > 0 && !containsInt(ap.Channels, f.Channel) {
				ap.Channels = append(ap.Channels, f.Channel)
			}
			sec, pmf := wirelessSecurity(f)
			if sec != "" && strongerSecurity(sec, ap.Security) {
				ap.Security = sec
			}
			if pmf != "" {
				ap.PMF = pmf
			}
		case 0x04: // probe request
			res.Stats.ProbeRequests++
			sa := f.SA
			if sa == "" {
				continue
			}
			cl := clientByMAC[sa]
			if cl == nil {
				cl = &ClientObservation{MAC: sa, RandomMAC: isRandomMAC(sa)}
				clientByMAC[sa] = cl
			}
			cl.Packets++
			if f.SSID != "" {
				res.Stats.DirectedProbes++
				if !containsString(cl.DirectedSSIDs, f.SSID) {
					cl.DirectedSSIDs = append(cl.DirectedSSIDs, f.SSID)
				}
				if directedProbes[sa] == nil {
					directedProbes[sa] = map[string]bool{}
				}
				directedProbes[sa][f.SSID] = true
			}
		case 0x0b: // authentication
			res.Stats.Auth++
			if f.SA != "" {
				authSenders[f.SA]++
			}
		case 0x0c: // deauth
			res.Stats.Deauth++
			if f.SA != "" {
				deauthSenders[f.SA]++
			}
			if f.Reason > 0 {
				res.ReasonCodes[strconv.Itoa(f.Reason)]++
			}
		case 0x0a: // disassociation
			res.Stats.Disassoc++
			if f.SA != "" {
				disassocSenders[f.SA]++
			}
			if f.Reason > 0 {
				res.ReasonCodes[strconv.Itoa(f.Reason)]++
			}
		}
	}
	res.Stats.EAPOL = eapolCount
	if minT > 0 && maxT >= minT {
		res.Stats.DurationSec = round1(maxT - minT)
	}
	for _, ap := range apByBSSID {
		sort.Ints(ap.Channels)
		if ap.Security == "" {
			ap.Security = "Unknown"
		}
		res.APs = append(res.APs, *ap)
	}
	sort.Slice(res.APs, func(i, j int) bool {
		if res.APs[i].Beacons != res.APs[j].Beacons {
			return res.APs[i].Beacons > res.APs[j].Beacons
		}
		return res.APs[i].BSSID < res.APs[j].BSSID
	})
	res.Stats.UniqueAPs = len(res.APs)
	for _, cl := range clientByMAC {
		sort.Strings(cl.DirectedSSIDs)
		if cl.RandomMAC {
			res.Stats.RandomMACClients++
		}
		res.Clients = append(res.Clients, *cl)
	}
	sort.Slice(res.Clients, func(i, j int) bool {
		if res.Clients[i].Packets != res.Clients[j].Packets {
			return res.Clients[i].Packets > res.Clients[j].Packets
		}
		return res.Clients[i].MAC < res.Clients[j].MAC
	})
	if len(res.Clients) > 200 {
		res.Clients = res.Clients[:200]
	}
	res.Stats.UniqueClients = len(clientByMAC)

	res.DeauthSenders = topSenders(deauthSenders, 10)
	res.DisassocSenders = topSenders(disassocSenders, 10)

	addFinding := func(f PcapFinding) {
		res.Findings = append(res.Findings, f)
	}

	if res.Stats.Deauth >= 20 || (len(res.DeauthSenders) > 0 && res.DeauthSenders[0].Count >= 10) {
		sev := "medium"
		if res.Stats.Deauth >= 60 || (len(res.DeauthSenders) > 0 && res.DeauthSenders[0].Count >= 25) {
			sev = "high"
		}
		ev := senderEvidence(res.DeauthSenders)
		addFinding(PcapFinding{
			ID: "deauth_flood", Severity: sev,
			Title:          fmt.Sprintf("检测到 DeAuth 帧异常（共 %d 帧）", res.Stats.Deauth),
			Detail:         "捕获窗口内存在大量 DeAuthentication 管理帧，可能是 DeAuth 泛洪/断网攻击，也可能是终端正常漫游（需结合发送者与现场确认）。",
			Recommendation: "对关键 AP/STA 强制启用 PMF (802.11w) 与 WPA3，监测异常 BSSID 并在核心区域部署 WIDS。",
			Evidence:       ev, Compliance: []string{"WIFI_COMP_003"},
		})
	}
	if res.Stats.Disassoc >= 20 || (len(res.DisassocSenders) > 0 && res.DisassocSenders[0].Count >= 10) {
		sev := "medium"
		if res.Stats.Disassoc >= 60 || (len(res.DisassocSenders) > 0 && res.DisassocSenders[0].Count >= 25) {
			sev = "high"
		}
		addFinding(PcapFinding{
			ID: "disassoc_flood", Severity: sev,
			Title:          fmt.Sprintf("检测到 Disassociation 帧异常（共 %d 帧）", res.Stats.Disassoc),
			Detail:         "捕获窗口内存在大量 Disassociation 管理帧，可能被用于强制断连。",
			Recommendation: "启用 PMF 并核查 AP/客户端日志，确认是否存在异常终端。",
			Evidence:       senderEvidence(res.DisassocSenders), Compliance: []string{"WIFI_COMP_003"},
		})
	}
	if res.Stats.Auth >= 80 || (res.Stats.Auth >= 30 && len(authSenders) >= 20) {
		sev := "medium"
		if res.Stats.Auth >= 300 {
			sev = "high"
		}
		addFinding(PcapFinding{
			ID: "auth_flood", Severity: sev,
			Title:          fmt.Sprintf("检测到大量 Authentication 帧（共 %d 帧，%d 个源 MAC）", res.Stats.Auth, len(authSenders)),
			Detail:         "大量认证帧/随机源 MAC 可能是 Authentication Flood（mdk4 auth 模式）或伪造认证泛洪。",
			Recommendation: "启用 PMF、部署 AP 侧认证泛洪检测/限速，关闭 WPS 并升级固件。",
			Compliance:     []string{"WIFI_COMP_003"},
		})
	}
	if res.Stats.UniqueAPs >= 60 || len(ssidSet) >= 50 {
		sev := "medium"
		if res.Stats.UniqueAPs >= 150 {
			sev = "high"
		}
		addFinding(PcapFinding{
			ID: "beacon_flood", Severity: sev,
			Title:          fmt.Sprintf("检测到大量唯一 AP/SSID（%d BSSID / %d SSID）", res.Stats.UniqueAPs, len(ssidSet)),
			Detail:         "捕获窗口内出现异常多的唯一 BSSID/SSID，疑似 Beacon Flood（mdk4 beacon 模式）或大范围无线环境，请结合测试场景确认。",
			Recommendation: "排查发射源并记录时间/位置；对测试区域进行 RF 隔离与频谱监测。",
			Compliance:     []string{"WIFI_COMP_003"},
		})
	}

	// Evil twin / SSID security mismatch.
	apBySSID := map[string][]APObservation{}
	for _, ap := range res.APs {
		if ap.SSID != "" {
			apBySSID[ap.SSID] = append(apBySSID[ap.SSID], ap)
		}
	}
	var mismatchEv, dupOUIEv []string
	mismatch, dupOUI := 0, 0
	ssids := make([]string, 0, len(apBySSID))
	for ssid := range apBySSID {
		ssids = append(ssids, ssid)
	}
	sort.Strings(ssids)
	for _, ssid := range ssids {
		aps := apBySSID[ssid]
		if len(aps) < 2 {
			continue
		}
		classes := map[string]bool{}
		for _, ap := range aps {
			classes[ap.Security] = true
		}
		if len(classes) > 1 {
			mismatch++
			for _, ap := range aps {
				if len(mismatchEv) < 12 {
					mismatchEv = append(mismatchEv, ssid+" | "+ap.BSSID+" | "+ap.Security)
				}
			}
			continue
		}
		// same SSID, same channel, multiple OUIs
		for _, ap := range aps {
			for _, ch := range ap.Channels {
				ouis := map[string]bool{}
				for _, other := range aps {
					if containsInt(other.Channels, ch) {
						ouis[ouiOfBSSID(other.BSSID)] = true
					}
				}
				if len(ouis) > 1 && len(dupOUIEv) < 12 {
					dupOUI++
					dupOUIEv = append(dupOUIEv, ssid+" | "+ap.BSSID+" | ch "+strconv.Itoa(ch))
					break
				}
			}
		}
	}
	if mismatch > 0 {
		addFinding(PcapFinding{
			ID: "evil_twin_suspect", Severity: "high",
			Title:          "同名 SSID 出现不同安全配置（疑似 Evil Twin）",
			Detail:         "被动捕获发现同一 SSID 下存在不同认证/加密配置的 BSSID（如加密 AP 与开放克隆 AP），高度疑似 Evil Twin 伪冒热点。",
			Recommendation: "定位并隔离仿冒 AP；对合法热点启用 WPA3/PMF/802.1X，并核查终端是否自动重连开放同名网络。",
			Evidence:       mismatchEv, Compliance: []string{"WIFI_COMP_003", "WIFI_COMP_009"},
		})
	}
	if dupOUI > 0 {
		addFinding(PcapFinding{
			ID: "ssid_duplicate_oui", Severity: "medium",
			Title:          "同名 SSID 在同信道存在多个厂商 OUI",
			Detail:         "同一 SSID、同一信道出现多个不同 OUI 的 BSSID，可能是仿冒 AP 或非受控扩展 AP，需结合现场 AP 清单确认。",
			Recommendation: "核对 AP 清单与 BSSID 厂商；启用 802.1X/PMF 并部署 WIDS 告警。",
			Evidence:       dupOUIEv, Compliance: []string{"WIFI_COMP_009"},
		})
	}
	if res.Stats.DirectedProbes > 0 {
		ev := []string{}
		for _, cl := range res.Clients {
			if len(cl.DirectedSSIDs) == 0 {
				continue
			}
			if len(ev) >= 10 {
				break
			}
			ev = append(ev, cl.MAC+" → "+strings.Join(cl.DirectedSSIDs, ", "))
		}
		addFinding(PcapFinding{
			ID: "probe_ssid_leak", Severity: "low",
			Title:          fmt.Sprintf("发现定向 Probe Request（%d 帧），客户端泄露首选网络列表（PNL）", res.Stats.DirectedProbes),
			Detail:         "客户端通过定向 Probe Request 主动广播曾连接过的 SSID，攻击者可据此伪造同名热点实施钓鱼。",
			Recommendation: "终端侧启用 MAC 随机化并减少定向探测（关闭自动加入开放网络），对敏感网络使用 WPA3/PMF。",
			Evidence:       ev, Compliance: []string{"WIFI_COMP_009"},
		})
	}
	openAPs := []string{}
	for _, ap := range res.APs {
		if ap.Security == "Open" {
			openAPs = append(openAPs, ap.SSID+" | "+ap.BSSID+" | ch "+joinInts(ap.Channels))
			if len(openAPs) >= 10 {
				break
			}
		}
	}
	if len(openAPs) > 0 {
		addFinding(PcapFinding{
			ID: "open_ap_present", Severity: "medium",
			Title:          "捕获范围内存在开放 AP",
			Detail:         "被动捕获发现未启用加密的 AP，接入流量可被同网段嗅探。",
			Recommendation: "关闭开放网络或启用 WPA2/WPA3 加密与 Captive Portal 认证。",
			Evidence:       openAPs, Compliance: []string{"WIFI_COMP_001"},
		})
	}

	sort.SliceStable(res.Findings, func(i, j int) bool {
		return pcapSeverityRank(res.Findings[i].Severity) < pcapSeverityRank(res.Findings[j].Severity)
	})
	res.Risk = riskFromFindings(res.Findings)
	return res
}

// wirelessSecurity classifies a beacon/probe-response frame using RSN AKMs,
// WPA1 vendor AKMs, WPA IE presence, the privacy capability bit and PMF bits.
func wirelessSecurity(f wlFrame) (string, string) {
	pmf := ""
	if f.MFPR {
		pmf = "required"
	} else if f.MFPC {
		pmf = "capable"
	}
	hasWPA1 := len(f.WPAKMs) > 0 || f.WPAVersion != ""
	if len(f.AKMs) > 0 {
		sec, _ := akmSecurity(f.AKMs, f.MFPC, f.MFPR)
		if hasWPA1 && !strings.Contains(sec, "WPA3") {
			// Mixed WPA1/WPA2 beacons weaken the AP to WPA1 compatibility.
			sec = "WPA/" + sec
		}
		return sec, pmf
	}
	if len(f.WPAKMs) > 0 {
		return wpa1Security(f.WPAKMs), pmf
	}
	if f.WPAVersion != "" {
		return "WPA", pmf
	}
	if f.Privacy {
		return "WEP", pmf
	}
	return "Open", pmf
}

func wpa1Security(akms []string) string {
	has1X, hasPSK := false, false
	for _, raw := range akms {
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		switch n {
		case 1, 3, 5:
			has1X = true
		case 2, 4, 6:
			hasPSK = true
		}
	}
	switch {
	case has1X && hasPSK:
		return "WPA"
	case has1X:
		return "WPA-Enterprise"
	case hasPSK:
		return "WPA-PSK"
	default:
		return "WPA"
	}
}

func wirelessSecurityRank(sec string) int {
	switch {
	case sec == "" || sec == "Unknown":
		return 0
	case sec == "Open":
		return 1
	case sec == "WEP":
		return 2
	case sec == "WPA2/WPA3 (PSK+SAE)", strings.HasPrefix(sec, "WPA3"):
		return 5
	case sec == "WPA2-PSK", sec == "WPA2", sec == "WPA2/3-Enterprise", sec == "OWE":
		return 4
	case strings.HasPrefix(sec, "WPA/"), strings.HasPrefix(sec, "WPA-"), sec == "WPA", sec == "WPA-PSK":
		return 3
	default:
		return 3
	}
}

// strongerSecurity prevents a later sparse frame (for example a probe response
// without RSN AKMs) from downgrading an AP's already-identified security.
func strongerSecurity(candidate, current string) bool {
	return wirelessSecurityRank(candidate) >= wirelessSecurityRank(current)
}

func akmSecurity(akms []string, mfpc, mfpr bool) (string, string) {
	pmf := ""
	if mfpr {
		pmf = "required"
	} else if mfpc {
		pmf = "capable"
	}
	if len(akms) == 0 {
		return "Open", pmf
	}
	names := make([]string, 0, len(akms))
	hasPSK, hasSAE, hasOWE, has1X := false, false, false, false
	for _, raw := range akms {
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		switch n {
		case 1:
			has1X = true
			names = append(names, "802.1X")
		case 2:
			hasPSK = true
			names = append(names, "PSK")
		case 3:
			has1X = true
			names = append(names, "FT-802.1X")
		case 4:
			hasPSK = true
			names = append(names, "FT-PSK")
		case 5:
			has1X = true
			names = append(names, "802.1X-SHA256")
		case 6:
			hasPSK = true
			names = append(names, "PSK-SHA256")
		case 8:
			hasSAE = true
			names = append(names, "SAE")
		case 9:
			hasSAE = true
			names = append(names, "FT-SAE")
		case 11:
			has1X = true
			names = append(names, "802.1X-SHA384")
		case 12:
			hasPSK = true
			names = append(names, "PSK-SHA384")
		case 13:
			has1X = true
			names = append(names, "FT-802.1X-SHA384")
		case 18:
			hasOWE = true
			names = append(names, "OWE")
		case 24:
			hasSAE = true
			names = append(names, "SAE-EXT-KEY")
		case 25:
			hasSAE = true
			names = append(names, "FT-SAE-EXT-KEY")
		default:
			names = append(names, "AKM-"+strconv.Itoa(n))
		}
	}
	switch {
	case hasSAE && hasPSK:
		return "WPA2/WPA3 (PSK+SAE)", pmf
	case hasSAE:
		return "WPA3-SAE", pmf
	case hasOWE:
		return "OWE", pmf
	case has1X:
		return "WPA2/3-Enterprise", pmf
	case hasPSK:
		return "WPA2-PSK", pmf
	default:
		return strings.Join(names, ","), pmf
	}
}

func topSenders(m map[string]int, limit int) []SenderCount {
	out := make([]SenderCount, 0, len(m))
	for mac, n := range m {
		out = append(out, SenderCount{MAC: mac, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].MAC < out[j].MAC
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func senderEvidence(list []SenderCount) []string {
	out := []string{}
	for _, s := range list {
		if len(out) >= 8 {
			break
		}
		out = append(out, fmt.Sprintf("%s × %d", s.MAC, s.Count))
	}
	return out
}

func isRandomMAC(mac string) bool {
	parts := strings.Split(mac, ":")
	if len(parts) == 0 || len(parts[0]) != 2 {
		return false
	}
	v, err := strconv.ParseUint(parts[0], 16, 8)
	if err != nil {
		return false
	}
	return v&0x02 != 0
}

func ouiOfBSSID(bssid string) string {
	if len(bssid) >= 8 {
		return strings.ToLower(bssid[:8])
	}
	return bssid
}

func parseHexSubtype(v string) int {
	v = strings.TrimSpace(strings.ToLower(v))
	if v == "" {
		return -1
	}
	n, err := strconv.ParseUint(v, 0, 16)
	if err != nil {
		return -1
	}
	return int(n & 0x0f)
}

func parseBoolField(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true":
		return true
	}
	return false
}

// tsharkVersionRe extracts the major.minor version from `tshark --version`.
var tsharkVersionRe = regexp.MustCompile(`(?i)tshark\b[^\n]*?\b(\d+)\.\d+`)

// tsharkHexSSID reports whether the local tshark renders wlan.ssid as raw
// lowercase hex bytes (tshark 3.x) rather than plain text (tshark 4.x).
// known is false when the version cannot be determined.
func tsharkHexSSID(ctx context.Context, runner sysop.Runner) (hexMode, known bool) {
	if runner == nil {
		return false, false
	}
	res, err := runner.Run(ctx, 5*time.Second, nil, "tshark", "--version")
	if err != nil || !res.OK() {
		return false, false
	}
	m := tsharkVersionRe.FindStringSubmatch(res.Stdout)
	if m == nil {
		return false, false
	}
	major, convErr := strconv.Atoi(m[1])
	if convErr != nil {
		return false, false
	}
	return major < 4, true
}

// decodeSSID handles tshark 3.6's hex byte-string rendering of
// wlan.ssid (FT_BYTES) while not corrupting plain-text SSIDs from newer
// tshark builds. mode: 1 = tshark 3.x hex output, 0 = tshark 4.x plain text,
// -1 = unknown (conservative auto heuristic). All-zero bytes represent a
// hidden SSID.
func decodeSSID(raw string) string {
	return decodeSSIDMode(raw, -1)
}

func decodeSSIDMode(raw string, mode int) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if unq, err := strconv.Unquote(s); err == nil {
			s = unq
		} else {
			s = s[1 : len(s)-1]
		}
	}
	hexStr := s
	prefixed := false
	if strings.HasPrefix(hexStr, "0x") || strings.HasPrefix(hexStr, "0X") {
		hexStr = hexStr[2:]
		prefixed = true
	}
	if !prefixed {
		if mode == 0 {
			return s
		}
		if len(hexStr) < 2 || len(hexStr)%2 != 0 || !isHexString(hexStr) {
			return s
		}
		if isAllZeros(hexStr) {
			return ""
		}
		if mode < 0 && !looksLikeHexSSID(hexStr) {
			// Avoid corrupting numeric/plain hex-looking SSIDs such as
			// "2026" or "4142" on tshark 4.x.
			return s
		}
	} else if len(hexStr) < 2 || len(hexStr)%2 != 0 || !isHexString(hexStr) {
		return s
	}
	b, err := hex.DecodeString(hexStr)
	if err != nil {
		return s
	}
	allZero := true
	for _, x := range b {
		if x != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return ""
	}
	if utf8.Valid(b) && printableSSID(b) {
		return string(b)
	}
	return s
}

// looksLikeHexSSID reports whether s looks like tshark 3.x hex-encoded SSID
// bytes rather than a plain numeric/hex-ish SSID: it must contain at least
// one hex letter (a-f) and one digit.
func looksLikeHexSSID(s string) bool {
	hasLetter, hasDigit := false, false
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
		case (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'):
			hasLetter = true
		}
	}
	return hasLetter && hasDigit
}

// hexEncodedSSIDSignal reports whether raw is compelling evidence that the
// capture uses tshark 3.x hex-encoded wlan.ssid bytes: it must mix hex
// letters and digits and decode to printable, non-empty, non-all-zero UTF-8.
func hexEncodedSSIDSignal(raw string) bool {
	s := strings.TrimSpace(raw)
	if len(s) < 2 || len(s)%2 != 0 || !isHexString(s) || !looksLikeHexSSID(s) {
		return false
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return false
	}
	allZero := true
	for _, x := range b {
		if x != 0 {
			allZero = false
			break
		}
	}
	return !allZero && utf8.Valid(b) && printableSSID(b)
}

func isAllZeros(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

func isHexString(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			continue
		}
		return false
	}
	return true
}

func printableSSID(b []byte) bool {
	for _, r := range string(b) {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func parseFloat(v string) float64 {
	f, _ := strconv.ParseFloat(strings.TrimSpace(v), 64)
	return f
}

func parseInt(v string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(v))
	return n
}

func splitNonEmpty(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func joinInts(list []int) string {
	parts := make([]string, 0, len(list))
	for _, v := range list {
		parts = append(parts, strconv.Itoa(v))
	}
	return strings.Join(parts, ",")
}

func round1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10
}

func pcapSeverityRank(s string) int {
	switch s {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	default:
		return 4
	}
}

func riskFromFindings(findings []PcapFinding) string {
	risk := "pass"
	for _, f := range findings {
		switch f.Severity {
		case "critical", "high":
			risk = "fail"
		case "medium":
			if risk == "pass" {
				risk = "warn"
			}
		}
	}
	return risk
}
