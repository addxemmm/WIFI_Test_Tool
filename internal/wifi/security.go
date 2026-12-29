package wifi

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Finding is one security observation for a network.
type Finding struct {
	ID             string `json:"id"`
	Severity       string `json:"severity"` // critical | high | medium | low | info
	Title          string `json:"title"`
	Detail         string `json:"detail"`
	Recommendation string `json:"recommendation,omitempty"`
}

// SecurityAssessment is the result of evaluating authentication/encryption.
type SecurityAssessment struct {
	Level    string    `json:"level"` // pass | warn | fail
	Protocol string    `json:"protocol"`
	Summary  string    `json:"summary"`
	Findings []Finding `json:"findings"`
}

// EvaluateNetwork applies Wi-Fi接入认证检测 criteria: WEP/WPA-only/open fail,
// WPA2 or better passes, with additional warnings for weak ciphers and WPS.
func EvaluateNetwork(n Network) SecurityAssessment {
	a := SecurityAssessment{Level: "pass", Findings: []Finding{}}
	seen := map[string]bool{}
	add := func(severity, id, title, detail, rec string) {
		if seen[id] {
			return
		}
		seen[id] = true
		a.Findings = append(a.Findings, Finding{ID: id, Severity: severity, Title: title, Detail: detail, Recommendation: rec})
	}

	rsn, wpa := n.RSN, n.WPA
	hasRSN := rsn != nil && rsn.Present
	hasWPA := wpa != nil && wpa.Present
	privacy := n.Privacy || hasRSN || hasWPA

	// Open network.
	if !privacy && !hasRSN && !hasWPA {
		a.Protocol = "Open"
		add("critical", "open_network", "开放网络（无加密）",
			"该热点未启用任何链路层加密，同网段设备可嗅探全部明文流量。",
			"启用 WPA2-PSK (CCMP) 或 WPA3-SAE 加密并设置强密码。")
		return finishAssessment(a, "热点未启用加密，不满足接入认证安全要求。")
	}

	// WEP (explicit WEP ciphers, or Privacy set without RSN/WPA IEs).
	if cipherPresent(rsn, "WEP") || cipherPresent(wpa, "WEP") || (privacy && !hasRSN && !hasWPA) {
		a.Protocol = "WEP"
		add("critical", "wep_encryption", "使用 WEP 加密",
			"WEP 加密算法已被完全攻破，密钥可在数分钟内恢复。",
			"迁移到 WPA2-PSK (AES-CCMP) 或 WPA3-SAE。")
		return finishAssessment(a, "检测到 WEP 加密，不满足接入认证安全要求。")
	}

	sae := authPresent(rsn, "SAE") || authPresent(wpa, "SAE")
	owe := authPresent(rsn, "OWE")
	ent := authPresent(rsn, "802.1X") || authPresent(wpa, "802.1X")
	psk := authPresent(rsn, "PSK") || authPresent(wpa, "PSK")

	var proto string
	switch {
	case hasRSN && sae && psk:
		proto = "WPA2/WPA3 (PSK+SAE)"
	case hasRSN && sae:
		proto = "WPA3-SAE"
	case hasRSN && owe:
		proto = "OWE"
	case hasRSN && ent:
		proto = "WPA2/3-Enterprise"
	case hasRSN && psk:
		proto = "WPA2-PSK"
	case hasRSN:
		proto = "WPA2"
	case hasWPA && psk:
		proto = "WPA-PSK"
	case hasWPA:
		proto = "WPA"
	default:
		proto = "Unknown"
	}

	if hasWPA {
		if hasRSN {
			// Mixed WPA/WPA2 mode weakens the network to WPA1 compatibility.
			if !strings.Contains(proto, "WPA3") {
				proto = "WPA/" + proto
			}
			add("medium", "wpa1_compat", "启用 WPA1 兼容模式",
				"热点同时广播旧版 WPA (TKIP) 信息元素，客户端可能协商到弱加密套件。",
				"仅保留 WPA2-PSK/WPA3-SAE，关闭 WPA1 兼容。")
		} else {
			add("high", "wpa1_only", "仅使用 WPA (WPA1)",
				"WPA1（TKIP）已被弃用并存在已知弱点（如 TKIP Michael 漏洞）。",
				"升级到 WPA2-PSK (CCMP) 或 WPA3-SAE。")
		}
	}
	a.Protocol = proto

	if hasRSN && sae && psk {
		add("medium", "wpa3_transition", "WPA3 过渡模式（WPA2/WPA3 混合）",
			"热点同时接受 WPA2-PSK 与 WPA3-SAE，攻击者可诱导客户端回退到 WPA2-PSK。",
			"关闭过渡模式仅启用 WPA3-SAE；如需兼容旧终端，应强制启用 PMF (ieee80211w=2) 并制定升级计划。")
	}

	// Weak cipher checks (RSN first; WPA IE is legacy by definition).
	if rsn != nil && rsn.Present {
		if strings.Contains(strings.ToUpper(rsn.GroupCipher), "TKIP") || containsFold(rsn.PairwiseCiphers, "TKIP") {
			add("medium", "tkip_cipher", "使用 TKIP 弱加密套件",
				"TKIP 加密套件存在已知设计缺陷，已被 CCMP 取代。",
				"将加密套件配置为 AES-CCMP（或 GCMP）。")
		}
		if strings.Contains(strings.ToUpper(rsn.GroupCipher), "WEP") || containsFold(rsn.PairwiseCiphers, "WEP") {
			add("critical", "wep_cipher", "RSN 中存在 WEP 套件",
				"网络安全信息元素中包含 WEP 加密套件。",
				"仅启用 CCMP/GCMP 加密套件。")
		}
	}

	// WPS.
	if n.WPS || n.WPSInfo != nil {
		detail := "WPS PIN 认证可能被离线或在线暴力破解，从而获取 Wi-Fi 密码。"
		wpsSeverity := "medium"
		if info := n.WPSInfo; info != nil {
			var parts []string
			if info.State != "" {
				parts = append(parts, "状态="+info.State)
			}
			if info.Locked {
				parts = append(parts, "AP 设置已锁定")
			}
			if info.Manufacturer != "" {
				parts = append(parts, "厂商="+info.Manufacturer)
			}
			if info.ModelName != "" {
				parts = append(parts, "型号="+info.ModelName)
			}
			if len(parts) > 0 {
				detail += "（" + strings.Join(parts, "；") + "）"
			}
			switch {
			case info.Locked:
				wpsSeverity = "low"
			case info.SelectedRegistrar:
				wpsSeverity = "high"
				detail += "（当前设备正在作为 Active Registrar 接受 WPS 配网）"
			}
		}
		add(wpsSeverity, "wps_enabled", "WPS 已启用", detail,
			"在 AP 管理界面关闭 WPS (Wi-Fi Protected Setup)。")
	}

	// PMF (802.11w) protects management frames against deauth attacks.
	mfp := ""
	if rsn != nil && rsn.MFP == "required" {
		mfp = "required"
	} else if (rsn != nil && rsn.MFP == "capable") || (wpa != nil && wpa.MFP == "capable") {
		mfp = "capable"
	}
	has6GHzAuth := sae || owe || ent
	on6GHz := n.Band == "6 GHz" || n.FreqMHz >= 5925
	if mfp != "required" || (on6GHz && !has6GHzAuth) {
		detail := "未强制管理帧保护 (PMF)，热点与客户端可能遭受 DeAuth/Disassoc 泛洪断网。"
		if mfp == "capable" {
			detail = "热点声明支持 PMF (MFP-capable) 但未强制启用 (MFP-required)，仍可能协商不使用管理帧保护。"
		}
		severity := "low"
		switch {
		case on6GHz && !(has6GHzAuth && mfp == "required"):
			severity = "high"
			detail = "6 GHz 频段要求 WPA3-SAE/OWE/Enterprise 且强制启用 PMF (MFP-required)：" + detail
		case sae && !psk:
			severity = "high"
			detail = "WPA3-SAE 网络应强制启用 802.11w (PMF) 以抵御 DeAuth/管理帧攻击：" + detail
		case sae:
			severity = "medium"
			detail = "WPA3-SAE 网络应强制启用 802.11w (PMF) 以抵御 DeAuth/管理帧攻击：" + detail
		}
		add(severity, "pmf_not_required", "PMF 未强制启用", detail,
			"启用 PMF (ieee80211w=2)。")
	}

	// Hidden SSID is obfuscation, not security.
	if n.Hidden {
		add("info", "hidden_ssid", "隐藏 SSID",
			"隐藏 SSID 仅为弱混淆手段，可被被动嗅探还原，不能替代加密认证。", "")
	}

	// WPA2 (or better) passes the baseline with optional hardening notes.
	if hasWPA && !hasRSN {
		return finishAssessment(a, "仅检测到 WPA1，不满足 WPA2 及以上安全要求。")
	}
	return finishAssessment(a, "已使用 WPA2 及以上安全协议，满足接入认证基线要求。")
}

var vendorDefaultSSIDRe = regexp.MustCompile(`(?i)^(tp-?link|mercury|mercusys|tenda|d-?link|netgear|asus|huawei|xiaomi|redmi|zte|h3c|ruijie|fast_|360wifi|360wi-?fi|chinanet|chinaunicom|cmcc|cu_|ctcc|mifi|direct-|dvr|ipc|hikvision|dahua|androidap|iphone|oppo|vivo|oneplus)`)
var vendorDefaultSSIDExamples = regexp.MustCompile(`(?i)(^|[-_ ])(setup|default|admin)([-_ ]|$)`)

// EvaluateScan derives scan-wide security findings: rogue/evil-twin
// candidates, deprecated security, exposed WPS, missing PMF, transition mode
// and vendor-default SSIDs.
type ssidGroup struct {
	nets []Network
}

func EvaluateScan(networks []Network) []ScanFinding {
	var findings []ScanFinding
	groups := map[string]*ssidGroup{}
	var wpsNets, deprecatedNets, transitionNets, pmfNets, vendorNets []Network
	hiddenCount := 0
	for _, n := range networks {
		if n.Hidden {
			hiddenCount++
		} else {
			g := groups[n.SSID]
			if g == nil {
				g = &ssidGroup{}
				groups[n.SSID] = g
			}
			g.nets = append(g.nets, n)
		}
		if n.WPS || n.WPSInfo != nil {
			wpsNets = append(wpsNets, n)
		}
		proto := n.Security.Protocol
		weak := n.Security.Level == "fail" || proto == "Open" || proto == "WEP" || proto == "WPA-PSK" || proto == "WPA" || strings.HasPrefix(proto, "WPA/")
		if weak {
			deprecatedNets = append(deprecatedNets, n)
		}
		for _, f := range n.Security.Findings {
			if f.ID == "wpa3_transition" {
				transitionNets = append(transitionNets, n)
				break
			}
		}
		encrypted := n.RSN != nil && n.RSN.Present || n.WPA != nil && n.WPA.Present
		if encrypted {
			mfp := ""
			if n.RSN != nil {
				mfp = n.RSN.MFP
			}
			if mfp == "" && n.WPA != nil {
				mfp = n.WPA.MFP
			}
			if mfp != "required" {
				pmfNets = append(pmfNets, n)
			}
		}
		if n.SSID != "" && (vendorDefaultSSIDRe.MatchString(n.SSID) || vendorDefaultSSIDExamples.MatchString(n.SSID)) {
			vendorNets = append(vendorNets, n)
		}
	}

	var mismatchEvidence, twinEvidence []string
	mismatchCount, twinCount := 0, 0
	mismatchWeak := false
	ssids := make([]string, 0, len(groups))
	for ssid := range groups {
		ssids = append(ssids, ssid)
	}
	sort.Strings(ssids)
	for _, ssid := range ssids {
		g := groups[ssid]
		if len(g.nets) < 2 {
			continue
		}
		classes := map[string]bool{}
		weakClass := false
		for _, n := range g.nets {
			cls := securityClass(n)
			classes[cls] = true
			if cls == "Open" || cls == "WEP" || cls == "WPA-PSK" || cls == "WPA" {
				weakClass = true
			}
		}
		if len(classes) > 1 {
			mismatchCount++
			if weakClass {
				mismatchWeak = true
			}
			for _, n := range g.nets {
				if len(mismatchEvidence) < 12 {
					mismatchEvidence = append(mismatchEvidence, ssid+" | "+n.BSSID+" | "+n.Security.Protocol+" | ch "+strconv.Itoa(n.Channel))
				}
			}
		}
		// Same SSID, same channel, multiple vendor OUIs and homogeneous
		// security: classic duplicate-AP / evil-twin indicator.
		if len(classes) == 1 {
			byChannel := map[int]map[string]bool{}
			for _, n := range g.nets {
				if byChannel[n.Channel] == nil {
					byChannel[n.Channel] = map[string]bool{}
				}
				byChannel[n.Channel][ouiOf(n.BSSID)] = true
			}
			for ch, ouis := range byChannel {
				if len(ouis) > 1 {
					twinCount++
					if len(twinEvidence) < 12 {
						for _, n := range g.nets {
							if n.Channel == ch {
								twinEvidence = append(twinEvidence, ssid+" | "+n.BSSID+" | ch "+strconv.Itoa(ch))
							}
						}
					}
					break
				}
			}
		}
	}
	if mismatchCount > 0 {
		sev := "medium"
		if mismatchWeak {
			sev = "high"
		}
		findings = append(findings, ScanFinding{
			ID: "ssid_security_mismatch", Severity: sev,
			Title:          "同名 SSID 存在不同安全配置（疑似 Evil Twin）",
			Detail:         "同一 SSID 下出现多种认证/加密配置（例如一个加密 AP 与一个开放/弱加密 AP），可能为伪冒热点或配置漂移，需现场确认。",
			Recommendation: "核实热点归属；移除未授权 AP，统一同名 SSID 的认证与加密配置，并在终端侧禁用自动连接开放/弱加密网络。",
			Evidence:       mismatchEvidence, Compliance: []string{"WIFI_COMP_001", "WIFI_COMP_009"},
		})
	}
	if twinCount > 0 {
		findings = append(findings, ScanFinding{
			ID: "evil_twin_suspect", Severity: "medium",
			Title:          "同一 SSID 在同信道出现多个厂商 OUI（疑似仿冒 AP）",
			Detail:         "相同 SSID 在同一信道由多个不同厂商 OUI 的 BSSID 广播，可能为 Evil Twin/伪冒热点（企业漫游场景也可能存在，需结合现场确认）。",
			Recommendation: "核对 BSSID 与厂商清单；对合法 AP 启用 WPA3/PMF 与 802.1X，部署 WIDS 监测异常 BSSID。",
			Evidence:       twinEvidence, Compliance: []string{"WIFI_COMP_003", "WIFI_COMP_009"},
		})
	}
	if len(deprecatedNets) > 0 {
		sev := "high"
		for _, n := range deprecatedNets {
			if n.Security.Protocol == "Open" || n.Security.Protocol == "WEP" {
				sev = "critical"
				break
			}
		}
		findings = append(findings, ScanFinding{
			ID: "deprecated_security", Severity: sev,
			Title:          "发现开放/WEP/WPA1 等弱安全热点",
			Detail:         "扫描范围内存在开放、WEP 或仅 WPA1 的热点，不满足 WPA2/WPA3 及以上接入认证要求。",
			Recommendation: "禁用开放/WEP/WPA1/TKIP，统一升级到 WPA2-PSK (AES-CCMP) 或 WPA3-SAE。",
			Evidence:       scanEvidence(deprecatedNets), Compliance: []string{"WIFI_COMP_001"},
		})
	}
	if len(transitionNets) > 0 {
		findings = append(findings, ScanFinding{
			ID: "wpa3_transition", Severity: "medium",
			Title:          "发现 WPA3 过渡模式热点",
			Detail:         "热点同时广播 WPA2-PSK 与 WPA3-SAE，客户端可能被诱导降级到 WPA2-PSK。",
			Recommendation: "关闭过渡模式仅启用 WPA3-SAE；兼容场景需强制 PMF 并制定升级计划。",
			Evidence:       scanEvidence(transitionNets), Compliance: []string{"WIFI_COMP_001", "WIFI_COMP_003"},
		})
	}
	if len(wpsNets) > 0 {
		findings = append(findings, ScanFinding{
			ID: "wps_exposed", Severity: "medium",
			Title:          "发现启用 WPS 的热点",
			Detail:         "WPS 可能被 PIN 暴力破解或存在 WPS 相关漏洞，从而获取热点密码。",
			Recommendation: "关闭 WPS（或在管理界面禁用 PIN 方式）。",
			Evidence:       scanEvidence(wpsNets), Compliance: []string{"WIFI_COMP_001"},
		})
	}
	if len(pmfNets) > 0 {
		findings = append(findings, ScanFinding{
			ID: "pmf_not_required", Severity: "low",
			Title:          "部分加密热点未强制启用 PMF (802.11w)",
			Detail:         "未强制管理帧保护时，热点/客户端易受 DeAuth/Disassoc 泛洪断网影响。",
			Recommendation: "在 AP/STA 上启用 ieee80211w=2（强制 PMF），若兼容旧终端可先使用可选模式并规划升级。",
			Evidence:       scanEvidence(pmfNets), Compliance: []string{"WIFI_COMP_003"},
		})
	}
	if len(vendorNets) > 0 {
		findings = append(findings, ScanFinding{
			ID: "vendor_default_ssid", Severity: "low",
			Title:          "热点 SSID 疑似默认/通用命名",
			Detail:         "默认或包含厂商/型号特征的 SSID 可泄露设备品牌与型号，便于攻击者匹配默认口令或已知漏洞。",
			Recommendation: "使用不含厂商、型号、车牌/VIN 等信息的自定义 SSID，并配合强口令。",
			Evidence:       scanEvidence(vendorNets), Compliance: []string{"WIFI_COMP_002", "WIFI_COMP_009"},
		})
	}
	if hiddenCount > 0 {
		findings = append(findings, ScanFinding{
			ID: "hidden_ssid_present", Severity: "info",
			Title:  "发现隐藏 SSID 热点",
			Detail: "隐藏 SSID 仅为弱混淆手段，仍可通过被动嗅探/探测响应还原，不能替代加密认证。",
		})
	}
	sort.SliceStable(findings, func(i, j int) bool {
		return severityRank(findings[i].Severity) < severityRank(findings[j].Severity)
	})
	return findings
}

func scanEvidence(nets []Network) []string {
	out := make([]string, 0, 12)
	for _, n := range nets {
		if len(out) >= 10 {
			out = append(out, "… 另有更多热点")
			break
		}
		label := n.SSID
		if label == "" {
			label = "<hidden>"
		}
		out = append(out, label+" | "+n.BSSID+" | "+n.Security.Protocol+" | ch "+strconv.Itoa(n.Channel))
	}
	return out
}

func securityClass(n Network) string {
	p := n.Security.Protocol
	if p == "" {
		return "Unknown"
	}
	return p
}

func ouiOf(bssid string) string {
	if len(bssid) >= 8 {
		return strings.ToLower(bssid[:8])
	}
	return bssid
}

func severityRank(s string) int {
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

func finishAssessment(a SecurityAssessment, summary string) SecurityAssessment {
	a.Protocol = strings.TrimSpace(a.Protocol)
	level := "pass"
	for _, f := range a.Findings {
		switch f.Severity {
		case "critical", "high":
			level = "fail"
		case "medium":
			if level == "pass" {
				level = "warn"
			}
		}
	}
	a.Level = level
	a.Summary = summary
	return a
}

func cipherPresent(info *RSNInfo, token string) bool {
	if info == nil || !info.Present {
		return false
	}
	if strings.Contains(strings.ToUpper(info.GroupCipher), token) {
		return true
	}
	return containsFold(info.PairwiseCiphers, token)
}

func authPresent(info *RSNInfo, token string) bool {
	if info == nil || !info.Present {
		return false
	}
	return containsFold(info.AuthSuites, token)
}

func containsFold(list []string, token string) bool {
	for _, item := range list {
		if strings.Contains(strings.ToUpper(item), strings.ToUpper(token)) {
			return true
		}
	}
	return false
}
