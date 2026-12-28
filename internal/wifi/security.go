package wifi

import "strings"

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
	if n.WPS {
		add("medium", "wps_enabled", "WPS 已启用",
			"WPS PIN 认证可能被离线或在线暴力破解，从而获取 Wi-Fi 密码。",
			"在 AP 管理界面关闭 WPS (Wi-Fi Protected Setup)。")
	}

	// PMF (802.11w) protects management frames against deauth attacks.
	mfp := ""
	if rsn != nil && rsn.MFP == "required" {
		mfp = "required"
	} else if (rsn != nil && rsn.MFP == "capable") || (wpa != nil && wpa.MFP == "capable") {
		mfp = "capable"
	}
	if mfp != "required" {
		if sae {
			add("low", "pmf_not_required", "PMF 未强制启用",
				"WPA3-SAE 网络应强制启用 802.11w (PMF) 以抵御 DeAuth/管理帧攻击。", "启用 PMF (ieee80211w=2)。")
		} else {
			add("low", "pmf_not_required", "未强制启用 PMF (802.11w)",
				"未强制管理帧保护，热点与客户端可能遭受 DeAuth 泛洪断网。",
				"启用 PMF (ieee80211w=2)，或在客户端侧支持 802.11w。")
		}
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
