package compliance

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// CVEReference describes one Wi-Fi protocol-stack CVE baseline entry.
type CVEReference struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Component      string `json:"component"`
	Description    string `json:"description"`
	FixReference   string `json:"fix_reference"`
	AffectsHostapd bool   `json:"affects_hostapd"`
}

// WiFiStackCVEs is the 9-CVE baseline list used by WIFI_COMP_010.
var WiFiStackCVEs = []CVEReference{
	{"CVE-2020-24588", "A-MSDU 聚合帧设计缺陷", "mac80211 / 驱动 / 芯片固件",
		"恶意 A-MSDU 标志可使受害者把正常加密帧当作聚合帧解析，从而注入明文数据。",
		"升级 Linux 内核/驱动至包含修复的版本（上游 5.12.13 / 5.10.42 / 5.4.124 等）。", false},
	{"CVE-2020-24587", "混合密钥碎片重组", "mac80211 / 驱动 / 芯片固件",
		"不同密钥（如组密钥与单播密钥）加密的碎片可被重组，导致信息泄露。",
		"升级内核与无线驱动/固件，并确认厂商回移补丁。", false},
	{"CVE-2020-24586", "分片缓存未清空", "mac80211 / 驱动 / 芯片固件",
		"重新连接后未清空分片缓存，攻击者可注入/拼接旧分片内容。",
		"升级内核与驱动/固件，确认断开重连时分片缓存已清空。", false},
	{"CVE-2020-26146", "非连续 PN 分片重组", "mac80211 / 驱动 / 芯片固件",
		"相邻分片使用非连续 packet number 仍被接受，可绕过重放/完整性检查。",
		"升级内核与驱动/固件至修复版本。", false},
	{"CVE-2020-26147", "混合明文/加密分片重组", "mac80211 / 驱动 / 芯片固件",
		"明文与密文分片混用时可被正确重组，导致明文数据注入。",
		"升级内核与驱动/固件至修复版本。", false},
	{"CVE-2020-26140", "明文数据帧错误接收", "mac80211 / 驱动 / 芯片固件",
		"受信任网络中的明文数据帧应被丢弃，部分实现错误接受明文帧。",
		"升级内核与驱动/固件至修复版本。", false},
	{"CVE-2020-26143", "明文/加密分片混合处理", "mac80211 / 驱动 / 芯片固件",
		"以明文分片起始的分片帧可被接受，破坏机密性。",
		"升级内核与驱动/固件至修复版本。", false},
	{"CVE-2020-26145", "广播分片接收处理", "客户端驱动 / 芯片固件 / mac80211",
		"广播地址的明文分片可被接收并解密/重组，泄露加密单播帧内容。",
		"升级客户端驱动与固件，确认丢弃广播明文分片。", false},
	{"CVE-2020-26144", "EAPOL A-MSDU 处理", "wpa_supplicant / hostapd / 驱动",
		"EAPOL 帧被错误封装在 A-MSDU 中仍被接受，可能导致密钥/认证状态被操纵。",
		"升级 wpa_supplicant/hostapd 至 2.10+ 并升级内核/驱动补丁。", true},
}

var kernelVersionRe = regexp.MustCompile(`(?i)(?:^|[^0-9a-z]|v)(\d{1,2})\.(\d{1,3})(?:\.(\d{1,3}))?`)
var wpaVersionRe = regexp.MustCompile(`(?i)(?:^|[^0-9a-z]|v)(\d{1,2})\.(\d{1,3})`)
var preReleaseRe = regexp.MustCompile(`(?i)(?:^|[-._])(alpha|beta|rc|devel|dev|pre)\d*(?:$|[^a-z])`)

type versionStatus struct {
	Status string // fixed | vulnerable | unknown
	Note   string
}

func evalKernelVersion(v string) versionStatus {
	v = strings.TrimSpace(v)
	if v == "" {
		return versionStatus{"unknown", "未提供内核版本"}
	}
	m := kernelVersionRe.FindStringSubmatch(v)
	if m == nil {
		return versionStatus{"unknown", "无法解析内核版本: " + v}
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	patch := 0
	if m[3] != "" {
		patch, _ = strconv.Atoi(m[3])
	}
	if major < 2 || major > 9 {
		return versionStatus{"unknown", "内核版本号不合理（拒绝日期等非版本字符串）: " + v}
	}
	if preReleaseRe.MatchString(v) {
		return versionStatus{"unknown", fmt.Sprintf("内核 %d.%d.%d 为预发布/开发版本，需人工确认补丁状态", major, minor, patch)}
	}
	const ref = "上游修复版本参考：5.12.13 / 5.11.22 / 5.10.42 / 5.4.124 / 4.19.194 / 4.14.236 / 4.9.273 / 4.4.273"
	switch {
	case major > 5 || (major == 5 && minor > 12):
		return versionStatus{"fixed", fmt.Sprintf("内核 %d.%d.%d 高于协议栈修复基线（%s）", major, minor, patch, ref)}
	case major == 5 && minor == 12:
		if patch >= 13 {
			return versionStatus{"fixed", fmt.Sprintf("内核 %d.%d.%d 已包含上游修复", major, minor, patch)}
		}
		return versionStatus{"vulnerable", fmt.Sprintf("内核 %d.%d.%d 低于 5.12.13 修复版本", major, minor, patch)}
	case major == 5 && minor == 11:
		if patch >= 22 {
			return versionStatus{"fixed", fmt.Sprintf("内核 %d.%d.%d 已包含上游修复（FragAttacks 修复版本 5.11.22）", major, minor, patch)}
		}
		return versionStatus{"vulnerable", fmt.Sprintf("内核 %d.%d.%d 低于 5.11.22 修复版本", major, minor, patch)}
	case major == 5 && minor == 10:
		if patch >= 42 {
			return versionStatus{"fixed", fmt.Sprintf("内核 %d.%d.%d 已包含上游修复", major, minor, patch)}
		}
		return versionStatus{"vulnerable", fmt.Sprintf("内核 %d.%d.%d 低于 5.10.42 修复版本", major, minor, patch)}
	case major == 5 && minor == 4:
		if patch >= 124 {
			return versionStatus{"fixed", fmt.Sprintf("内核 %d.%d.%d 已包含上游修复", major, minor, patch)}
		}
		return versionStatus{"vulnerable", fmt.Sprintf("内核 %d.%d.%d 低于 5.4.124 修复版本", major, minor, patch)}
	case major == 4 && minor == 19:
		if patch >= 194 {
			return versionStatus{"fixed", fmt.Sprintf("内核 %d.%d.%d 已包含上游修复", major, minor, patch)}
		}
		return versionStatus{"vulnerable", fmt.Sprintf("内核 %d.%d.%d 低于 4.19.194 修复版本", major, minor, patch)}
	case major == 4 && minor == 14:
		if patch >= 236 {
			return versionStatus{"fixed", fmt.Sprintf("内核 %d.%d.%d 已包含上游修复", major, minor, patch)}
		}
		return versionStatus{"vulnerable", fmt.Sprintf("内核 %d.%d.%d 低于 4.14.236 修复版本", major, minor, patch)}
	case major == 4 && minor == 9:
		if patch >= 273 {
			return versionStatus{"fixed", fmt.Sprintf("内核 %d.%d.%d 已包含上游修复", major, minor, patch)}
		}
		return versionStatus{"vulnerable", fmt.Sprintf("内核 %d.%d.%d 低于 4.9.273 修复版本", major, minor, patch)}
	case major == 4 && minor == 4:
		if patch >= 273 {
			return versionStatus{"fixed", fmt.Sprintf("内核 %d.%d.%d 已包含上游修复", major, minor, patch)}
		}
		return versionStatus{"vulnerable", fmt.Sprintf("内核 %d.%d.%d 低于 4.4.273 修复版本", major, minor, patch)}
	case major < 4 || (major == 4 && minor < 4):
		return versionStatus{"vulnerable", fmt.Sprintf("内核 %d.%d.%d 过旧，低于全部修复分支", major, minor, patch)}
	default:
		return versionStatus{"unknown", fmt.Sprintf("内核 %d.%d.%d 不在已知修复分支判定表内，需厂商提供回移补丁证明（%s）", major, minor, patch, ref)}
	}
}

func evalWPAVersion(name, v string) versionStatus {
	v = strings.TrimSpace(v)
	if v == "" {
		return versionStatus{"unknown", "未提供 " + name + " 版本"}
	}
	m := wpaVersionRe.FindStringSubmatch(v)
	if m == nil {
		return versionStatus{"unknown", "无法解析 " + name + " 版本: " + v}
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	if major > 3 {
		return versionStatus{"unknown", "版本号不合理（拒绝日期等非版本字符串）: " + v}
	}
	if preReleaseRe.MatchString(v) {
		return versionStatus{"unknown", fmt.Sprintf("%s %d.%d 为预发布/开发版本，需人工确认补丁状态", name, major, minor)}
	}
	if major > 2 || (major == 2 && minor >= 10) {
		return versionStatus{"fixed", fmt.Sprintf("%s %d.%d 已包含修复（>=2.10）", name, major, minor)}
	}
	return versionStatus{"vulnerable", fmt.Sprintf("%s %d.%d 低于修复版本 2.10", name, major, minor)}
}

// CVEBaselineAuditResult is the structured result of the WIFI_COMP_010 audit.
type CVEBaselineAuditResult struct {
	KernelStatus    string       `json:"kernel_status"`
	KernelNote      string       `json:"kernel_note"`
	HostapdStatus   string       `json:"hostapd_status"`
	WpaStatus       string       `json:"wpa_supplicant_status"`
	Items           []AutoDetail `json:"items"`
	Vulnerable      []string     `json:"vulnerable"`
	Unknown         []string     `json:"unknown"`
	Waived          []string     `json:"waived,omitempty"`
	Summary         string       `json:"summary"`
	SuggestedStatus string       `json:"suggested_status"`
	SuggestedRisk   string       `json:"suggested_risk"`
	Findings        []Finding    `json:"findings"`
}

// AuditCVEBaseline evaluates WIFI_COMP_010 from supplied component versions.
func AuditCVEBaseline(req AutoRequest) CVEBaselineAuditResult {
	ks := evalKernelVersion(req.Kernel)
	hs := evalWPAVersion("hostapd", req.Hostapd)
	ws := evalWPAVersion("wpa_supplicant", req.WpaSupplicant)
	res := CVEBaselineAuditResult{
		KernelStatus: ks.Status, KernelNote: ks.Note,
		HostapdStatus: hs.Status, WpaStatus: ws.Status,
		Items: []AutoDetail{}, Findings: []Finding{},
	}
	hostapdOK := hs.Status == "fixed"
	wpaOK := ws.Status == "fixed"
	hostapdBad := hs.Status == "vulnerable"
	wpaBad := ws.Status == "vulnerable"
	mode := strings.ToUpper(strings.TrimSpace(req.Mode))
	needHostapd, needWpa := true, true
	switch mode {
	case "AP":
		needWpa = false
	case "STA":
		needHostapd = false
	}

	for _, cve := range WiFiStackCVEs {
		status := "unknown"
		detail := cve.Description + " " + cve.FixReference
		if cve.AffectsHostapd {
			kernelBad := ks.Status == "vulnerable"
			kernelOK := ks.Status == "fixed"
			daemonBad := (needHostapd && hostapdBad) || (needWpa && wpaBad)
			daemonOK := (!needHostapd || hostapdOK) && (!needWpa || wpaOK)
			switch {
			case kernelBad || daemonBad:
				status = "vulnerable"
				if kernelBad {
					detail += "；内核版本：" + ks.Note
				}
				if needHostapd && hostapdBad {
					detail += "；" + hs.Note
				}
				if needWpa && wpaBad {
					detail += "；" + ws.Note
				}
			case kernelOK && daemonOK:
				status = "fixed"
				detail += "；内核与用户态组件版本满足修复阈值"
				if needHostapd {
					detail += "；" + hs.Note
				}
				if needWpa {
					detail += "；" + ws.Note
				}
			default:
				status = "unknown"
				if !kernelOK {
					detail += "；" + ks.Note
				}
				if needHostapd && !hostapdOK {
					detail += "；" + hs.Note
				}
				if needWpa && !wpaOK {
					detail += "；" + ws.Note
				}
			}
		} else {
			switch ks.Status {
			case "vulnerable":
				status = "vulnerable"
				detail += "；内核版本：" + ks.Note
			case "fixed":
				status = "fixed"
				detail += "；" + ks.Note
			default:
				status = "unknown"
				detail += "；" + ks.Note
			}
		}
		if req.VendorProof && status != "fixed" {
			status = "waived"
			detail += "；已提供厂商补丁/豁免证明，按回移/豁免处理（waived），建议复核证明文件"
		}
		stLabel := "unknown"
		switch status {
		case "fixed":
			stLabel = "pass"
		case "vulnerable":
			stLabel = "fail"
			res.Vulnerable = append(res.Vulnerable, cve.ID)
		case "waived":
			stLabel = "warn"
			res.Waived = append(res.Waived, cve.ID)
		default:
			res.Unknown = append(res.Unknown, cve.ID)
		}
		res.Items = append(res.Items, AutoDetail{
			Label:  cve.ID + " · " + cve.Name,
			Value:  cve.Component + " | " + status,
			Status: stLabel,
			Detail: detail,
		})
	}
	// Always surface hostapd/wpa_supplicant and firmware status rows.
	res.Items = append(res.Items,
		AutoDetail{Label: "hostapd 版本", Value: fallback(req.Hostapd, "未提供"), Status: mapVersionStatus(hs.Status), Detail: hs.Note},
		AutoDetail{Label: "wpa_supplicant 版本", Value: fallback(req.WpaSupplicant, "未提供"), Status: mapVersionStatus(ws.Status), Detail: ws.Note},
		AutoDetail{Label: "芯片/固件版本", Value: fallback(req.Firmware, "未提供"), Status: "unknown", Detail: "芯片/驱动固件需由厂商提供 SBOM、补丁或安全声明；版本基线无法单独覆盖厂商回移补丁。"},
		AutoDetail{Label: "厂商补丁/豁免证明", Value: boolText(req.VendorProof, "已提供", "未提供"), Status: boolStatus(req.VendorProof), Detail: "对处于受影响区间但声明已修复的组件，需提供补丁 Commit / 原厂安全声明。"},
	)

	if len(res.Vulnerable) > 0 {
		res.SuggestedStatus = "fail"
		res.SuggestedRisk = "high"
		res.Summary = fmt.Sprintf("检测到 %d 个 Wi-Fi 协议栈 CVE 处于受影响版本基线或用户态组件版本低于 2.10：%s", len(res.Vulnerable), strings.Join(res.Vulnerable, ", "))
		res.Findings = append(res.Findings, Finding{
			Severity:    "high",
			Title:       "Wi-Fi 协议栈/固件补丁基线不满足",
			Detail:      fmt.Sprintf("受影响 CVE：%s。内核判定：%s；hostapd：%s；wpa_supplicant：%s。", strings.Join(res.Vulnerable, ", "), ks.Note, hs.Note, ws.Note),
			Remediation: "升级内核无线子系统、hostapd/wpa_supplicant 与无线芯片固件至官方修复版本，并补充补丁合入证明后复测。",
		})
	} else if len(res.Unknown) > 0 {
		res.SuggestedStatus = "pending"
		res.SuggestedRisk = "medium"
		res.Summary = fmt.Sprintf("%d 个 CVE 无法仅凭版本判定（需厂商回移补丁/固件声明证明）：%s", len(res.Unknown), strings.Join(res.Unknown, ", "))
		res.Findings = append(res.Findings, Finding{
			Severity:    "medium",
			Title:       "部分 CVE 版本基线未知，需补充 SBOM/补丁证明",
			Detail:      fmt.Sprintf("未知项：%s。内核：%s", strings.Join(res.Unknown, ", "), ks.Note),
			Remediation: "补充内核/驱动/固件版本与厂商补丁 Commit 或安全声明，必要时勾选“厂商补丁/豁免证明”。",
		})
	} else if req.VendorProof {
		res.SuggestedStatus = "pass"
		res.SuggestedRisk = "low"
		if len(res.Waived) > 0 {
			res.Summary = fmt.Sprintf("%d 个 CVE 版本基线未完全覆盖，但已提供厂商补丁/豁免证明并按回移/豁免处理：%s。", len(res.Waived), strings.Join(res.Waived, ", "))
		} else {
			res.Summary = "9 个 Wi-Fi 协议栈 CVE 版本基线均满足修复阈值，且已提供厂商补丁/豁免证明。"
		}
	} else {
		res.SuggestedStatus = "pending"
		res.SuggestedRisk = "medium"
		res.Summary = "版本基线均高于修复阈值，但仍需厂商提供补丁/安全声明证明（勾选 vendor_proof 后复测）。"
		res.Findings = append(res.Findings, Finding{
			Severity:    "medium",
			Title:       "缺少厂商补丁/豁免证明",
			Detail:      "内核/hostapd/wpa_supplicant 版本高于已知修复基线，但芯片固件与厂商回移补丁无法仅凭版本确认。",
			Remediation: "提交厂商补丁 Commit、安全声明或芯片原厂修复证明后复核。",
		})
	}
	return res
}

func mapVersionStatus(s string) string {
	switch s {
	case "fixed":
		return "pass"
	case "vulnerable":
		return "fail"
	default:
		return "unknown"
	}
}

func fallback(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func boolText(b bool, yes, no string) string {
	if b {
		return yes
	}
	return no
}

func boolStatus(b bool) string {
	if b {
		return "pass"
	}
	return "unknown"
}
