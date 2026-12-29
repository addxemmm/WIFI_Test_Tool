// Package compliance implements the stateless WIFI_COMP_001..010 assessment
// workflow: DUT registration, automated evidence collection (scan, PCAP,
// port baseline, SBOM/CVE baseline), manual audit checklists, evidence uploads,
// Markdown report and evidence ZIP export.
package compliance

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// ChecklistItem is one manual audit checklist entry.
type ChecklistItem struct {
	ID      string `json:"id"`
	Text    string `json:"text"`
	TextEn  string `json:"text_en,omitempty"`
	Checked bool   `json:"checked"`
}

// CaseTemplate defines one WIFI_COMP case.
type CaseTemplate struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	NameEn      string          `json:"name_en"`
	Standard    string          `json:"standard"`
	Modes       []string        `json:"modes"`
	Purpose     string          `json:"purpose"`
	PurposeEn   string          `json:"purpose_en,omitempty"`
	RiskDefault string          `json:"risk_default"`
	AutoKind    string          `json:"auto_kind,omitempty"` // scan | pcap | ports | sbom
	Checklist   []ChecklistItem `json:"checklist"`
}

// DUTInfo captures the device under test metadata.
type DUTInfo struct {
	Vendor   string `json:"vendor,omitempty"`
	Model    string `json:"model,omitempty"`
	VIN      string `json:"vin,omitempty"`
	Serial   string `json:"serial,omitempty"`
	Firmware string `json:"firmware,omitempty"`
	Mode     string `json:"mode,omitempty"` // AP | STA | dual
	Tester   string `json:"tester,omitempty"`
	Location string `json:"location,omitempty"`
}

// Evidence describes one attached evidence file (uploaded or auto-generated).
type Evidence struct {
	ID         string    `json:"id"`
	CaseID     string    `json:"case_id"`
	Filename   string    `json:"filename"`
	StoredName string    `json:"-"`
	SizeBytes  int64     `json:"size_bytes"`
	SHA256     string    `json:"sha256"`
	UploadedAt time.Time `json:"uploaded_at"`
	Auto       bool      `json:"auto,omitempty"`
}

// Finding is a compliance finding for one case.
type Finding struct {
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
}

// AutoDetail is one row in an automated evaluation result table.
type AutoDetail struct {
	Label  string `json:"label"`
	Value  string `json:"value"`
	Status string `json:"status,omitempty"` // pass | fail | warn | info | unknown
	Detail string `json:"detail,omitempty"`
}

// AutoResult is the structured output of an automated case evaluation.
type AutoResult struct {
	Kind            string       `json:"kind"`
	CheckedAt       time.Time    `json:"checked_at"`
	Summary         string       `json:"summary"`
	SuggestedStatus string       `json:"suggested_status,omitempty"` // pass | fail | pending
	SuggestedRisk   string       `json:"suggested_risk,omitempty"`
	Details         []AutoDetail `json:"details"`
	Findings        []Finding    `json:"findings"`
}

// Case is the per-assessment state of one WIFI_COMP item.
type Case struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	NameEn      string          `json:"name_en"`
	Standard    string          `json:"standard"`
	Modes       []string        `json:"modes"`
	Purpose     string          `json:"purpose"`
	PurposeEn   string          `json:"purpose_en,omitempty"`
	RiskDefault string          `json:"risk_default"`
	AutoKind    string          `json:"auto_kind,omitempty"`
	Status      string          `json:"status"` // pending | pass | fail | na
	Risk        string          `json:"risk"`   // critical | high | medium | low | info
	Summary     string          `json:"summary"`
	Remediation string          `json:"remediation"`
	Notes       string          `json:"notes,omitempty"`
	Checklist   []ChecklistItem `json:"checklist"`
	Findings    []Finding       `json:"findings"`
	AutoResult  *AutoResult     `json:"auto_result,omitempty"`
	Evidence    []Evidence      `json:"evidence"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// Assessment is one compliance assessment package.
type Assessment struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	DUT       DUTInfo   `json:"dut"`
	Status    string    `json:"status"` // in_progress | completed
	Notes     string    `json:"notes,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Cases     []Case    `json:"cases"`
	Version   string    `json:"version,omitempty"`
}

// SummaryCounts aggregates case statuses.
type SummaryCounts struct {
	Total   int `json:"total"`
	Pass    int `json:"pass"`
	Fail    int `json:"fail"`
	NA      int `json:"na"`
	Pending int `json:"pending"`
}

// AssessmentSummary is the lightweight list entry.
type AssessmentSummary struct {
	ID            string        `json:"id"`
	Name          string        `json:"name"`
	DUT           DUTInfo       `json:"dut"`
	Status        string        `json:"status"`
	Counts        SummaryCounts `json:"counts"`
	HighestRisk   string        `json:"highest_risk,omitempty"`
	EvidenceCount int           `json:"evidence_count"`
	CreatedAt     time.Time     `json:"created_at"`
	UpdatedAt     time.Time     `json:"updated_at"`
	Version       string        `json:"version,omitempty"`
}

// CreateRequest creates a new assessment.
type CreateRequest struct {
	Name    string  `json:"name"`
	DUT     DUTInfo `json:"dut"`
	Notes   string  `json:"notes,omitempty"`
	Version string  `json:"version,omitempty"`
}

// UpdateMetaRequest replaces editable assessment metadata.
type UpdateMetaRequest struct {
	Name    string  `json:"name"`
	DUT     DUTInfo `json:"dut"`
	Notes   string  `json:"notes,omitempty"`
	Status  string  `json:"status,omitempty"`
	Version string  `json:"version,omitempty"`
}

// ChecklistUpdate updates one checklist item.
type ChecklistUpdate struct {
	ID      string `json:"id"`
	Checked bool   `json:"checked"`
}

// UpdateCaseRequest updates manual case fields.
type UpdateCaseRequest struct {
	Status        string            `json:"status"`
	Risk          string            `json:"risk"`
	Summary       string            `json:"summary"`
	Remediation   string            `json:"remediation"`
	Notes         string            `json:"notes,omitempty"`
	Checklist     []ChecklistUpdate `json:"checklist,omitempty"`
	ClearFindings bool              `json:"clear_findings,omitempty"`
}

// AutoRequest carries inputs for automated case evaluation.
type AutoRequest struct {
	Interface     string `json:"interface,omitempty"`
	BSSID         string `json:"bssid,omitempty"`
	Capture       string `json:"capture,omitempty"`
	Target        string `json:"target,omitempty"`
	Preset        string `json:"preset,omitempty"`
	Ports         string `json:"ports,omitempty"`
	BaselinePorts []int  `json:"baseline_ports,omitempty"`
	TimeoutMs     int    `json:"timeout_ms,omitempty"`
	Kernel        string `json:"kernel,omitempty"`
	Hostapd       string `json:"hostapd,omitempty"`
	WpaSupplicant string `json:"wpa_supplicant,omitempty"`
	Firmware      string `json:"firmware,omitempty"`
	VendorProof   bool   `json:"vendor_proof,omitempty"`
	Mode          string `json:"mode,omitempty"`
}

func item(id, zh, en string) ChecklistItem {
	return ChecklistItem{ID: id, Text: zh, TextEn: en}
}

// Templates returns the WIFI_COMP_001..010 catalog (defensive copy).
func Templates() []CaseTemplate {
	tpl := buildTemplates()
	out := make([]CaseTemplate, len(tpl))
	for i := range tpl {
		out[i] = tpl[i]
		out[i].Modes = append([]string(nil), tpl[i].Modes...)
		out[i].Checklist = append([]ChecklistItem(nil), tpl[i].Checklist...)
	}
	return out
}

func buildTemplates() []CaseTemplate {
	return []CaseTemplate{
		{
			ID: "WIFI_COMP_001", Name: "Wi-Fi 接入认证与加密套件合规核查", NameEn: "Wi-Fi Authentication & Cipher Compliance",
			Standard: "GB 44495-2024 / 3.1", Modes: []string{"AP", "STA"}, RiskDefault: "high", AutoKind: "scan",
			Purpose:   "核查热点/STA 是否仅启用 WPA2-PSK (AES-CCMP)、WPA3-SAE 或 Enterprise 认证，禁用开放、WEP、WPA1、TKIP 与不安全降级。",
			PurposeEn: "Verify only WPA2-PSK (CCMP), WPA3-SAE or Enterprise is enabled; Open/WEP/WPA1/TKIP and downgrade paths are disabled.",
			Checklist: []ChecklistItem{
				item("c001_broadcast", "已核查广播/配置中的认证与加密套件（WPA2-PSK/WPA3-SAE/Enterprise）", "Verified broadcast/config AKM and cipher suites (WPA2-PSK/WPA3-SAE/Enterprise)"),
				item("c001_weak_disabled", "确认已禁用开放网络、WEP、WPA1 与 TKIP", "Confirmed Open, WEP, WPA1 and TKIP are disabled"),
				item("c001_config_audit", "灰盒条件下已导出并审计 hostapd/STA 无线策略配置", "Exported and audited hostapd/STA policy when grey-box access is available"),
			},
		},
		{
			ID: "WIFI_COMP_002", Name: "热点口令策略与出厂凭证唯一性审计", NameEn: "Hotspot Password Policy & Credential Uniqueness",
			Standard: "GB 44495-2024 / 1.2", Modes: []string{"AP"}, RiskDefault: "medium",
			Purpose:   "核查默认热点口令是否满足一机一密、随机生成、足够复杂度、可修改及失败重试限速，避免统一弱口令。",
			PurposeEn: "Audit default hotspot passphrase policy: per-device random generation, strength, user changeability and retry throttling.",
			Checklist: []ChecklistItem{
				item("c002_policy", "已审阅默认口令生成规范（长度、字符集、随机源、不与 VIN/MAC 强相关）", "Reviewed passphrase generation policy (length, charset, entropy, not derived from VIN/MAC)"),
				item("c002_unique", "对比 2 台及以上同型号设备/出厂样本，确认满足一机一密", "Compared >=2 samples to confirm per-device unique credentials"),
				item("c002_changeable", "确认用户可修改热点口令且具备复杂度/弱口令校验", "Confirmed users can change the passphrase with complexity/weak-password validation"),
				item("c002_lockout", "确认认证失败具备重试限速/锁定保护", "Confirmed retry throttling/lockout on failed authentication"),
			},
		},
		{
			ID: "WIFI_COMP_003", Name: "管理帧保护（PMF / 802.11w）与连接可用性核查", NameEn: "Management Frame Protection (PMF / 802.11w)",
			Standard: "GB 44495-2024 / 1.1", Modes: []string{"AP", "STA"}, RiskDefault: "medium", AutoKind: "scan",
			Purpose:   "核查 802.11w PMF 配置与 BIP 支持、异常断连恢复与日志、关键车控功能在断网时的安全降级。",
			PurposeEn: "Verify 802.11w PMF configuration/BIP support, disconnect recovery/logging, and safe degradation of critical functions.",
			Checklist: []ChecklistItem{
				item("c003_pmf", "确认 AP/STA 已启用 PMF（推荐 ieee80211w=2 强制）", "Confirmed PMF enabled (recommended ieee80211w=2 required)"),
				item("c003_bip", "确认驱动/固件支持 BIP（AES-128-CMAC）管理帧完整性保护", "Confirmed driver/firmware supports BIP (AES-128-CMAC)"),
				item("c003_recovery", "确认异常断连具备可控重连机制与安全日志告警", "Confirmed controlled reconnect logic and security event logging on abnormal disconnect"),
				item("c003_degrade", "确认无线断连不影响关键车控/安全功能（安全降级）", "Confirmed critical functions are unaffected by Wi-Fi disconnection"),
			},
		},
		{
			ID: "WIFI_COMP_004", Name: "无线通信传输机密性（明文协议被动分析）", NameEn: "Transport Confidentiality (Passive Cleartext Analysis)",
			Standard: "GB 44495-2024 / 3.3", Modes: []string{"AP", "STA"}, RiskDefault: "high", AutoKind: "pcap",
			Purpose:   "对业务流量进行被动抓包分析，核查是否存在明文 HTTP/Telnet/FTP/MQTT 等协议、明文凭据及过时 TLS/弱密码套件。",
			PurposeEn: "Analyze passively captured traffic for cleartext HTTP/Telnet/FTP/MQTT, plaintext credentials and weak TLS versions/ciphers.",
			Checklist: []ChecklistItem{
				item("c004_pcap", "已在业务交互窗口完成被动抓包并记录 SHA-256 摘要", "Captured traffic during business interactions and recorded SHA-256"),
				item("c004_tls", "确认业务通信使用 TLS 1.2+/DTLS 或等效加密通道，无弱 TLS 版本/套件", "Confirmed TLS 1.2+/DTLS or equivalent with no weak TLS versions/ciphers"),
				item("c004_cleartext", "确认无明文敏感数据、明文凭据或明文遗留协议流量", "Confirmed no cleartext sensitive data, credentials or legacy plaintext protocols"),
			},
		},
		{
			ID: "WIFI_COMP_005", Name: "业务通信完整性保护机制核查", NameEn: "Business Message Integrity Protection",
			Standard: "GB 44495-2024 / 1.4", Modes: []string{"AP", "STA"}, RiskDefault: "high",
			Purpose:   "核查重要业务指令与配置数据是否具备端到端完整性校验（AEAD/HMAC/签名），校验失败是否拒收并记录告警。",
			PurposeEn: "Verify end-to-end integrity protection (AEAD/HMAC/signature) and rejection/logging on integrity failure.",
			Checklist: []ChecklistItem{
				item("c005_spec", "已审阅协议规范：采用 AEAD/HMAC/数字签名等完整性保护，未使用 MD5/SHA-1 等弱校验", "Reviewed protocol spec: AEAD/HMAC/signature used, no weak MD5/SHA-1"),
				item("c005_traffic", "结合抓包样本确认实际报文与完整性设计一致，未降级", "Confirmed captured traffic matches integrity design without downgrade"),
				item("c005_reject", "确认校验失败时丢弃/拒收业务指令并写入安全告警日志", "Confirmed invalid messages are rejected and logged"),
			},
		},
		{
			ID: "WIFI_COMP_006", Name: "业务通信防重放机制核查", NameEn: "Business Message Anti-Replay",
			Standard: "GB 44495-2024 / 1.5", Modes: []string{"AP", "STA"}, RiskDefault: "medium",
			Purpose:   "核查敏感消息/会话是否包含 Nonce、严格递增序列号或时间戳窗口，重复/过期消息是否被拒收并记录日志。",
			PurposeEn: "Verify Nonce/sequence/timestamp anti-replay controls and rejection/logging of duplicate or stale messages.",
			Checklist: []ChecklistItem{
				item("c006_design", "协议设计包含 Nonce/递增序列号/受同步时间约束的时间戳窗口", "Protocol design includes Nonce/sequence number/synchronized timestamp window"),
				item("c006_fresh", "连续业务交互抓包对比显示报文具有新鲜性，无固定可复用指令", "Compared consecutive captures to confirm freshness and no static replayable messages"),
				item("c006_reject", "确认重复序列号/过期时间戳被拒收并记录安全告警", "Confirmed duplicate/stale messages are rejected and logged"),
			},
		},
		{
			ID: "WIFI_COMP_007", Name: "接入设备端口与服务最小暴露面基线审计", NameEn: "Minimal Port & Service Exposure Baseline",
			Standard: "GB 44495-2024 / 3.2", Modes: []string{"AP", "STA"}, RiskDefault: "high", AutoKind: "ports",
			Purpose:   "将 Wi-Fi 接口实际开放端口与供应商合法业务清单比对，识别清单外端口与 ADB/Telnet/SSH/FTP 等高风险调试/管理接口。",
			PurposeEn: "Compare open ports against the declared service baseline and flag unexpected or high-risk debug/management services.",
			Checklist: []ChecklistItem{
				item("c007_baseline", "已获取供应商合法开放端口与服务基线清单", "Obtained supplier legal open-port/service baseline"),
				item("c007_diff", "已导出/扫描实际开放端口并与基线逐项比对（记录差异）", "Scanned actual open ports and compared against baseline"),
				item("c007_debug", "确认量产版本无未授权 ADB/Telnet/SSH/FTP 等调试接口暴露", "Confirmed no unauthorized ADB/Telnet/SSH/FTP debug exposure"),
				item("c007_acl", "确认保留端口具备身份鉴权与访问控制策略", "Confirmed retained ports have authentication/access control"),
			},
		},
		{
			ID: "WIFI_COMP_008", Name: "Wi-Fi 网段与车内核心域隔离核查", NameEn: "Wi-Fi Segment & Core Domain Isolation",
			Standard: "GB 44495-2024（新增补齐项）", Modes: []string{"AP", "STA"}, RiskDefault: "critical",
			Purpose:   "核查 Wi-Fi 接入网段与车内核心域（T-BOX 核心服务、车载以太网、诊断/刷写域、CAN 网关）之间的 VLAN/路由/防火墙隔离。",
			PurposeEn: "Verify VLAN/routing/firewall isolation between the Wi-Fi segment and vehicle core domains.",
			Checklist: []ChecklistItem{
				item("c008_topology", "已核对网络拓扑与 IP/VLAN 划分，Wi-Fi 接入域独立", "Reviewed topology and IP/VLAN segmentation; Wi-Fi segment isolated"),
				item("c008_firewall", "导出路由表、ip_forward 与 iptables/nftables，确认默认拒绝与最小放行", "Exported routes, ip_forward and firewall rules; default-deny with minimal allow"),
				item("c008_core", "测试确认 Wi-Fi 侧无法访问内部核心服务/诊断/管理网段", "Verified core diagnostic/management services are unreachable from Wi-Fi"),
				item("c008_dual", "双模 AP+STA 场景下访客热点与管理通道隔离", "Guest hotspot isolated from management plane in AP+STA mode"),
			},
		},
		{
			ID: "WIFI_COMP_009", Name: "车机 STA 接入策略与 TLS 证书校验核查", NameEn: "STA Connection Policy & TLS Certificate Validation",
			Standard: "GB 44495-2024 / 1.3", Modes: []string{"STA"}, RiskDefault: "high",
			Purpose:   "核查 STA 是否禁止静默接入未知开放热点/降级连接、TLS 是否严格校验证书链与域名、Captive Portal 是否具备沙箱权限隔离。",
			PurposeEn: "Verify STA policy against auto-connecting unknown/downgraded APs, strict TLS validation and captive portal sandboxing.",
			Checklist: []ChecklistItem{
				item("c009_autojoin", "确认禁止无用户确认自动接入未知/开放热点", "Confirmed no silent auto-join to unknown/open hotspots"),
				item("c009_downgrade", "同名热点加密降级时明确提示或拒绝静默连接", "Confirmed explicit warning/rejection on security downgrade"),
				item("c009_tls", "确认所有 TLS 通信严格校验证书链、有效期与域名/SAN，无 TrustAll/忽略证书逻辑", "Confirmed strict TLS validation (chain/expiry/SAN), no TrustAll"),
				item("c009_portal", "Captive Portal WebView 运行在低权限沙箱，禁用危险 JS Bridge/本地文件访问", "Confirmed captive portal WebView sandbox with dangerous bridges/file access disabled"),
			},
		},
		{
			ID: "WIFI_COMP_010", Name: "Wi-Fi 协议栈与芯片固件已知漏洞补丁基线审计", NameEn: "Protocol Stack & Firmware CVE Patch Baseline",
			Standard: "GB 44495-2024 / 2.1-2.9", Modes: []string{"AP", "STA"}, RiskDefault: "high", AutoKind: "sbom",
			Purpose:   "基于 SBOM/版本号/补丁合入记录核验 Wi-Fi 协议栈 9 个重点 CVE（CVE-2020-24588/24587/24586/26146/26147/26140/26143/26145/26144）及其他相关高危漏洞修复状态，不执行主动内核驱动测试。",
			PurposeEn: "Audit the 9 Wi-Fi stack CVEs (CVE-2020-24588/24587/24586/26146/26147/26140/26143/26145/26144) and related stack/firmware fixes via SBOM/version/patch evidence (no active kernel-driver testing).",
			Checklist: []ChecklistItem{
				item("c010_sbom", "已获取无线子系统 SBOM（内核、mac80211/cfg80211、驱动、hostapd/wpa_supplicant、芯片与固件版本）", "Obtained wireless SBOM (kernel, mac80211/cfg80211, driver, hostapd/wpa_supplicant, chip/firmware)"),
				item("c010_cves", "逐项核验 Wi-Fi 协议栈 9 个 CVE（CVE-2020-24588/24587/24586/26146/26147/26140/26143/26145/26144）修复状态", "Verified all 9 Wi-Fi stack CVEs"),
				item("c010_proof", "处于受影响版本区间但声明已修复的组件，已提供补丁 Commit/原厂安全声明", "Vendor patch commit/security advisory provided for backported components"),
				item("c010_ota", "确认 OTA 安全更新机制覆盖无线模组固件升级", "Confirmed OTA update mechanism covers Wi-Fi firmware"),
			},
		},
	}
}

func caseFromTemplate(t CaseTemplate, now time.Time) Case {
	return Case{
		ID: t.ID, Name: t.Name, NameEn: t.NameEn, Standard: t.Standard,
		Modes: append([]string(nil), t.Modes...), Purpose: t.Purpose, PurposeEn: t.PurposeEn,
		RiskDefault: t.RiskDefault, AutoKind: t.AutoKind,
		Status: "pending", Risk: t.RiskDefault,
		Checklist: append([]ChecklistItem(nil), t.Checklist...),
		Findings:  []Finding{},
		Evidence:  []Evidence{},
		UpdatedAt: now,
	}
}

// Summarize computes status counts and the highest risk among failing cases.
// It returns an empty highest risk when no case has failed.
func Summarize(a *Assessment) (SummaryCounts, string) {
	counts := SummaryCounts{Total: len(a.Cases)}
	best := ""
	rank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	bestRank := 99
	for i := range a.Cases {
		c := &a.Cases[i]
		switch c.Status {
		case "pass":
			counts.Pass++
		case "fail":
			counts.Fail++
		case "na":
			counts.NA++
		default:
			counts.Pending++
		}
		if c.Status != "fail" {
			continue
		}
		if r, ok := rank[c.Risk]; ok && r < bestRank {
			bestRank = r
			best = c.Risk
		}
	}
	return counts, best
}

// inapplicableForMode reports whether a case does not apply to the DUT mode.
func inapplicableForMode(mode, caseID string) bool {
	switch strings.ToUpper(strings.TrimSpace(mode)) {
	case "AP":
		return caseID == "WIFI_COMP_009"
	case "STA":
		return caseID == "WIFI_COMP_002"
	}
	return false
}

// EvidenceCount counts all evidence attached to an assessment.
func EvidenceCount(a *Assessment) int {
	n := 0
	for i := range a.Cases {
		n += len(a.Cases[i].Evidence)
	}
	return n
}

func cloneAssessment(src *Assessment) *Assessment {
	if src == nil {
		return nil
	}
	dst := *src
	dst.Cases = make([]Case, len(src.Cases))
	for i := range src.Cases {
		c := src.Cases[i]
		c.Modes = append([]string(nil), c.Modes...)
		c.Checklist = append([]ChecklistItem(nil), c.Checklist...)
		c.Findings = append([]Finding(nil), c.Findings...)
		c.Evidence = append([]Evidence(nil), c.Evidence...)
		if c.AutoResult != nil {
			ar := *c.AutoResult
			ar.Details = append([]AutoDetail(nil), c.AutoResult.Details...)
			ar.Findings = append([]Finding(nil), c.AutoResult.Findings...)
			c.AutoResult = &ar
		}
		dst.Cases[i] = c
	}
	return &dst
}

// CaseIndex finds a case by ID.
func (a *Assessment) CaseIndex(caseID string) int {
	for i := range a.Cases {
		if a.Cases[i].ID == caseID {
			return i
		}
	}
	return -1
}

func sortAssessments(list []AssessmentSummary) {
	sort.SliceStable(list, func(i, j int) bool { return list[i].UpdatedAt.After(list[j].UpdatedAt) })
}

func validateStatus(status string) error {
	switch status {
	case "", "pending", "pass", "fail", "na":
		return nil
	default:
		return fmt.Errorf("status must be pending, pass, fail or na")
	}
}

func validateRisk(risk string) error {
	switch risk {
	case "", "critical", "high", "medium", "low", "info":
		return nil
	default:
		return fmt.Errorf("risk must be critical, high, medium, low or info")
	}
}
