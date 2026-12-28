// Package fragattacks manages the isolated FragAttacks verification VM that
// runs inside the WiFi Test Tool container. The VM boots the legacy Linux 5.8
// kernel with patched fragattacks drivers, so the host kernel and drivers are
// never modified.
package fragattacks

import (
	"strings"
)

// TestCase describes one FragAttacks CVE verification command.
type TestCase struct {
	ID              string `json:"id"` // CVE identifier
	Name            string `json:"name"`
	NameEn          string `json:"name_en"`
	Command         string `json:"command"`
	RecommendedMode string `json:"recommended_mode"` // ap | sta | any
	Description     string `json:"description"`
	Note            string `json:"note,omitempty"`
}

// Catalog mirrors the FragAttacks CVE/command mapping used by the legacy tool.
var Catalog = []TestCase{
	{
		ID: "CVE-2020-24588", Name: "A-MSDU 聚合攻击", NameEn: "A-MSDU aggregation attack",
		Command: "amsdu-inject", RecommendedMode: "any",
		Description: "利用非法的 A-MSDU 聚合将攻击帧伪装进加密数据帧中。",
	},
	{
		ID: "CVE-2020-24587", Name: "混合密钥攻击", NameEn: "Mixed key attack",
		Command: "ping I,F,BE,AE --pn-per-qos", RecommendedMode: "ap",
		Description: "注入使用不同 QoS 队列密钥的加密帧，验证接收端是否正确按 QoS 跟踪密钥。",
		Note:        "测试 AP 时可能不稳定，建议使用 AP 模式测试客户端设备。",
	},
	{
		ID: "CVE-2020-24586", Name: "分片缓存攻击", NameEn: "Fragment cache attack",
		Command: "ping I,E,R,AE --full-recon", RecommendedMode: "any",
		Description: "利用分片缓存未在断开时清空的缺陷重建/注入分片。",
	},
	{
		ID: "CVE-2020-26146", Name: "非连续 PN 攻击", NameEn: "Non-consecutive packet number attack",
		Command: "ping I,E,E --inc-pn 2", RecommendedMode: "any",
		Description: "发送包号不连续的帧，验证接收端是否错误接受。",
	},
	{
		ID: "CVE-2020-26147", Name: "混合明文/加密攻击 (I,E,P)", NameEn: "Mixed plaintext/encrypted attack",
		Command: "ping I,E,P", RecommendedMode: "any",
		Description: "将明文分片伪装为加密分片，验证接收端的分片重组处理。",
	},
	{
		ID: "CVE-2022-26140", Name: "混合明文/加密攻击 (I,P)", NameEn: "Mixed plaintext/encrypted attack (beacon)",
		Command: "ping I,P", RecommendedMode: "any",
		Description: "针对 CVE-2022-26140 的混合明文/加密帧注入测试（Beacon 帧保护绕过）。",
	},
	{
		ID: "CVE-2020-26143", Name: "混合明文/加密攻击 (I,P,P)", NameEn: "Mixed plaintext/encrypted attack",
		Command: "ping I,P,P", RecommendedMode: "any",
		Description: "连续注入多个明文/加密混合帧，验证接收端是否接受伪造帧。",
	},
	{
		ID: "CVE-2020-26145", Name: "广播分片攻击", NameEn: "Broadcast fragment attack",
		Command: "ping I,D,P --bcast-ra", RecommendedMode: "ap",
		Description: "发送广播分片帧，验证客户端是否会将明文广播分片作为加密帧接受。",
		Note:        "主要测试客户端设备，建议使用 AP 模式。",
	},
	{
		ID: "CVE-2020-26144", Name: "A-MSDU EAPOL 攻击", NameEn: "A-MSDU EAPOL attack",
		Command: "eapol-amsdu I,P", RecommendedMode: "any",
		Description: "利用 A-MSDU 封装 EAPOL 帧绕过接收端的帧类型校验。",
	},
}

// FindTestCase looks up a catalog entry by CVE identifier.
func FindTestCase(id string) (TestCase, bool) {
	for _, c := range Catalog {
		if strings.EqualFold(c.ID, id) {
			return c, true
		}
	}
	return TestCase{}, false
}

// Verdict is the parsed outcome of a FragAttacks run.
type Verdict struct {
	Code               string `json:"code"` // pending | ap_ready | vulnerable | not_vulnerable | inconclusive | environment_warning
	Vulnerable         *bool  `json:"vulnerable,omitempty"`
	Summary            string `json:"summary"`
	EnvironmentWarning bool   `json:"environment_warning,omitempty"`
}

// ParseVerdict interprets FragAttacks output according to the legacy
// verification standard:
//   - "TEST COMPLETED SUCCESSFULLY" => device is vulnerable (test fails)
//   - "Test timed out!"            => no vulnerability observed (test passes)
func ParseVerdict(output string) Verdict {
	v := Verdict{Code: "pending", Summary: "测试运行中…"}
	if strings.Contains(output, "You are not running patched drivers") {
		v.EnvironmentWarning = true
	}
	switch {
	case strings.Contains(output, "TEST COMPLETED SUCCESSFULLY"):
		b := true
		v.Code = "vulnerable"
		v.Vulnerable = &b
		v.Summary = "测试完成：目标设备存在该漏洞（测试不通过）"
	case strings.Contains(output, "Test timed out!"):
		b := false
		v.Code = "not_vulnerable"
		v.Vulnerable = &b
		v.Summary = "未复现漏洞（测试超时，按验证标准判定不存在漏洞）"
	case strings.Contains(output, "AP-ENABLED"):
		v.Code = "ap_ready"
		v.Summary = "测试热点已启动 (AP-ENABLED)，等待被测客户端连接 testnetwork / abcdefgh"
	default:
		if v.EnvironmentWarning {
			v.Code = "environment_warning"
			v.Summary = "VM 内驱动检测未通过（not running patched drivers），结果可能不准确"
		}
	}
	return v
}
