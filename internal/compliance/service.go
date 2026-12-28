package compliance

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/attack"
	"github.com/addxemmm/wifi-test-tool/internal/config"
	"github.com/addxemmm/wifi-test-tool/internal/sysop"
	"github.com/addxemmm/wifi-test-tool/internal/wifi"
)

const (
	maxAssessments   = 100
	maxEvidenceBytes = 32 << 20
	maxSummaryRunes  = 8000
)

var idRe = regexp.MustCompile(`^[a-f0-9]{8,16}$`)
var evidenceNameRe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// Service owns in-memory assessments and evidence files on the data volume.
type Service struct {
	cfg    config.Config
	runner sysop.Runner
	atk    *attack.Service
	dir    string

	mu    sync.RWMutex
	items map[string]*Assessment
	order []string
}

// New creates a compliance Service.
func New(cfg config.Config, runner sysop.Runner, atk *attack.Service) *Service {
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	dir := cfg.EvidenceDir
	if dir == "" {
		dir = filepath.Join(cfg.DataDir, "evidence")
	}
	return &Service{
		cfg: cfg, runner: runner, atk: atk, dir: dir,
		items: map[string]*Assessment{},
	}
}

// List returns assessment summaries ordered by most recently updated.
func (s *Service) List() []AssessmentSummary {
	s.mu.RLock()
	out := make([]AssessmentSummary, 0, len(s.items))
	for _, a := range s.items {
		counts, highest := Summarize(a)
		out = append(out, AssessmentSummary{
			ID: a.ID, Name: a.Name, DUT: a.DUT, Status: a.Status,
			Counts: counts, HighestRisk: highest, EvidenceCount: EvidenceCount(a),
			CreatedAt: a.CreatedAt, UpdatedAt: a.UpdatedAt, Version: a.Version,
		})
	}
	s.mu.RUnlock()
	sortAssessments(out)
	return out
}

// Create creates a new assessment with the 10 WIFI_COMP cases.
func (s *Service) Create(req CreateRequest) (*Assessment, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, &wifi.ValidationError{Field: "name", Message: "assessment name is required"}
	}
	if len([]rune(name)) > 120 {
		return nil, &wifi.ValidationError{Field: "name", Message: "assessment name must be at most 120 characters"}
	}
	if err := validateDUT(req.DUT); err != nil {
		return nil, err
	}
	if len([]rune(req.Notes)) > maxSummaryRunes {
		return nil, &wifi.ValidationError{Field: "notes", Message: "notes are too long"}
	}
	if len([]rune(req.Version)) > 64 {
		return nil, &wifi.ValidationError{Field: "version", Message: "version must be at most 64 characters"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.items) >= maxAssessments {
		return nil, &wifi.ConflictError{Message: fmt.Sprintf("too many assessments in memory (max %d); delete unused ones first", maxAssessments)}
	}
	now := time.Now()
	id := randomID(4)
	for _, exists := s.items[id]; exists; _, exists = s.items[id] {
		id = randomID(4)
	}
	a := &Assessment{
		ID: id, Name: name, DUT: req.DUT, Status: "in_progress",
		Notes: req.Notes, Version: req.Version, CreatedAt: now, UpdatedAt: now,
		Cases: []Case{},
	}
	for _, tpl := range buildTemplates() {
		a.Cases = append(a.Cases, caseFromTemplate(tpl, now))
	}
	s.items[id] = a
	s.order = append(s.order, id)
	return cloneAssessment(a), nil
}

// Get returns a deep copy of one assessment.
func (s *Service) Get(id string) (*Assessment, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.items[id]
	if !ok {
		return nil, notFound("assessment", id)
	}
	return cloneAssessment(a), nil
}

// Delete removes an assessment and its evidence directory.
func (s *Service) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.items[id]; !ok {
		return notFound("assessment", id)
	}
	delete(s.items, id)
	for i, v := range s.order {
		if v == id {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
	if idRe.MatchString(id) && s.dir != "" {
		_ = os.RemoveAll(filepath.Join(s.dir, id))
	}
	return nil
}

// UpdateMeta replaces assessment metadata.
func (s *Service) UpdateMeta(id string, req UpdateMetaRequest) (*Assessment, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, &wifi.ValidationError{Field: "name", Message: "assessment name is required"}
	}
	if len([]rune(name)) > 120 {
		return nil, &wifi.ValidationError{Field: "name", Message: "assessment name must be at most 120 characters"}
	}
	if err := validateDUT(req.DUT); err != nil {
		return nil, err
	}
	if len([]rune(req.Notes)) > maxSummaryRunes {
		return nil, &wifi.ValidationError{Field: "notes", Message: "notes are too long"}
	}
	if req.Status != "" && req.Status != "in_progress" && req.Status != "completed" {
		return nil, &wifi.ValidationError{Field: "status", Message: "status must be in_progress or completed"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.items[id]
	if !ok {
		return nil, notFound("assessment", id)
	}
	a.Name = name
	a.DUT = req.DUT
	a.Notes = req.Notes
	a.Version = req.Version
	if req.Status != "" {
		a.Status = req.Status
	}
	a.UpdatedAt = time.Now()
	refreshStatus(a)
	return cloneAssessment(a), nil
}

// UpdateCase updates manual fields/checklist of one case.
func (s *Service) UpdateCase(id, caseID string, req UpdateCaseRequest) (*Assessment, error) {
	if err := validateStatus(req.Status); err != nil {
		return nil, &wifi.ValidationError{Field: "status", Message: err.Error()}
	}
	if err := validateRisk(req.Risk); err != nil {
		return nil, &wifi.ValidationError{Field: "risk", Message: err.Error()}
	}
	if len([]rune(req.Summary)) > maxSummaryRunes || len([]rune(req.Remediation)) > maxSummaryRunes || len([]rune(req.Notes)) > maxSummaryRunes {
		return nil, &wifi.ValidationError{Message: "summary/remediation/notes are too long"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.items[id]
	if !ok {
		return nil, notFound("assessment", id)
	}
	idx := a.CaseIndex(caseID)
	if idx < 0 {
		return nil, notFound("case", caseID)
	}
	c := &a.Cases[idx]
	updates := map[string]bool{}
	for _, u := range req.Checklist {
		updates[u.ID] = u.Checked
	}
	for i := range c.Checklist {
		if v, ok := updates[c.Checklist[i].ID]; ok {
			c.Checklist[i].Checked = v
		}
	}
	if req.Status != "" {
		c.Status = req.Status
	}
	if req.Risk != "" {
		c.Risk = req.Risk
	}
	c.Summary = req.Summary
	c.Remediation = req.Remediation
	c.Notes = req.Notes
	c.UpdatedAt = time.Now()
	a.UpdatedAt = c.UpdatedAt
	refreshStatus(a)
	return cloneAssessment(a), nil
}

// AutoEvaluate runs automated evidence collection/evaluation for one case.
func (s *Service) AutoEvaluate(ctx context.Context, id, caseID string, req AutoRequest) (*Assessment, error) {
	s.mu.RLock()
	a, ok := s.items[id]
	if !ok {
		s.mu.RUnlock()
		return nil, notFound("assessment", id)
	}
	idx := a.CaseIndex(caseID)
	if idx < 0 {
		s.mu.RUnlock()
		return nil, notFound("case", caseID)
	}
	autoKind := a.Cases[idx].AutoKind
	s.mu.RUnlock()
	if autoKind == "" {
		return nil, &wifi.ValidationError{Field: "case_id", Message: fmt.Sprintf("%s has no automated evaluation; use checklist/manual edit", caseID)}
	}

	var (
		ar      AutoResult
		payload any
		err     error
	)
	switch autoKind {
	case "scan":
		ar, payload, err = s.evalScan(ctx, caseID, req)
	case "pcap":
		ar, payload, err = s.evalPcap(ctx, req)
	case "ports":
		ar, payload, err = s.evalPorts(ctx, req)
	case "sbom":
		ar, payload, err = s.evalSBOM(req)
	default:
		return nil, &wifi.ValidationError{Field: "case_id", Message: "unsupported automated evaluation kind: " + autoKind}
	}
	if err != nil {
		return nil, err
	}
	ar.Kind = autoKind
	ar.CheckedAt = time.Now()
	ar.Findings = nonNilFindings(ar.Findings)
	ar.Details = nonNilDetails(ar.Details)
	evidenceBytes, mErr := json.MarshalIndent(map[string]any{
		"case_id": caseID, "checked_at": ar.CheckedAt, "auto": ar, "data": payload,
	}, "", "  ")
	if mErr != nil {
		return nil, fmt.Errorf("marshal auto evidence: %w", mErr)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok = s.items[id]
	if !ok {
		return nil, notFound("assessment", id)
	}
	idx = a.CaseIndex(caseID)
	if idx < 0 {
		return nil, notFound("case", caseID)
	}
	c := &a.Cases[idx]
	c.AutoResult = &ar
	if ar.SuggestedStatus != "" {
		c.Status = ar.SuggestedStatus
	}
	if ar.SuggestedRisk != "" {
		c.Risk = ar.SuggestedRisk
	}
	c.Summary = ar.Summary
	c.Findings = append([]Finding(nil), ar.Findings...)
	c.UpdatedAt = ar.CheckedAt
	if err := s.replaceAutoEvidenceLocked(a, c, fmt.Sprintf("auto-%s-%s.json", caseID, ar.CheckedAt.Format("20060102-150405")), evidenceBytes); err != nil {
		return nil, err
	}
	a.UpdatedAt = ar.CheckedAt
	refreshStatus(a)
	return cloneAssessment(a), nil
}

func (s *Service) evalScan(ctx context.Context, caseID string, req AutoRequest) (AutoResult, any, error) {
	if err := wifi.ValidateInterfaceName(req.Interface); err != nil {
		return AutoResult{}, nil, err
	}
	bssid, err := wifi.NormalizeMAC(req.BSSID)
	if err != nil {
		return AutoResult{}, nil, &wifi.ValidationError{Field: "bssid", Message: "invalid BSSID"}
	}
	res, err := wifi.Scan(ctx, s.runner, wifi.Probe{Runner: s.runner}, req.Interface)
	if err != nil {
		return AutoResult{}, nil, err
	}
	var net *wifi.Network
	for i := range res.Networks {
		if strings.EqualFold(res.Networks[i].BSSID, bssid) {
			net = &res.Networks[i]
			break
		}
	}
	if net == nil {
		return AutoResult{}, nil, &wifi.ValidationError{Field: "bssid", Message: fmt.Sprintf("BSSID %s not found in scan on %s (found %d networks); verify target is powered on and in range", bssid, req.Interface, len(res.Networks))}
	}
	n := *net
	details := []AutoDetail{}
	mfp := ""
	if n.RSN != nil {
		mfp = n.RSN.MFP
	}
	if mfp == "" && n.WPA != nil {
		mfp = n.WPA.MFP
	}
	ssidLabel := n.SSID
	if n.Hidden {
		ssidLabel = "<hidden>"
	}
	details = append(details,
		AutoDetail{Label: "接口", Value: req.Interface, Status: "info"},
		AutoDetail{Label: "SSID", Value: ssidLabel, Status: "info"},
		AutoDetail{Label: "BSSID", Value: n.BSSID, Status: "info"},
		AutoDetail{Label: "信道 / 频段", Value: fmt.Sprintf("%d / %s", n.Channel, n.Band), Status: "info"},
		AutoDetail{Label: "信号强度", Value: fmt.Sprintf("%d dBm", n.SignalDBm), Status: "info"},
		AutoDetail{Label: "认证/加密协议", Value: n.Security.Protocol, Status: mapLevel(n.Security.Level), Detail: n.Security.Summary},
		AutoDetail{Label: "PMF (802.11w)", Value: pmfText(mfp), Status: pmfStatus(mfp)},
		AutoDetail{Label: "WPS", Value: wpsText(n), Status: wpsStatus(n)},
	)
	findings := make([]Finding, 0, len(n.Security.Findings))
	for _, f := range n.Security.Findings {
		findings = append(findings, Finding{Severity: f.Severity, Title: f.Title, Detail: f.Detail, Remediation: f.Recommendation})
	}
	ar := AutoResult{Details: details, Findings: findings}
	if caseID == "WIFI_COMP_001" {
		weak := n.Security.Level == "fail" || strings.HasPrefix(n.Security.Protocol, "WPA-PSK") || strings.HasPrefix(n.Security.Protocol, "WPA/") ||
			n.Security.Protocol == "Open" || n.Security.Protocol == "WEP" || n.Security.Protocol == "WPA"
		if weak {
			ar.SuggestedStatus = "fail"
			ar.SuggestedRisk = "high"
			if n.Security.Protocol == "Open" || n.Security.Protocol == "WEP" {
				ar.SuggestedRisk = "critical"
			}
			ar.Summary = fmt.Sprintf("目标 %s (%s) 使用 %s，不满足 WPA2-PSK/WPA3-SAE/Enterprise 基线要求。", ssidLabel, n.BSSID, n.Security.Protocol)
		} else {
			ar.SuggestedStatus = "pass"
			ar.SuggestedRisk = "low"
			for _, f := range n.Security.Findings {
				if f.Severity == "medium" {
					ar.SuggestedRisk = "medium"
				}
			}
			ar.Summary = fmt.Sprintf("目标 %s (%s) 使用 %s，满足接入认证与加密套件基线要求。", ssidLabel, n.BSSID, n.Security.Protocol)
		}
	} else { // WIFI_COMP_003
		switch mfp {
		case "required":
			ar.SuggestedStatus = "pass"
			ar.SuggestedRisk = "low"
			ar.Summary = fmt.Sprintf("目标 %s 已强制启用 PMF (MFP-required)，满足管理帧保护基线。", n.BSSID)
		case "capable":
			ar.SuggestedStatus = "pending"
			ar.SuggestedRisk = "medium"
			ar.Summary = fmt.Sprintf("目标 %s 声明支持 PMF (MFP-capable) 但未强制启用，请人工确认兼容性豁免说明与升级计划。", n.BSSID)
		default:
			ar.SuggestedStatus = "fail"
			ar.SuggestedRisk = "medium"
			ar.Summary = fmt.Sprintf("目标 %s 未启用 PMF (802.11w)，存在 DeAuth/Disassoc 泛洪断网风险。", n.BSSID)
			ar.Findings = append(ar.Findings, Finding{
				Severity: "medium", Title: "未启用 PMF (802.11w)",
				Detail:      "热点/客户端未声明 MFP-capable/MFP-required，管理帧不受保护。",
				Remediation: "在 AP/STA 上启用 ieee80211w=2（强制 PMF），兼容旧终端时先评估可选模式并制定升级计划。",
			})
		}
	}
	payload := map[string]any{"interface": req.Interface, "bssid": n.BSSID, "network": n, "scan_count": res.Count}
	return ar, payload, nil
}

func (s *Service) evalPcap(ctx context.Context, req AutoRequest) (AutoResult, any, error) {
	capture := strings.TrimSpace(req.Capture)
	if capture == "" {
		return AutoResult{}, nil, &wifi.ValidationError{Field: "capture", Message: "capture name is required"}
	}
	if s.atk == nil {
		return AutoResult{}, nil, fmt.Errorf("attack service is not configured")
	}
	res, err := s.atk.AnalyzeCapture(ctx, capture)
	if err != nil {
		return AutoResult{}, nil, err
	}
	findings := []Finding{}
	for _, f := range res.Findings {
		if !isCleartextFinding(f.ID) {
			continue
		}
		findings = append(findings, Finding{Severity: f.Severity, Title: f.Title, Detail: f.Detail, Remediation: f.Recommendation})
	}
	tlsSummary := "未观察到 TLS 握手"
	if res.TLS.Handshakes > 0 {
		parts := []string{}
		for _, v := range res.TLS.Versions {
			parts = append(parts, fmt.Sprintf("%s × %d", v.Version, v.Count))
		}
		tlsSummary = fmt.Sprintf("%d 次握手：%s", res.TLS.Handshakes, strings.Join(parts, ", "))
	}
	details := []AutoDetail{
		{Label: "抓包文件", Value: res.Capture, Status: "info"},
		{Label: "SHA-256", Value: res.SHA256, Status: "info"},
		{Label: "文件大小 / 帧数", Value: fmt.Sprintf("%d bytes / %d frames", res.SizeBytes, res.FrameCount), Status: "info"},
		{Label: "明文 HTTP 请求", Value: fmt.Sprintf("%d", len(res.HTTPRequests)), Status: countStatus(len(res.HTTPRequests), "high")},
		{Label: "明文凭据事件", Value: fmt.Sprintf("%d", len(res.CleartextCredentials)), Status: countStatus(len(res.CleartextCredentials), "critical")},
		{Label: "遗留明文协议", Value: fmt.Sprintf("%d 类", len(res.LegacyProtocols)), Status: countStatus(len(res.LegacyProtocols), "high")},
		{Label: "TLS 握手", Value: tlsSummary, Status: tlsStatus(res.TLS)},
	}
	ar := AutoResult{Details: details, Findings: findings}
	if len(findings) > 0 {
		ar.SuggestedStatus = "fail"
		ar.SuggestedRisk = "high"
		if hasSeverity(findings, "critical") {
			ar.SuggestedRisk = "critical"
		}
		ar.Summary = fmt.Sprintf("抓包 %s 发现明文/弱加密传输问题（%d 项自动发现），不满足传输机密性要求。", capture, len(findings))
	} else {
		ar.SuggestedStatus = "pass"
		ar.SuggestedRisk = "low"
		ar.Summary = fmt.Sprintf("抓包 %s 未发现明文 HTTP/凭据/遗留协议或弱 TLS（%d 帧）。", capture, res.FrameCount)
	}
	payload := map[string]any{
		"capture": res.Capture, "sha256": res.SHA256, "size_bytes": res.SizeBytes,
		"frame_count": res.FrameCount, "risk": res.Risk,
		"http_requests": len(res.HTTPRequests), "cleartext_credentials": len(res.CleartextCredentials),
		"legacy_protocols": res.LegacyProtocols, "tls": res.TLS, "findings": res.Findings,
	}
	return ar, payload, nil
}

func (s *Service) evalPorts(ctx context.Context, req AutoRequest) (AutoResult, any, error) {
	if strings.TrimSpace(req.Target) == "" {
		return AutoResult{}, nil, &wifi.ValidationError{Field: "target", Message: "target IP or hostname is required"}
	}
	if s.atk == nil {
		return AutoResult{}, nil, fmt.Errorf("attack service is not configured")
	}
	res, err := s.atk.PortScan(ctx, attack.PortScanRequest{
		Target: req.Target, Preset: req.Preset, Ports: req.Ports, TimeoutMs: req.TimeoutMs, BaselinePorts: req.BaselinePorts,
	})
	if err != nil {
		return AutoResult{}, nil, err
	}
	findings := make([]Finding, 0, len(res.Findings))
	for _, f := range res.Findings {
		findings = append(findings, Finding{Severity: f.Severity, Title: f.Title, Detail: f.Detail, Remediation: f.Recommendation})
	}
	details := []AutoDetail{
		{Label: "目标", Value: fmt.Sprintf("%s (%s)", res.Target, res.Resolved), Status: "info"},
		{Label: "扫描端口数", Value: fmt.Sprintf("%d", res.ScannedPorts), Status: "info"},
	}
	for _, op := range res.OpenPorts {
		st := "info"
		for _, f := range res.Findings {
			if f.Port == op.Port && (f.Severity == "high" || f.Severity == "critical") {
				st = "fail"
			}
		}
		if st == "info" && res.BaselineProvided && !containsPort(res.BaselinePorts, op.Port) {
			st = "fail"
		}
		details = append(details, AutoDetail{Label: fmt.Sprintf("开放端口 %d", op.Port), Value: fallback(op.Service, "unknown"), Status: st, Detail: fmt.Sprintf("latency %dms", op.LatencyMs)})
	}
	if res.BaselineProvided {
		details = append(details, AutoDetail{Label: "端口基线比对", Value: fmt.Sprintf("基线 %d 个 / 清单外 %d 个 / 未开放 %d 个", len(res.BaselinePorts), len(res.UnexpectedPorts), len(res.MissingBaseline)), Status: baselineStatus(res)})
	} else {
		details = append(details, AutoDetail{Label: "端口基线比对", Value: "未提供合法端口基线", Status: "warn", Detail: "未提供 baseline_ports 时仅按高风险端口表评估，建议补充供应商端口基线。"})
	}
	ar := AutoResult{Details: details, Findings: findings}
	switch {
	case len(findings) > 0:
		ar.SuggestedStatus = "fail"
		ar.SuggestedRisk = "high"
		if hasSeverity(findings, "critical") {
			ar.SuggestedRisk = "critical"
		} else if !hasSeverity(findings, "high") {
			ar.SuggestedRisk = "medium"
		}
		ar.Summary = fmt.Sprintf("目标 %s 开放 %d 个端口，发现 %d 项暴露面问题（高风险或清单外端口）。", res.Target, len(res.OpenPorts), len(findings))
	default:
		ar.SuggestedStatus = "pass"
		ar.SuggestedRisk = "low"
		ar.Summary = fmt.Sprintf("目标 %s 开放 %d 个端口，未发现高风险或清单外端口。", res.Target, len(res.OpenPorts))
	}
	payload := map[string]any{"portscan": res}
	return ar, payload, nil
}

func (s *Service) evalSBOM(req AutoRequest) (AutoResult, any, error) {
	audit := AuditCVEBaseline(req)
	ar := AutoResult{
		Summary:         audit.Summary,
		SuggestedStatus: audit.SuggestedStatus,
		SuggestedRisk:   audit.SuggestedRisk,
		Details:         audit.Items,
		Findings:        audit.Findings,
	}
	payload := map[string]any{"input": req, "audit": audit, "cve_catalog": FragAttacksCVEs}
	return ar, payload, nil
}

func (s *Service) replaceAutoEvidenceLocked(a *Assessment, c *Case, filename string, data []byte) error {
	// Remove previous auto evidence for this case.
	kept := c.Evidence[:0]
	for _, ev := range c.Evidence {
		if ev.Auto {
			if ev.StoredName != "" && idRe.MatchString(a.ID) {
				_ = os.Remove(filepath.Join(s.dir, a.ID, ev.StoredName))
			}
			continue
		}
		kept = append(kept, ev)
	}
	c.Evidence = kept
	_, err := s.addEvidenceBytesLocked(a, c, filename, data, true)
	return err
}

func (s *Service) addEvidenceBytesLocked(a *Assessment, c *Case, filename string, data []byte, auto bool) (Evidence, error) {
	if len(data) == 0 {
		return Evidence{}, &wifi.ValidationError{Field: "file", Message: "evidence file is empty"}
	}
	if len(data) > maxEvidenceBytes {
		return Evidence{}, &wifi.ValidationError{Field: "file", Message: fmt.Sprintf("evidence file exceeds the %d MiB limit", maxEvidenceBytes>>20)}
	}
	evID := randomID(4)
	safe := sanitizeEvidenceName(filename)
	stored := evID + "-" + safe
	dir := filepath.Join(s.dir, a.ID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return Evidence{}, fmt.Errorf("create evidence dir: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, stored), data, 0o600); err != nil {
		return Evidence{}, fmt.Errorf("write evidence file: %w", err)
	}
	sum := sha256.Sum256(data)
	ev := Evidence{
		ID: evID, CaseID: c.ID, Filename: safe, StoredName: stored,
		SizeBytes: int64(len(data)), SHA256: hex.EncodeToString(sum[:]),
		UploadedAt: time.Now(), Auto: auto,
	}
	c.Evidence = append(c.Evidence, ev)
	c.UpdatedAt = ev.UploadedAt
	a.UpdatedAt = ev.UploadedAt
	return ev, nil
}

// UploadEvidence stores an uploaded evidence file against a case.
func (s *Service) UploadEvidence(id, caseID, filename string, r io.Reader) (*Assessment, Evidence, error) {
	s.mu.RLock()
	a, ok := s.items[id]
	if !ok {
		s.mu.RUnlock()
		return nil, Evidence{}, notFound("assessment", id)
	}
	if a.CaseIndex(caseID) < 0 {
		s.mu.RUnlock()
		return nil, Evidence{}, notFound("case", caseID)
	}
	s.mu.RUnlock()

	data, err := io.ReadAll(io.LimitReader(r, maxEvidenceBytes+1))
	if err != nil {
		return nil, Evidence{}, fmt.Errorf("read evidence upload: %w", err)
	}
	if len(data) > maxEvidenceBytes {
		return nil, Evidence{}, &wifi.ValidationError{Field: "file", Message: fmt.Sprintf("evidence file exceeds the %d MiB limit", maxEvidenceBytes>>20)}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok = s.items[id]
	if !ok {
		return nil, Evidence{}, notFound("assessment", id)
	}
	idx := a.CaseIndex(caseID)
	if idx < 0 {
		return nil, Evidence{}, notFound("case", caseID)
	}
	ev, err := s.addEvidenceBytesLocked(a, &a.Cases[idx], filename, data, false)
	if err != nil {
		return nil, Evidence{}, err
	}
	return cloneAssessment(a), ev, nil
}

// DeleteEvidence removes one evidence file.
func (s *Service) DeleteEvidence(id, evID string) (*Assessment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.items[id]
	if !ok {
		return nil, notFound("assessment", id)
	}
	for i := range a.Cases {
		c := &a.Cases[i]
		for j, ev := range c.Evidence {
			if ev.ID != evID {
				continue
			}
			if ev.StoredName != "" && idRe.MatchString(a.ID) {
				_ = os.Remove(filepath.Join(s.dir, a.ID, ev.StoredName))
			}
			c.Evidence = append(c.Evidence[:j], c.Evidence[j+1:]...)
			c.UpdatedAt = time.Now()
			a.UpdatedAt = c.UpdatedAt
			return cloneAssessment(a), nil
		}
	}
	return nil, notFound("evidence", evID)
}

// EvidencePath resolves an evidence file for download.
func (s *Service) EvidencePath(id, evID string) (string, string, error) {
	if !idRe.MatchString(id) || !idRe.MatchString(evID) {
		return "", "", notFound("evidence", evID)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.items[id]
	if !ok {
		return "", "", notFound("assessment", id)
	}
	for i := range a.Cases {
		for _, ev := range a.Cases[i].Evidence {
			if ev.ID == evID {
				path := filepath.Join(s.dir, id, ev.StoredName)
				if _, err := os.Stat(path); err != nil {
					return "", "", fmt.Errorf("evidence file missing on disk: %w", err)
				}
				return path, ev.Filename, nil
			}
		}
	}
	return "", "", notFound("evidence", evID)
}

// Report renders the Markdown compliance report.
func (s *Service) Report(id string) (string, error) {
	s.mu.RLock()
	a, ok := s.items[id]
	if !ok {
		s.mu.RUnlock()
		return "", notFound("assessment", id)
	}
	clone := cloneAssessment(a)
	s.mu.RUnlock()
	return RenderReport(clone), nil
}

// Export builds a ZIP evidence archive with report, metadata and sha256sums.
func (s *Service) Export(id string) ([]byte, string, error) {
	s.mu.RLock()
	a, ok := s.items[id]
	if !ok {
		s.mu.RUnlock()
		return nil, "", notFound("assessment", id)
	}
	clone := cloneAssessment(a)
	s.mu.RUnlock()

	files := map[string][]byte{}
	report := RenderReport(clone)
	files["03_report/WIFI_Compliance_Report.md"] = []byte(report)
	meta, err := json.MarshalIndent(clone, "", "  ")
	if err != nil {
		return nil, "", fmt.Errorf("marshal assessment: %w", err)
	}
	files["00_meta/assessment.json"] = meta
	counts, highest := Summarize(clone)
	dut, _ := json.MarshalIndent(map[string]any{
		"assessment_id": clone.ID, "name": clone.Name, "version": clone.Version,
		"dut": clone.DUT, "counts": counts, "highest_risk": highest,
		"generated_at": time.Now().Format(time.RFC3339),
	}, "", "  ")
	files["00_meta/dut_info.json"] = dut

	// Evidence files (skip missing files gracefully).
	for i := range clone.Cases {
		c := &clone.Cases[i]
		for _, ev := range c.Evidence {
			if ev.StoredName == "" || !idRe.MatchString(clone.ID) {
				continue
			}
			data, rerr := os.ReadFile(filepath.Join(s.dir, clone.ID, ev.StoredName))
			if rerr != nil {
				continue
			}
			files["02_evidence/"+c.ID+"/"+ev.Filename] = data
		}
	}
	// sha256sums over all files except the sums file itself.
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var sums strings.Builder
	for _, p := range paths {
		h := sha256.Sum256(files[p])
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(h[:]), p)
	}
	files["00_meta/sha256sums.txt"] = []byte(sums.String())
	paths = append(paths, "00_meta/sha256sums.txt")
	sort.Strings(paths)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	now := time.Now()
	for _, p := range paths {
		hdr := &zip.FileHeader{Name: p, Method: zip.Deflate, Modified: now}
		hdr.SetMode(0o644)
		w, werr := zw.CreateHeader(hdr)
		if werr != nil {
			return nil, "", fmt.Errorf("zip create: %w", werr)
		}
		if _, werr := w.Write(files[p]); werr != nil {
			return nil, "", fmt.Errorf("zip write: %w", werr)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, "", fmt.Errorf("zip close: %w", err)
	}
	return buf.Bytes(), fmt.Sprintf("WIFI-Compliance-%s.zip", clone.ID), nil
}

// RenderReport renders a Markdown report following the v2.0 template.
func RenderReport(a *Assessment) string {
	counts, highest := Summarize(a)
	var b strings.Builder
	now := time.Now().Format("2006-01-02 15:04:05")
	fmt.Fprintf(&b, "# 车端 Wi-Fi 安全合规检测报告\n\n")
	fmt.Fprintf(&b, "## 1. 基本信息\n\n")
	fmt.Fprintf(&b, "- 报告编号：RPT-WIFI-%s-%s\n", a.CreatedAt.Format("20060102"), a.ID)
	fmt.Fprintf(&b, "- 评估任务：%s（ID: `%s`）\n", mdEscape(a.Name), a.ID)
	fmt.Fprintf(&b, "- 被测对象（DUT）：厂商=%s；型号=%s；VIN=%s；SN=%s；固件/软件版本=%s；评估版本=%s\n",
		mdVal(a.DUT.Vendor), mdVal(a.DUT.Model), mdVal(a.DUT.VIN), mdVal(a.DUT.Serial), mdVal(a.DUT.Firmware), mdVal(a.Version))
	fmt.Fprintf(&b, "- 检测模式：%s\n", mdVal(a.DUT.Mode))
	fmt.Fprintf(&b, "- 检测依据：GB 44495-2024 及《车端 Wi-Fi 安全合规检测方案、操作手册与测试用例集 v2.0》\n")
	fmt.Fprintf(&b, "- 检测地点/人员：%s / %s\n", mdVal(a.DUT.Location), mdVal(a.DUT.Tester))
	fmt.Fprintf(&b, "- 报告生成时间：%s（评估状态：%s，最近更新：%s）\n", now, statusLabel(a.Status), a.UpdatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- 检测结论摘要：共评估 %d 项 —— 通过 %d 项 | 不通过 %d 项 | 不适用 %d 项 | 待验证 %d 项；最高风险：%s\n\n",
		counts.Total, counts.Pass, counts.Fail, counts.NA, counts.Pending, riskLabel(highest))
	fmt.Fprintf(&b, "## 2. 检测汇总表\n\n")
	fmt.Fprintf(&b, "| 用例编号 | 检测项 | 适用模式 | 结论 | 风险等级 | 证据数 | 备注 |\n|---|---|---|---|---|---|---|\n")
	for _, c := range a.Cases {
		note := c.Summary
		if note == "" {
			note = c.Notes
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %d | %s |\n",
			c.ID, mdEscape(c.Name), strings.Join(c.Modes, "/"), statusLabel(c.Status), riskLabel(c.Risk), len(c.Evidence), mdCell(note))
	}
	fmt.Fprintf(&b, "\n## 3. 不符合项详情与整改建议\n\n")
	anyIssue := false
	for _, c := range a.Cases {
		if len(c.Findings) == 0 && c.Status != "fail" && c.AutoResult == nil {
			continue
		}
		if c.Status == "pass" && len(c.Findings) == 0 && c.AutoResult == nil {
			continue
		}
		anyIssue = true
		fmt.Fprintf(&b, "### %s %s（%s / %s）\n\n", c.ID, mdEscape(c.Name), statusLabel(c.Status), riskLabel(c.Risk))
		if c.Summary != "" {
			fmt.Fprintf(&b, "- 结论摘要：%s\n", c.Summary)
		}
		for _, f := range c.Findings {
			fmt.Fprintf(&b, "- **[%s] %s**：%s\n", riskLabel(f.Severity), mdEscape(f.Title), f.Detail)
			if f.Remediation != "" {
				fmt.Fprintf(&b, "  - 整改建议：%s\n", f.Remediation)
			}
		}
		if c.Remediation != "" {
			fmt.Fprintf(&b, "- 人工整改建议：%s\n", c.Remediation)
		}
		if c.Notes != "" {
			fmt.Fprintf(&b, "- 备注：%s\n", c.Notes)
		}
		fmt.Fprintln(&b)
	}
	if !anyIssue {
		fmt.Fprintf(&b, "当前无不符合项或自动评估记录。\n\n")
	}
	fmt.Fprintf(&b, "## 4. 自动评估结果明细\n\n")
	hasAuto := false
	for _, c := range a.Cases {
		if c.AutoResult == nil {
			continue
		}
		hasAuto = true
		fmt.Fprintf(&b, "### %s %s（%s，%s）\n\n", c.ID, mdEscape(c.Name), c.AutoResult.Kind, c.AutoResult.CheckedAt.Format("2006-01-02 15:04:05"))
		fmt.Fprintf(&b, "%s\n\n", c.AutoResult.Summary)
		if len(c.AutoResult.Details) > 0 {
			fmt.Fprintf(&b, "| 项目 | 值 | 状态 | 说明 |\n|---|---|---|---|\n")
			for _, d := range c.AutoResult.Details {
				fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", mdCell(d.Label), mdCell(d.Value), mdCell(d.Status), mdCell(d.Detail))
			}
			fmt.Fprintln(&b)
		}
	}
	if !hasAuto {
		fmt.Fprintf(&b, "尚未执行自动评估。\n\n")
	}
	fmt.Fprintf(&b, "## 5. 证据清单\n\n")
	for _, c := range a.Cases {
		if len(c.Evidence) == 0 {
			continue
		}
		fmt.Fprintf(&b, "### %s %s\n\n", c.ID, mdEscape(c.Name))
		fmt.Fprintf(&b, "| 证据文件 | 大小 | SHA-256 | 来源 | 上传/生成时间 |\n|---|---|---|---|---|\n")
		for _, ev := range c.Evidence {
			src := "人工上传"
			if ev.Auto {
				src = "自动生成"
			}
			fmt.Fprintf(&b, "| %s | %d bytes | `%s` | %s | %s |\n", mdCell(ev.Filename), ev.SizeBytes, ev.SHA256, src, ev.UploadedAt.Format("2006-01-02 15:04:05"))
		}
		fmt.Fprintln(&b)
	}
	fmt.Fprintf(&b, "## 6. 测试局限性与偏差说明\n\n%s\n\n", mdVal(a.Notes))
	fmt.Fprintf(&b, "## 7. 签发栏\n\n")
	fmt.Fprintf(&b, "- 测试执行人：____________________  日期：____________\n")
	fmt.Fprintf(&b, "- 技术复核人：____________________  日期：____________\n")
	fmt.Fprintf(&b, "- 授权签字人：____________________  日期：____________\n")
	fmt.Fprintf(&b, "- 归档包完整性校验：请核对 `00_meta/sha256sums.txt`\n")
	return b.String()
}

func validateDUT(d DUTInfo) error {
	fields := map[string]string{
		"dut.vendor": d.Vendor, "dut.model": d.Model, "dut.vin": d.VIN, "dut.serial": d.Serial,
		"dut.firmware": d.Firmware, "dut.mode": d.Mode, "dut.tester": d.Tester, "dut.location": d.Location,
	}
	for k, v := range fields {
		if len([]rune(v)) > 128 {
			return &wifi.ValidationError{Field: k, Message: "field is too long (max 128)"}
		}
	}
	switch d.Mode {
	case "", "AP", "STA", "dual", "AP+STA", "双模":
	default:
		return &wifi.ValidationError{Field: "dut.mode", Message: "mode must be AP, STA or dual"}
	}
	return nil
}

func refreshStatus(a *Assessment) {
	counts, _ := Summarize(a)
	if counts.Pending == 0 {
		a.Status = "completed"
	} else {
		a.Status = "in_progress"
	}
}

func notFound(kind, id string) error {
	return fmt.Errorf("%s %q not found: %w", kind, id, os.ErrNotExist)
}

func randomID(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func sanitizeEvidenceName(name string) string {
	name = strings.TrimSpace(filepath.Base(name))
	name = strings.ReplaceAll(name, "\\", "_")
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	base = strings.Trim(evidenceNameRe.ReplaceAllString(base, "_"), "._-")
	ext = evidenceNameRe.ReplaceAllString(ext, "")
	if base == "" {
		base = "evidence"
	}
	if len(base) > 60 {
		base = base[:60]
	}
	if len(ext) > 12 {
		ext = ext[:12]
	}
	if ext != "" && !strings.HasPrefix(ext, ".") {
		ext = "." + ext
	}
	return base + ext
}

func nonNilFindings(in []Finding) []Finding {
	if in == nil {
		return []Finding{}
	}
	return in
}

func nonNilDetails(in []AutoDetail) []AutoDetail {
	if in == nil {
		return []AutoDetail{}
	}
	return in
}

func isCleartextFinding(id string) bool {
	switch id {
	case "cleartext_http", "cleartext_credentials", "legacy_cleartext_protocol", "weak_tls":
		return true
	}
	return false
}

func hasSeverity(findings []Finding, sevs ...string) bool {
	for _, f := range findings {
		for _, s := range sevs {
			if f.Severity == s {
				return true
			}
		}
	}
	return false
}

func countStatus(n int, sev string) string {
	if n > 0 {
		return "fail"
	}
	return "pass"
}

func tlsStatus(t attack.TLSStats) string {
	if t.Weak {
		return "fail"
	}
	if t.Handshakes > 0 {
		return "pass"
	}
	return "info"
}

func baselineStatus(res attack.PortScanResult) string {
	if !res.BaselineProvided {
		return "warn"
	}
	if len(res.UnexpectedPorts) > 0 {
		return "fail"
	}
	return "pass"
}

func containsPort(list []int, p int) bool {
	for _, v := range list {
		if v == p {
			return true
		}
	}
	return false
}

func mapLevel(level string) string {
	switch level {
	case "pass":
		return "pass"
	case "warn":
		return "warn"
	case "fail":
		return "fail"
	default:
		return "info"
	}
}

func pmfText(mfp string) string {
	switch mfp {
	case "required":
		return "强制启用 (MFP-required)"
	case "capable":
		return "支持但未强制 (MFP-capable)"
	default:
		return "未启用 / 未声明"
	}
}

func pmfStatus(mfp string) string {
	switch mfp {
	case "required":
		return "pass"
	case "capable":
		return "warn"
	default:
		return "fail"
	}
}

func wpsText(n wifi.Network) string {
	if !n.WPS && n.WPSInfo == nil {
		return "未启用"
	}
	if n.WPSInfo == nil {
		return "已启用"
	}
	info := n.WPSInfo
	parts := []string{"已启用"}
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
	return strings.Join(parts, "；")
}

func wpsStatus(n wifi.Network) string {
	if n.WPS || n.WPSInfo != nil {
		return "warn"
	}
	return "pass"
}

func statusLabel(s string) string {
	switch s {
	case "pass":
		return "通过"
	case "fail":
		return "不通过"
	case "na":
		return "不适用"
	case "completed":
		return "已完成"
	case "in_progress":
		return "进行中"
	default:
		return "待验证"
	}
}

func riskLabel(r string) string {
	switch strings.ToLower(r) {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium":
		return "中危"
	case "low":
		return "低危"
	case "info":
		return "提示"
	case "":
		return "—"
	default:
		return r
	}
}

func mdVal(v string) string {
	if strings.TrimSpace(v) == "" {
		return "—"
	}
	return mdEscape(v)
}

func mdCell(v string) string {
	return strings.ReplaceAll(mdEscape(v), "\n", "<br>")
}

func mdEscape(v string) string {
	v = strings.ReplaceAll(v, "|", "\\|")
	v = strings.ReplaceAll(v, "\r", "")
	return v
}
