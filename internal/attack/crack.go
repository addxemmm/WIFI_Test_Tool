package attack

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/job"
	"github.com/addxemmm/wifi-test-tool/internal/sysop"
	"github.com/addxemmm/wifi-test-tool/internal/wifi"
)

// CrackRequest configures an offline dictionary attack on a captured handshake.
type CrackRequest struct {
	Capture     string `json:"capture"`
	BSSID       string `json:"bssid"`
	Wordlist    string `json:"wordlist,omitempty"`
	Words       string `json:"words,omitempty"`
	TimeoutSec  int    `json:"timeout_sec"`
	ExpandRules bool   `json:"expand_rules,omitempty"`
}

var wordlistNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Wordlist describes an available dictionary file.
type Wordlist struct {
	Name      string `json:"name"`
	SizeBytes int64  `json:"size_bytes"`
	Builtin   bool   `json:"builtin"`
	Source    string `json:"source"` // builtin | uploaded
}

// StartCrack queues an aircrack-ng dictionary attack job.
func (s *Service) StartCrack(ctx context.Context, req CrackRequest) (*job.Job, error) {
	capPath, err := s.CapturePath(req.Capture)
	if err != nil {
		return nil, err
	}
	bssid, err := wifi.NormalizeMAC(req.BSSID)
	if err != nil {
		return nil, err
	}
	hasWords := strings.TrimSpace(req.Words) != ""
	hasList := strings.TrimSpace(req.Wordlist) != ""
	if hasWords && hasList {
		return nil, &wifi.ValidationError{Field: "wordlist", Message: "provide either wordlist or words, not both"}
	}
	if !hasWords && !hasList {
		return nil, &wifi.ValidationError{Field: "wordlist", Message: "a wordlist or custom words are required"}
	}
	if hasWords && len(req.Words) > 4<<20 {
		return nil, &wifi.ValidationError{Field: "words", Message: "custom words exceed 4 MiB"}
	}
	timeout := req.TimeoutSec
	if timeout == 0 {
		timeout = 900
	}
	if timeout < 10 || timeout > 7200 {
		return nil, &wifi.ValidationError{Field: "timeout_sec", Message: "timeout_sec must be between 10 and 7200"}
	}
	var resolvedPath string
	if hasList {
		resolvedPath, err = s.ResolveWordlist(req.Wordlist)
		if err != nil {
			return nil, err
		}
	}
	title := fmt.Sprintf("密码破解 %s", bssid)
	spec := job.Spec{Timeout: time.Duration(timeout) * time.Second}
	return s.jobs.Start(ctx, "crack", title, "", spec, func(runCtx context.Context, j *job.Job) (map[string]any, error) {
		wlPath := resolvedPath
		wlLabel := req.Wordlist
		if hasWords {
			if err := os.MkdirAll(s.cfg.RunDir, 0o755); err != nil {
				return nil, fmt.Errorf("create run dir: %w", err)
			}
			wlPath = filepath.Join(s.cfg.RunDir, fmt.Sprintf("words-%s.txt", j.ID()))
			content := req.Words
			if !strings.HasSuffix(content, "\n") {
				content += "\n"
			}
			if err := os.WriteFile(wlPath, []byte(content), 0o600); err != nil {
				return nil, fmt.Errorf("write custom wordlist: %w", err)
			}
			defer os.Remove(wlPath)
			wlLabel = "custom"
		}
		expandedCount := 0
		if req.ExpandRules {
			if err := os.MkdirAll(s.cfg.RunDir, 0o755); err != nil {
				return nil, fmt.Errorf("create run dir: %w", err)
			}
			expandedPath := filepath.Join(s.cfg.RunDir, fmt.Sprintf("expanded-%s.txt", j.ID()))
			j.Logf("[*] 生成规则扩展字典（大小写/leet/数字后缀/年份/特殊后缀）...")
			n, genErr := GenerateExpandedWordlist(runCtx, wlPath, expandedPath, maxWordgenCandidates)
			if genErr != nil {
				return nil, genErr
			}
			defer os.Remove(expandedPath)
			if n == 0 {
				return nil, fmt.Errorf("rule expansion produced no valid 8-63 character candidates")
			}
			wlPath = expandedPath
			expandedCount = n
			wlLabel = stringOr(wlLabel, "custom") + "+rules"
			j.Logf("[*] 规则扩展完成: %d 条候选密码", n)
		}
		keyPath := tempKeyFile(s.cfg.RunDir)
		if keyPath != "" {
			defer os.Remove(keyPath)
		}
		args := []string{"-w", wlPath, "-b", bssid}
		if keyPath != "" {
			args = append(args, "-l", keyPath)
		}
		args = append(args, capPath)
		j.Logf("$ %s", sysop.FormatCommand("aircrack-ng", args...))
		cmd := sysop.NewCommand(runCtx, []string{"TERM=dumb"}, "aircrack-ng", args...)
		parser := &crackParser{}
		writer := io.MultiWriter(j, parser)
		cmd.Stdout = writer
		cmd.Stderr = writer
		waitErr := cmd.Run()
		code, _ := exitCodeOf(waitErr)
		j.SetExitCode(code)
		p := parser.snapshot()
		found, key := p.found, p.key
		if keyPath != "" {
			if data, rerr := os.ReadFile(keyPath); rerr == nil {
				if fileKey := strings.TrimRight(string(data), "\r\n"); fileKey != "" {
					found = true
					key = fileKey
				}
			}
		}
		result := map[string]any{
			"capture":             req.Capture,
			"bssid":               bssid,
			"wordlist":            wlLabel,
			"expand_rules":        req.ExpandRules,
			"expanded_candidates": expandedCount,
			"found":               found,
			"key":                 key,
			"key_not_found":       !found && (p.notFound || (waitErr == nil && code == 0)),
			"keys_tested":         p.tested,
			"keys_total":          p.total,
			"exit_code":           code,
		}
		if runCtx.Err() != nil {
			return result, runCtx.Err()
		}
		if p.noEAPOL || p.noHandshake {
			msg := "capture contains no EAPOL handshake data"
			if p.noHandshake {
				msg = "capture contains no valid WPA handshake for this BSSID"
			}
			if p.errorLine != "" {
				msg += ": " + p.errorLine
			}
			return result, fmt.Errorf("%s", msg)
		}
		if found {
			j.Logf("[+] KEY FOUND: %s", key)
			return result, nil
		}
		if p.notFound {
			j.Logf("[-] KEY NOT FOUND")
			return result, nil
		}
		if waitErr != nil {
			return result, fmt.Errorf("aircrack-ng exited with code %d", code)
		}
		if code != 0 {
			return result, fmt.Errorf("aircrack-ng exited with code %d", code)
		}
		return result, nil
	}), nil
}

type crackSnapshot struct {
	found       bool
	key         string
	notFound    bool
	noEAPOL     bool
	noHandshake bool
	errorLine   string
	tested      int
	total       int
}

var (
	keyFoundRe  = regexp.MustCompile(`KEY FOUND!\s*\[\s*([^\]]*?)\s*\]`)
	progressRe  = regexp.MustCompile(`(\d+)/(\d+)\s+keys tested`)
	keyNotFound = regexp.MustCompile(`KEY NOT FOUND|Passphrase not in dictionary`)
	ansiSeqRe   = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]`)
)

const (
	crackParserWindow  = 4096
	crackParserOverlap = 1024
)

// crackParser incrementally normalizes aircrack-ng output chunks (CR to LF,
// ANSI escape stripping) into a bounded rolling window. Each write scans only
// the new chunk plus a small overlap of prior output so matches split across
// writes still work without rescanning the full history.
type crackParser struct {
	mu          sync.Mutex
	buf         string
	found       bool
	key         string
	notFound    bool
	noEAPOL     bool
	noHandshake bool
	errorLine   string
	tested      int
	total       int
}

func (p *crackParser) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	chunk := strings.ReplaceAll(string(b), "\r", "\n")
	scan := chunk
	if n := len(p.buf); n > 0 {
		off := n - crackParserOverlap
		if off < 0 {
			off = 0
		}
		scan = p.buf[off:] + chunk
	}
	if strings.ContainsRune(scan, '\x1b') {
		scan = ansiSeqRe.ReplaceAllString(scan, "")
	}
	if m := keyFoundRe.FindStringSubmatch(scan); m != nil {
		p.found = true
		p.key = strings.TrimSpace(m[1])
	}
	if keyNotFound.MatchString(scan) {
		p.notFound = true
	}
	if strings.Contains(scan, "Packets contained no EAPOL data") || strings.Contains(scan, "unable to process this AP") {
		p.noEAPOL = true
		p.errorLine = firstMatchingLine(scan, "no EAPOL")
	}
	if strings.Contains(scan, "No valid WPA handshakes found") {
		p.noHandshake = true
		p.errorLine = firstMatchingLine(scan, "No valid WPA handshakes")
	}
	if matches := progressRe.FindAllStringSubmatch(scan, -1); len(matches) > 0 {
		last := matches[len(matches)-1]
		if a, err := strconv.Atoi(last[1]); err == nil {
			p.tested = a
		}
		if b, err := strconv.Atoi(last[2]); err == nil {
			p.total = b
		}
	}
	p.buf = scan
	if len(p.buf) > crackParserWindow {
		p.buf = p.buf[len(p.buf)-crackParserWindow:]
	}
	return len(b), nil
}

func firstMatchingLine(text, needle string) string {
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, needle) {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

func (p *crackParser) snapshot() crackSnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	return crackSnapshot{
		found:       p.found,
		key:         p.key,
		notFound:    p.notFound,
		noEAPOL:     p.noEAPOL,
		noHandshake: p.noHandshake,
		errorLine:   p.errorLine,
		tested:      p.tested,
		total:       p.total,
	}
}

// ListWordlists enumerates dictionaries from configured directories.
func (s *Service) ListWordlists() []Wordlist {
	seen := map[string]bool{}
	var out []Wordlist
	for _, dir := range s.cfg.WordlistDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			if seen[e.Name()] {
				continue
			}
			info, err := e.Info()
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			seen[e.Name()] = true
			full := filepath.Join(dir, e.Name())
			builtin := samePath(full, s.cfg.BuiltinWords)
			source := "uploaded"
			if builtin {
				source = "builtin"
			}
			out = append(out, Wordlist{Name: e.Name(), SizeBytes: info.Size(), Builtin: builtin, Source: source})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Builtin != out[j].Builtin {
			return out[i].Builtin
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func stringOr(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}

func samePath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	aa, errA := filepath.Abs(a)
	bb, errB := filepath.Abs(b)
	if errA != nil || errB != nil {
		return a == b
	}
	return filepath.Clean(aa) == filepath.Clean(bb)
}

func ValidateWordlistName(name string) error {
	if !wordlistNameRe.MatchString(name) || strings.Contains(name, "..") {
		return &wifi.ValidationError{Field: "name", Message: "invalid wordlist file name"}
	}
	return nil
}

// ResolveWordlist finds a dictionary by base name.
func (s *Service) ResolveWordlist(name string) (string, error) {
	if err := ValidateWordlistName(name); err != nil {
		return "", err
	}
	for _, dir := range s.cfg.WordlistDirs {
		path := filepath.Join(dir, name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return path, nil
		}
	}
	return "", &wifi.ValidationError{Field: "wordlist", Message: fmt.Sprintf("wordlist %q not found", name)}
}

// SaveWordlist stores an uploaded dictionary in the upload directory.
func (s *Service) SaveWordlist(name string, r io.Reader) (Wordlist, error) {
	if err := ValidateWordlistName(name); err != nil {
		return Wordlist{}, err
	}
	if s.cfg.UploadDir == "" {
		return Wordlist{}, fmt.Errorf("upload directory is not configured")
	}
	// Do not shadow a builtin dictionary.
	if samePath(s.cfg.UploadDir, s.cfg.BuiltinWords) {
		return Wordlist{}, fmt.Errorf("upload directory conflicts with builtin wordlist")
	}
	if existing, err := s.ResolveWordlist(name); err == nil && !isInsideDir(existing, s.cfg.UploadDir) {
		return Wordlist{}, &wifi.ValidationError{Field: "name", Message: "cannot overwrite a builtin wordlist"}
	}
	if err := os.MkdirAll(s.cfg.UploadDir, 0o755); err != nil {
		return Wordlist{}, fmt.Errorf("create upload dir: %w", err)
	}
	tmp, err := os.CreateTemp(s.cfg.UploadDir, ".upload-*")
	if err != nil {
		return Wordlist{}, fmt.Errorf("create upload file: %w", err)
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
		return Wordlist{}, fmt.Errorf("save upload: %w", copyErr)
	}
	if closeErr != nil {
		return Wordlist{}, fmt.Errorf("save upload: %w", closeErr)
	}
	if written > limit {
		return Wordlist{}, &wifi.ValidationError{Field: "file", Message: fmt.Sprintf("file exceeds the %d MiB limit", limit>>20)}
	}
	if written == 0 {
		return Wordlist{}, &wifi.ValidationError{Field: "file", Message: "uploaded file is empty"}
	}
	target := filepath.Join(s.cfg.UploadDir, name)
	if err := os.Rename(tmpName, target); err != nil {
		return Wordlist{}, fmt.Errorf("store upload: %w", err)
	}
	return Wordlist{Name: name, SizeBytes: written, Builtin: false, Source: "uploaded"}, nil
}

// tempKeyFile creates an empty file for aircrack-ng's -l option. It prefers
// RunDir and falls back to the OS temp directory.
func tempKeyFile(runDir string) string {
	if runDir != "" && os.MkdirAll(runDir, 0o755) == nil {
		if tmp, err := os.CreateTemp(runDir, "key-*"); err == nil {
			_ = tmp.Close()
			return tmp.Name()
		}
	}
	if tmp, err := os.CreateTemp("", "wifi-key-*"); err == nil {
		_ = tmp.Close()
		return tmp.Name()
	}
	return ""
}

// DeleteWordlist removes an uploaded dictionary.
func (s *Service) DeleteWordlist(name string) error {
	if err := ValidateWordlistName(name); err != nil {
		return err
	}
	path := filepath.Join(s.cfg.UploadDir, name)
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("uploaded wordlist %q not found: %w", name, os.ErrNotExist)
		}
		return fmt.Errorf("stat wordlist: %w", err)
	}
	return os.Remove(path)
}

func isInsideDir(path, dir string) bool {
	pa, errA := filepath.Abs(path)
	da, errB := filepath.Abs(dir)
	if errA != nil || errB != nil {
		return false
	}
	rel, err := filepath.Rel(da, pa)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
