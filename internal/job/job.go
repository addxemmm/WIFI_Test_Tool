// Package job provides an in-memory job manager for background Wi-Fi test
// tasks. Nothing is persisted; jobs live only for the lifetime of the process.
package job

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Status is a job lifecycle state.
type Status string

const (
	StatusRunning   Status = "running"
	StatusSucceeded Status = "succeeded"
	StatusFailed    Status = "failed"
	StatusCanceled  Status = "canceled"
	StatusTimeout   Status = "timeout"
)

// MaxLogBytes caps retained output per job.
const MaxLogBytes = 512 * 1024

// Spec configures a job run.
type Spec struct {
	// Timeout bounds the job. Zero means no deadline.
	Timeout time.Duration
	// SuccessOnTimeout marks jobs whose natural end is the deadline
	// (for example bounded flood tests) as succeeded.
	SuccessOnTimeout bool
}

// RunFunc executes the job. stdout/stderr can be redirected to Job (it
// implements io.Writer). Returning a non-nil error marks the job failed
// unless the error is caused by cancellation or the deadline.
type RunFunc func(ctx context.Context, j *Job) (map[string]any, error)

// Snapshot is an immutable copy safe for JSON encoding.
type Snapshot struct {
	ID        string         `json:"id"`
	Kind      string         `json:"kind"`
	Title     string         `json:"title"`
	Command   string         `json:"command"`
	Status    Status         `json:"status"`
	StartedAt time.Time      `json:"started_at"`
	EndedAt   *time.Time     `json:"ended_at,omitempty"`
	ElapsedMs int64          `json:"elapsed_ms"`
	ExitCode  int            `json:"exit_code"`
	Error     string         `json:"error,omitempty"`
	Result    map[string]any `json:"result,omitempty"`
	LogBytes  int            `json:"log_bytes"`
	Truncated bool           `json:"truncated,omitempty"`
}

// Job is a single tracked operation.
type Job struct {
	id      string
	kind    string
	title   string
	command string

	mu        sync.Mutex
	status    Status
	startedAt time.Time
	endedAt   *time.Time
	exitCode  int
	errMsg    string
	result    map[string]any
	log       []byte
	truncated bool

	cancel context.CancelFunc
	done   chan struct{}
}

// ErrManagerClosed is returned by StartE once Shutdown has begun.
var ErrManagerClosed = errors.New("job manager is shut down")

// Manager owns all live and recently finished jobs.
type Manager struct {
	mu     sync.Mutex
	jobs   map[string]*Job
	order  []string
	max    int
	closed bool
}

// NewManager creates a Manager retaining at most max finished jobs.
func NewManager(max int) *Manager {
	if max <= 0 {
		max = 100
	}
	return &Manager{jobs: map[string]*Job{}, max: max}
}

// Start launches run in a goroutine and returns the tracked job. It returns
// nil once Shutdown has begun; prefer StartE to observe the error.
func (m *Manager) Start(parent context.Context, kind, title, command string, spec Spec, run RunFunc) *Job {
	j, _ := m.StartE(parent, kind, title, command, spec, run)
	return j
}

// StartE is Start with an explicit error when the manager is shut down.
func (m *Manager) StartE(parent context.Context, kind, title, command string, spec Spec, run RunFunc) (*Job, error) {
	if parent == nil {
		parent = context.Background()
	}
	ctx := parent
	var cancel context.CancelFunc
	if spec.Timeout > 0 {
		ctx, cancel = context.WithTimeout(parent, spec.Timeout)
	} else {
		ctx, cancel = context.WithCancel(parent)
	}
	j := &Job{
		kind:      kind,
		title:     title,
		command:   command,
		status:    StatusRunning,
		startedAt: time.Now(),
		cancel:    cancel,
		done:      make(chan struct{}),
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		cancel()
		return nil, ErrManagerClosed
	}
	id := newID()
	for m.jobs[id] != nil {
		id = newID()
	}
	j.id = id
	m.jobs[j.id] = j
	m.order = append(m.order, j.id)
	m.pruneLocked()
	m.mu.Unlock()

	go func() {
		defer close(j.done)
		defer cancel()
		result, err := run(ctx, j)
		ended := time.Now()
		j.mu.Lock()
		j.endedAt = &ended
		if result != nil {
			j.result = result
		}
		switch {
		case err == nil:
			// A run that returns nil after its own deadline (for bounded
			// tests) counts as success.
			j.status = StatusSucceeded
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			if spec.SuccessOnTimeout {
				j.status = StatusSucceeded
			} else {
				j.status = StatusTimeout
				j.errMsg = "job timed out"
			}
		case errors.Is(ctx.Err(), context.Canceled):
			j.status = StatusCanceled
			j.errMsg = "job canceled"
		default:
			j.status = StatusFailed
			j.errMsg = err.Error()
		}
		j.mu.Unlock()
	}()
	return j, nil
}

func (m *Manager) pruneLocked() {
	if len(m.order) <= m.max {
		return
	}
	remove := len(m.order) - m.max
	kept := m.order[:0]
	removed := 0
	for _, id := range m.order {
		j := m.jobs[id]
		if removed < remove && j != nil && j.finished() {
			delete(m.jobs, id)
			removed++
			continue
		}
		kept = append(kept, id)
	}
	m.order = kept
}

// Get returns the tracked job with the given ID.
func (m *Manager) Get(id string) (*Job, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	return j, ok
}

// List returns snapshots ordered newest first, optionally filtered by kind.
func (m *Manager) List(kind string) []Snapshot {
	m.mu.Lock()
	ids := append([]string(nil), m.order...)
	m.mu.Unlock()
	out := make([]Snapshot, 0, len(ids))
	for i := len(ids) - 1; i >= 0; i-- {
		j, ok := m.Get(ids[i])
		if !ok {
			continue
		}
		if kind != "" && j.kind != kind {
			continue
		}
		out = append(out, j.Snapshot())
	}
	return out
}

// Stop requests cancellation of a running job. It reports whether the job
// existed and was still running when Stop was called.
func (m *Manager) Stop(id string) bool {
	j, ok := m.Get(id)
	if !ok {
		return false
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.status != StatusRunning {
		return false
	}
	if j.cancel != nil {
		j.cancel()
	}
	return true
}

// Shutdown cancels all running jobs, waits for each job's goroutine to finish
// (or until ctx expires) and refuses any new jobs from this point on.
func (m *Manager) Shutdown(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	m.closed = true
	jobs := make([]*Job, 0, len(m.jobs))
	for _, j := range m.jobs {
		jobs = append(jobs, j)
	}
	m.mu.Unlock()
	for _, j := range jobs {
		j.mu.Lock()
		if j.status == StatusRunning && j.cancel != nil {
			j.cancel()
		}
		j.mu.Unlock()
	}
	for _, j := range jobs {
		select {
		case <-j.done:
		case <-ctx.Done():
			return
		}
	}
}

// WaitContext blocks until the job finishes or ctx ends.
func WaitContext(ctx context.Context, j *Job) bool {
	select {
	case <-j.done:
		return true
	case <-ctx.Done():
		return false
	}
}

// ID returns the job identifier.
func (j *Job) ID() string { return j.id }

// Kind returns the job kind.
func (j *Job) Kind() string { return j.kind }

var ansiEscapeRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]`)

// sanitizeForLog removes ANSI terminal escape sequences and normalizes carriage
// returns into newlines so tool progress output stays readable in the browser.
func sanitizeForLog(p []byte) []byte {
	s := string(p)
	if strings.ContainsRune(s, '\x1b') {
		s = ansiEscapeRe.ReplaceAllString(s, "")
	}
	if strings.ContainsRune(s, '\r') {
		s = strings.ReplaceAll(s, "\r\n", "\n")
		s = strings.ReplaceAll(s, "\r", "\n")
	}
	return []byte(s)
}

// Write appends sanitized log output, honoring io.Writer semantics (returns
// the original input length).
func (j *Job) Write(input []byte) (int, error) {
	origLen := len(input)
	p := sanitizeForLog(input)
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.truncated {
		return origLen, nil
	}
	remaining := MaxLogBytes - len(j.log)
	if remaining <= 0 {
		j.truncated = true
		return origLen, nil
	}
	if len(p) > remaining {
		marker := []byte("\n[log truncated]\n")
		if remaining > len(marker) {
			j.log = append(j.log, p[:remaining-len(marker)]...)
			j.log = append(j.log, marker...)
		} else {
			j.log = append(j.log, p[:remaining]...)
		}
		j.truncated = true
		return origLen, nil
	}
	j.log = append(j.log, p...)
	return origLen, nil
}

// Logf writes a formatted line to the job log.
func (j *Job) Logf(format string, args ...any) {
	_, _ = j.Write([]byte(fmt.Sprintf(format, args...) + "\n"))
}

// SetExitCode records the final exit status of the underlying tool.
func (j *Job) SetExitCode(code int) {
	j.mu.Lock()
	j.exitCode = code
	j.mu.Unlock()
}

// SetResult replaces the job result payload.
func (j *Job) SetResult(result map[string]any) {
	j.mu.Lock()
	j.result = result
	j.mu.Unlock()
}

// UpdateResult merges key/value pairs into the job result.
func (j *Job) UpdateResult(kv map[string]any) {
	j.mu.Lock()
	if j.result == nil {
		j.result = map[string]any{}
	}
	for k, v := range kv {
		j.result[k] = v
	}
	j.mu.Unlock()
}

// Snapshot returns an immutable copy of the job state.
func (j *Job) Snapshot() Snapshot {
	j.mu.Lock()
	defer j.mu.Unlock()
	ended := time.Time{}
	if j.endedAt != nil {
		ended = *j.endedAt
	}
	elapsed := time.Since(j.startedAt)
	if !ended.IsZero() {
		elapsed = ended.Sub(j.startedAt)
	}
	s := Snapshot{
		ID:        j.id,
		Kind:      j.kind,
		Title:     j.title,
		Command:   j.command,
		Status:    j.status,
		StartedAt: j.startedAt,
		EndedAt:   j.endedAt,
		ElapsedMs: elapsed.Milliseconds(),
		ExitCode:  j.exitCode,
		Error:     j.errMsg,
		LogBytes:  len(j.log),
		Truncated: j.truncated,
	}
	if j.result != nil {
		s.Result = cloneMap(j.result)
	}
	return s
}

// LogString returns a copy of the complete retained log.
func (j *Job) LogString() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return string(j.log)
}

// LogFrom returns log bytes starting at offset and the next offset.
func (j *Job) LogFrom(offset int) (string, int) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if offset < 0 {
		offset = 0
	}
	if offset > len(j.log) {
		offset = len(j.log)
	}
	return string(j.log[offset:]), len(j.log)
}

// Wait blocks until the job finishes or ctx ends; it returns the final snapshot.
func (j *Job) Wait(ctx context.Context) (Snapshot, bool) {
	if !WaitContext(ctx, j) {
		return j.Snapshot(), false
	}
	return j.Snapshot(), true
}

func (j *Job) finished() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.status != StatusRunning
}

func newID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%012x", uint64(time.Now().UnixNano())&0xffffffffffff)
	}
	return hex.EncodeToString(b[:])
}

func cloneMap(src map[string]any) map[string]any {
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
