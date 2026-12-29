package system

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/sysop"
)

type probeRunner struct {
	mu        sync.Mutex
	calls     int
	active    int
	maxActive int
	delay     time.Duration
	block     atomic.Bool
	ctxErrs   []error
}

func (r *probeRunner) LookPath(name string) (string, error) {
	return "/usr/bin/" + name, nil
}

func (r *probeRunner) Run(ctx context.Context, timeout time.Duration, env []string, name string, args ...string) (sysop.Result, error) {
	r.mu.Lock()
	r.calls++
	r.active++
	if r.active > r.maxActive {
		r.maxActive = r.active
	}
	r.ctxErrs = append(r.ctxErrs, ctx.Err())
	delay := r.delay
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.active--
		r.mu.Unlock()
	}()
	if r.block.Load() {
		<-ctx.Done()
		return sysop.Result{ExitCode: -1}, ctx.Err()
	}
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return sysop.Result{ExitCode: -1}, ctx.Err()
		}
	}
	return sysop.Result{Stdout: name + " version 1.2.3\n", Combined: name + " version 1.2.3\n"}, nil
}

func (r *probeRunner) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func (r *probeRunner) maxConcurrent() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.maxActive
}

func TestToolsConcurrentAndIncludesNewTools(t *testing.T) {
	runner := &probeRunner{delay: 15 * time.Millisecond}
	svc := New(runner)
	start := time.Now()
	tools := svc.Tools(context.Background())
	elapsed := time.Since(start)

	if len(tools) != len(toolSpecs) {
		t.Fatalf("tools = %d, want %d", len(tools), len(toolSpecs))
	}
	if runner.maxConcurrent() < 2 {
		t.Fatalf("probes did not run concurrently (max active = %d)", runner.maxConcurrent())
	}
	sequential := time.Duration(len(toolSpecs)) * 15 * time.Millisecond
	if elapsed >= sequential {
		t.Fatalf("concurrent probe took %v, expected less than sequential %v", elapsed, sequential)
	}
	byName := map[string]ToolStatus{}
	for _, tool := range tools {
		byName[tool.Name] = tool
	}
	for _, name := range []string{"iptables", "usb_modeswitch"} {
		tool, ok := byName[name]
		if !ok {
			t.Fatalf("missing tool %q in results", name)
		}
		if !tool.Available || tool.Version != "1.2.3" {
			t.Fatalf("tool %q = %+v", name, tool)
		}
	}

	// Second call is served from cache.
	before := runner.callCount()
	_ = svc.Tools(context.Background())
	if runner.callCount() != before {
		t.Fatalf("second Tools call re-probed (%d -> %d)", before, runner.callCount())
	}
}

func TestToolsCanceledRequestDoesNotPoisonCache(t *testing.T) {
	runner := &probeRunner{delay: 5 * time.Millisecond}
	svc := New(runner)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tools := svc.Tools(ctx)
	for _, tool := range tools {
		if !tool.Available || tool.Version != "1.2.3" {
			t.Fatalf("tool %q = %+v (canceled request poisoned probe)", tool.Name, tool)
		}
	}
	runner.mu.Lock()
	for _, err := range runner.ctxErrs {
		if err != nil {
			t.Fatalf("probe received canceled context: %v", err)
		}
	}
	runner.mu.Unlock()
	if runner.callCount() != len(toolSpecs) {
		t.Fatalf("probe calls = %d, want %d", runner.callCount(), len(toolSpecs))
	}
	// Complete result must be cached.
	before := runner.callCount()
	_ = svc.Tools(context.Background())
	if runner.callCount() != before {
		t.Fatalf("complete probe result was not cached (%d -> %d)", before, runner.callCount())
	}
}

func TestToolsIncompleteProbeNotCached(t *testing.T) {
	runner := &probeRunner{}
	runner.block.Store(true)
	svc := New(runner)
	svc.probeTimeout = 50 * time.Millisecond

	tools := svc.Tools(context.Background())
	for _, tool := range tools {
		if tool.Version != "" {
			t.Fatalf("blocked probe returned version %q", tool.Version)
		}
	}

	// Allow the next probe to complete; the incomplete result must not be
	// served from cache.
	runner.block.Store(false)
	runner.delay = time.Millisecond
	before := runner.callCount()
	tools = svc.Tools(context.Background())
	if runner.callCount() == before {
		t.Fatal("incomplete probe result was cached")
	}
	for _, tool := range tools {
		if tool.Version != "1.2.3" {
			t.Fatalf("tool %q version = %q after retry", tool.Name, tool.Version)
		}
	}
	// Now the complete result should be cached.
	after := runner.callCount()
	_ = svc.Tools(context.Background())
	if runner.callCount() != after {
		t.Fatal("completed probe result was not cached")
	}
}

func TestToolsSingleflightColdCache(t *testing.T) {
	runner := &probeRunner{delay: 60 * time.Millisecond}
	svc := New(runner)

	const workers = 12
	start := make(chan struct{})
	results := make([][]ToolStatus, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i] = svc.Tools(context.Background())
		}(i)
	}
	close(start)
	wg.Wait()

	if got := runner.callCount(); got != len(toolSpecs) {
		t.Fatalf("cold-cache probe ran %d commands, want %d (singleflight failed)", got, len(toolSpecs))
	}
	for i, res := range results {
		if len(res) != len(toolSpecs) {
			t.Fatalf("worker %d got %d tools, want %d", i, len(res), len(toolSpecs))
		}
		for _, tool := range res {
			if tool.Version != "1.2.3" {
				t.Fatalf("worker %d tool %q version = %q", i, tool.Name, tool.Version)
			}
		}
	}
}
