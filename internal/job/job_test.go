package job

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func waitJob(t *testing.T, j *Job) Snapshot {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	snap, ok := j.Wait(ctx)
	if !ok {
		t.Fatalf("job %s did not finish in time", j.ID())
	}
	return snap
}

func TestJobSuccessAndResult(t *testing.T) {
	m := NewManager(10)
	j := m.Start(context.Background(), "scan", "Scan test", "iw dev wlan0 scan", Spec{}, func(ctx context.Context, j *Job) (map[string]any, error) {
		j.Logf("line 1")
		_, _ = j.Write([]byte("line 2\n"))
		j.SetExitCode(0)
		return map[string]any{"count": 3}, nil
	})
	snap := waitJob(t, j)
	if snap.Status != StatusSucceeded {
		t.Fatalf("status = %s, want succeeded", snap.Status)
	}
	if snap.Result["count"] != 3 {
		t.Fatalf("result = %v", snap.Result)
	}
	log, next := j.LogFrom(0)
	if !strings.Contains(log, "line 1") || !strings.Contains(log, "line 2") {
		t.Fatalf("log missing lines: %q", log)
	}
	if next != len(log) {
		t.Fatalf("next offset = %d, want %d", next, len(log))
	}
	chunk, next2 := j.LogFrom(7)
	if chunk != log[7:] || next2 != len(log) {
		t.Fatalf("offset read mismatch")
	}
	if got := m.List("scan"); len(got) != 1 || got[0].ID != j.ID() {
		t.Fatalf("list filtered = %v", got)
	}
	if got := m.List("other"); len(got) != 0 {
		t.Fatalf("unexpected list result: %v", got)
	}
}

func TestJobFailure(t *testing.T) {
	m := NewManager(10)
	j := m.Start(context.Background(), "test", "fail", "", Spec{}, func(ctx context.Context, j *Job) (map[string]any, error) {
		return nil, errors.New("boom")
	})
	snap := waitJob(t, j)
	if snap.Status != StatusFailed || snap.Error != "boom" {
		t.Fatalf("status=%s error=%q", snap.Status, snap.Error)
	}
}

func TestJobCancel(t *testing.T) {
	m := NewManager(10)
	started := make(chan struct{})
	j := m.Start(context.Background(), "test", "long", "", Spec{}, func(ctx context.Context, j *Job) (map[string]any, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	<-started
	if !m.Stop(j.ID()) {
		t.Fatal("Stop returned false for running job")
	}
	snap := waitJob(t, j)
	if snap.Status != StatusCanceled {
		t.Fatalf("status = %s, want canceled", snap.Status)
	}
	if m.Stop("missing") {
		t.Fatal("Stop returned true for unknown job")
	}
}

func TestJobTimeout(t *testing.T) {
	m := NewManager(10)
	j := m.Start(context.Background(), "test", "timeout", "", Spec{Timeout: 30 * time.Millisecond}, func(ctx context.Context, j *Job) (map[string]any, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	snap := waitJob(t, j)
	if snap.Status != StatusTimeout {
		t.Fatalf("status = %s, want timeout", snap.Status)
	}
}

func TestJobSuccessOnTimeout(t *testing.T) {
	m := NewManager(10)
	j := m.Start(context.Background(), "dos", "bounded", "", Spec{Timeout: 30 * time.Millisecond, SuccessOnTimeout: true}, func(ctx context.Context, j *Job) (map[string]any, error) {
		<-ctx.Done()
		return map[string]any{"mode": "deauth_flood"}, ctx.Err()
	})
	snap := waitJob(t, j)
	if snap.Status != StatusSucceeded {
		t.Fatalf("status = %s, want succeeded", snap.Status)
	}
	if snap.Result["mode"] != "deauth_flood" {
		t.Fatalf("result = %v", snap.Result)
	}
}

func TestJobUpdateResultAndPrune(t *testing.T) {
	m := NewManager(3)
	for i := range 5 {
		j := m.Start(context.Background(), "k", "t", "", Spec{}, func(ctx context.Context, j *Job) (map[string]any, error) {
			j.UpdateResult(map[string]any{"stage": "a"})
			j.UpdateResult(map[string]any{"stage": "b", "n": i})
			return nil, nil
		})
		snap := waitJob(t, j)
		if snap.Result["stage"] != "b" {
			t.Fatalf("result = %v", snap.Result)
		}
	}
	if got := m.List(""); len(got) > 3 {
		t.Fatalf("manager retained %d jobs, max is 3", len(got))
	}
}

func TestJobLogTruncation(t *testing.T) {
	j := &Job{status: StatusRunning}
	big := make([]byte, MaxLogBytes+1024)
	for i := range big {
		big[i] = 'a'
	}
	if _, err := j.Write(big); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := j.Write([]byte("tail")); err != nil {
		t.Fatalf("write tail: %v", err)
	}
	log, _ := j.LogFrom(0)
	if len(log) > MaxLogBytes {
		t.Fatalf("log length %d exceeds cap %d", len(log), MaxLogBytes)
	}
	if !j.Snapshot().Truncated {
		t.Fatal("expected truncated flag")
	}
}

func TestJobLogSanitizesTerminalControlSequences(t *testing.T) {
	j := &Job{status: StatusRunning}
	if n, err := j.Write([]byte("\x1b[?25l\x1b[0K[Aircrack-ng 1.6]\rprogress 10%\rKEY FOUND! [ pass1234 ]\x1b[?25h\n")); err != nil || n == 0 {
		t.Fatalf("write: n=%d err=%v", n, err)
	}
	log, _ := j.LogFrom(0)
	if strings.ContainsRune(log, '\x1b') {
		t.Fatalf("escape bytes retained: %q", log)
	}
	if strings.ContainsRune(log, '\r') {
		t.Fatalf("carriage returns retained: %q", log)
	}
	if !strings.Contains(log, "KEY FOUND! [ pass1234 ]") {
		t.Fatalf("content lost: %q", log)
	}
	if !strings.Contains(log, "progress 10%\nKEY FOUND") {
		t.Fatalf("CR not normalized: %q", log)
	}
}

func TestJobLogFromClampsOffset(t *testing.T) {
	j := &Job{status: StatusRunning}
	_, _ = j.Write([]byte("hello"))
	if got, next := j.LogFrom(-5); got != "hello" || next != 5 {
		t.Fatalf("negative offset: got %q next %d", got, next)
	}
	if got, next := j.LogFrom(100); got != "" || next != 5 {
		t.Fatalf("large offset: got %q next %d", got, next)
	}
}

func TestJobStopReturnsTrueOnlyWhileRunning(t *testing.T) {
	m := NewManager(10)
	started := make(chan struct{})
	release := make(chan struct{})
	j := m.Start(context.Background(), "test", "stop semantics", "", Spec{}, func(ctx context.Context, j *Job) (map[string]any, error) {
		close(started)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-release:
			return nil, nil
		}
	})
	<-started
	if !m.Stop(j.ID()) {
		t.Fatal("Stop returned false for running job")
	}
	snap := waitJob(t, j)
	if snap.Status != StatusCanceled {
		t.Fatalf("status = %s, want canceled", snap.Status)
	}
	if m.Stop(j.ID()) {
		t.Fatal("Stop returned true for finished job")
	}
	if m.Stop("does-not-exist") {
		t.Fatal("Stop returned true for missing job")
	}
}

func TestJobShutdownCancelsAndWaits(t *testing.T) {
	m := NewManager(10)
	var startedWg sync.WaitGroup
	startedWg.Add(2)
	seenCanceled := make(chan struct{}, 2)
	jobs := make([]*Job, 2)
	for i := range jobs {
		jobs[i] = m.Start(context.Background(), "test", "shutdown", "", Spec{}, func(ctx context.Context, j *Job) (map[string]any, error) {
			startedWg.Done()
			<-ctx.Done()
			seenCanceled <- struct{}{}
			return nil, ctx.Err()
		})
	}
	startedWg.Wait()
	kick := make(chan struct{})
	go func() {
		m.Shutdown(context.Background())
		close(kick)
	}()
	select {
	case <-kick:
	case <-time.After(3 * time.Second):
		t.Fatal("Shutdown did not return after jobs finished")
	}
	if len(seenCanceled) != 2 {
		t.Fatalf("canceled jobs = %d, want 2", len(seenCanceled))
	}
	for _, j := range jobs {
		if snap := j.Snapshot(); snap.Status != StatusCanceled {
			t.Fatalf("job %s status = %s, want canceled", j.ID(), snap.Status)
		}
	}
}

func TestJobShutdownRespectsContextDeadline(t *testing.T) {
	m := NewManager(10)
	started := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	m.Start(context.Background(), "test", "stubborn", "", Spec{}, func(ctx context.Context, j *Job) (map[string]any, error) {
		close(started)
		<-release // ignores ctx on purpose
		return nil, nil
	})
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	m.Shutdown(ctx)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Shutdown ignored context deadline (%v)", elapsed)
	}
}

func TestJobIDLengthAndUniqueness(t *testing.T) {
	seen := make(map[string]bool)
	for range 1000 {
		id := newID()
		if len(id) != 12 {
			t.Fatalf("id %q length = %d, want 12", id, len(id))
		}
		if _, err := hex.DecodeString(id); err != nil {
			t.Fatalf("id %q is not hex: %v", id, err)
		}
		if seen[id] {
			t.Fatalf("duplicate id %q", id)
		}
		seen[id] = true
	}

	m := NewManager(200)
	ids := make(map[string]bool)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for range 200 {
		wg.Add(1)
		j := m.Start(context.Background(), "id", "id test", "", Spec{}, func(ctx context.Context, j *Job) (map[string]any, error) {
			defer wg.Done()
			return nil, nil
		})
		mu.Lock()
		if ids[j.ID()] {
			t.Fatalf("Manager.Start reused id %q", j.ID())
		}
		ids[j.ID()] = true
		mu.Unlock()
	}
	wg.Wait()
	if len(ids) != 200 {
		t.Fatalf("unique ids = %d, want 200", len(ids))
	}
}

func TestJobManagerStartAfterShutdown(t *testing.T) {
	m := NewManager(10)
	started := make(chan struct{})
	release := make(chan struct{})
	j := m.Start(context.Background(), "test", "before shutdown", "", Spec{}, func(ctx context.Context, j *Job) (map[string]any, error) {
		close(started)
		<-release
		return nil, ctx.Err()
	})
	<-started
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// Cancel via Shutdown; the job ignores ctx until release.
	go m.Shutdown(shutdownCtx)
	// Give Shutdown a moment to set the closed flag, then try to start a job.
	deadline := time.Now().Add(time.Second)
	for {
		_, err := m.StartE(context.Background(), "test", "after shutdown", "", Spec{}, func(ctx context.Context, j *Job) (map[string]any, error) {
			return nil, nil
		})
		if err != nil {
			if !errors.Is(err, ErrManagerClosed) {
				t.Fatalf("StartE error = %v, want ErrManagerClosed", err)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("StartE accepted a job after Shutdown began")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if jAfter := m.Start(context.Background(), "test", "after shutdown", "", Spec{}, nil); jAfter != nil {
		t.Fatalf("Start after Shutdown = %v, want nil", jAfter)
	}
	close(release)
	snap := waitJob(t, j)
	if snap.Status != StatusCanceled {
		t.Fatalf("pre-shutdown job status = %s, want canceled", snap.Status)
	}
	// Shutdown is idempotent and waits for completion.
	m.Shutdown(context.Background())
}
