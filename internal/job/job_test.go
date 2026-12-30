package job

import (
	"context"
	"errors"
	"strings"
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
