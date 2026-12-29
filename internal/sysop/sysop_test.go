package sysop

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestFormatCommand(t *testing.T) {
	got := FormatCommand("iw", "dev", "wlan0", "set", "channel", "6")
	if got != "iw dev wlan0 set channel 6" {
		t.Fatalf("FormatCommand = %q", got)
	}
	got = FormatCommand("echo", "hello world", "it's")
	if got != `echo 'hello world' 'it'\''s'` {
		t.Fatalf("FormatCommand quoting = %q", got)
	}
	if FormatCommand("x", "") != "x ''" {
		t.Fatalf("empty arg quoting = %q", FormatCommand("x", ""))
	}
}

func TestTailLines(t *testing.T) {
	in := "a\nb\nc\n\n"
	if got := TailLines(in, 2); got != "b\nc" {
		t.Fatalf("TailLines = %q", got)
	}
	if got := TailLines(in, 10); got != "a\nb\nc" {
		t.Fatalf("TailLines all = %q", got)
	}
	if got := TailLines("", 3); got != "" {
		t.Fatalf("TailLines empty = %q", got)
	}
}

func TestNewManagedCommand(t *testing.T) {
	cmd := NewManagedCommand("aircrack-ng", "-w", "list.txt", "cap.cap")
	if cmd == nil {
		t.Fatal("nil command")
	}
	if len(cmd.Args) != 4 || cmd.Args[0] != "aircrack-ng" || cmd.Args[1] != "-w" {
		t.Fatalf("args = %v", cmd.Args)
	}
	if cmd.Cancel == nil {
		t.Fatal("Cancel must be configured")
	}
	if cmd.WaitDelay != 3*time.Second {
		t.Fatalf("WaitDelay = %v, want 3s", cmd.WaitDelay)
	}
}

func TestNewCommandStillContextBound(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := NewCommand(ctx, []string{"FOO=bar"}, "iw", "dev")
	if cmd.Cancel == nil || cmd.WaitDelay != 3*time.Second {
		t.Fatalf("NewCommand not configured: cancelSet=%v waitDelay=%v", cmd.Cancel != nil, cmd.WaitDelay)
	}
}

// TestSysopHelperProcess is the child process entry point for Run tests.
func TestSysopHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	if out := os.Getenv("HELPER_OUT"); out != "" {
		fmt.Fprint(os.Stdout, out)
	}
	if os.Getenv("HELPER_SLEEP") == "1" {
		time.Sleep(30 * time.Second)
	}
	code, _ := strconv.Atoi(os.Getenv("HELPER_EXIT"))
	os.Exit(code)
}

func TestExecRunnerRun(t *testing.T) {
	runner := ExecRunner{}
	res, err := runner.Run(context.Background(), 10*time.Second,
		[]string{"GO_WANT_HELPER_PROCESS=1", "HELPER_OUT=hello\n", "HELPER_EXIT=0"},
		os.Args[0], "-test.run=TestSysopHelperProcess")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.OK() || res.ExitCode != 0 {
		t.Fatalf("result = %+v", res)
	}
	if !strings.Contains(res.Stdout, "hello") {
		t.Fatalf("stdout = %q", res.Stdout)
	}

	res, err = runner.Run(context.Background(), 10*time.Second,
		[]string{"GO_WANT_HELPER_PROCESS=1", "HELPER_EXIT=3"},
		os.Args[0], "-test.run=TestSysopHelperProcess")
	if err != nil {
		t.Fatalf("Run nonzero: %v", err)
	}
	if res.ExitCode != 3 {
		t.Fatalf("exit code = %d, want 3", res.ExitCode)
	}
}

func TestExecRunnerRunCanceledContext(t *testing.T) {
	runner := ExecRunner{}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := runner.Run(ctx, 0,
		[]string{"GO_WANT_HELPER_PROCESS=1", "HELPER_SLEEP=1"},
		os.Args[0], "-test.run=TestSysopHelperProcess")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 8*time.Second {
		t.Fatalf("canceled command took %v", elapsed)
	}
}
