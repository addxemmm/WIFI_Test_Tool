// Package sysop wraps external command execution and process lifecycle helpers.
// Commands are always executed with explicit argument vectors, never via a shell.
package sysop

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Result captures the outcome of a command execution.
type Result struct {
	Stdout   string
	Stderr   string
	Combined string
	ExitCode int
	Duration time.Duration
}

// OK reports whether the command exited with status zero.
func (r Result) OK() bool { return r.ExitCode == 0 }

// Runner executes external commands. It is an interface so modules can be
// unit tested with deterministic fakes.
type Runner interface {
	Run(ctx context.Context, timeout time.Duration, env []string, name string, args ...string) (Result, error)
	LookPath(name string) (string, error)
}

// ExecRunner is the production Runner backed by os/exec.
type ExecRunner struct{}

// ConfigureProcess applies platform process-group settings to a command.
func ConfigureProcess(cmd *exec.Cmd) { configureProcess(cmd) }

// NewCommand creates an exec.Cmd configured for process-group lifecycle.
// Cancelling ctx force-kills the whole process group.
func NewCommand(ctx context.Context, env []string, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	configureProcess(cmd)
	return cmd
}

// NewManagedCommand creates an exec.Cmd bound to no context. Callers manage
// shutdown themselves (for example sending SIGINT first for a graceful flush)
// instead of racing CommandContext cancellation. The process still runs in its
// own process group with Cancel/WaitDelay configured by the platform.
func NewManagedCommand(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	configureProcess(cmd)
	return cmd
}

// Run executes a command with optional timeout and captures stdout/stderr.
// A non-zero exit status is reported through Result.ExitCode with a nil error;
// err is non-nil only when the process failed to start or the context ended.
func (ExecRunner) Run(ctx context.Context, timeout time.Duration, env []string, name string, args ...string) (Result, error) {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	start := time.Now()
	cmd := NewCommand(ctx, env, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	res := Result{
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		ExitCode: 0,
		Duration: time.Since(start),
	}
	res.Combined = combineOutput(res.Stdout, res.Stderr)
	if err == nil {
		return res, nil
	}
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		res.ExitCode = exitErr.ExitCode()
		return res, nil
	}
	res.ExitCode = -1
	return res, fmt.Errorf("run %s: %w", name, err)
}

// LookPath resolves an executable on PATH.
func (ExecRunner) LookPath(name string) (string, error) {
	return exec.LookPath(name)
}

// FormatCommand renders a readable, copy-pasteable command line for logs.
func FormatCommand(name string, args ...string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, quoteArg(name))
	for _, a := range args {
		parts = append(parts, quoteArg(a))
	}
	return strings.Join(parts, " ")
}

func quoteArg(s string) string {
	if s == "" {
		return "''"
	}
	if strings.ContainsAny(s, " \t\n'\"\\$`;&|<>()*?[]{}!") {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	return s
}

func combineOutput(stdout, stderr string) string {
	switch {
	case stdout == "":
		return stderr
	case stderr == "":
		return stdout
	case strings.HasSuffix(stdout, "\n") || strings.HasSuffix(stderr, "\n"):
		return stdout + stderr
	default:
		return stdout + "\n" + stderr
	}
}

// TailLines returns the last n non-empty lines of a text blob.
func TailLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\r\n"), "\n")
	if n <= 0 || len(lines) <= n {
		return strings.Join(lines, "\n")
	}
	return strings.Join(lines[len(lines)-n:], "\n")
}
