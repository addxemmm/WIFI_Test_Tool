// Package testutil provides a deterministic sysop.Runner fake for unit tests.
package testutil

import (
	"context"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/sysop"
)

// Call records one command invocation.
type Call struct {
	Name string
	Args []string
}

// FakeRunner is a scriptable sysop.Runner.
type FakeRunner struct {
	mu        sync.Mutex
	Calls     []Call
	Responses map[string]sysop.Result
	Handler   func(name string, args []string) (sysop.Result, error)
	Paths     map[string]string
}

// Run implements sysop.Runner.
func (f *FakeRunner) Run(ctx context.Context, timeout time.Duration, env []string, name string, args ...string) (sysop.Result, error) {
	f.mu.Lock()
	f.Calls = append(f.Calls, Call{Name: name, Args: append([]string(nil), args...)})
	handler := f.Handler
	responses := f.Responses
	f.mu.Unlock()
	if ctx != nil && ctx.Err() != nil {
		return sysop.Result{ExitCode: -1}, ctx.Err()
	}
	if handler != nil {
		return handler(name, args)
	}
	key := name
	if len(args) > 0 {
		key += " " + strings.Join(args, " ")
	}
	if res, ok := responses[key]; ok {
		return res, nil
	}
	if res, ok := responses[name]; ok {
		return res, nil
	}
	return sysop.Result{ExitCode: 127, Combined: name + ": command not found"}, nil
}

// LookPath implements sysop.Runner.
func (f *FakeRunner) LookPath(name string) (string, error) {
	if p, ok := f.Paths[name]; ok {
		return p, nil
	}
	return "", exec.ErrNotFound
}

// Called reports whether a command with the given name was invoked.
func (f *FakeRunner) Called(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.Calls {
		if c.Name == name {
			return true
		}
	}
	return false
}
