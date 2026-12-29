package wifi

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/sysop"
)

// monitorAllocMu serializes wttmon0..9 name selection and creation so two
// concurrent AcquireMonitor calls cannot pick the same candidate.
var monitorAllocMu sync.Mutex

// Monitor represents a dedicated monitor-mode virtual interface created on
// the same phy as the base interface.
type Monitor struct {
	Runner sysop.Runner
	Base   string
	Name   string
	Phy    string

	release   func()
	closeOnce sync.Once
}

// AcquireMonitor creates a monitor interface (wttmonN) on the phy of iface.
// The base interface is left untouched. Call Close when finished.
func AcquireMonitor(ctx context.Context, runner sysop.Runner, iface string) (*Monitor, error) {
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	if err := ValidateInterfaceName(iface); err != nil {
		return nil, err
	}
	phy, err := ResolvePHY(ctx, runner, iface)
	if err != nil {
		return nil, err
	}
	release, err := ReservePHY(phy, "monitor:"+iface)
	if err != nil {
		return nil, err
	}

	monitorAllocMu.Lock()
	name := ""
	for i := range 10 {
		cand := fmt.Sprintf("wttmon%d", i)
		if _, statErr := os.Stat(filepath.Join("/sys/class/net", cand)); os.IsNotExist(statErr) {
			name = cand
			break
		}
	}
	if name == "" {
		monitorAllocMu.Unlock()
		release()
		return nil, &ConflictError{Message: "no free monitor interface name (wttmon0-9 already in use)"}
	}
	res, addErr := runner.Run(ctx, 8*time.Second, nil, "iw", "phy", phy, "interface", "add", name, "type", "monitor", "flags", "none")
	monitorAllocMu.Unlock()
	if addErr != nil {
		release()
		return nil, fmt.Errorf("create monitor interface on %s: %w", iface, addErr)
	}
	if !res.OK() {
		release()
		msg := strings.TrimSpace(sysop.TailLines(res.Combined, 3))
		if strings.Contains(strings.ToLower(msg), "busy") || strings.Contains(msg, "(-16)") {
			return nil, &ConflictError{Message: fmt.Sprintf("cannot create monitor interface on %s (radio busy): %s", iface, msg)}
		}
		return nil, fmt.Errorf("create monitor interface on %s: %s", iface, msg)
	}
	up, upErr := runner.Run(ctx, 5*time.Second, nil, "ip", "link", "set", "dev", name, "up")
	if upErr != nil || !up.OK() {
		_ = DeleteMonitor(context.Background(), runner, name)
		release()
		msg := "unknown error"
		if upErr != nil {
			msg = upErr.Error()
		} else if strings.TrimSpace(up.Combined) != "" {
			msg = strings.TrimSpace(sysop.TailLines(up.Combined, 3))
		}
		return nil, fmt.Errorf("bring monitor interface %s up: %s", name, msg)
	}
	return &Monitor{Runner: runner, Base: iface, Name: name, Phy: phy, release: release}, nil
}

// DeleteMonitor removes a virtual monitor interface.
func DeleteMonitor(ctx context.Context, runner sysop.Runner, name string) error {
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	if err := ValidateInterfaceName(name); err != nil {
		return err
	}
	if res, err := runner.Run(ctx, 5*time.Second, nil, "iw", "dev", name, "del"); err == nil && res.OK() {
		return nil
	}
	if res, err := runner.Run(ctx, 5*time.Second, nil, "ip", "link", "del", "dev", name); err == nil && res.OK() {
		return nil
	}
	return fmt.Errorf("failed to delete monitor interface %s", name)
}

// Close removes the monitor interface and releases the PHY lease exactly once.
func (m *Monitor) Close() {
	if m == nil {
		return
	}
	m.closeOnce.Do(func() {
		if m.Name != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = DeleteMonitor(ctx, m.Runner, m.Name)
		}
		if m.release != nil {
			m.release()
		}
	})
}

// SetMonitorChannel pins the monitor interface to a channel (best effort).
func SetMonitorChannel(ctx context.Context, runner sysop.Runner, mon string, channel int) error {
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	if channel <= 0 {
		return nil
	}
	res, err := runner.Run(ctx, 5*time.Second, nil, "iw", "dev", mon, "set", "channel", strconv.Itoa(channel))
	if err != nil {
		return err
	}
	if !res.OK() {
		return fmt.Errorf("set monitor channel %d: %s", channel, strings.TrimSpace(sysop.TailLines(res.Combined, 2)))
	}
	return nil
}

// ValidChannel reports whether ch is a supported 2.4 GHz (1-14) or 5 GHz UNII
// channel.
func ValidChannel(ch int) bool {
	if ch >= 1 && ch <= 14 {
		return true
	}
	return Valid5GHzChannels[ch]
}

var iwChannelRe = regexp.MustCompile(`^\s*\*\s*(\d+(?:\.\d+)?)\s*MHz\s*\[(\d+)\]`)

// HopChannels returns the non-disabled channels supported by phy, filtered by
// ValidChannel. It falls back to a common 2.4/5 GHz channel list when the phy
// cannot be queried.
func HopChannels(ctx context.Context, runner sysop.Runner, phy string) []int {
	fallback := []int{1, 6, 11, 36, 40, 44, 48, 149, 153, 157, 161}
	if phy == "" {
		return fallback
	}
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	res, err := runner.Run(ctx, 5*time.Second, nil, "iw", "phy", phy, "channels")
	if err != nil || !res.OK() {
		return fallback
	}
	var out []int
	seen := map[int]bool{}
	for _, line := range strings.Split(res.Stdout, "\n") {
		if strings.Contains(strings.ToLower(line), "disabled") {
			continue
		}
		m := iwChannelRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		freq, err := strconv.ParseFloat(m[1], 64)
		if err != nil || freq >= 5925 {
			continue
		}
		ch, err := strconv.Atoi(m[2])
		if err != nil || !ValidChannel(ch) || seen[ch] {
			continue
		}
		seen[ch] = true
		out = append(out, ch)
	}
	if len(out) == 0 {
		return fallback
	}
	return out
}
