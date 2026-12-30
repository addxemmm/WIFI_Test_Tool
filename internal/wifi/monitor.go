package wifi

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/sysop"
)

// Monitor represents a dedicated monitor-mode virtual interface created on
// the same phy as the base interface.
type Monitor struct {
	Runner sysop.Runner
	Base   string
	Name   string
	Phy    string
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
	phy := ""
	if link, err := filepath.EvalSymlinks(filepath.Join("/sys/class/net", iface, "phy80211")); err == nil {
		phy = filepath.Base(link)
	}
	if phy == "" {
		res, err := runner.Run(ctx, 5*time.Second, nil, "iw", "dev", iface, "info")
		if err == nil && res.OK() {
			for _, line := range strings.Split(res.Stdout, "\n") {
				t := strings.TrimSpace(line)
				if strings.HasPrefix(t, "wiphy ") {
					phy = "phy" + strings.TrimSpace(strings.TrimPrefix(t, "wiphy "))
				}
			}
		}
	}
	if phy == "" {
		return nil, &UnsupportedError{Message: fmt.Sprintf("cannot resolve wireless phy for interface %s", iface)}
	}
	name := ""
	for i := range 10 {
		cand := fmt.Sprintf("wttmon%d", i)
		if _, err := os.Stat(filepath.Join("/sys/class/net", cand)); os.IsNotExist(err) {
			name = cand
			break
		}
	}
	if name == "" {
		return nil, &ConflictError{Message: "no free monitor interface name (wttmon0-9 already in use)"}
	}
	res, err := runner.Run(ctx, 8*time.Second, nil, "iw", "phy", phy, "interface", "add", name, "type", "monitor", "flags", "none")
	if err != nil {
		return nil, fmt.Errorf("create monitor interface on %s: %w", iface, err)
	}
	if !res.OK() {
		msg := strings.TrimSpace(sysop.TailLines(res.Combined, 3))
		if strings.Contains(strings.ToLower(msg), "busy") || strings.Contains(msg, "(-16)") {
			return nil, &ConflictError{Message: fmt.Sprintf("cannot create monitor interface on %s (radio busy): %s", iface, msg)}
		}
		return nil, fmt.Errorf("create monitor interface on %s: %s", iface, msg)
	}
	up, upErr := runner.Run(ctx, 5*time.Second, nil, "ip", "link", "set", "dev", name, "up")
	if upErr != nil || !up.OK() {
		_ = DeleteMonitor(context.Background(), runner, name)
		msg := "unknown error"
		if upErr != nil {
			msg = upErr.Error()
		} else if strings.TrimSpace(up.Combined) != "" {
			msg = strings.TrimSpace(sysop.TailLines(up.Combined, 3))
		}
		return nil, fmt.Errorf("bring monitor interface %s up: %s", name, msg)
	}
	return &Monitor{Runner: runner, Base: iface, Name: name, Phy: phy}, nil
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

// Close removes the monitor interface.
func (m *Monitor) Close() {
	if m == nil || m.Name == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = DeleteMonitor(ctx, m.Runner, m.Name)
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
