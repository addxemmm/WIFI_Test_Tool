// Package attack implements Wi-Fi security test jobs on top of external
// tools shipped in the container: aireplay-ng, airodump-ng, aircrack-ng,
// tcpdump, tshark and mdk4.
package attack

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"

	"github.com/addxemmm/wifi-test-tool/internal/config"
	"github.com/addxemmm/wifi-test-tool/internal/job"
	"github.com/addxemmm/wifi-test-tool/internal/sysop"
	"github.com/addxemmm/wifi-test-tool/internal/wifi"
)

// Service wires attack jobs to the shared job manager.
type Service struct {
	cfg    config.Config
	runner sysop.Runner
	probe  wifi.Probe
	jobs   *job.Manager
}

// New creates an attack Service.
func New(cfg config.Config, runner sysop.Runner, jobs *job.Manager) *Service {
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	return &Service{cfg: cfg, runner: runner, probe: wifi.Probe{Runner: runner}, jobs: jobs}
}

func exitCodeOf(err error) (int, bool) {
	if err == nil {
		return 0, false
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode(), true
	}
	return -1, false
}

// DeauthRequest configures an aireplay-ng deauthentication test.
type DeauthRequest struct {
	Interface  string `json:"interface"`
	BSSID      string `json:"bssid"`
	Client     string `json:"client,omitempty"`
	Count      int    `json:"count"`
	TimeoutSec int    `json:"timeout_sec"`
}

// StartDeauth queues a deauth job. count=0 means continuous until timeout/stop.
func (s *Service) StartDeauth(ctx context.Context, req DeauthRequest) (*job.Job, error) {
	if err := wifi.ValidateInterfaceName(req.Interface); err != nil {
		return nil, err
	}
	bssid, err := wifi.NormalizeMAC(req.BSSID)
	if err != nil {
		return nil, err
	}
	client := ""
	if strings.TrimSpace(req.Client) != "" {
		client, err = wifi.NormalizeMAC(req.Client)
		if err != nil {
			return nil, &wifi.ValidationError{Field: "client", Message: "invalid client MAC address"}
		}
	}
	if req.Count < 0 || req.Count > 100000 {
		return nil, &wifi.ValidationError{Field: "count", Message: "count must be between 0 (continuous) and 100000"}
	}
	timeout := req.TimeoutSec
	if timeout == 0 {
		if req.Count == 0 {
			timeout = 60
		} else {
			timeout = 120
		}
	}
	if timeout < 5 || timeout > 600 {
		return nil, &wifi.ValidationError{Field: "timeout_sec", Message: "timeout_sec must be between 5 and 600"}
	}
	spec := job.Spec{Timeout: 0}
	title := fmt.Sprintf("DeAuth %s → %s", req.Interface, bssid)
	return s.jobs.Start(ctx, "deauth", title, "", spec, func(runCtx context.Context, j *job.Job) (map[string]any, error) {
		mon, err := wifi.AcquireMonitor(runCtx, s.runner, req.Interface)
		if err != nil {
			return nil, err
		}
		defer mon.Close()
		_ = wifi.SetMonitorChannel(runCtx, s.runner, mon.Name, 0)
		args := []string{"-0", strconv.Itoa(req.Count), "-a", bssid}
		if client != "" {
			args = append(args, "-c", client)
		}
		args = append(args, "-D", mon.Name)
		j.Logf("$ %s", sysop.FormatCommand("aireplay-ng", args...))
		cmd := sysop.NewCommand(runCtx, []string{"TERM=dumb"}, "aireplay-ng", args...)
		cmd.Stdout = j
		cmd.Stderr = j
		startErr := cmd.Start()
		if startErr != nil {
			return nil, fmt.Errorf("start aireplay-ng: %w", startErr)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		var waitErr error
		timedOut := false
		if req.Count == 0 {
			// Continuous flood: stop at timeout (or on cancel via CommandContext).
			timer := newTimer(timeout)
			select {
			case waitErr = <-done:
			case <-timer.C:
				timedOut = true
				sysop.InterruptProcess(cmd)
				select {
				case waitErr = <-done:
				case <-after(2):
					sysop.KillProcess(cmd)
					waitErr = <-done
				}
			case <-runCtx.Done():
				sysop.InterruptProcess(cmd)
				select {
				case <-done:
				case <-after(2):
					sysop.KillProcess(cmd)
					<-done
				}
				return map[string]any{"interface": req.Interface, "bssid": bssid, "client": client, "count": req.Count}, runCtx.Err()
			}
		} else {
			timer := newTimer(timeout)
			select {
			case waitErr = <-done:
			case <-timer.C:
				sysop.InterruptProcess(cmd)
				select {
				case waitErr = <-done:
				case <-after(2):
					sysop.KillProcess(cmd)
					waitErr = <-done
				}
				code, _ := exitCodeOf(waitErr)
				j.SetExitCode(code)
				return map[string]any{"interface": req.Interface, "bssid": bssid, "client": client, "count": req.Count}, fmt.Errorf("aireplay-ng did not finish within %ds", timeout)
			case <-runCtx.Done():
				sysop.InterruptProcess(cmd)
				select {
				case <-done:
				case <-after(2):
					sysop.KillProcess(cmd)
					<-done
				}
				return map[string]any{"interface": req.Interface, "bssid": bssid, "client": client, "count": req.Count}, runCtx.Err()
			}
		}
		code, isExit := exitCodeOf(waitErr)
		j.SetExitCode(code)
		result := map[string]any{
			"interface":         req.Interface,
			"bssid":             bssid,
			"client":            client,
			"count":             req.Count,
			"timeout_sec":       timeout,
			"monitor_interface": mon.Name,
			"timed_out":         timedOut,
			"exit_code":         code,
		}
		if timedOut {
			return result, nil
		}
		if waitErr != nil {
			if isExit {
				return result, fmt.Errorf("aireplay-ng exited with code %d", code)
			}
			return result, fmt.Errorf("aireplay-ng: %w", waitErr)
		}
		if code != 0 {
			return result, fmt.Errorf("aireplay-ng exited with code %d", code)
		}
		return result, nil
	}), nil
}
