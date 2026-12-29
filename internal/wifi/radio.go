package wifi

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/sysop"
)

var (
	radioMu     sync.Mutex
	radioOwners = map[string]string{}
	radioTokens = map[string]uint64{}
	radioSeq    uint64
)

// ResolvePHY resolves the radio (phyN) backing a wireless interface. It reads
// the /sys/class/net/<iface>/phy80211 symlink first and falls back to parsing
// `iw dev <iface> info`.
func ResolvePHY(ctx context.Context, runner sysop.Runner, iface string) (string, error) {
	if err := ValidateInterfaceName(iface); err != nil {
		return "", err
	}
	if link, err := filepath.EvalSymlinks(filepath.Join("/sys/class/net", iface, "phy80211")); err == nil {
		base := filepath.Base(link)
		if base != "" && base != "." && base != string(filepath.Separator) {
			return base, nil
		}
	}
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	res, err := runner.Run(ctx, 5*time.Second, nil, "iw", "dev", iface, "info")
	if err != nil {
		return "", fmt.Errorf("resolve phy for %s: %w", iface, err)
	}
	if !res.OK() {
		return "", &UnsupportedError{Message: fmt.Sprintf("cannot resolve wireless phy for interface %s: %s", iface, strings.TrimSpace(sysop.TailLines(res.Combined, 2)))}
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "wiphy" {
			return "phy" + fields[1], nil
		}
	}
	return "", &UnsupportedError{Message: fmt.Sprintf("cannot resolve wireless phy for interface %s", iface)}
}

// ReservePHY acquires the process-wide exclusive lease for a radio. The
// returned release function is idempotent.
func ReservePHY(phy, owner string) (func(), error) {
	if phy == "" {
		return nil, &UnsupportedError{Message: "cannot reserve an empty phy"}
	}
	if owner == "" {
		owner = "unknown"
	}
	radioMu.Lock()
	defer radioMu.Unlock()
	if cur, ok := radioOwners[phy]; ok {
		return nil, &ConflictError{Message: fmt.Sprintf("radio %s is already in use by %s", phy, cur)}
	}
	radioSeq++
	token := radioSeq
	radioOwners[phy] = owner
	radioTokens[phy] = token
	var once sync.Once
	release := func() {
		once.Do(func() {
			radioMu.Lock()
			if radioTokens[phy] == token {
				delete(radioOwners, phy)
				delete(radioTokens, phy)
			}
			radioMu.Unlock()
		})
	}
	return release, nil
}

// PHYOwner reports the current owner of a radio lease, if any.
func PHYOwner(phy string) (string, bool) {
	radioMu.Lock()
	defer radioMu.Unlock()
	owner, ok := radioOwners[phy]
	return owner, ok
}

// ResetRadioLocksForTest clears all radio leases. Tests only.
func ResetRadioLocksForTest() {
	radioMu.Lock()
	radioOwners = map[string]string{}
	radioTokens = map[string]uint64{}
	radioSeq = 0
	radioMu.Unlock()
}
