package wifi

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/sysop"
)

// USBInfo identifies the USB adapter backing a network interface.
type USBInfo struct {
	VID          string `json:"vid,omitempty"`
	PID          string `json:"pid,omitempty"`
	Product      string `json:"product,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	BusPath      string `json:"bus_path,omitempty"`
}

// Interface describes one wireless network interface.
type Interface struct {
	Name     string   `json:"name"`
	MAC      string   `json:"mac"`
	PHY      string   `json:"phy,omitempty"`
	Type     string   `json:"type"`
	Channel  int      `json:"channel,omitempty"`
	FreqMHz  int      `json:"freq_mhz,omitempty"`
	Band     string   `json:"band,omitempty"`
	Width    string   `json:"width,omitempty"`
	SSID     string   `json:"ssid,omitempty"`
	Driver   string   `json:"driver,omitempty"`
	State    string   `json:"state,omitempty"`
	IPv4     []string `json:"ipv4,omitempty"`
	USB      *USBInfo `json:"usb,omitempty"`
	IsUplink bool     `json:"is_uplink"`
	BusyBy   string   `json:"busy_by,omitempty"`
	Virtual  bool     `json:"virtual,omitempty"`
}

// InterfaceInfo is an alias for Interface for callers using the descriptive
// name.
type InterfaceInfo = Interface

// InterfacesResult is the list of wireless interfaces plus a recommendation.
type InterfacesResult struct {
	Interfaces  []Interface `json:"interfaces"`
	Recommended string      `json:"recommended,omitempty"`
}

// USBAdapter describes a USB Wi-Fi adapter discovered in sysfs.
type USBAdapter struct {
	VID         string   `json:"vid"`
	PID         string   `json:"pid"`
	Product     string   `json:"product,omitempty"`
	Driver      string   `json:"driver,omitempty"`
	BusPath     string   `json:"bus_path,omitempty"`
	Interfaces  []string `json:"interfaces,omitempty"`
	DriverBound bool     `json:"driver_bound"`
}

// Probe inspects Linux sysfs and iw output. SysRoot is configurable for tests.
type Probe struct {
	Runner   sysop.Runner
	SysRoot  string
	ProcRoot string
}

func (p Probe) runner() sysop.Runner {
	if p.Runner != nil {
		return p.Runner
	}
	return sysop.ExecRunner{}
}

var (
	defaultSysRoot  = "/sys"
	defaultProcRoot = "/proc"
)

func (p Probe) sysRoot() string {
	if p.SysRoot != "" {
		return p.SysRoot
	}
	return defaultSysRoot
}

func (p Probe) procRoot() string {
	if p.ProcRoot != "" {
		return p.ProcRoot
	}
	return defaultProcRoot
}

// ParseIWDev parses `iw dev` output into interfaces.
func ParseIWDev(output string) []Interface {
	var list []Interface
	var cur *Interface
	phy := ""
	flush := func() {
		if cur != nil {
			cur.PHY = phy
			list = append(list, *cur)
			cur = nil
		}
	}
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "phy#"):
			flush()
			phy = trimmed
		case strings.HasPrefix(trimmed, "Interface "):
			flush()
			name := strings.TrimSpace(strings.TrimPrefix(trimmed, "Interface "))
			cur = &Interface{Name: name}
		case cur != nil && strings.HasPrefix(trimmed, "ifindex "):
			// ignore
		case cur != nil && strings.HasPrefix(trimmed, "addr "):
			cur.MAC = strings.TrimSpace(strings.TrimPrefix(trimmed, "addr "))
		case cur != nil && strings.HasPrefix(trimmed, "type "):
			cur.Type = strings.TrimSpace(strings.TrimPrefix(trimmed, "type "))
		case cur != nil && strings.HasPrefix(trimmed, "channel "):
			// channel 40 (5200 MHz), width: 80 MHz, center1: 5210 MHz
			rest := strings.TrimPrefix(trimmed, "channel ")
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				if ch, err := strconv.Atoi(fields[0]); err == nil {
					cur.Channel = ch
				}
			}
			if i := strings.Index(rest, "("); i >= 0 {
				if j := strings.Index(rest[i:], " MHz"); j > 0 {
					if f, err := strconv.Atoi(strings.TrimSpace(rest[i+1 : i+j])); err == nil {
						cur.FreqMHz = f
						cur.Band = BandFromFreq(f)
					}
				}
			}
			if i := strings.Index(rest, "width:"); i >= 0 {
				w := strings.TrimSpace(rest[i+len("width:"):])
				if k := strings.Index(w, ","); k > 0 {
					w = strings.TrimSpace(w[:k])
				}
				cur.Width = w
			}
		case cur != nil && strings.HasPrefix(trimmed, "ssid "):
			cur.SSID = strings.TrimSpace(strings.TrimPrefix(trimmed, "ssid "))
		}
	}
	flush()
	return list
}

// List discovers wireless interfaces and enriches them from sysfs.
func (p Probe) List(ctx context.Context) (InterfacesResult, error) {
	sysRoot := p.sysRoot()
	parsedByName := map[string]Interface{}
	if res, err := p.runner().Run(ctx, 5*time.Second, nil, "iw", "dev"); err == nil && res.ExitCode == 0 {
		for _, it := range ParseIWDev(res.Stdout) {
			parsedByName[it.Name] = it
		}
	}
	names := p.wirelessNames()
	if len(names) == 0 {
		for name := range parsedByName {
			names = append(names, name)
		}
		sort.Strings(names)
	}
	uplink := p.DefaultRouteInterface()
	ipv4ByIface := localIPv4ByInterface()
	result := InterfacesResult{}
	for _, name := range names {
		it, ok := parsedByName[name]
		if !ok {
			it = Interface{Name: name, Type: "managed"}
		}
		it.Driver = p.interfaceDriver(sysRoot, name)
		if it.MAC == "" {
			it.MAC = readTrim(filepath.Join(sysRoot, "class", "net", name, "address"))
		}
		if state := readTrim(filepath.Join(sysRoot, "class", "net", name, "operstate")); state != "" {
			it.State = strings.ToLower(state)
		}
		if it.PHY == "" {
			if link, err := filepath.EvalSymlinks(filepath.Join(sysRoot, "class", "net", name, "phy80211")); err == nil {
				it.PHY = filepath.Base(link)
			}
		}
		if it.Band == "" && it.FreqMHz > 0 {
			it.Band = BandFromFreq(it.FreqMHz)
		}
		if it.Channel == 0 && it.FreqMHz > 0 {
			it.Channel = ChannelFromFreq(it.FreqMHz)
		}
		if ips := ipv4ByIface[name]; len(ips) > 0 {
			it.IPv4 = ips
		}
		it.USB = p.usbInfoForInterface(sysRoot, name)
		it.IsUplink = name == uplink
		it.Virtual = it.Type == "monitor"
		if it.PHY != "" {
			phyKey := it.PHY
			if strings.HasPrefix(phyKey, "phy#") {
				phyKey = "phy" + strings.TrimPrefix(phyKey, "phy#")
			}
			if owner, ok := PHYOwner(phyKey); ok {
				it.BusyBy = owner
			}
		}
		result.Interfaces = append(result.Interfaces, it)
	}
	sort.SliceStable(result.Interfaces, func(i, j int) bool {
		a, b := result.Interfaces[i], result.Interfaces[j]
		// Prefer external USB adapters over built-in/uplink radios.
		au, bu := a.USB != nil, b.USB != nil
		if au != bu {
			return au
		}
		if a.IsUplink != b.IsUplink {
			return !a.IsUplink
		}
		return a.Name < b.Name
	})
	for _, it := range result.Interfaces {
		if it.IsUplink {
			continue
		}
		if it.Type == "monitor" || it.Type == "P2P-device" {
			continue
		}
		result.Recommended = it.Name
		break
	}
	// Never recommend the uplink interface.
	return result, nil
}

// RejectIfUplink returns a ConflictError when iface carries the default route
// and force is false.
func RejectIfUplink(ctx context.Context, runner sysop.Runner, iface string, force bool) error {
	if err := ValidateInterfaceName(iface); err != nil {
		return err
	}
	if force {
		return nil
	}
	res, err := Probe{Runner: runner}.List(ctx)
	if err != nil {
		return err
	}
	for _, it := range res.Interfaces {
		if it.Name == iface && it.IsUplink {
			return &ConflictError{Message: fmt.Sprintf("interface %s carries the default route; using it for hotspot/monitor mode may drop the management connection (set force=true to override)", iface)}
		}
	}
	return nil
}

// GetInterface returns one wireless interface by name.
func (p Probe) GetInterface(ctx context.Context, name string) (Interface, error) {
	if err := ValidateInterfaceName(name); err != nil {
		return Interface{}, err
	}
	res, err := p.List(ctx)
	if err != nil {
		return Interface{}, err
	}
	for _, it := range res.Interfaces {
		if it.Name == name {
			return it, nil
		}
	}
	return Interface{}, &ValidationError{Field: "interface", Message: fmt.Sprintf("wireless interface %q not found", name)}
}

// IsWireless reports whether the named interface exists and is wireless.
func (p Probe) IsWireless(name string) bool {
	if err := ValidateInterfaceName(name); err != nil {
		return false
	}
	if _, err := os.Stat(filepath.Join(p.sysRoot(), "class", "net", name, "wireless")); err == nil {
		return true
	}
	if _, err := os.Stat(filepath.Join(p.sysRoot(), "class", "net", name, "phy80211")); err == nil {
		return true
	}
	return false
}

func (p Probe) wirelessNames() []string {
	entries, err := os.ReadDir(filepath.Join(p.sysRoot(), "class", "net"))
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		name := e.Name()
		if _, err := os.Stat(filepath.Join(p.sysRoot(), "class", "net", name, "wireless")); err == nil {
			names = append(names, name)
			continue
		}
		if _, err := os.Stat(filepath.Join(p.sysRoot(), "class", "net", name, "phy80211")); err == nil {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func (p Probe) interfaceDriver(sysRoot, name string) string {
	link, err := filepath.EvalSymlinks(filepath.Join(sysRoot, "class", "net", name, "device", "driver"))
	if err != nil {
		return ""
	}
	return filepath.Base(link)
}

func (p Probe) usbInfoForInterface(sysRoot, name string) *USBInfo {
	dev, err := filepath.EvalSymlinks(filepath.Join(sysRoot, "class", "net", name, "device"))
	if err != nil {
		return nil
	}
	dir := dev
	for i := 0; i < 8; i++ {
		vid := readTrim(filepath.Join(dir, "idVendor"))
		pid := readTrim(filepath.Join(dir, "idProduct"))
		if vid != "" && pid != "" {
			return &USBInfo{
				VID:          strings.ToLower(vid),
				PID:          strings.ToLower(pid),
				Product:      readTrim(filepath.Join(dir, "product")),
				Manufacturer: readTrim(filepath.Join(dir, "manufacturer")),
				BusPath:      filepath.Base(dir),
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return nil
}

// DefaultRouteInterface returns the interface carrying the default IPv4 route.
func (p Probe) DefaultRouteInterface() string {
	data, err := os.ReadFile(filepath.Join(p.procRoot(), "net", "route"))
	if err != nil {
		return ""
	}
	bestIface := ""
	bestMetric := 0
	for i, line := range strings.Split(string(data), "\n") {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 7 {
			continue
		}
		if fields[1] != "00000000" {
			continue
		}
		flags, err := strconv.ParseInt(fields[3], 16, 32)
		if err != nil || flags&0x1 == 0 { // require RTF_UP
			continue
		}
		metric, err := strconv.Atoi(fields[6])
		if err != nil {
			continue
		}
		if bestIface == "" || metric < bestMetric {
			bestIface = fields[0]
			bestMetric = metric
		}
	}
	return bestIface
}

// ListUSBAdapters returns USB Wi-Fi adapters discovered via sysfs.
func ListUSBAdapters(sysRoot string) []USBAdapter {
	if sysRoot == "" {
		sysRoot = "/sys"
	}
	base := filepath.Join(sysRoot, "bus", "usb", "devices")
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []USBAdapter
	for _, e := range entries {
		entry := e.Name()
		if !strings.Contains(entry, ":") {
			continue
		}
		netDir := filepath.Join(base, entry, "net")
		netEntries, err := os.ReadDir(netDir)
		if err != nil {
			continue
		}
		var ifaces []string
		for _, ne := range netEntries {
			if _, err := os.Stat(filepath.Join(netDir, ne.Name(), "wireless")); err == nil {
				ifaces = append(ifaces, ne.Name())
			} else if _, err := os.Stat(filepath.Join(netDir, ne.Name(), "phy80211")); err == nil {
				ifaces = append(ifaces, ne.Name())
			}
		}
		if len(ifaces) == 0 {
			continue
		}
		parent := strings.SplitN(entry, ":", 2)[0]
		parentDir := filepath.Join(base, parent)
		vid := strings.ToLower(readTrim(filepath.Join(parentDir, "idVendor")))
		pid := strings.ToLower(readTrim(filepath.Join(parentDir, "idProduct")))
		// Deduplicate by USB device (BusPath), not VID:PID, so two identical
		// dongles are both reported.
		if seen[parent] {
			continue
		}
		seen[parent] = true
		driver := ""
		if link, err := filepath.EvalSymlinks(filepath.Join(base, entry, "driver")); err == nil {
			driver = filepath.Base(link)
		}
		out = append(out, USBAdapter{
			VID:         vid,
			PID:         pid,
			Product:     readTrim(filepath.Join(parentDir, "product")),
			Driver:      driver,
			BusPath:     parent,
			Interfaces:  ifaces,
			DriverBound: driver != "",
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].BusPath < out[j].BusPath })
	return out
}

// USBIDString formats an adapter identifier as vid:pid.
func (u USBAdapter) USBIDString() string { return u.VID + ":" + u.PID }

func readTrim(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func localIPv4ByInterface() map[string][]string {
	out := map[string][]string{}
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP.To4() == nil {
				continue
			}
			out[iface.Name] = append(out[iface.Name], ipNet.String())
		}
	}
	return out
}

// EnsureUp brings a wireless interface administratively up.
func EnsureUp(ctx context.Context, runner sysop.Runner, iface string) error {
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	res, err := runner.Run(ctx, 5*time.Second, nil, "ip", "link", "set", "dev", iface, "up")
	if err != nil {
		return fmt.Errorf("bring interface %s up: %w", iface, err)
	}
	if !res.OK() {
		return fmt.Errorf("bring interface %s up: %s", iface, strings.TrimSpace(sysop.TailLines(res.Combined, 3)))
	}
	return nil
}

// InterfaceType queries the current nl80211 mode of an interface.
func InterfaceType(ctx context.Context, runner sysop.Runner, iface string) (string, error) {
	if runner == nil {
		runner = sysop.ExecRunner{}
	}
	res, err := runner.Run(ctx, 5*time.Second, nil, "iw", "dev", iface, "info")
	if err != nil {
		return "", err
	}
	if !res.OK() {
		return "", fmt.Errorf("%s", strings.TrimSpace(sysop.TailLines(res.Combined, 2)))
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "type ") {
			return strings.TrimSpace(strings.TrimPrefix(t, "type ")), nil
		}
	}
	return "", nil
}
