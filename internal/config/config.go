// Package config loads runtime configuration from environment variables.
// WiFi Test Tool is stateless: all state lives in memory or transient files.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// FragVMConfig controls the embedded FragAttacks QEMU virtual machine.
type FragVMConfig struct {
	// Enabled is "auto" (default), "1" or "0". Auto enables the VM when the
	// disk image and /dev/kvm are present.
	Enabled        string
	QEMU           string
	Kernel         string
	Initrd         string
	Disk           string
	AgentPort      int
	SerialLog      string
	MemoryMB       int
	CPUs           int
	USBIDs         []string
	DefaultTimeout time.Duration
}

// APNetConfig describes the IPv4 network created by the hotspot engine.
type APNetConfig struct {
	IP        string
	Prefix    int
	Netmask   string
	DHCPStart string
	DHCPEnd   string
}

// Config is the complete runtime configuration.
type Config struct {
	ListenAddr    string
	DataDir       string
	RunDir        string
	CapturesDir   string
	WordlistDirs  []string
	UploadDir     string
	BuiltinWords  string
	MaxUpload     int64
	ToolsDir      string
	PortalPort    int
	APNet         APNetConfig
	FragVM        FragVMConfig
	HostapdBin    string
	DnsmasqBin    string
	HostapdCliBin string
	ShutdownGrace time.Duration
}

// Load builds a Config from the process environment with safe defaults.
func Load() Config {
	dataDir := env("WIFI_DATA_DIR", "/data")
	runDir := env("WIFI_RUN_DIR", "/run/wifi-test-tool")
	return Config{
		ListenAddr:    env("WIFI_LISTEN", "0.0.0.0:18080"),
		DataDir:       dataDir,
		RunDir:        runDir,
		CapturesDir:   env("WIFI_CAPTURES_DIR", filepath.Join(dataDir, "captures")),
		WordlistDirs:  splitList(env("WIFI_WORDLIST_DIRS", "/usr/share/wifi-test-tool/wordlists:"+filepath.Join(dataDir, "wordlists"))),
		UploadDir:     env("WIFI_WORDLIST_UPLOAD_DIR", filepath.Join(dataDir, "wordlists")),
		BuiltinWords:  env("WIFI_BUILTIN_WORDLIST", "/usr/share/wifi-test-tool/wordlists/common-wifi.txt"),
		MaxUpload:     64 << 20,
		ToolsDir:      env("WIFI_TOOLS_DIR", "/usr/share/wifi-test-tool"),
		PortalPort:    envInt("WIFI_PORTAL_PORT", 80),
		HostapdBin:    env("WIFI_HOSTAPD", "hostapd"),
		DnsmasqBin:    env("WIFI_DNSMASQ", "dnsmasq"),
		HostapdCliBin: env("WIFI_HOSTAPD_CLI", "hostapd_cli"),
		ShutdownGrace: 10 * time.Second,
		APNet: APNetConfig{
			IP:        env("WIFI_AP_IP", "192.168.12.1"),
			Prefix:    24,
			Netmask:   "255.255.255.0",
			DHCPStart: env("WIFI_AP_DHCP_START", "192.168.12.10"),
			DHCPEnd:   env("WIFI_AP_DHCP_END", "192.168.12.200"),
		},
		FragVM: FragVMConfig{
			Enabled:        env("WIFI_FRAG_VM", "auto"),
			QEMU:           env("WIFI_FRAG_QEMU", "qemu-system-x86_64"),
			Kernel:         env("WIFI_FRAG_KERNEL", "/opt/fragattacks/vmlinuz"),
			Initrd:         env("WIFI_FRAG_INITRD", "/opt/fragattacks/initrd.img"),
			Disk:           env("WIFI_FRAG_DISK", "/opt/fragattacks/fragattacks-vm.qcow2"),
			AgentPort:      envInt("WIFI_FRAG_AGENT_PORT", 19090),
			SerialLog:      env("WIFI_FRAG_SERIAL_LOG", filepath.Join(runDir, "frag-vm-serial.log")),
			MemoryMB:       envInt("WIFI_FRAG_MEM_MB", 1024),
			CPUs:           envInt("WIFI_FRAG_CPUS", 2),
			USBIDs:         splitList(env("WIFI_FRAG_USB_IDS", "")),
			DefaultTimeout: time.Duration(envInt("WIFI_FRAG_TIMEOUT", 180)) * time.Second,
		},
	}
}

// EnsureDirs creates runtime and data directories.
func (c Config) EnsureDirs() error {
	dirs := []string{c.DataDir, c.RunDir, c.CapturesDir, c.UploadDir}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create %s: %w", dir, err)
		}
	}
	return nil
}

func env(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}

func splitList(v string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(v, func(r rune) bool { return r == ':' || r == ',' || r == ';' }) {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}
