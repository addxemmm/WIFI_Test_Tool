package config

import "testing"

func clearAPEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{"WIFI_AP_IP", "WIFI_AP_DHCP_START", "WIFI_AP_DHCP_END", "WIFI_PORTAL_PORT", "WIFI_API_TOKEN"} {
		t.Setenv(key, "")
	}
}

func TestLoadDerivesDHCPRangeFromAPIP(t *testing.T) {
	clearAPEnv(t)
	t.Setenv("WIFI_AP_IP", "10.20.30.1")
	cfg := Load()
	if cfg.APNet.IP != "10.20.30.1" {
		t.Fatalf("AP IP = %q", cfg.APNet.IP)
	}
	if cfg.APNet.DHCPStart != "10.20.30.10" || cfg.APNet.DHCPEnd != "10.20.30.200" {
		t.Fatalf("derived DHCP range = %q-%q", cfg.APNet.DHCPStart, cfg.APNet.DHCPEnd)
	}
}

func TestLoadExplicitDHCPOverridesDerived(t *testing.T) {
	clearAPEnv(t)
	t.Setenv("WIFI_AP_IP", "10.0.0.1")
	t.Setenv("WIFI_AP_DHCP_START", "10.0.0.50")
	t.Setenv("WIFI_AP_DHCP_END", "10.0.0.60")
	cfg := Load()
	if cfg.APNet.DHCPStart != "10.0.0.50" || cfg.APNet.DHCPEnd != "10.0.0.60" {
		t.Fatalf("explicit DHCP range = %q-%q", cfg.APNet.DHCPStart, cfg.APNet.DHCPEnd)
	}
}

func TestLoadIPv6APIPFallsBackToDefault(t *testing.T) {
	clearAPEnv(t)
	t.Setenv("WIFI_AP_IP", "fd00::1")
	cfg := Load()
	if cfg.APNet.IP != "192.168.12.1" {
		t.Fatalf("non-IPv4 AP IP not reset: %q", cfg.APNet.IP)
	}
	if cfg.APNet.DHCPStart != "192.168.12.10" || cfg.APNet.DHCPEnd != "192.168.12.200" {
		t.Fatalf("fallback DHCP range = %q-%q", cfg.APNet.DHCPStart, cfg.APNet.DHCPEnd)
	}
}

func TestLoadInvalidAPIPFallsBackForDHCP(t *testing.T) {
	clearAPEnv(t)
	t.Setenv("WIFI_AP_IP", "not-an-ip")
	cfg := Load()
	if cfg.APNet.IP != "192.168.12.1" {
		t.Fatalf("invalid AP IP not reset: %q", cfg.APNet.IP)
	}
	if cfg.APNet.DHCPStart != "192.168.12.10" || cfg.APNet.DHCPEnd != "192.168.12.200" {
		t.Fatalf("fallback DHCP range = %q-%q", cfg.APNet.DHCPStart, cfg.APNet.DHCPEnd)
	}
}

func TestLoadAPIToken(t *testing.T) {
	clearAPEnv(t)
	if got := Load().APIToken; got != "" {
		t.Fatalf("default APIToken = %q, want empty", got)
	}
	t.Setenv("WIFI_API_TOKEN", "s3cret-token")
	if got := Load().APIToken; got != "s3cret-token" {
		t.Fatalf("APIToken = %q", got)
	}
}

func TestLoadDefaults(t *testing.T) {
	clearAPEnv(t)
	cfg := Load()
	if cfg.APNet.IP != "192.168.12.1" {
		t.Fatalf("default AP IP = %q", cfg.APNet.IP)
	}
	if cfg.APNet.DHCPStart != "192.168.12.10" || cfg.APNet.DHCPEnd != "192.168.12.200" {
		t.Fatalf("default DHCP range = %q-%q", cfg.APNet.DHCPStart, cfg.APNet.DHCPEnd)
	}
	if cfg.PortalPort != 80 {
		t.Fatalf("default portal port = %d", cfg.PortalPort)
	}
}

func TestLoadPortalPortBounds(t *testing.T) {
	cases := []struct {
		raw  string
		want int
	}{
		{"", 80},
		{"0", 80},
		{"-1", 80},
		{"65536", 80},
		{"70000", 80},
		{"abc", 80},
		{"1", 1},
		{"8080", 8080},
		{"65535", 65535},
	}
	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			clearAPEnv(t)
			t.Setenv("WIFI_PORTAL_PORT", tc.raw)
			if got := Load().PortalPort; got != tc.want {
				t.Fatalf("WIFI_PORTAL_PORT=%q -> %d, want %d", tc.raw, got, tc.want)
			}
		})
	}
}
