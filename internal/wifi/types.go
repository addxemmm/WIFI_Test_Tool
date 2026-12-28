// Package wifi implements host-independent detection, parsing and control of
// 802.11 adapters: scanning, security assessment, monitor interfaces, hotspot
// (hostapd/dnsmasq) management and the captive portal used for phishing tests.
package wifi

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
)

var (
	ifaceNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)
	macRe       = regexp.MustCompile(`^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$`)
	ssidBadRe   = regexp.MustCompile(`[\x00-\x1f\x7f]`)
)

// ValidationError describes a user-correctable request error.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string {
	if e.Field == "" {
		return e.Message
	}
	return fmt.Sprintf("%s: %s", e.Field, e.Message)
}

// ConflictError indicates hardware or resource contention.
type ConflictError struct{ Message string }

func (e *ConflictError) Error() string { return e.Message }

// UnsupportedError indicates the requested capability is unavailable here.
type UnsupportedError struct{ Message string }

func (e *UnsupportedError) Error() string { return e.Message }

// IsValidation reports whether err is a validation error.
func IsValidation(err error) bool {
	var v *ValidationError
	return errors.As(err, &v)
}

// IsConflict reports whether err is a resource conflict.
func IsConflict(err error) bool {
	var c *ConflictError
	return errors.As(err, &c)
}

// IsUnsupported reports whether err is an unsupported capability error.
func IsUnsupported(err error) bool {
	var u *UnsupportedError
	return errors.As(err, &u)
}

// ValidateInterfaceName checks the Linux IFNAMSIZ bound and character set.
func ValidateInterfaceName(name string) error {
	if !ifaceNameRe.MatchString(name) {
		return &ValidationError{Field: "interface", Message: "invalid network interface name"}
	}
	return nil
}

// ValidateMAC validates an IEEE 802 MAC address (colon notation).
func ValidateMAC(mac string) error {
	if !macRe.MatchString(mac) {
		return &ValidationError{Field: "mac", Message: "invalid MAC address (expected aa:bb:cc:dd:ee:ff)"}
	}
	return nil
}

// NormalizeMAC lowercases a validated MAC address.
func NormalizeMAC(mac string) (string, error) {
	mac = strings.TrimSpace(mac)
	if err := ValidateMAC(mac); err != nil {
		return "", err
	}
	return strings.ToLower(mac), nil
}

// ValidateSSID checks 802.11 SSID bounds and control characters.
func ValidateSSID(ssid string) error {
	if len(ssid) == 0 {
		return &ValidationError{Field: "ssid", Message: "SSID must not be empty"}
	}
	if len(ssid) > 32 {
		return &ValidationError{Field: "ssid", Message: "SSID must be at most 32 bytes"}
	}
	if ssidBadRe.MatchString(ssid) {
		return &ValidationError{Field: "ssid", Message: "SSID must not contain control characters"}
	}
	return nil
}

// ValidateWifiPassword checks WPA-PSK passphrase rules. Empty means open.
func ValidateWifiPassword(pass string) error {
	if pass == "" {
		return nil
	}
	if len(pass) < 8 || len(pass) > 63 {
		return &ValidationError{Field: "password", Message: "password must be 8-63 characters (or empty for an open network)"}
	}
	for i := 0; i < len(pass); i++ {
		if pass[i] < 0x20 || pass[i] > 0x7e {
			return &ValidationError{Field: "password", Message: "password must contain printable ASCII characters only"}
		}
	}
	return nil
}

// Valid5GHzChannels lists common 5 GHz channels.
var Valid5GHzChannels = map[int]bool{
	36: true, 40: true, 44: true, 48: true, 52: true, 56: true, 60: true, 64: true,
	100: true, 104: true, 108: true, 112: true, 116: true, 120: true, 124: true,
	128: true, 132: true, 136: true, 140: true, 144: true, 149: true, 153: true,
	157: true, 161: true, 165: true,
}

// NormalizeAPBandChannel resolves band/channel defaults and validates ranges.
func NormalizeAPBandChannel(band string, channel int) (resolvedBand string, resolvedChannel int, hwMode string, err error) {
	band = strings.ToLower(strings.TrimSpace(band))
	if band == "" {
		band = "auto"
	}
	switch band {
	case "auto", "2.4", "2.4g", "2g", "5", "5g":
	default:
		return "", 0, "", &ValidationError{Field: "band", Message: "band must be auto, 2.4 or 5"}
	}
	if channel == 0 {
		switch band {
		case "5", "5g":
			channel = 36
		default:
			channel = 6
		}
	}
	if channel >= 1 && channel <= 14 {
		if band == "5" || band == "5g" {
			return "", 0, "", &ValidationError{Field: "channel", Message: "channel is not valid for 5 GHz"}
		}
		return "2.4", channel, "g", nil
	}
	if Valid5GHzChannels[channel] {
		if band == "2.4" || band == "2.4g" || band == "2g" {
			return "", 0, "", &ValidationError{Field: "channel", Message: "channel is not valid for 2.4 GHz"}
		}
		return "5", channel, "a", nil
	}
	return "", 0, "", &ValidationError{Field: "channel", Message: "unsupported Wi-Fi channel"}
}

// ChannelFromFreq derives a channel number from a center frequency.
func ChannelFromFreq(freqMHz int) int {
	switch {
	case freqMHz == 2484:
		return 14
	case freqMHz >= 2412 && freqMHz <= 2472:
		return (freqMHz - 2407) / 5
	case freqMHz >= 5000 && freqMHz < 5925:
		return (freqMHz - 5000) / 5
	case freqMHz >= 5955 && freqMHz <= 7115:
		return (freqMHz - 5950) / 5
	default:
		return 0
	}
}

// BandFromFreq names the 802.11 band for a frequency.
func BandFromFreq(freqMHz int) string {
	switch {
	case freqMHz <= 0:
		return ""
	case freqMHz < 3000:
		return "2.4 GHz"
	case freqMHz < 5925:
		return "5 GHz"
	default:
		return "6 GHz"
	}
}

// ValidChannelForFreq checks that a channel is consistent with a frequency.
func ValidChannelForFreq(channel, freqMHz int) bool {
	if freqMHz <= 0 {
		return true
	}
	return ChannelFromFreq(freqMHz) == channel
}

// IsWirelessName reports whether name looks like a wireless interface.
func IsWirelessName(name string) bool { return strings.HasPrefix(name, "wl") }

// isPortFree is a helper for tests.
func isPortFree(addr string) bool {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}
