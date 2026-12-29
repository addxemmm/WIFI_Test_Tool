package api

import (
	"net/http"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/system"
	"github.com/addxemmm/wifi-test-tool/internal/wifi"
)

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"version": s.version,
		"time":    time.Now().Format(time.RFC3339),
	})
}

func (s *Server) handleSystem(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ifaceRes, _ := s.probe.List(ctx)
	if ifaceRes.Interfaces == nil {
		ifaceRes.Interfaces = []wifi.Interface{}
	}
	tools := s.sys.Tools(ctx)
	if tools == nil {
		tools = []system.ToolStatus{}
	}
	devices := wifi.ListUSBAdapters("")
	if devices == nil {
		devices = []wifi.USBAdapter{}
	}
	// Query the portal once and reuse its AP snapshot so an active captive
	// portal does not fork hostapd_cli twice per /system request.
	phish := s.portal.Status(ctx)
	var apStatus wifi.APStatus
	if phish.Running {
		apStatus = wifi.APStatus{
			Running: true,
			State:   "running",
			Clients: phish.Clients,
			Since:   phish.StartedAt,
		}
		if phish.Config != nil {
			apStatus.Config = &wifi.APConfigPublic{
				Interface: phish.Config.Interface,
				SSID:      phish.Config.SSID,
				Channel:   phish.Config.Channel,
				Band:      phish.Config.Band,
			}
		}
	} else {
		apStatus = s.ap.Status(ctx)
	}
	if apStatus.Clients == nil {
		apStatus.Clients = []wifi.Client{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":               s.version,
		"host":                  s.sys.HostInfo(),
		"interfaces":            ifaceRes.Interfaces,
		"recommended_interface": ifaceRes.Recommended,
		"usb_adapters":          devices,
		"tools":                 tools,
		"ap":                    apStatus,
		"phishing":              phish,
	})
}

func (s *Server) handleInterfaces(w http.ResponseWriter, r *http.Request) {
	res, err := s.probe.List(r.Context())
	if err != nil {
		handleError(w, err)
		return
	}
	if res.Interfaces == nil {
		res.Interfaces = []wifi.Interface{}
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleTools(w http.ResponseWriter, r *http.Request) {
	tools := s.sys.Tools(r.Context())
	if tools == nil {
		tools = []system.ToolStatus{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tools": tools})
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Interface string `json:"interface"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		handleError(w, err)
		return
	}
	if err := requireID(req.Interface, "interface"); err != nil {
		handleError(w, err)
		return
	}
	if s.ap.Running() && s.ap.CurrentInterface() == req.Interface {
		handleError(w, &wifi.ConflictError{Message: "interface is running as an access point; stop the hotspot before scanning"})
		return
	}
	if phy, phyErr := wifi.ResolvePHY(r.Context(), s.runner, req.Interface); phyErr == nil && phy != "" {
		if owner, ok := wifi.PHYOwner(phy); ok {
			handleError(w, phyConflictError(req.Interface, phy, owner))
			return
		}
	}
	result, err := wifi.Scan(r.Context(), s.runner, s.probe, req.Interface)
	if err != nil {
		handleError(w, err)
		return
	}
	if result.Networks == nil {
		result.Networks = []wifi.Network{}
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleEvaluate(w http.ResponseWriter, r *http.Request) {
	var network wifi.Network
	if err := decodeJSON(w, r, &network); err != nil {
		handleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, wifi.EvaluateNetwork(network))
}
