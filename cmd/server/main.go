// Command server runs the WiFi Test Tool web console and API.
package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	wifitesttool "github.com/addxemmm/wifi-test-tool"
	"github.com/addxemmm/wifi-test-tool/internal/api"
	"github.com/addxemmm/wifi-test-tool/internal/attack"
	"github.com/addxemmm/wifi-test-tool/internal/compliance"
	"github.com/addxemmm/wifi-test-tool/internal/config"
	"github.com/addxemmm/wifi-test-tool/internal/job"
	"github.com/addxemmm/wifi-test-tool/internal/sysop"
	"github.com/addxemmm/wifi-test-tool/internal/system"
	"github.com/addxemmm/wifi-test-tool/internal/webui"
	"github.com/addxemmm/wifi-test-tool/internal/wifi"
)

func main() {
	cfg := config.Load()
	if err := cfg.EnsureDirs(); err != nil {
		log.Fatalf("prepare runtime directories: %v", err)
	}
	runner := sysop.ExecRunner{}
	jobs := job.NewManager(100)
	apManager := wifi.NewAPManager(cfg, runner)
	portal := wifi.NewPortalManager(apManager, cfg)
	atk := attack.New(cfg, runner, jobs)
	comp := compliance.New(cfg, runner, atk)
	sys := system.New(runner)

	apiServer := api.New(cfg, wifitesttool.Version, jobs, apManager, portal, atk, comp, sys, runner)
	handler := webui.Handler(apiServer.Handler())

	baseCtx, cancelBase := context.WithCancel(context.Background())
	defer cancelBase()
	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      300 * time.Second,
		IdleTimeout:       120 * time.Second,
		BaseContext: func(net.Listener) context.Context {
			return baseCtx
		},
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("WiFi Test Tool %s listening on http://%s", wifitesttool.Version, cfg.ListenAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
		log.Printf("shutting down...")
	case err := <-errCh:
		log.Printf("http server error: %v", err)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// Stop accepting new requests and cancel in-flight HTTP handlers first,
	// then drain the portal, AP engine and background jobs.
	cancelBase()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("http shutdown: %v", err)
	}
	portal.Shutdown(shutdownCtx)
	apManager.Shutdown(shutdownCtx)
	jobs.Shutdown(shutdownCtx)
}
