// Command server runs the WiFi Test Tool web console and API.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	wifitesttool "github.com/addxemmm/wifi-test-tool"
	"github.com/addxemmm/wifi-test-tool/internal/api"
	"github.com/addxemmm/wifi-test-tool/internal/attack"
	"github.com/addxemmm/wifi-test-tool/internal/config"
	"github.com/addxemmm/wifi-test-tool/internal/fragattacks"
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
	frag := fragattacks.NewManager(cfg.FragVM, runner, jobs)
	sys := system.New(runner)

	apiServer := api.New(cfg, wifitesttool.Version, jobs, apManager, portal, atk, frag, sys, runner)
	handler := webui.Handler(apiServer.Handler())

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      300 * time.Second,
		IdleTimeout:       120 * time.Second,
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
	portal.Shutdown(shutdownCtx)
	apManager.Shutdown(shutdownCtx)
	frag.Stop(shutdownCtx)
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("http shutdown: %v", err)
	}
}
