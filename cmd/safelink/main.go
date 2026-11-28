package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/vexner67/safelink/internal/app"
	"github.com/vexner67/safelink/internal/config"
	"github.com/vexner67/safelink/internal/cryptobox"
	"github.com/vexner67/safelink/internal/httpapi"
	"github.com/vexner67/safelink/internal/scanner"
	"github.com/vexner67/safelink/internal/storage"
	"github.com/vexner67/safelink/internal/web"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("service stopped", "error", err.Error())
		os.Exit(1)
	}
}
func run(log *slog.Logger) error {
	c, err := config.Load()
	if err != nil {
		return err
	}
	defer clear(c.MasterKey)
	vault, err := cryptobox.New(c.MasterKey)
	if err != nil {
		return err
	}
	disk, err := storage.New(c.DataDir, c.Quota, c.MaxFiles)
	if err != nil {
		return err
	}
	defer disk.Close()
	fingerprint := sha256.Sum256(c.MasterKey)
	if err = disk.BindIdentity(fingerprint[:]); err != nil {
		return err
	}
	var scan app.Scanner = scanner.Disabled{}
	if c.ClamdSocket != "" {
		scan = scanner.Clamd{Socket: c.ClamdSocket, Timeout: 30 * time.Second, MaxBytes: c.App.MaxSize, MaxDatabaseAge: scanner.DefaultMaxDatabaseAge}
	} else if c.Scanner != "" {
		scan = scanner.ClamAV{Binary: c.Scanner, Timeout: 30 * time.Second, MaxBytes: c.App.MaxSize}
	} else {
		log.Warn("antivirus scanning disabled; files will be marked not_scanned")
	}
	service, err := app.New(disk, vault, scan, disk.Temp, cryptobox.ID, c.App)
	if err != nil {
		return err
	}
	if err = service.Cleanup(); err != nil {
		return err
	}
	handler, err := httpapi.New(service, c.PublicURL, log)
	if err != nil {
		return err
	}
	handler = web.New(handler, strings.HasPrefix(c.PublicURL, "https:"))
	server := &http.Server{Addr: c.Addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 2 * time.Minute, WriteTimeout: 3 * time.Minute, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	failures := make(chan error, 1)
	go func() { log.Info("listening", "address", c.Addr); failures <- server.ListenAndServe() }()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	var serveErr error
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case serveErr = <-failures:
			break loop
		case <-ticker.C:
			if err = service.Cleanup(); err != nil {
				log.Error("expiry cleanup failed")
			}
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err = server.Shutdown(shutdown); err != nil {
		server.Close()
		return err
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	return nil
}
