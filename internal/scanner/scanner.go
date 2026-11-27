// Package scanner integrates ClamAV without invoking a shell.
package scanner

import (
	"context"
	"errors"
	"github.com/vexner67/safelink/internal/domain"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"
)

type Disabled struct{}

func (Disabled) RequiresFile() bool { return false }

func (Disabled) Scan(ctx context.Context, path string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return "not_scanned", nil
}

type ClamAV struct {
	Binary   string
	Timeout  time.Duration
	MaxBytes int64
}

func (c ClamAV) Scan(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	temp, err := os.MkdirTemp(filepath.Dir(path), "scan-")
	if err != nil {
		return "", domain.ErrScan
	}
	defer os.RemoveAll(temp)
	maxBytes := c.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 100 << 20
	}
	limit := strconv.FormatInt(maxBytes, 10)
	cmd := exec.CommandContext(ctx, c.Binary, "--no-summary", "--infected", "--alert-exceeds-max=yes", "--alert-encrypted=yes", "--tempdir="+temp, "--max-filesize="+limit, "--max-scansize="+limit, "--", path)
	diagnostics := &diagnosticSink{}
	cmd.Stderr = diagnostics
	cmd.WaitDelay = time.Second
	err = cmd.Run()
	if err == nil && !diagnostics.seen {
		return "clean", nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return "", domain.ErrInfected
	}
	return "", domain.ErrScan
}

// ClamAV can emit an internal scan error while exiting zero. Reject all diagnostics.
// Keep only presence, so scanner output cannot grow application memory or leak paths.
type diagnosticSink struct{ seen bool }

func (s *diagnosticSink) Write(p []byte) (int, error) {
	s.seen = s.seen || len(p) > 0
	return len(p), nil
}
