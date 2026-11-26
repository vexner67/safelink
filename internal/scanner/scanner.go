// Package scanner integrates ClamAV without invoking a shell.
package scanner

import (
	"context"
	"errors"
	"github.com/vexner67/safelink/internal/domain"
	"os/exec"
	"time"
)

type Disabled struct{}

func (Disabled) Scan(ctx context.Context, path string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return "not_scanned", nil
}

type ClamAV struct {
	Binary  string
	Timeout time.Duration
}

func (c ClamAV) Scan(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Binary, "--no-summary", "--infected", "--alert-exceeds-max=yes", "--alert-encrypted=yes", "--", path)
	err := cmd.Run()
	if err == nil {
		return "clean", nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return "", domain.ErrInfected
	}
	return "", domain.ErrScan
}
