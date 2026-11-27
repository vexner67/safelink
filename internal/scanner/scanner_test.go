package scanner

import (
	"context"
	"errors"
	"github.com/vexner67/safelink/internal/domain"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestClamAVExitStatuses(t *testing.T) {
	for _, test := range []struct {
		code string
		want error
	}{{"0", nil}, {"1", domain.ErrInfected}, {"2", domain.ErrScan}} {
		t.Run(test.code, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "fake-clamscan")
			if err := os.WriteFile(path, []byte("#!/bin/sh\nexit "+test.code+"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			scan := ClamAV{Binary: path, Timeout: 5 * time.Second}
			status, err := scan.Scan(context.Background(), filepath.Join(t.TempDir(), "candidate"))
			if !errors.Is(err, test.want) {
				t.Fatal(status, err)
			}
			if err == nil && status != "clean" {
				t.Fatal(status)
			}
		})
	}
	scan := ClamAV{Binary: "/nonexistent-clamscan", Timeout: 5 * time.Second}
	if _, err := scan.Scan(context.Background(), filepath.Join(t.TempDir(), "candidate")); !errors.Is(err, domain.ErrScan) {
		t.Fatal("missing scanner", err)
	}
}

func TestClamAVRejectsSuccessfulExitWithDiagnostic(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(root, "fake-clamscan")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\necho 'LibClamAV Error: scan failed' >&2\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	scan := ClamAV{Binary: binary, Timeout: 5 * time.Second}
	if _, err := scan.Scan(context.Background(), filepath.Join(root, "candidate")); !errors.Is(err, domain.ErrScan) {
		t.Fatal("accepted diagnostic", err)
	}
}
