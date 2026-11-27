package config

import (
	"encoding/base64"
	"testing"
)

func TestConfigValidation(t *testing.T) {
	t.Setenv("SAFELINK_ALLOW_UNSCANNED", "true")
	t.Setenv("SAFELINK_MASTER_KEY", "")
	if _, err := Load(); err == nil {
		t.Fatal("missing key")
	}
	t.Setenv("SAFELINK_MASTER_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"-1", "bogus", "1099511627776"} {
		t.Setenv("SAFELINK_MAX_FILE_BYTES", value)
		if _, err := Load(); err == nil {
			t.Fatal("invalid size", value)
		}
	}
}

func TestScannerConfigurationIsUnambiguous(t *testing.T) {
	t.Setenv("SAFELINK_MASTER_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("SAFELINK_CLAMSCAN", "")
	t.Setenv("SAFELINK_CLAMD_SOCKET", "relative.sock")
	if _, err := Load(); err == nil {
		t.Fatal("relative socket accepted")
	}
	t.Setenv("SAFELINK_CLAMD_SOCKET", "/run/safelink-clamd/clamd.sock")
	t.Setenv("SAFELINK_CLAMSCAN", "/usr/bin/clamscan")
	if _, err := Load(); err == nil {
		t.Fatal("ambiguous scanners accepted")
	}
	t.Setenv("SAFELINK_CLAMSCAN", "")
	c, err := Load()
	if err != nil || !c.App.ScannerEnabled {
		t.Fatal(c.App.ScannerEnabled, err)
	}
}

func TestAntivirusRequiredByDefault(t *testing.T) {
	t.Setenv("SAFELINK_MASTER_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("SAFELINK_CLAMSCAN", "")
	t.Setenv("SAFELINK_CLAMD_SOCKET", "")
	t.Setenv("SAFELINK_ALLOW_UNSCANNED", "false")
	if _, err := Load(); err == nil {
		t.Fatal("unsafe implicit mode")
	}
	t.Setenv("SAFELINK_ALLOW_UNSCANNED", "true")
	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
}
