package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/vexner67/safelink/internal/app"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

type Config struct {
	Addr, PublicURL, DataDir, Scanner, ClamdSocket string
	MasterKey                                      []byte
	Quota                                          int64
	MaxFiles                                       int
	App                                            app.Config
}

func Load() (Config, error) {
	var c Config
	c.Addr = value("SAFELINK_ADDR", "127.0.0.1:8080")
	c.PublicURL = value("SAFELINK_PUBLIC_URL", "http://localhost:8080")
	c.DataDir = value("SAFELINK_DATA_DIR", "data")
	c.Scanner = os.Getenv("SAFELINK_CLAMSCAN")
	c.ClamdSocket = os.Getenv("SAFELINK_CLAMD_SOCKET")
	if c.ClamdSocket != "" && (!filepath.IsAbs(c.ClamdSocket) || c.Scanner != "") {
		return c, errors.New("use an absolute CLAMD_SOCKET or CLAMSCAN, not both")
	}
	c.App.ScannerEnabled = c.Scanner != "" || c.ClamdSocket != ""
	allowUnscanned, err := strconv.ParseBool(value("SAFELINK_ALLOW_UNSCANNED", "false"))
	if err != nil {
		return c, errors.New("invalid ALLOW_UNSCANNED boolean")
	}
	if !c.App.ScannerEnabled && !allowUnscanned {
		return c, errors.New("configure antivirus; ALLOW_UNSCANNED=true is only for explicit development use")
	}
	key := os.Getenv("SAFELINK_MASTER_KEY")
	c.MasterKey, err = base64.StdEncoding.DecodeString(key)
	if err != nil || len(c.MasterKey) != 32 {
		return c, errors.New("SAFELINK_MASTER_KEY must be a base64-encoded 32-byte secret")
	}
	settings := []struct {
		name               string
		fallback, min, max int64
		dst                *int64
	}{{"SAFELINK_MAX_FILE_BYTES", 100 << 20, 1, 1 << 30, &c.App.MaxSize}, {"SAFELINK_QUOTA_BYTES", 10 << 30, 1, 1 << 50, &c.Quota}}
	for _, setting := range settings {
		n, err := number(setting.name, setting.fallback, setting.min, setting.max)
		if err != nil {
			return c, err
		}
		*setting.dst = n
	}
	files, err := number("SAFELINK_MAX_FILES", 10000, 1, 1000000)
	if err != nil {
		return c, err
	}
	c.MaxFiles = int(files)
	concurrency, err := number("SAFELINK_CONCURRENCY", 4, 1, 32)
	if err != nil {
		return c, err
	}
	c.App.Concurrency = int(concurrency)
	c.App.MaxTTL = 7 * 24 * time.Hour
	c.App.DefaultTTL = 24 * time.Hour
	c.App.TokenTTL = 5 * time.Minute
	if c.Quota < c.App.MaxSize {
		return c, errors.New("quota must be at least maximum file size")
	}
	return c, nil
}
func value(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
func number(key string, fallback, min, max int64) (int64, error) {
	v := os.Getenv(key)
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < min || n > max {
		return 0, fmt.Errorf("%s must be between %d and %d", key, min, max)
	}
	return n, nil
}
