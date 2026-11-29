package config

import (
	"encoding/base64"
	"testing"
)

func TestConfigValidation(t *testing.T) {
	t.Setenv("SAFELINK_MASTER_KEY", "")
	if _, err := Load(); err != nil {
		t.Fatal("E2EE startup must not need server keys", err)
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
