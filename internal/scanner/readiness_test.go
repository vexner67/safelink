package scanner

import (
	"context"
	"errors"
	"github.com/vexner67/safelink/internal/domain"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestVersionParsing(t *testing.T) {
	if got, err := parseVersion("ClamAV 1.5.5/28194/Wed Nov 25 06:24:27 2026\x00"); err != nil || got.DatabaseVersion != 28194 || got.Engine != "1.5.5" {
		t.Fatal(got, err)
	}
	for _, reply := range []string{"ClamAV 1.5.5\x00", "ClamAV 1.5.5/no/date\x00", "ClamAV 1.5.5/0/Wed Nov 25 06:24:27 2026\x00"} {
		if _, err := parseVersion(reply); err == nil {
			t.Fatal("accepted malformed version")
		}
	}
}
func TestDatabaseFreshness(t *testing.T) {
	for _, age := range []time.Duration{time.Hour, 96 * time.Hour, -48 * time.Hour} {
		t.Run(age.String(), func(t *testing.T) {
			dir, err := os.MkdirTemp("/tmp", "sl-ready-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			socket := filepath.Join(dir, "sock")
			listener, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				c, err := listener.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				command := make([]byte, len("zVERSION\x00"))
				if _, err = io.ReadFull(c, command); err != nil {
					t.Error(err)
					return
				}
				if string(command) != "zVERSION\x00" {
					t.Error("unexpected command")
				}
				date := time.Now().UTC().Add(-age).Format("Mon Jan _2 15:04:05 2006")
				c.Write([]byte("ClamAV 1.5.5/28194/" + date + "\x00"))
			}()
			client := Clamd{Socket: socket, MaxDatabaseAge: 72 * time.Hour}
			err = client.Ready(context.Background())
			if age == time.Hour {
				if err != nil {
					t.Fatal(err)
				}
			} else if !errors.Is(err, domain.ErrScan) {
				t.Fatal("age accepted", age, err)
			}
			<-done
		})
	}
}
