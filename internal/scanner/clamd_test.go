package scanner

import (
	"context"
	"encoding/binary"
	"errors"
	"github.com/vexner67/safelink/internal/domain"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestClamdProtocol(t *testing.T) {
	for _, test := range []struct {
		reply string
		want  error
	}{{"stream: OK\x00", nil}, {"stream: Test FOUND\x00", domain.ErrInfected}, {"stream: size limit exceeded ERROR\x00", domain.ErrScan}, {"stream: OK", domain.ErrScan}} {
		t.Run(test.reply, func(t *testing.T) {
			dir, err := os.MkdirTemp("/tmp", "sl-cd-")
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
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				command := make([]byte, len("zINSTREAM\x00"))
				if _, err = io.ReadFull(conn, command); err != nil {
					t.Error(err)
					return
				}
				if string(command) != "zINSTREAM\x00" {
					t.Error("bad command")
					return
				}
				var total int
				for {
					var header [4]byte
					if _, err = io.ReadFull(conn, header[:]); err != nil {
						t.Error(err)
						return
					}
					n := binary.BigEndian.Uint32(header[:])
					if n == 0 {
						break
					}
					if n > 64<<10 {
						t.Error("oversized protocol frame")
						return
					}
					if _, err = io.CopyN(io.Discard, conn, int64(n)); err != nil {
						t.Error(err)
						return
					}
					total += int(n)
				}
				if total != 150000 {
					t.Error("wrong byte count", total)
				}
				conn.Write([]byte(test.reply))
			}()
			path := filepath.Join(dir, "input")
			if err = os.WriteFile(path, make([]byte, 150000), 0600); err != nil {
				t.Fatal(err)
			}
			scan := Clamd{Socket: socket, Timeout: time.Second, MaxBytes: 200000}
			status, err := scan.Scan(context.Background(), path)
			if !errors.Is(err, test.want) {
				t.Fatal(status, err)
			}
			if err == nil && status != "clean" {
				t.Fatal(status)
			}
			<-done
		})
	}
}
func TestClamdUnavailableFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input")
	os.WriteFile(path, []byte("test"), 0600)
	scan := Clamd{Socket: "/nonexistent/clamd.sock", Timeout: time.Millisecond * 20}
	if _, err := scan.Scan(context.Background(), path); !errors.Is(err, domain.ErrScan) {
		t.Fatal(err)
	}
}

func TestClamdReplyDeadline(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sl-cd-")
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
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		io.Copy(io.Discard, connection)
	}()
	path := filepath.Join(dir, "input")
	os.WriteFile(path, []byte("test"), 0600)
	scan := Clamd{Socket: socket, Timeout: 20 * time.Millisecond}
	if _, err = scan.Scan(context.Background(), path); !errors.Is(err, domain.ErrScan) {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("connection not closed on timeout")
	}
}
