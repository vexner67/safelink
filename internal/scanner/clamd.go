package scanner

import (
	"bufio"
	"context"
	"encoding/binary"
	"github.com/vexner67/safelink/internal/domain"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// Clamd reuses a trusted local daemon's loaded signature engine. No TCP plaintext transport.
// The daemon must enforce encrypted-content and scan-limit alerts; see deploy/clamd.conf.example.
type Clamd struct {
	Socket         string
	Timeout        time.Duration
	MaxBytes       int64
	MaxDatabaseAge time.Duration
}

func (c Clamd) Scan(ctx context.Context, path string) (string, error) {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if c.MaxDatabaseAge > 0 {
		if err := c.Ready(ctx); err != nil {
			return "", domain.ErrScan
		}
	}
	max := c.MaxBytes
	if max <= 0 {
		max = 100 << 20
	}
	file, err := os.Open(path)
	if err != nil {
		return "", domain.ErrScan
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > max {
		return "", domain.ErrScan
	}
	connection, err := (&net.Dialer{}).DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return "", domain.ErrScan
	}
	defer connection.Close()
	deadline, _ := ctx.Deadline()
	if err = connection.SetDeadline(deadline); err != nil {
		return "", domain.ErrScan
	}
	stop := context.AfterFunc(ctx, func() { connection.Close() })
	defer stop()
	if err = writeAll(connection, []byte("zINSTREAM\x00")); err != nil {
		return "", domain.ErrScan
	}
	buffer := make([]byte, 64<<10)
	defer clear(buffer)
	var header [4]byte
	var sent int64
	for {
		n, readErr := file.Read(buffer)
		if n > 0 {
			sent += int64(n)
			if sent > max {
				return "", domain.ErrScan
			}
			binary.BigEndian.PutUint32(header[:], uint32(n))
			if writeAll(connection, header[:]) != nil || writeAll(connection, buffer[:n]) != nil {
				return "", domain.ErrScan
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return "", domain.ErrScan
		}
	}
	clear(header[:])
	if writeAll(connection, header[:]) != nil {
		return "", domain.ErrScan
	}
	reply, err := bufio.NewReader(io.LimitReader(connection, 4097)).ReadString(0)
	if err != nil || len(reply) > 4096 {
		return "", domain.ErrScan
	}
	if reply == "stream: OK\x00" {
		return "clean", nil
	}
	if strings.HasPrefix(reply, "stream: ") && strings.HasSuffix(reply, " FOUND\x00") {
		return "", domain.ErrInfected
	}
	return "", domain.ErrScan
}
func writeAll(w io.Writer, p []byte) error {
	n, err := w.Write(p)
	if err == nil && n != len(p) {
		return io.ErrShortWrite
	}
	return err
}
