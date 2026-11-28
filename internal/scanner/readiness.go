package scanner

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/vexner67/safelink/internal/domain"
)

// DefaultMaxDatabaseAge bounds the signature age accepted by SafeLink.
const DefaultMaxDatabaseAge = 7 * 24 * time.Hour

type Status struct {
	Engine            string    `json:"engine"`
	DatabaseVersion   int64     `json:"database_version"`
	DatabaseUpdatedAt time.Time `json:"database_updated_at"`
}

func parseVersion(reply string) (Status, error) {
	var result Status
	fields := strings.Split(strings.TrimSuffix(reply, "\x00"), "/")
	if len(fields) != 3 || !strings.HasPrefix(fields[0], "ClamAV ") {
		return result, domain.ErrScan
	}
	version, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || version <= 0 {
		return result, domain.ErrScan
	}
	date, err := time.Parse("Mon Jan _2 15:04:05 2006", fields[2])
	if err != nil {
		return result, domain.ErrScan
	}
	return Status{Engine: strings.TrimPrefix(fields[0], "ClamAV "), DatabaseVersion: version, DatabaseUpdatedAt: date}, nil
}
func (c Clamd) Status(ctx context.Context) (Status, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	connection, err := (&net.Dialer{}).DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return Status{}, domain.ErrScan
	}
	defer connection.Close()
	deadline, _ := ctx.Deadline()
	if err = connection.SetDeadline(deadline); err != nil {
		return Status{}, domain.ErrScan
	}
	stop := context.AfterFunc(ctx, func() { connection.Close() })
	defer stop()
	if err = writeAll(connection, []byte("zVERSION\x00")); err != nil {
		return Status{}, domain.ErrScan
	}
	reply, err := bufio.NewReader(io.LimitReader(connection, 1025)).ReadString(0)
	if err != nil || len(reply) > 1024 {
		return Status{}, domain.ErrScan
	}
	return parseVersion(reply)
}
func (c Clamd) Ready(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if c.MaxDatabaseAge > 0 && (time.Since(status.DatabaseUpdatedAt) > c.MaxDatabaseAge || time.Until(status.DatabaseUpdatedAt) > 24*time.Hour) {
		return errors.Join(domain.ErrScan, errors.New("signature database age is outside policy"))
	}
	return nil
}
