package storage

import (
	"bytes"
	"github.com/vexner67/safelink/internal/cryptobox"
	"github.com/vexner67/safelink/internal/domain"
	"os"
	"testing"
	"time"
)

func BenchmarkMetadata(b *testing.B) {
	root := b.TempDir()
	os.Chmod(root, 0700)
	d, err := New(root, 1<<20, 100)
	if err != nil {
		b.Fatal(err)
	}
	defer d.Close()
	m := domain.File{ID: cryptobox.ID(), Name: "bench.bin", Envelope: domain.Envelope{Version: 1, Wrapped: make([]byte, 60), Salt: make([]byte, 32)}, DeleteHash: make([]byte, 32), ExpiresAt: time.Now().Add(time.Hour)}
	if err = d.Put(m, bytes.NewReader([]byte("test"))); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := d.Get(m.ID); err != nil {
				b.Error(err)
			}
		}
	})
}
