package app

import (
	"bytes"
	"context"
	"github.com/vexner67/safelink/internal/cryptobox"
	"github.com/vexner67/safelink/internal/storage"
	"os"
	"testing"
	"time"
)

func BenchmarkUpload1MiB(b *testing.B) {
	root := b.TempDir()
	os.Chmod(root, 0700)
	disk, err := storage.New(root, 100<<20, 100)
	if err != nil {
		b.Fatal(err)
	}
	defer disk.Close()
	v, _ := cryptobox.New(make([]byte, 32))
	s, err := New(disk, v, disk.Temp, cryptobox.ID, Config{MaxSize: 2 << 20, MaxTTL: time.Hour, DefaultTTL: time.Hour, TokenTTL: time.Minute, Concurrency: 4})
	if err != nil {
		b.Fatal(err)
	}
	data := make([]byte, 1<<20)
	copy(data, CiphertextMagic)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		created, err := s.Upload(context.Background(), Upload{Body: bytes.NewReader(data)})
		if err != nil {
			b.Fatal(err)
		}
		if err = s.Delete(created.File.ID, created.DeleteToken); err != nil {
			b.Fatal(err)
		}
	}
}
