package cryptobox

import (
	"bytes"
	"io"
	"testing"
)

func BenchmarkEncrypt1MiB(b *testing.B) {
	v, _ := New(make([]byte, 32))
	key := make([]byte, 32)
	data := make([]byte, 1<<20)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := v.Encrypt(io.Discard, bytes.NewReader(data), key, "benchmark"); err != nil {
			b.Fatal(err)
		}
	}
}
func BenchmarkDecrypt1MiB(b *testing.B) {
	v, _ := New(make([]byte, 32))
	key := make([]byte, 32)
	data := make([]byte, 1<<20)
	var blob bytes.Buffer
	if err := v.Encrypt(&blob, bytes.NewReader(data), key, "benchmark"); err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := v.Decrypt(io.Discard, bytes.NewReader(blob.Bytes()), key, "benchmark", int64(len(data))); err != nil {
			b.Fatal(err)
		}
	}
}
