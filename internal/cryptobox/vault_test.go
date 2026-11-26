package cryptobox

import (
	"bytes"
	"testing"
)

func TestFrames(t *testing.T) {
	v, _ := New(Random(32))
	key := Random(32)
	for _, size := range []int{0, 1, ChunkSize, ChunkSize + 1, ChunkSize * 3} {
		t.Run(string(rune(size+65)), func(t *testing.T) {
			data := bytes.Repeat([]byte{42}, size)
			var encrypted, plain bytes.Buffer
			if err := v.Encrypt(&encrypted, bytes.NewReader(data), key, "file"); err != nil {
				t.Fatal(err)
			}
			blob := encrypted.Bytes()
			if err := v.Decrypt(&plain, bytes.NewReader(blob), key, "file", int64(size)); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(data, plain.Bytes()) {
				t.Fatal("round trip")
			}
			for _, bad := range [][]byte{blob[:len(blob)-1], append(append([]byte{}, blob...), 0)} {
				if v.Decrypt(&bytes.Buffer{}, bytes.NewReader(bad), key, "file", int64(size)) == nil {
					t.Fatal("accepted damaged blob")
				}
			}
			altered := append([]byte{}, blob...)
			altered[len(altered)-1] ^= 1
			if v.Decrypt(&bytes.Buffer{}, bytes.NewReader(altered), key, "file", int64(size)) == nil {
				t.Fatal("accepted tamper")
			}
			if v.Decrypt(&bytes.Buffer{}, bytes.NewReader(blob), key, "other", int64(size)) == nil {
				t.Fatal("accepted other ID")
			}
		})
	}
}
func TestEnvelope(t *testing.T) {
	v, _ := New(Random(32))
	for _, password := range []string{"", "correct horse battery staple"} {
		key, e, err := v.NewKey("id", password)
		if err != nil {
			t.Fatal(err)
		}
		got, err := v.OpenKey("id", password, e)
		if err != nil || !bytes.Equal(key, got) {
			t.Fatal("key round trip", err)
		}
		if password != "" {
			if _, err = v.OpenKey("id", "wrong", e); err == nil {
				t.Fatal("wrong password")
			}
		}
		if _, err = v.OpenKey("other", password, e); err == nil {
			t.Fatal("other ID")
		}
	}
}
func TestToken(t *testing.T) {
	v, _ := New(Random(32))
	token, err := v.SealToken([]byte("key"))
	if err != nil {
		t.Fatal(err)
	}
	data, err := v.OpenToken(token)
	if err != nil || string(data) != "key" {
		t.Fatal(err)
	}
	if _, err = v.OpenToken(token + "x"); err == nil {
		t.Fatal("tamper")
	}
}

func TestFrameOrderAndOutputBound(t *testing.T) {
	v, _ := New(Random(32))
	key := Random(32)
	var encrypted bytes.Buffer
	data := bytes.Repeat([]byte{7}, 2*ChunkSize)
	if err := v.Encrypt(&encrypted, bytes.NewReader(data), key, "id"); err != nil {
		t.Fatal(err)
	}
	blob := encrypted.Bytes()
	frameSize := 4 + ChunkSize + 28
	reordered := append([]byte{}, blob[frameSize:frameSize*2]...)
	reordered = append(reordered, blob[:frameSize]...)
	reordered = append(reordered, blob[frameSize*2:]...)
	if v.Decrypt(&bytes.Buffer{}, bytes.NewReader(reordered), key, "id", int64(len(data))) == nil {
		t.Fatal("accepted reordered frames")
	}
	if v.Decrypt(&bytes.Buffer{}, bytes.NewReader(blob), key, "id", int64(len(data)-1)) == nil {
		t.Fatal("accepted oversized plaintext")
	}
}
