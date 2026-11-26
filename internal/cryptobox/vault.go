// Package cryptobox contains the versioned, authenticated storage format.
package cryptobox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const ChunkSize = 64 * 1024
const Iterations = 600000

var ErrAuthentication = errors.New("authentication failed")

type Envelope struct {
	Version int    `json:"version"`
	Salt    []byte `json:"salt,omitempty"`
	Wrapped []byte `json:"wrapped"`
}
type Vault struct{ master []byte }

func New(master []byte) (*Vault, error) {
	if len(master) != 32 {
		return nil, errors.New("master key must contain 32 bytes")
	}
	return &Vault{master: append([]byte(nil), master...)}, nil
}
func Random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}
func ID() string { return base64.RawURLEncoding.EncodeToString(Random(24)) }
func aead(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
func seal(key, data, aad []byte) ([]byte, error) {
	a, err := aead(key)
	if err != nil {
		return nil, err
	}
	return a.Seal(nil, nil, data, aad), nil
}
func open(key, data, aad []byte) ([]byte, error) {
	a, err := aead(key)
	if err != nil {
		return nil, err
	}
	p, err := a.Open(nil, nil, data, aad)
	if err != nil {
		return nil, ErrAuthentication
	}
	return p, nil
}
func (v *Vault) NewKey(id, password string) ([]byte, Envelope, error) {
	e := Envelope{Version: 1}
	wrapping := v.master
	if password != "" {
		e.Salt = Random(32)
		var err error
		wrapping, err = pbkdf2.Key(sha256.New, password, e.Salt, Iterations, 32)
		if err != nil {
			return nil, e, err
		}
		defer clear(wrapping)
	}
	key := Random(32)
	var err error
	e.Wrapped, err = seal(wrapping, key, []byte("safelink/key/v1/"+id))
	return key, e, err
}
func (v *Vault) OpenKey(id, password string, e Envelope) ([]byte, error) {
	if e.Version != 1 || (len(e.Salt) != 0 && len(e.Salt) != 32) {
		return nil, ErrAuthentication
	}
	wrapping := v.master
	if len(e.Salt) > 0 {
		var err error
		wrapping, err = pbkdf2.Key(sha256.New, password, e.Salt, Iterations, 32)
		if err != nil {
			return nil, err
		}
		defer clear(wrapping)
	}
	key, err := open(wrapping, e.Wrapped, []byte("safelink/key/v1/"+id))
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, ErrAuthentication
	}
	return key, nil
}
func (v *Vault) SealToken(data []byte) (string, error) {
	b, err := seal(v.master, data, []byte("safelink/token/v1"))
	return base64.RawURLEncoding.EncodeToString(b), err
}
func (v *Vault) OpenToken(token string) ([]byte, error) {
	if len(token) > 2048 {
		return nil, ErrAuthentication
	}
	b, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return nil, ErrAuthentication
	}
	return open(v.master, b, []byte("safelink/token/v1"))
}
func blockAAD(id string, index uint64, length uint32) []byte {
	b := []byte("safelink/blob/v1/" + id)
	return binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint64(b, index), length)
}

// Encrypt writes bounded AEAD frames and a mandatory authenticated terminator.
func (v *Vault) Encrypt(dst io.Writer, src io.Reader, key []byte, id string) error {
	a, err := aead(key)
	if err != nil {
		return err
	}
	buf := make([]byte, ChunkSize)
	defer clear(buf)
	for index := uint64(0); ; index++ {
		n, readErr := io.ReadFull(src, buf)
		if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
			return readErr
		}
		if n > 0 {
			if err := writeFrame(dst, a, buf[:n], id, index); err != nil {
				return err
			}
			index++
		}
		if readErr != nil {
			return writeFrame(dst, a, nil, id, index)
		}
		index--
	}
}
func writeFrame(w io.Writer, a cipher.AEAD, p []byte, id string, index uint64) error {
	header := binary.BigEndian.AppendUint32(nil, uint32(len(p)))
	sealed := a.Seal(nil, nil, p, blockAAD(id, index, uint32(len(p))))
	if _, err := w.Write(header); err != nil {
		return err
	}
	_, err := w.Write(sealed)
	return err
}

// Decrypt rejects reordered frames, truncation, trailing data and oversized output.
// Callers must verify the entire output before sending any plaintext to a client.
func (v *Vault) Decrypt(dst io.Writer, src io.Reader, key []byte, id string, max int64) error {
	a, err := aead(key)
	if err != nil {
		return err
	}
	var total int64
	for index := uint64(0); ; index++ {
		var header [4]byte
		if _, err := io.ReadFull(src, header[:]); err != nil {
			return fmt.Errorf("frame header: %w", ErrAuthentication)
		}
		n := binary.BigEndian.Uint32(header[:])
		if n > ChunkSize {
			return ErrAuthentication
		}
		sealed := make([]byte, int(n)+a.Overhead())
		if _, err := io.ReadFull(src, sealed); err != nil {
			return ErrAuthentication
		}
		p, err := a.Open(nil, nil, sealed, blockAAD(id, index, n))
		if err != nil {
			return ErrAuthentication
		}
		total += int64(len(p))
		if total > max {
			clear(p)
			return ErrAuthentication
		}
		if n == 0 {
			var extra [1]byte
			n, err := src.Read(extra[:])
			if n != 0 || err != io.EOF {
				return ErrAuthentication
			}
			return nil
		}
		_, err = dst.Write(p)
		clear(p)
		if err != nil {
			return err
		}
	}
}
