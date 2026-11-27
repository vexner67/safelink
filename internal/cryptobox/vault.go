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
	"github.com/vexner67/safelink/internal/domain"
	"io"
)

const ChunkSize = 64 * 1024
const Iterations = 600000

var ErrAuthentication = errors.New("authentication failed")

type Envelope = domain.Envelope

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
	plain := make([]byte, ChunkSize)
	defer clear(plain)
	frame := make([]byte, 4, 4+ChunkSize+a.Overhead())
	aad := blockAAD(id, 0, 0)
	for index := uint64(0); ; {
		n, readErr := io.ReadFull(src, plain)
		if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
			return readErr
		}
		if n > 0 {
			if err := writeFrame(dst, a, plain[:n], frame, aad, index); err != nil {
				return err
			}
			index++
		}
		if readErr != nil {
			return writeFrame(dst, a, nil, frame, aad, index)
		}
	}
}
func frameAAD(aad []byte, index uint64, length uint32) {
	binary.BigEndian.PutUint64(aad[len(aad)-12:], index)
	binary.BigEndian.PutUint32(aad[len(aad)-4:], length)
}
func writeFrame(w io.Writer, a cipher.AEAD, p, frame, aad []byte, index uint64) error {
	binary.BigEndian.PutUint32(frame[:4], uint32(len(p)))
	frameAAD(aad, index, uint32(len(p)))
	frame = a.Seal(frame[:4], nil, p, aad)
	n, err := w.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

// Decrypt verifies all frames and the final marker before its caller publishes any bytes.
// Buffers belong to this operation only; plaintext is never retained in a global pool.
func (v *Vault) Decrypt(dst io.Writer, src io.Reader, key []byte, id string, max int64) error {
	a, err := aead(key)
	if err != nil {
		return err
	}
	sealed := make([]byte, ChunkSize+a.Overhead())
	plain := make([]byte, ChunkSize)
	defer clear(plain)
	aad := blockAAD(id, 0, 0)
	var header [4]byte
	var total int64
	for index := uint64(0); ; index++ {
		if _, err := io.ReadFull(src, header[:]); err != nil {
			return fmt.Errorf("frame header: %w", ErrAuthentication)
		}
		n := binary.BigEndian.Uint32(header[:])
		if n > ChunkSize {
			return ErrAuthentication
		}
		frame := sealed[:int(n)+a.Overhead()]
		if _, err := io.ReadFull(src, frame); err != nil {
			return ErrAuthentication
		}
		frameAAD(aad, index, n)
		p, err := a.Open(plain[:0], nil, frame, aad)
		if err != nil {
			return ErrAuthentication
		}
		total += int64(len(p))
		if total > max {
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
		written, err := dst.Write(p)
		if err != nil {
			return err
		}
		if written != len(p) {
			return io.ErrShortWrite
		}
	}
}
