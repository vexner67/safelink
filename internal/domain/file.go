// Package domain defines the sharing model without transport or persistence dependencies.
package domain

import (
	"errors"
	"io"
	"time"
)

var (
	ErrConflict     = errors.New("duplicate file ID")
	ErrNotFound     = errors.New("file not found")
	ErrInvalid      = errors.New("invalid input")
	ErrUnauthorized = errors.New("access denied")
	ErrQuota        = errors.New("storage quota exceeded")
	ErrTooLarge     = errors.New("file too large")
	ErrBusy         = errors.New("service busy")
)

type Envelope struct {
	Version int    `json:"version"`
	Salt    []byte `json:"salt,omitempty"`
	Wrapped []byte `json:"wrapped"`
}
type File struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Size            int64     `json:"size"`
	CreatedAt       time.Time `json:"created_at"`
	ExpiresAt       time.Time `json:"expires_at"`
	RecoveryCapsule string    `json:"recovery_capsule,omitempty"`
	ClientEncrypted bool      `json:"client_encrypted,omitempty"`
	Envelope        Envelope  `json:"envelope"`
	DeleteHash      []byte    `json:"delete_hash"`
}

func (f File) Protected() bool { return len(f.Envelope.Salt) > 0 }

type Repository interface {
	Put(File, io.Reader) error
	Get(string) (File, error)
	Open(string) (io.ReadCloser, error)
	Delete(string) error
	Cleanup(time.Time) error
}
