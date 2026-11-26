// Package storage implements a single-process, crash-recoverable local repository.
// The data directory must be private to the service account on a local filesystem.
package storage

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vexner67/safelink/internal/domain"
)

type Disk struct {
	mu              sync.Mutex
	root            string
	lock            *os.File
	quota, used     int64
	maxFiles, count int
}

func ValidID(id string) bool {
	b, err := base64.RawURLEncoding.DecodeString(id)
	return err == nil && len(b) == 24 && base64.RawURLEncoding.EncodeToString(b) == id
}
func New(root string, quota int64, maxFiles int) (*Disk, error) {
	if quota <= 0 || maxFiles <= 0 {
		return nil, errors.New("invalid storage limits")
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode()&0077 != 0 {
		return nil, errors.New("data directory must be a private directory (0700)")
	}
	lock, err := os.OpenFile(filepath.Join(root, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("data directory already locked")
	}
	d := &Disk{root: root, lock: lock, quota: quota, maxFiles: maxFiles}
	ok := false
	defer func() {
		if !ok {
			d.Close()
		}
	}()
	// Interrupted operations are never visible. Remove their private staging area.
	if err = os.RemoveAll(filepath.Join(root, "staging")); err != nil {
		return nil, err
	}
	if err = os.Mkdir(filepath.Join(root, "staging"), 0700); err != nil {
		return nil, err
	}
	if err = os.MkdirAll(filepath.Join(root, "files"), 0700); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(filepath.Join(root, "files"))
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".pending-") || strings.HasPrefix(entry.Name(), ".deleted-") {
			if err = os.RemoveAll(filepath.Join(root, "files", entry.Name())); err != nil {
				return nil, err
			}
			continue
		}
		if !ValidID(entry.Name()) || !entry.IsDir() {
			return nil, errors.New("unexpected storage entry")
		}
		m, err := d.get(entry.Name())
		if err != nil {
			return nil, err
		}
		blob, err := os.Stat(d.path(m.ID, "blob"))
		if err != nil {
			return nil, err
		}
		d.used += blob.Size()
		d.count++
	}
	ok = true
	return d, nil
}
func (d *Disk) Close() error { return d.lock.Close() }
func (d *Disk) Temp() (*os.File, error) {
	return os.CreateTemp(filepath.Join(d.root, "staging"), "operation-")
}
func (d *Disk) path(id, name string) string { return filepath.Join(d.root, "files", id, name) }
func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
func (d *Disk) Put(m domain.File, src io.Reader) error {
	if !ValidID(m.ID) || m.Size < 0 {
		return domain.ErrInvalid
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.count >= d.maxFiles {
		return domain.ErrQuota
	}
	if _, err := os.Stat(d.path(m.ID, "blob")); !os.IsNotExist(err) {
		return errors.New("duplicate ID or storage failure")
	}
	dir, err := os.MkdirTemp(filepath.Join(d.root, "files"), ".pending-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	f, err := os.OpenFile(filepath.Join(dir, "blob"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(f, io.LimitReader(src, d.quota-d.used+1))
	syncErr := f.Sync()
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	if n > d.quota-d.used {
		return domain.ErrQuota
	}
	if syncErr != nil {
		return syncErr
	}
	if closeErr != nil {
		return closeErr
	}
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	mf, err := os.OpenFile(filepath.Join(dir, "metadata.json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, writeErr := mf.Write(data)
	syncErr = mf.Sync()
	closeErr = mf.Close()
	if writeErr != nil {
		return writeErr
	}
	if syncErr != nil {
		return syncErr
	}
	if closeErr != nil {
		return closeErr
	}
	if err = syncDir(dir); err != nil {
		return err
	}
	if err = os.Rename(dir, filepath.Join(d.root, "files", m.ID)); err != nil {
		return err
	}
	d.used += n
	d.count++
	return syncDir(filepath.Join(d.root, "files"))
}
func (d *Disk) get(id string) (domain.File, error) {
	var m domain.File
	if !ValidID(id) {
		return m, domain.ErrNotFound
	}
	f, err := os.Open(d.path(id, "metadata.json"))
	if os.IsNotExist(err) {
		return m, domain.ErrNotFound
	}
	if err != nil {
		return m, err
	}
	defer f.Close()
	if err = json.NewDecoder(io.LimitReader(f, 16384)).Decode(&m); err != nil {
		return m, err
	}
	if m.ID != id || m.Size < 0 {
		return m, fmt.Errorf("invalid metadata for %s", id)
	}
	return m, nil
}
func (d *Disk) Get(id string) (domain.File, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.get(id)
}
func (d *Disk) Open(id string) (io.ReadCloser, error) {
	if !ValidID(id) {
		return nil, domain.ErrNotFound
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	f, err := os.Open(d.path(id, "blob"))
	if os.IsNotExist(err) {
		return nil, domain.ErrNotFound
	}
	return f, err
}
func (d *Disk) Delete(id string) error {
	if !ValidID(id) {
		return domain.ErrNotFound
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.remove(id)
}
func (d *Disk) remove(id string) error {
	info, err := os.Stat(d.path(id, "blob"))
	if os.IsNotExist(err) {
		return domain.ErrNotFound
	}
	if err != nil {
		return err
	}
	parent := filepath.Join(d.root, "files")
	tombstone := filepath.Join(parent, ".deleted-"+id)
	if err = os.Rename(filepath.Join(parent, id), tombstone); err != nil {
		return err
	}
	// Publish the revocation atomically before removing any part of the bundle.
	if err = syncDir(parent); err != nil {
		return err
	}
	if err = os.RemoveAll(tombstone); err != nil {
		return err
	}
	d.used -= info.Size()
	d.count--
	return syncDir(parent)
}
func (d *Disk) Cleanup(now time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	entries, err := os.ReadDir(filepath.Join(d.root, "files"))
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !ValidID(entry.Name()) {
			continue
		}
		m, err := d.get(entry.Name())
		if err != nil {
			return err
		}
		if !now.Before(m.ExpiresAt) {
			if err = d.remove(m.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// BindIdentity fails closed when a data volume is paired with a different master key.
// The caller supplies a non-secret fingerprint, never the master key itself.
func (d *Disk) BindIdentity(identity []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(identity) != 32 {
		return errors.New("invalid key fingerprint")
	}
	path := filepath.Join(d.root, "key-id")
	current, err := os.ReadFile(path)
	if err == nil {
		if !bytes.Equal(current, identity) {
			return errors.New("master key does not match data volume")
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	if d.count != 0 {
		return errors.New("existing data volume is missing key identity")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(identity)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if syncErr != nil {
		return syncErr
	}
	if closeErr != nil {
		return closeErr
	}
	return syncDir(d.root)
}
