// Package storage implements a single-process, crash-recoverable local repository.
// The data directory must be private to the service account on a local filesystem.
package storage

import (
	"bytes"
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
	mu              sync.RWMutex
	root            string
	lock            *os.File
	quota, used     int64
	maxFiles, count int
	files           map[string]domain.File
	pending         map[string]struct{}
}

func ValidID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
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
	d := &Disk{root: root, lock: lock, quota: quota, maxFiles: maxFiles, files: make(map[string]domain.File), pending: make(map[string]struct{})}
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
		if d.count >= d.maxFiles {
			return nil, errors.New("existing data exceeds configured file-count limit")
		}
		m, err := d.readMetadata(entry.Name())
		if err != nil {
			return nil, err
		}
		blob, err := os.Stat(d.path(m.ID, "blob"))
		if err != nil {
			return nil, err
		}
		d.files[m.ID] = m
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

// reserve charges quota and count before I/O; readers never wait for bulk writes.
func (d *Disk) reserve(m domain.File, size int64) (int64, error) {
	if !ValidID(m.ID) || m.Size < 0 {
		return 0, domain.ErrInvalid
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.files[m.ID]; ok {
		return 0, errors.New("duplicate file ID")
	}
	if _, ok := d.pending[m.ID]; ok {
		return 0, errors.New("duplicate pending ID")
	}
	available := d.quota - d.used
	if d.count >= d.maxFiles || available < 0 {
		return 0, domain.ErrQuota
	}
	if size < 0 {
		size = available
	}
	if size > available {
		return 0, domain.ErrQuota
	}
	d.used += size
	d.count++
	d.pending[m.ID] = struct{}{}
	return size, nil
}
func (d *Disk) publish(m domain.File, size int64, write func(string, int64) (int64, error)) error {
	reserved, err := d.reserve(m, size)
	if err != nil {
		return err
	}
	published := false
	defer func() {
		if !published {
			d.mu.Lock()
			delete(d.pending, m.ID)
			d.used -= reserved
			d.count--
			d.mu.Unlock()
		}
	}()
	dir, err := os.MkdirTemp(filepath.Join(d.root, "files"), ".pending-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	n, err := write(filepath.Join(dir, "blob"), reserved)
	if err != nil {
		return err
	}
	if n > reserved {
		return domain.ErrQuota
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
	syncErr := mf.Sync()
	closeErr := mf.Close()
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
	d.mu.Lock()
	defer d.mu.Unlock()
	if err = os.Rename(dir, filepath.Join(d.root, "files", m.ID)); err != nil {
		return err
	}
	d.files[m.ID] = cloneFile(m)
	delete(d.pending, m.ID)
	d.used -= reserved - n
	published = true
	return syncDir(filepath.Join(d.root, "files"))
}
func (d *Disk) Put(m domain.File, src io.Reader) error {
	// A generic reader has unknown size: reserve the available budget conservatively.
	// Production uploads use Publish with an exact ciphertext size.
	return d.publish(m, -1, func(dest string, limit int64) (int64, error) {
		f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return 0, err
		}
		n, copyErr := io.Copy(f, io.LimitReader(src, limit+1))
		syncErr := f.Sync()
		closeErr := f.Close()
		if copyErr != nil {
			return n, copyErr
		}
		if n > limit {
			return n, domain.ErrQuota
		}
		if syncErr != nil {
			return n, syncErr
		}
		return n, closeErr
	})
}

// Publish transfers ownership of a completed service staging file, avoiding a full copy.
// A valid owned source is consumed even on failure. The caller must only close its
// descriptor afterward, never write to it or remove/reuse its old pathname.
func (d *Disk) Publish(m domain.File, source string) error {
	absolute, err := filepath.Abs(source)
	if err != nil {
		return err
	}
	staging, err := filepath.Abs(filepath.Join(d.root, "staging"))
	if err != nil {
		return err
	}
	if filepath.Dir(absolute) != staging {
		return domain.ErrInvalid
	}
	info, err := os.Lstat(absolute)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return domain.ErrInvalid
	}
	moved := false
	defer func() {
		if !moved {
			os.Remove(absolute)
		}
	}()
	return d.publish(m, info.Size(), func(dest string, _ int64) (int64, error) {
		f, err := os.OpenFile(absolute, os.O_RDWR, 0)
		if err != nil {
			return 0, err
		}
		current, statErr := f.Stat()
		if statErr != nil {
			f.Close()
			return 0, statErr
		}
		if !os.SameFile(info, current) || current.Size() != info.Size() {
			f.Close()
			return 0, domain.ErrInvalid
		}
		syncErr := f.Sync()
		closeErr := f.Close()
		if syncErr != nil {
			return 0, syncErr
		}
		if closeErr != nil {
			return 0, closeErr
		}
		if err = os.Rename(absolute, dest); err != nil {
			return 0, err
		}
		moved = true
		return info.Size(), nil
	})
}
func cloneFile(m domain.File) domain.File {
	m.Envelope.Salt = bytes.Clone(m.Envelope.Salt)
	m.Envelope.Wrapped = bytes.Clone(m.Envelope.Wrapped)
	m.DeleteHash = bytes.Clone(m.DeleteHash)
	return m
}
func (d *Disk) readMetadata(id string) (domain.File, error) {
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
	d.mu.RLock()
	defer d.mu.RUnlock()
	m, ok := d.files[id]
	if !ok {
		return domain.File{}, domain.ErrNotFound
	}
	return cloneFile(m), nil
}
func (d *Disk) Open(id string) (io.ReadCloser, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if _, ok := d.files[id]; !ok {
		return nil, domain.ErrNotFound
	}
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
	if _, ok := d.files[id]; !ok {
		return domain.ErrNotFound
	}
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
	delete(d.files, id)
	d.used -= info.Size()
	d.count--
	return syncDir(parent)
}
func (d *Disk) Cleanup(now time.Time) error {
	d.mu.RLock()
	expired := make([]string, 0)
	for id, m := range d.files {
		if !now.Before(m.ExpiresAt) {
			expired = append(expired, id)
		}
	}
	d.mu.RUnlock()
	for _, id := range expired {
		if err := d.Delete(id); err != nil && !errors.Is(err, domain.ErrNotFound) {
			return err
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

// HasLegacyFiles identifies data that still needs the original server encryption key.
func (d *Disk) HasLegacyFiles() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	for _, m := range d.files {
		if !m.ClientEncrypted {
			return true
		}
	}
	return false
}
