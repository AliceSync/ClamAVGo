// Package quarantine implements the private, file-backed automatic quarantine.
// A detection is only a hint. Confirm the same bytes and signature on a pinned
// inode before removing a directory entry. Never run a command from a log.
package quarantine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"clamav-gui/internal/clamav"
)

const (
	Pending  = "pending"
	Held     = "held"
	Restored = "restored"
	Deleted  = "deleted"
	Failed   = "failed"
)

type Record struct {
	ID, Original, Signature, SHA256, State, Problem string
	When, Updated                                   time.Time
	UID, GID                                        uint32
	Size                                            int64
	ParentDev, ParentInode                          uint64
}

type Store struct{ Dir string }
type Rescan func(*os.File) (string, error)

func ValidID(id string) bool {
	return len(id) == 26 && strings.Trim(id, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") == ""
}

func (s Store) open() (*os.File, error) {
	if err := os.Mkdir(s.Dir, 0700); err != nil && !os.IsExist(err) {
		return nil, err
	}
	dir, err := os.OpenFile(s.Dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	st, err := dir.Stat()
	if err != nil || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || st.Mode().Perm()&0077 != 0 {
		dir.Close()
		return nil, errors.New("unsafe quarantine directory")
	}
	if err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX); err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

func (s Store) file(id string) string { return filepath.Join(s.Dir, id+".held") }
func (s Store) save(dir *os.File, r Record) error {
	f, err := os.CreateTemp(s.Dir, ".metadata-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(r)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(f.Name(), s.file(r.ID)+".json")
	}
	if err != nil {
		return err
	}
	return dir.Sync()
}

func (s Store) read(id string) (Record, error) {
	var r Record
	if !ValidID(id) {
		return r, errors.New("invalid quarantine ID")
	}
	f, err := os.OpenFile(s.file(id)+".json", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return r, err
	}
	defer f.Close()
	if err = json.NewDecoder(io.LimitReader(f, 65536)).Decode(&r); err != nil {
		return r, err
	}
	if r.ID != id || !validPath(r.Original) || r.Size < 0 {
		return Record{}, errors.New("invalid quarantine metadata")
	}
	return r, nil
}

func validPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/" && !strings.ContainsAny(path, "\r\n\x00") && utf8.ValidString(path)
}

func (s Store) Prepare() error {
	dir, err := s.open()
	if err != nil {
		return err
	}
	dir.Close()
	_, err = s.List()
	return err
}

func (s Store) List() ([]Record, error) {
	if _, err := os.Lstat(s.Dir); os.IsNotExist(err) {
		return nil, nil
	}
	dir, err := s.open()
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	files, err := os.ReadDir(s.Dir)
	if err != nil {
		return nil, err
	}
	var records []Record
	for _, de := range files {
		id, ok := strings.CutSuffix(de.Name(), ".held.json")
		if !ok {
			continue
		}
		r, err := s.read(id)
		if err != nil {
			return nil, err
		}
		if r.State == Pending {
			r = s.recoverCapture(r)
			if r.State != Pending {
				if e := s.save(dir, r); e != nil {
					return nil, e
				}
			}
		}
		records = append(records, r)
	}
	slices.SortFunc(records, func(a, b Record) int { return b.Updated.Compare(a.Updated) })
	return records, nil
}

// Called with the store locked. Never remove the only copy of a file,
// even when interrupted between the rename and a metadata update.
func (s Store) recoverCapture(r Record) Record {
	r.Problem = "隔离中断，请核查原路径 / Interrupted. Verify original path."
	check := filepath.Join(s.Dir, ".check-"+r.ID)
	dst := s.file(r.ID)
	held, err := os.Lstat(dst)
	if err != nil && !os.IsNotExist(err) {
		return r
	}
	if tmp, e := os.Lstat(check); e == nil {
		if !tmp.Mode().IsRegular() || tmp.Sys().(*syscall.Stat_t).Nlink != 2 {
			r.Problem = "保留副本，请人工核查 / Retained for manual review: " + check
			return r
		}
		other := held
		if other == nil {
			dir, e := parent(r.Original)
			if e != nil {
				return r
			}
			defer dir.Close()
			other, e = os.Lstat(pinned(dir, r.Original))
			if e != nil {
				return r
			}
		}
		if !os.SameFile(tmp, other) || os.Remove(check) != nil {
			return r
		}
	} else if !os.IsNotExist(e) {
		return r
	}
	r.Updated = time.Now()
	if held == nil {
		r.State = Failed
		return r
	}
	if !held.Mode().IsRegular() || r.SHA256 == "" {
		return r
	}
	f, e := os.OpenFile(dst, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return r
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !os.SameFile(held, st) || st.Sys().(*syscall.Stat_t).Nlink != 1 || st.Sys().(*syscall.Stat_t).Uid != r.UID || st.Size() != r.Size {
		return r
	}
	if h, e := digest(f, r.Size); e != nil || h != r.SHA256 || f.Chmod(0600) != nil {
		return r
	}
	r.State = Held
	r.Problem = "中断后已验证隔离文件 / Recovered and verified after interruption."
	return r
}

// Walk each component with O_NOFOLLOW. Keep the parent open across capture
// and restore, even if a different directory replaces the original path.
func parent(path string) (*os.File, error) {
	if !validPath(path) {
		return nil, errors.New("invalid original path")
	}
	const flags = 0x200000 | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC // O_PATH
	fd, err := syscall.Open("/", flags, 0)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(filepath.Dir(path), "/"), "/") {
		if part == "" {
			continue
		}
		next, e := syscall.Openat(fd, part, flags, 0)
		syscall.Close(fd)
		if e != nil {
			return nil, e
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), filepath.Dir(path)), nil
}
func pinned(dir *os.File, path string) string {
	return fmt.Sprintf("/proc/self/fd/%d/%s", dir.Fd(), filepath.Base(path))
}
func identity(f *os.File) (uint64, uint64, error) {
	st, err := f.Stat()
	if err != nil {
		return 0, 0, err
	}
	info := st.Sys().(*syscall.Stat_t)
	return uint64(info.Dev), info.Ino, nil
}
func digest(f *os.File, size int64) (string, error) {
	if _, err := f.Seek(0, 0); err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, size+1))
	if err != nil || n != size {
		return "", errors.New("文件大小已变化 / File size changed")
	}
	_, err = f.Seek(0, 0)
	return fmt.Sprintf("%x", h.Sum(nil)), err
}

func (s Store) Capture(ctx context.Context, p clamav.Protection, path, sig string, scan Rescan) (Record, error) {
	r := Record{ID: rand.Text(), Original: path, Signature: sig, When: time.Now(), State: Pending}
	if !p.Auto || !validPath(path) || !p.Covers(path) || clamav.Classify(sig) != clamav.Malware || scan == nil || strings.HasPrefix(path, s.Dir+"/") {
		return r, errors.New("not eligible for automatic quarantine")
	}
	dir, err := s.open()
	if err != nil {
		return r, err
	}
	defer dir.Close()
	r.Updated = r.When
	if err = s.save(dir, r); err != nil {
		return r, err
	}
	err = s.capture(ctx, dir, &r, p, scan)
	if err != nil {
		if r.State != Held {
			r.State = Failed
		}
		r.Problem = err.Error()
	}
	// During the rescan another process may remove the original. A private
	// link that has become the only copy must remain available for review.
	check := filepath.Join(s.Dir, ".check-"+r.ID)
	if st, e := os.Lstat(check); !os.IsNotExist(e) {
		if e == nil && st.Sys().(*syscall.Stat_t).Nlink > 1 {
			e = os.Remove(check)
		} else if e == nil {
			e = errors.New("原路径已丢失，保留唯一副本 / Only copy retained")
		}
		if e != nil {
			err = errors.Join(err, fmt.Errorf("%w: %s", e, check))
			r.State, r.Problem = Pending, err.Error()
		}
	}
	r.Updated = time.Now()
	return r, errors.Join(err, s.save(dir, r))
}

func (s Store) capture(ctx context.Context, dir *os.File, r *Record, p clamav.Protection, scan Rescan) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	par, err := parent(r.Original)
	if err != nil {
		return err
	}
	defer par.Close()
	if r.ParentDev, r.ParentInode, err = identity(par); err != nil {
		return err
	}
	src := pinned(par, r.Original)
	st, err := os.Lstat(src)
	if err != nil {
		return err
	}
	info := st.Sys().(*syscall.Stat_t)
	r.Size, r.UID, r.GID = st.Size(), info.Uid, info.Gid
	if !st.Mode().IsRegular() || info.Nlink != 1 || os.Geteuid() != 0 && info.Uid != uint32(os.Geteuid()) || r.Size <= 0 || r.Size > int64(p.MaxMiB)<<20 {
		return errors.New("跳过特殊文件、多硬链接、非本人文件或超限文件 / Unsupported file, owner, link count or size")
	}
	// A private hard link keeps the original in place during verification.
	// It also allows rechecking a blocked file outside the watched tree.
	tmp := filepath.Join(s.Dir, ".check-"+r.ID)
	if err = os.Link(src, tmp); err != nil {
		if errors.Is(err, syscall.EXDEV) {
			return errors.New("跨文件系统，未移动原文件 / Different filesystem. Original retained.")
		}
		return err
	}
	if link, e := os.Lstat(tmp); e != nil || !os.SameFile(st, link) {
		return errors.New("source changed")
	}
	f, err := os.OpenFile(tmp, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !os.SameFile(st, before) || before.Sys().(*syscall.Stat_t).Nlink != 2 {
		return errors.New("source identity changed")
	}
	if r.SHA256, err = digest(f, r.Size); err != nil {
		return err
	}
	found, err := scan(f)
	if err != nil {
		return err
	}
	if found != r.Signature || clamav.Classify(found) != clamav.Malware {
		return errors.New("复扫未确认相同威胁 / Rescan did not confirm the same signature")
	}
	after, err := digest(f, r.Size)
	if err != nil || after != r.SHA256 {
		return errors.New("content changed")
	}
	if err = s.save(dir, *r); err != nil {
		return err
	}
	current, err := os.Lstat(src)
	if err != nil || !os.SameFile(before, current) || current.Sys().(*syscall.Stat_t).Nlink != 2 || before.Sys().(*syscall.Stat_t).Ctim != current.Sys().(*syscall.Stat_t).Ctim {
		return errors.New("source changed during rescan")
	}
	// Cancellation before the commit leaves the original in place. After
	// the rename, finish persisting the outcome even if stopping.
	if err := ctx.Err(); err != nil {
		return err
	}
	dst := s.file(r.ID)
	if err = os.Rename(src, dst); err != nil {
		return err
	}
	saved, err := os.Lstat(dst)
	if err != nil || !os.SameFile(st, saved) || saved.Size() != st.Size() || !saved.ModTime().Equal(st.ModTime()) {
		// A racing replacement must never be deleted or overwrite a new arrival.
		if e := os.Link(dst, src); e == nil {
			_ = os.Remove(dst)
		} else {
			return fmt.Errorf("unexpected replacement retained in quarantine for manual recovery: %s", dst)
		}
		return errors.New("source replaced before capture")
	}
	r.State = Held
	if err = f.Chmod(0600); err != nil {
		return err
	}
	return f.Sync()
}

func (s Store) Action(id string, restore bool) (Record, error) {
	dir, err := s.open()
	if err != nil {
		return Record{}, err
	}
	defer dir.Close()
	r, err := s.read(id)
	if err != nil {
		return r, err
	}
	if r.State != Held {
		return r, errors.New("not held")
	}
	path := s.file(id)
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return r, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Nlink != 1 || st.Sys().(*syscall.Stat_t).Uid != r.UID || st.Sys().(*syscall.Stat_t).Gid != r.GID || st.Size() != r.Size {
		return r, errors.New("隔离文件已变化 / Quarantined file changed")
	}
	if restore {
		proof := Proof{r.SHA256, r.Size, r.ParentDev, r.ParentInode}
		if err = restoreLink(f, st, r.Original, &proof); err != nil {
			return r, err
		}
		r.State = Restored
	} else {
		r.State = Deleted
	}
	if err = os.Remove(path); err != nil {
		return r, err
	}
	r.Updated = time.Now()
	return r, s.save(dir, r)
}
