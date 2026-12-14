package quarantine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
)

// Proof binds a manually quarantined file to its bytes and original directory.
// Older personal records do not have this field.
type Proof struct {
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	ParentDev   uint64 `json:"parent_dev"`
	ParentInode uint64 `json:"parent_inode"`
}

func openOwned(path string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Nlink != 1 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		f.Close()
		return nil, nil, errors.New("仅支持本用户的单链接普通文件 / Owned regular files without hard links only")
	}
	return f, st, nil
}

// HoldManual uses a fresh random destination inside the user's private vault.
// The caller persists the proof before the original directory entry is moved.
func HoldManual(ctx context.Context, src, dst string, check Rescan, save func(Proof, string) error) error {
	par, err := parent(src)
	if err != nil {
		return err
	}
	defer par.Close()
	src = pinned(par, src)
	f, st, err := openOwned(src)
	if err != nil {
		return err
	}
	defer f.Close()
	sig, err := check(f)
	if err != nil {
		return err
	}
	dev, ino, err := identity(par)
	if err != nil {
		return err
	}
	hash, err := digest(f, st.Size())
	if err != nil {
		return err
	}
	if err = save(Proof{hash, st.Size(), dev, ino}, sig); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if _, err = os.Lstat(dst); !os.IsNotExist(err) {
		return errors.New("quarantine destination not available")
	}
	now, err := os.Lstat(src)
	if err != nil || !os.SameFile(st, now) || now.Size() != st.Size() || now.Sys().(*syscall.Stat_t).Ctim != st.Sys().(*syscall.Stat_t).Ctim {
		return errors.New("文件已变化 / File changed")
	}
	// Renaming avoids an unlink of an unrelated replacement between link
	// and remove. If a race still wins, keep the file without overwriting.
	if err = os.Rename(src, dst); err != nil {
		return err
	}
	saved, err := os.Lstat(dst)
	if err != nil || !os.SameFile(st, saved) || saved.Size() != st.Size() || !saved.ModTime().Equal(st.ModTime()) || saved.Sys().(*syscall.Stat_t).Nlink != 1 {
		if os.Link(dst, src) == nil {
			_ = os.Remove(dst)
			return errors.New("文件已被替换 / File was replaced")
		}
		return fmt.Errorf("文件已变化，保留副本供人工核查 / Changed file retained for review: %s", dst)
	}
	if err = f.Chmod(0600); err != nil {
		return err
	}
	return f.Sync()
}

func RestoreManual(path, original string, proof *Proof) error {
	f, st, err := openOwned(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err = restoreLink(f, st, original, proof); err != nil {
		return err
	}
	return os.Remove(path)
}

// Both stores use the same no-overwrite restore. Only legacy personal
// items may have no proof. Never follow symlinks, including in parents.
func restoreLink(f *os.File, st os.FileInfo, original string, proof *Proof) error {
	par, err := parent(original)
	if err != nil {
		return err
	}
	defer par.Close()
	if proof != nil {
		dev, ino, err := identity(par)
		if err != nil || dev != proof.ParentDev || ino != proof.ParentInode {
			return errors.New("原目录已变化 / Original folder changed")
		}
		if st.Size() != proof.Size {
			return errors.New("隔离文件大小已变化 / Quarantined file size changed")
		}
		hash, err := digest(f, proof.Size)
		if err != nil || hash != proof.SHA256 {
			return errors.New("隔离文件校验失败 / Quarantine digest mismatch")
		}
	}
	now, err := os.Lstat(f.Name())
	if err != nil || !os.SameFile(st, now) || now.Sys().(*syscall.Stat_t).Ctim != st.Sys().(*syscall.Stat_t).Ctim {
		return errors.New("隔离文件已变化 / Quarantined file changed")
	}
	if err = f.Chmod(0600); err != nil {
		return err
	}
	return os.Link(f.Name(), pinned(par, original))
}
