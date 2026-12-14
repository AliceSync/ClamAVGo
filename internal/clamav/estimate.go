package clamav

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const maxDirDepth = 256

var errTooDeep = errors.New("已跳过超出目录层级限制的内容 / Directory depth limit reached")

func (s Engine) exclusions() []string {
	return []string{"/proc", "/dev", "/sys", "/run", s.Vault, s.Dir, s.DB}
}

func (s Engine) walk(ctx context.Context, r ScanOptions, onError func(error), visit func(string, os.FileInfo) error) error {
	for _, root := range r.targets() {
		if err := s.walkRoot(ctx, root, r, onError, visit); err != nil {
			return err
		}
	}
	return nil
}

func (s Engine) walkRoot(ctx context.Context, root string, r ScanOptions, onError func(error), visit func(string, os.FileInfo) error) error {
	excluded := s.exclusions()
	depth := maxDirDepth
	if r.Policy != nil {
		depth = r.Policy.DirectoryDepth()
	}
	var device uint64
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err := r.Control.Wait(ctx); err != nil {
			return err
		}
		if err != nil {
			onError(err)
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if entry.IsDir() {
			if !r.Recursive && path != root {
				return fs.SkipDir
			}
			if !r.Daemon && path != root && strings.Count(strings.TrimPrefix(path, strings.TrimSuffix(root, "/")), "/") >= depth {
				onError(&fs.PathError{Op: "scan", Path: path, Err: errTooDeep})
				return fs.SkipDir
			}
			for _, dir := range excluded {
				if dir != "" && path == dir {
					return fs.SkipDir
				}
			}
		}
		st, err := entry.Info()
		if err != nil {
			onError(err)
			return nil
		}
		dev := st.Sys().(*syscall.Stat_t).Dev
		if path == root {
			device = dev
		}
		if dev != device {
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if st.Mode().IsRegular() {
			return visit(path, st)
		}
		return nil
	})
}

func (s Engine) estimate(ctx context.Context, j Progress, r ScanOptions) (bool, error) {
	n := 0
	partial := false
	tooDeep := false
	err := s.walk(ctx, r, func(err error) {
		if errors.Is(err, errTooDeep) {
			tooDeep = true
		}
		if !partial {
			j.Line(err.Error())
		}
		partial = true
	}, func(_ string, st os.FileInfo) error {
		if st.Size() > 0 || r.Daemon {
			n++
		}
		if n%500 == 0 {
			j.Estimate(n, false, partial)
		}
		return nil
	})
	j.Estimate(n, true, partial)
	if err == nil && tooDeep {
		err = errTooDeep
	}
	return partial, err
}
