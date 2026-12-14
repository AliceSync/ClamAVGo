package clamav

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"syscall"
)

// Distribution FreshClam profiles can allow private temporary files while
// denying arbitrary paths in HOME. Never change the system's access policy.
func updateWorkspace() (string, error) {
	var err error
	for _, parent := range []string{"/var/tmp", "/tmp"} {
		var dir string
		dir, err = os.MkdirTemp(parent, "clamav-desktop-")
		if err == nil {
			return dir, nil
		}
	}
	return "", err
}

var signatures = []string{
	"main.cvd", "main.cld", "main.cvd.sign", "main.cld.sign",
	"daily.cvd", "daily.cld", "daily.cvd.sign", "daily.cld.sign",
	"bytecode.cvd", "bytecode.cld", "bytecode.cvd.sign", "bytecode.cld.sign",
}

// ClamAV 1.5 uses versioned detached signatures, e.g. daily-28210.cvd.sign.
var detached = regexp.MustCompile(`^(main|daily|bytecode)-[0-9]+\.c[vl]d\.sign$`)

func signatureNames(dirs ...string) ([]string, error) {
	names := slices.Clone(signatures)
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			name := entry.Name()
			if detached.MatchString(name) && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	return names, nil
}

// Copy instead of linking. Updates must not change the live database until
// the new signatures have been loaded and tested by the scanner.
func copySignature(src, dst, name string) (bool, error) {
	in, err := os.OpenFile(filepath.Join(src, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("invalid database file %s", name)
	}
	path := filepath.Join(dst, name)
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return false, err
	}
	_, copyErr := io.Copy(out, in)
	err = out.Close()
	if copyErr != nil {
		return false, copyErr
	}
	if err != nil {
		return false, err
	}
	return true, os.Chtimes(path, info.ModTime(), info.ModTime())
}

func seedSignatures(ctx context.Context, live, work string) error {
	names, err := signatureNames(live)
	if err != nil {
		return err
	}
	for _, name := range append(names, "freshclam.dat") {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := copySignature(live, work, name); err != nil {
			return err
		}
	}
	return nil
}

// Stage all writes on the destination filesystem before replacing any file.
// FreshClam may replace a .cvd with a .cld, or the reverse. Only retire
// counterparts from the managed set, leaving custom databases untouched.
func publishSignatures(ctx context.Context, work, live string, names []string) error {
	stage, err := os.MkdirTemp(live, ".incoming-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	var present, absent []string
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		exists, err := copySignature(work, stage, name)
		if err != nil {
			return err
		}
		dest, err := os.Lstat(filepath.Join(live, name))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if dest != nil && !dest.Mode().IsRegular() {
			return fmt.Errorf("invalid destination %s", name)
		}
		if exists {
			present = append(present, name)
		} else if dest != nil && name != "freshclam.dat" {
			absent = append(absent, name)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, name := range present {
		if err := os.Rename(filepath.Join(stage, name), filepath.Join(live, name)); err != nil {
			return err
		}
	}
	for _, name := range absent {
		if err := os.Remove(filepath.Join(live, name)); err != nil {
			return err
		}
	}
	return nil
}
