package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"clamav-gui/internal/system"
)

type Service struct {
	monitorMu, historyMu sync.Mutex
	monitor              *Job
	Home, Dir, DB, Vault string
	systemDirs           system.Tools
	dbDirs               []string
	lock                 *os.File
	busy, protection     sync.Mutex
}

func Open(home string) (*Service, error) {
	if !filepath.IsAbs(home) || strings.ContainsAny(home, "\r\n") {
		return nil, errors.New("invalid home directory")
	}
	base := filepath.Join(home, ".clamav-gui")
	s := &Service{Home: home, Dir: filepath.Join(base, "desktop"), DB: filepath.Join(base, "db"), Vault: filepath.Join(base, "quarantine"),
		systemDirs: []string{"/usr/bin", "/bin", "/usr/local/bin", "/usr/sbin", "/sbin", "/usr/local/sbin"},
		dbDirs:     []string{"/var/lib/clamav", "/usr/local/share/clamav", "/var/db/clamav", "/usr/share/clamav"}}
	for _, d := range []string{base, s.Dir, s.DB, s.Vault} {
		if err := os.MkdirAll(d, 0700); err != nil {
			return nil, err
		}
		st, err := os.Lstat(d)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return nil, fmt.Errorf("unsafe application directory %q", d)
		}
	}
	f, err := os.Open(s.Dir)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("ClamAV Desktop 已在运行 / already running: %w", err)
	}
	s.lock = f
	return s, nil
}

func (s *Service) Close() error { s.stopWatch(); return s.lock.Close() }

func saveJSON(path string, v any) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".write-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(v)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func readJSON(path string, out any, limit int64) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return err
	}
	if int64(len(b)) > limit {
		return errors.New("file too large")
	}
	return json.Unmarshal(b, out)
}
