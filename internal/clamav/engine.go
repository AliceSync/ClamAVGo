package clamav

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"clamav-gui/internal/installer"
	"clamav-gui/internal/system"
)

type Engine struct {
	Dir, DB, Vault string
	Tools          system.Tools
	DBDirs         []string
	UserOnly       bool
}

func (s Engine) Find(ctx context.Context, name string) (string, string) {
	if p := s.Tools.Find(name); !s.UserOnly && p != "" {
		if version, err := s.Version(ctx, p); err == nil {
			return p, version
		}
	}
	if dir := installer.RuntimeDir(s.Dir); installer.ValidRuntime(dir) {
		p := filepath.Join(dir, "bin", name)
		if version, err := s.Version(ctx, p); err == nil {
			return p, version
		}
	}
	return "", ""
}

func (s Engine) Version(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	args := []string{"--version"}
	if filepath.Base(path) == "freshclam" {
		// FreshClam parses its config even for --version. A portable install
		// need not have a default config, and Ubuntu confines system FreshClam.
		args = append(args, "--config-file="+os.DevNull)
	}
	var version, diagnostic string
	code, err := system.Stream(ctx, s.engineCommand(ctx, path, args...), func(line string) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ClamAV ") {
			version, _, _ = strings.Cut(line, "/")
		} else if diagnostic == "" {
			diagnostic = fmt.Sprintf("%.240s", line)
		}
	})
	if err != nil {
		return "", err
	}
	if code != 0 || version == "" {
		return "", fmt.Errorf("%s --version (exit %d) %s", path, code, diagnostic)
	}
	return version, nil
}

func (s Engine) engineCommand(ctx context.Context, path string, args ...string) *exec.Cmd {
	c := system.Command(ctx, path, args...)
	if s.Dir != "" && strings.HasPrefix(path, s.Dir+"/") {
		dir := filepath.Dir(filepath.Dir(path))
		c.Env = append(c.Env, "LD_LIBRARY_PATH="+filepath.Join(dir, "lib"), "CVD_CERTS_DIR="+filepath.Join(dir, "etc/certs"))
	}
	return c
}

func dbTime(dir, base string) time.Time {
	for _, ext := range []string{".cld", ".cvd"} {
		path := filepath.Join(dir, base+ext)
		if st, err := os.Lstat(path); err == nil && st.Mode().IsRegular() && st.Size() > 0 {
			if f, e := os.Open(path); e == nil {
				f.Close()
				return st.ModTime()
			}
		}
	}
	return time.Time{}
}

func (s Engine) Database() (string, time.Time) {
	return findDB(append([]string{s.DB}, s.DBDirs...))
}

func (s Engine) SystemDatabase() (string, time.Time) {
	// The desktop may lack permission to read either signature, but must
	// still confirm both files before offering to start clamd.
	for _, dir := range s.DBDirs {
		stat := func(base string) time.Time {
			for _, ext := range []string{".cld", ".cvd"} {
				st, err := os.Lstat(filepath.Join(dir, base+ext))
				if err == nil && st.Mode().IsRegular() && st.Size() > 0 {
					return st.ModTime()
				}
			}
			return time.Time{}
		}
		if daily := stat("daily"); !daily.IsZero() && !stat("main").IsZero() {
			return dir, daily
		}
	}
	return "", time.Time{}
}

func findDB(dirs []string) (string, time.Time) {
	for _, dir := range dirs {
		daily := dbTime(dir, "daily")
		if !daily.IsZero() && !dbTime(dir, "main").IsZero() {
			return dir, daily
		}
	}
	return "", time.Time{}
}
