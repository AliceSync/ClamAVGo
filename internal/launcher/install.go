package launcher

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"clamav-gui/internal/system"
)

type Status struct {
	Paths
	Present, Current bool
	Problem          error
}

func Inspect(home string) Status {
	p, err := Resolve(home)
	if err != nil {
		return Status{Paths: p, Problem: err}
	}
	return p.Status()
}

type target struct {
	path, content string
	mode          os.FileMode
	previous      string
	info          os.FileInfo
}

func (p Paths) targets() []target {
	entry := p.entry()
	files := []target{{path: p.Icon, content: icon, mode: 0644}, {path: p.Menu, content: entry, mode: 0644}}
	if p.Desktop != "" {
		files = append(files, target{path: p.Desktop, content: entry, mode: 0755})
	}
	return files
}

func (t *target) inspect(p Paths) error {
	info, err := os.Lstat(t.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	conflict := fmt.Errorf("保留同名或已修改的文件 / Preserving existing or modified file: %s", t.path)
	if !info.Mode().IsRegular() || info.Size() > 64<<10 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return conflict
	}
	f, err := os.OpenFile(t.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		return conflict
	}
	data, err := io.ReadAll(io.LimitReader(f, 64<<10+1))
	if err != nil {
		return err
	}
	content := string(data)
	if (t.path == p.Icon && content != icon) || (t.path != p.Icon && !p.ours(content)) {
		return conflict
	}
	t.info = info
	t.previous = content
	return nil
}

func (t target) current() bool {
	return t.info != nil && t.content == t.previous && t.info.Mode().Perm()&0700 == t.mode&0700
}

func (p Paths) Status() Status {
	state := Status{Paths: p, Current: true}
	for _, t := range p.targets() {
		if err := t.inspect(p); err != nil {
			state.Problem = errors.Join(state.Problem, err)
		}
		state.Present = state.Present || t.info != nil
		state.Current = state.Current && t.current()
	}
	return state
}

// Stage changes in the destination directory. New files use no-replace
// semantics, and only an identified previous entry may be replaced.
func write(path, content string, mode os.FileMode, previous os.FileInfo) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".clamav-gui-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = io.WriteString(f, content); err == nil {
		err = f.Chmod(mode)
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if previous == nil {
		return os.Link(f.Name(), path)
	}
	if st, e := os.Lstat(path); e != nil || !os.SameFile(previous, st) {
		return fmt.Errorf("file changed: %s", path)
	}
	return os.Rename(f.Name(), path)
}

func (p Paths) install() error {
	if strings.Contains(p.Executable, "=") {
		return errors.New("程序路径不能含等号 / Desktop entries cannot launch a path containing '='")
	}
	info, err := os.Stat(p.Executable)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return errors.New("程序不可执行 / Invalid executable")
	}
	files := p.targets()
	for i := range files {
		if err := files[i].inspect(p); err != nil {
			return err
		}
	}
	var changed []target
	for _, t := range files {
		if t.current() {
			continue
		}
		if err := write(t.path, t.content, t.mode, t.info); err != nil {
			for i := len(changed) - 1; i >= 0; i-- {
				prev := changed[i]
				now := target{path: prev.path}
				if e := now.inspect(p); e != nil || now.previous != prev.content {
					continue
				}
				if prev.info == nil {
					err = errors.Join(err, os.Remove(prev.path))
				} else {
					err = errors.Join(err, write(prev.path, prev.previous, prev.info.Mode().Perm(), now.info))
				}
			}
			return err
		}
		changed = append(changed, t)
	}
	return nil
}

// Install only adds shortcuts. Never copy the executable, change the user's
// favorites, or elevate. GNOME may still require a manual "Allow Launching".
func (p Paths) Install() (manualTrust bool, err error) {
	if err = p.install(); err != nil {
		return false, err
	}
	if p.Desktop == "" {
		return false, nil
	}
	return !setTrust(p.Desktop, true), nil
}

func setTrust(path string, trusted bool) bool {
	gio := system.Tools{"/usr/bin", "/bin"}.Find("gio")
	if gio == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	args := []string{"set", "-n", "-d", path, "metadata::trusted"}
	if trusted {
		args = []string{"set", "-n", "-t", "string", path, "metadata::trusted", "true"}
	}
	return system.Command(ctx, gio, args...).Run() == nil
}

// Remove also works for a partial install or an executable moved elsewhere.
func (p Paths) Remove() error {
	var result error
	for _, t := range p.targets() {
		if err := t.inspect(p); err != nil {
			result = errors.Join(result, err)
		} else if t.info != nil {
			if t.path == p.Desktop {
				setTrust(t.path, false)
			}
			if st, err := os.Lstat(t.path); err != nil || !os.SameFile(t.info, st) {
				result = errors.Join(result, fmt.Errorf("file changed: %s", t.path))
				continue
			}
			result = errors.Join(result, os.Remove(t.path))
		}
	}
	return result
}
