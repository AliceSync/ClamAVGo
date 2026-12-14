package launcher

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func put(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T) Paths {
	t.Helper()
	home := filepath.Join(t.TempDir(), "测试 用户")
	exe := filepath.Join(home, "下载", "clamav-gui linux-amd64")
	put(t, exe, "binary", 0755)
	config := filepath.Join(home, "自定义配置")
	t.Setenv("XDG_CONFIG_HOME", config)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "我的数据"))
	put(t, filepath.Join(config, "user-dirs.dirs"), `XDG_DESKTOP_DIR="$HOME/我的 桌面"`, 0600)
	p, err := paths(home, exe)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestInstallRelocateAndRemove(t *testing.T) {
	p := fixture(t)
	if p.Desktop != filepath.Join(p.home, "我的 桌面", filename) || p.Menu != filepath.Join(p.home, "我的数据", "applications", filename) {
		t.Fatal(p)
	}
	if state := p.Status(); state.Current || state.Present || state.Problem != nil {
		t.Fatal(state)
	}
	if err := p.install(); err != nil {
		t.Fatal(err)
	}
	if err := p.install(); err != nil {
		t.Fatal(err)
	}
	if state := p.Status(); !state.Current || !state.Present || state.Problem != nil {
		t.Fatal(state)
	}
	for _, file := range p.targets() {
		st, err := os.Stat(file.path)
		if err != nil || st.Mode().Perm() != file.mode {
			t.Fatal(file.path, st, err)
		}
		b, err := os.ReadFile(file.path)
		if err != nil || string(b) != file.content {
			t.Fatal(file.path, err)
		}
	}
	if !strings.Contains(p.entry(), "Exec=\""+p.Executable+"\" %f\n") || !strings.Contains(p.entry(), "StartupWMClass=clamav-gui linux-amd64\n") {
		t.Fatal(p.entry())
	}
	if _, err := os.Stat("/usr/bin/desktop-file-validate"); err == nil {
		if out, err := exec.Command("/usr/bin/desktop-file-validate", p.Desktop, p.Menu).CombinedOutput(); err != nil {
			t.Fatalf("%s: %s", err, out)
		}
	}
	moved := filepath.Join(p.home, "renamed")
	if err := os.Rename(p.Executable, moved); err != nil {
		t.Fatal(err)
	}
	p.Executable = moved
	if state := p.Status(); state.Current || !state.Present || state.Problem != nil {
		t.Fatal(state)
	}
	if err := p.install(); err != nil {
		t.Fatal(err)
	}
	if !p.Status().Current {
		t.Fatal(p.Status())
	}
	if err := os.Remove(p.Desktop); err != nil {
		t.Fatal(err)
	}
	if !p.Status().Present || p.Status().Current {
		t.Fatal(p.Status())
	}
	if err := p.install(); err != nil {
		t.Fatal(err)
	}
	if err := p.Remove(); err != nil {
		t.Fatal(err)
	}
	if err := p.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(moved); err != nil {
		t.Fatal(err)
	}
	for _, f := range p.targets() {
		if _, err := os.Lstat(f.path); !os.IsNotExist(err) {
			t.Fatal(f.path, err)
		}
	}
}

func TestRefuseConflictingFiles(t *testing.T) {
	p := fixture(t)
	put(t, p.Desktop, "personal", 0755)
	if err := p.install(); err == nil {
		t.Fatal("overwrote unrelated shortcut")
	}
	if _, err := os.Stat(p.Menu); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.Remove(p.Desktop); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(p.Executable, p.Desktop); err != nil {
		t.Fatal(err)
	}
	if err := p.install(); err == nil {
		t.Fatal("followed symlink")
	}
	if err := p.Remove(); err == nil {
		t.Fatal("removed symlink")
	}
	if _, err := os.Readlink(p.Desktop); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p.Desktop); err != nil {
		t.Fatal(err)
	}
	if err := p.install(); err != nil {
		t.Fatal(err)
	}
	edited := p.entry() + "X-Custom=changed\n"
	put(t, p.Menu, edited, 0644)
	if err := p.Remove(); err == nil {
		t.Fatal("expected warning")
	}
	if b, err := os.ReadFile(p.Menu); err != nil || string(b) != edited {
		t.Fatal(err)
	}
	if _, err := os.Stat(p.Desktop); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestRollBackAndLegacy(t *testing.T) {
	p := fixture(t)
	legacy := template + "Exec=\"" + filepath.Join(p.home, ".local/bin/clamav-gui") + "\" %f\n"
	put(t, p.Menu, legacy, 0644)
	// Create the icon before discovering a conflicting parent for the desktop entry.
	if state := p.Status(); !state.Present || state.Current || state.Problem != nil {
		t.Fatal(state)
	}
	desktop := p.Desktop
	p.Desktop = filepath.Join(p.Icon, filename)
	if err := p.install(); err == nil {
		t.Fatal("unexpected successful install")
	}
	if b, err := os.ReadFile(p.Menu); err != nil || string(b) != legacy {
		t.Fatal(err)
	}
	p.Desktop = desktop
	if err := p.install(); err != nil {
		t.Fatal(err)
	}
	if !p.Status().Current {
		t.Fatal(p.Status())
	}
}

func TestXDGDisabledAndFallback(t *testing.T) {
	p := fixture(t)
	t.Setenv("XDG_CONFIG_HOME", "relative")
	t.Setenv("XDG_DATA_HOME", "")
	file := filepath.Join(p.home, ".config", "user-dirs.dirs")
	put(t, file, `XDG_DESKTOP_DIR="$HOME/"`, 0600)
	q, err := paths(p.home, p.Executable)
	if err != nil || q.Desktop != "" || q.Menu != filepath.Join(p.home, ".local/share/applications", filename) {
		t.Fatal(q, err)
	}
	if manual, err := q.Install(); err != nil || manual || !q.Status().Current {
		t.Fatal(err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(p.home, "桌面"), 0700); err != nil {
		t.Fatal(err)
	}
	q, err = paths(p.home, p.Executable)
	if err != nil || q.Desktop != filepath.Join(p.home, "桌面", filename) {
		t.Fatal(q, err)
	}
	if _, err = paths(p.home, p.Executable+"\nExec=unexpected"); err == nil {
		t.Fatal("accepted control characters")
	}
}

func TestQuoteExec(t *testing.T) {
	raw := "/a b/\"c\"/$HOME/`t`/\\/100%"
	want := "\"/a b/\\\\\"c\\\\\"/\\\\$HOME/\\\\`t\\\\`/\\\\\\\\/100%%\""
	if quoteExec(raw) != want {
		t.Fatalf("got %q, want %q", quoteExec(raw), want)
	}
}

func TestPercentInExecutable(t *testing.T) {
	p := fixture(t)
	moved := filepath.Join(p.home, "测试 100%f")
	if err := os.Rename(p.Executable, moved); err != nil {
		t.Fatal(err)
	}
	p.Executable = moved
	if err := p.install(); err != nil {
		t.Fatal(err)
	}
	if !p.Status().Current || !strings.Contains(p.entry(), "100%%f\" %f\n") {
		t.Fatal(p.entry())
	}
	if _, err := os.Stat("/usr/bin/env"); err == nil && !strings.Contains(p.entry(), "Exec=/usr/bin/env -- \"") {
		t.Fatal(p.entry())
	}
	p.Executable = filepath.Join(p.home, "name=invalid")
	if err := p.install(); err == nil {
		t.Fatal("env assignment must never be passed")
	}
}
