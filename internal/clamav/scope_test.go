package clamav

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLocalMounts(t *testing.T) {
	table := "11 2 8:2 /user/files /mnt/bind rw - ext4 /dev/sda2 rw\n" +
		"12 2 8:3 / /media/External\\040drive rw - exfat /dev/sdb rw\n" +
		"13 2 8:1 /etc /alias rw - ext4 /dev/sda1 rw\n" +
		"2 1 8:1 / / rw - ext4 /dev/sda1 rw\n" +
		"14 2 8:2 / /home rw shared:12 - ext4 /dev/sda2 rw\n" +
		"15 2 0:7 / /mnt/remote rw - nfs4 host:/share rw\n" +
		"16 2 0:9 / /proc rw - proc proc rw\n" +
		"17 2 0:10 / /tmp rw - tmpfs tmpfs rw\n" +
		"18 2 0:11 / /run/media/x rw - xfs /dev/other rw\n"
	roots, err := localMounts(strings.NewReader(table), Engine{}.exclusions())
	if err != nil || !slices.Equal(roots, []string{"/", "/media/External drive", "/home", "/tmp"}) {
		t.Fatal(roots, err)
	}
	for _, invalid := range []string{"", "bad line", strings.Split(table, "\n")[0]} {
		if _, err := localMounts(strings.NewReader(invalid), nil); err == nil {
			t.Fatal("unusable mount table accepted", invalid)
		}
	}
}

func TestQuickXDG(t *testing.T) {
	home := t.TempDir()
	cfg := filepath.Join(home, ".config")
	t.Setenv("XDG_CONFIG_HOME", cfg)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, ".local/share"))
	for _, path := range []string{"下载 目录", "Desktop", ".config/autostart", "elsewhere"} {
		if err := os.MkdirAll(filepath.Join(home, path), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(cfg, "user-dirs.dirs"), []byte("XDG_DOWNLOAD_DIR=\"$HOME/下载 目录\"\nXDG_DESKTOP_DIR=\"$HOME/\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	roots, err := quickTargets(home)
	if err != nil || !slices.Contains(roots, filepath.Join(home, "下载 目录")) || !slices.Contains(roots, filepath.Join(cfg, "autostart")) {
		t.Fatal(roots, err)
	}
	for _, bad := range []string{"/", home, filepath.Join(home, "Desktop"), filepath.Join(home, "elsewhere")} {
		if slices.Contains(roots, bad) {
			t.Fatal(roots)
		}
	}
}

func TestScanTreeDepthAndRoots(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	path := filepath.Join(a, strings.Repeat("d/", maxDirDepth))
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	for _, folder := range []string{a, b, path} {
		if err := os.WriteFile(filepath.Join(folder, "safe.txt"), []byte("ok"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var deep bool
	var paths []string
	err := (Engine{}).walk(context.Background(), ScanOptions{roots: []string{a, b}, Recursive: true}, func(err error) { deep = errors.Is(err, errTooDeep) }, func(path string, _ os.FileInfo) error { paths = append(paths, path); return nil })
	if err != nil || !deep || !slices.Equal(paths, []string{filepath.Join(a, "safe.txt"), filepath.Join(b, "safe.txt")}) {
		t.Fatal(err, deep, paths)
	}
}

func TestPolicySwitches(t *testing.T) {
	flags := Policy{Encrypted: true, PUA: true}.flags()
	for _, f := range []string{"archive", "mail", "ole2", "pdf", "html", "pe", "elf"} {
		if !slices.Contains(flags, "--scan-"+f+"=no") || !slices.Contains(DefaultPolicy().flags(), "--scan-"+f+"=yes") {
			t.Fatal(f)
		}
	}
	if !slices.Contains(flags, "--detect-pua=yes") || !slices.Contains(flags, "--alert-encrypted=yes") {
		t.Fatal(flags)
	}
	for _, r := range []ScanOptions{{Daemon: true, Policy: &Policy{}}, {Daemon: true, Privileged: true}, {Scope: "unknown"}} {
		if err := (Engine{}).Scan(context.Background(), nil, r); err == nil {
			t.Fatal("invalid request accepted", r)
		}
	}
}
