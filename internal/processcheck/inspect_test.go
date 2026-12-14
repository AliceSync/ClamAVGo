package processcheck

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"clamav-gui/internal/clamav"
	"clamav-gui/internal/system"
)

func TestMapSummary(t *testing.T) {
	in := "1000-2000 rwxp 0000 00:00 0\n2000-3000 r-xp 0000 00:00 0 [vdso]\n3000-4000 r-xp 0000 00:04 4 /memfd:jit (deleted)\n4000-5000 r-xp 0000 00:02 7 /old lib.so (deleted)\n5000-6000 r--p 0000 00:02 8 /ignore (deleted)\n"
	for _, anon := range []bool{true, false} {
		var e Entry
		if err := readMaps(strings.NewReader(in), &e, anon); err != nil || e.Writable != 1 || e.Deleted != 1 || e.MemoryFiles != 1 || (e.Anonymous == 1) != anon {
			t.Fatal(err, e)
		}
		if e.Signature != "" || e.Scanned || !e.Notable() {
			t.Fatal(e)
		}
	}
	for _, bad := range []string{"", "invalid", "0000-0001 rw 00 0 0"} {
		if readMaps(strings.NewReader(bad), &Entry{}, false) == nil {
			t.Fatal(bad)
		}
	}
}
func TestOnlyThisProcess(t *testing.T) {
	st, err := os.Stat("/proc/self")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	var self os.DirEntry
	for _, entry := range entries {
		if entry.Name() == strconv.Itoa(os.Getpid()) {
			self = entry
			break
		}
	}
	if self == nil || !st.IsDir() {
		t.Fatal(st)
	}
	list := []os.DirEntry{self}
	result, err := collect(t.Context(), list, os.Geteuid(), Options{Mode: Maps}, nil, nil)
	if err != nil || result.Processes != 1 || result.Maps != 1 || result.Scanned != 0 {
		t.Fatal(err, result)
	}
	result, err = collect(t.Context(), list, os.Geteuid()+1, Options{Mode: Maps}, nil, nil)
	if err != nil || result.Processes != 0 {
		t.Fatal(err, result)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, e := collect(ctx, list, os.Geteuid(), Options{Mode: Maps}, nil, nil); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if _, e := Inspect(t.Context(), Options{Mode: "unsafe"}, nil, nil); e == nil {
		t.Fatal("accepted invalid mode")
	}
}
func TestIdleChild(t *testing.T) {
	if os.Getenv("CLAM_TEST_IDLE_CHILD") != "1" {
		return
	}
	_, _ = os.Stdout.WriteString("ready\n")
	time.Sleep(40 * time.Second)
}

func TestUnlinkedImage(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "测试 进程")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	copyPath := filepath.Join(dir, "test-child")
	if err := os.WriteFile(copyPath, data, 0700); err != nil {
		t.Fatal(err)
	}
	var sample []os.DirEntry
	for range 2 {
		child := exec.Command(copyPath, "-test.run=^TestIdleChild$")
		child.Env = append(os.Environ(), "CLAM_TEST_IDLE_CHILD=1")
		stdout, err := child.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		child.Stderr = os.Stderr
		if err = child.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
		if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || line != "ready\n" {
			t.Fatal(err, line)
		}
		pid := strconv.Itoa(child.Process.Pid)
		entries, _ := os.ReadDir("/proc")
		for _, de := range entries {
			if de.Name() == pid {
				sample = append(sample, de)
			}
		}
	}
	if len(sample) != 2 {
		t.Fatal(len(sample))
	}
	if err = os.Remove(copyPath); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	checks := 0
	scan := func(_ context.Context, files []*os.File) ([]clamav.ImageResult, error) {
		checks++
		if len(files) != 1 {
			t.Fatalf("duplicate images %d", len(files))
		}
		got, err := io.ReadAll(files[0])
		if err != nil || string(got) != string(data) {
			t.Fatal("image replaced", err)
		}
		return []clamav.ImageResult{{Signature: "Harmless.Test"}}, nil
	}
	out, err := collect(ctx, sample, os.Geteuid(), Defaults(), scan, nil)
	if err != nil || checks != 1 || out.Hits != 1 || out.Images != 1 || out.Scanned != 1 || len(out.Rows) != 2 {
		t.Fatal(err, out)
	}
	for _, r := range out.Rows {
		if !r.Unlinked || r.MemoryImage || r.Signature != "Harmless.Test" || !r.Scanned || r.Deleted == 0 {
			t.Fatal(r)
		}
	}
	if os.Getenv("CLAM_TEST_IMAGES") == "yes" {
		engine := clamav.Engine{Dir: t.TempDir(), DB: t.TempDir(), DBDirs: []string{"/var/lib/clamav"}, Tools: system.Tools{"/usr/bin"}}
		verify, err := engine.ImageScanner(ctx, false, Defaults().MaxMiB)
		if err != nil {
			t.Fatal(err)
		}
		real, err := collect(ctx, sample, os.Geteuid(), Defaults(), verify, nil)
		if err != nil || real.Scanned != 1 || real.Images != 1 || real.Hits != 0 || len(real.Rows) != 2 || real.Incomplete != 0 || real.Maps != 2 {
			t.Fatal(real, err)
		}
		t.Logf("live checks on unlinked test program: %d processes, %d image scanned", real.Processes, real.Scanned)
	}
	if _, err = os.Stat(copyPath); !os.IsNotExist(err) {
		t.Fatal("path recreated")
	}
}
