package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"clamav-gui/internal/clamav"
	"clamav-gui/internal/installer"
	"clamav-gui/internal/system"
)

func put(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func fake(t *testing.T, s *Service, name, script string) string {
	t.Helper()
	s.systemDirs = []string{s.Home}
	path := filepath.Join(s.Home, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\nset -eu\n"+script+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestProxy(t *testing.T) {
	s := testService(t)
	for _, raw := range []string{"http://127.0.0.1:8090", "socks5h://local.net:1080", "http://[::1]:8090"} {
		u, err := ParseProxy(raw)
		if err != nil {
			t.Fatal(raw, err)
		}
		if u.String() != raw {
			t.Fatal(raw)
		}
	}
	for _, raw := range []string{"127.0.0.1:8090", "file:///tmp/a", "https://foo:10", "http://alice:pw@here:123", "http://foo:0", "http://foo:8080/path", "http://a:2?opt", "http://a:65536", "http://a:1234\nOnUpdateExecute bad", "http://a;echo:1", "http://%0d:1"} {
		if _, err := ParseProxy(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	if err := s.SaveSettings(Settings{Proxy: "http://127.0.0.1:8090"}); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(filepath.Join(s.Dir, "settings.json"))
	if st.Mode().Perm() != 0600 {
		t.Fatal(st.Mode())
	}
}

func TestPackageManagerPriorityAndRefusal(t *testing.T) {
	s := testService(t)
	fake(t, s, "dnf", "exit 0")
	fake(t, s, "rpm", "echo 'S.5....T.  c /etc/changed'; exit 1")
	fake(t, s, "pkexec", "exit 126")
	if status := s.Inspect(); status.Manager != "dnf" || status.Verifier != "rpm" {
		t.Fatal(status)
	}
	if r := runTest(t, s, Request{Kind: Verify}); r.Findings != 1 || !strings.Contains(r.Lines[0], "--noscripts --all") {
		t.Fatal(r)
	}
	if err := s.run(context.Background(), &Job{}, Request{Kind: Install, Target: "dnf"}); !errors.Is(err, system.ErrDismissed) {
		t.Fatal(err)
	}
	if _, err := os.Stat(installer.RuntimeDir(s.Dir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected installation")
	}
	fake(t, s, "apt-get", "exit 1")
	fake(t, s, "dpkg", "echo '??5?????? c /etc/config'; exit 0")
	if status := s.Inspect(); status.Manager != "apt-get" || status.Verifier != "dpkg" {
		t.Fatal(status)
	}
	if r := runTest(t, s, Request{Kind: Verify, Target: "bash"}); r.Findings != 1 {
		t.Fatal(r)
	}
	for _, arg := range []string{"--root", "/tmp/thing", "bash;id", "bundle version", "a\nb"} {
		if err := s.run(context.Background(), &Job{}, Request{Kind: Verify, Target: arg}); err == nil {
			t.Errorf("accepted %q", arg)
		}
	}
}

func TestScanArgumentsAndSummary(t *testing.T) {
	s := testService(t)
	fake(t, s, "clamscan", `if [ "$1" = --version ]; then echo 'ClamAV 1.5.5'; exit 0; fi
printf '%s\n' '/tmp/test: file: Test.Signature FOUND' '----------- SCAN SUMMARY -----------' 'Scanned files: 5' 'Infected files: 1'
exit 1`)
	s.dbDirs = []string{t.TempDir()}
	for _, dir := range []string{s.dbDirs[0], s.DB} {
		for _, base := range []string{"daily.cld", "main.cvd"} {
			put(t, filepath.Join(dir, base), "placeholder")
		}
	}
	policy := clamav.DefaultPolicy()
	policy.PUA, policy.Encrypted = true, true
	req := Request{Kind: Scan, Target: filepath.Join(s.Home, "-a folder; echo"), Recursive: true, Policy: &policy}
	put(t, req.Target, "empty")
	cmd, err := s.engine().ScanCommand(context.Background(), req.scanOptions())
	if err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--database=" + s.DB, "--recursive=yes", "--scan-archive=yes", "--scan-elf=yes", "--scan-ole2=yes", "--detect-pua=yes", "--alert-encrypted=yes", "--official-db-only=yes"} {
		if !slices.Contains(cmd.Args, flag) {
			t.Fatal(cmd.Args)
		}
	}
	if !slices.Equal(cmd.Args[len(cmd.Args)-2:], []string{"--", req.Target}) {
		t.Fatal(cmd.Args)
	}
	res := runTest(t, s, req)
	if res.Checked != 5 || res.Findings != 1 || len(res.Threats) != 1 || res.Threats[0].Path != "/tmp/test: file" {
		t.Fatal(res)
	}
	for _, tc := range []struct {
		text string
		code int
	}{
		{"", 0}, {"Scanned files: 0\nInfected files: 0", 0}, {"Scanned files: 2\nInfected files: 0\nTotal errors: 1", 0}, {"Scanned files: 1\nInfected files: 0", 2}, {"Scanned files: 2\nInfected files: 0", 1},
	} {
		fake(t, s, "clamscan", fmt.Sprintf("if [ \"$1\" = --version ]; then echo 'ClamAV 1.5.5';exit 0;fi\necho '--- SCAN SUMMARY ---\n%s'\nexit %d", tc.text, tc.code))
		if err := s.run(context.Background(), &Job{}, req); err == nil {
			t.Fatal(tc)
		}
	}
}

func TestJobCancellationAndLock(t *testing.T) {
	s := testService(t)
	if extra, err := Open(s.Home); err == nil {
		extra.Close()
		t.Fatal("second instance got lock")
	}
	fake(t, s, "dpkg", "echo 'checking'\nsleep 60")
	j, err := s.Start(Request{Kind: Verify})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Start(Request{Kind: Scan}); err == nil {
		t.Fatal("concurrent task accepted")
	}
	if err = s.ClearHistory(); err == nil {
		t.Fatal("concurrent clear accepted")
	}
	deadline := time.Now().Add(3 * time.Second)
	for len(j.Snapshot().Lines) < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	j.Cancel()
	select {
	case <-j.Done():
	case <-time.After(4 * time.Second):
		t.Fatal("process group survived cancellation")
	}
	history, err := s.History()
	if err != nil || len(history) != 1 || !history[0].Canceled || history[0].Failure != "" {
		t.Fatal(history, err)
	}
}

func TestSafeRestore(t *testing.T) {
	s := testService(t)
	src := filepath.Join(s.Vault, "example.quar")
	dst := filepath.Join(s.Home, "original")
	put(t, src, "quarantined")
	put(t, dst, "cannot overwrite")
	if err := saveJSON(src+".meta.json", Item{Original: dst, When: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := s.vaultAction(Request{Kind: Restore, Target: "example.quar"}); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if err := s.vaultAction(Request{Kind: Delete, Target: "../original.quar"}); err == nil {
		t.Fatal("traversal accepted")
	}
	if got, _ := os.ReadFile(dst); string(got) != "cannot overwrite" {
		t.Fatal(string(got))
	}
	if got, _ := os.ReadFile(src); string(got) != "quarantined" {
		t.Fatal(string(got))
	}
}
func TestExistingSettingsKeepDefaultParsers(t *testing.T) {
	s := testService(t)
	put(t, filepath.Join(s.Dir, "settings.json"), "{\"Proxy\":\"\",\"English\":true}")
	cfg, err := s.LoadSettings()
	if err != nil || cfg.Proxy != "" || !cfg.English || cfg.ScanPolicy != clamav.DefaultPolicy() {
		t.Fatal(cfg, err)
	}
}

func TestRemovePortableRefusesForeignDirectory(t *testing.T) {
	s := testService(t)
	other := t.TempDir()
	sentinel := filepath.Join(other, "keep")
	put(t, sentinel, "safe")
	if err := os.Symlink(other, installer.RuntimeDir(s.Dir)); err != nil {
		t.Fatal(err)
	}
	if err := s.run(context.Background(), &Job{}, Request{Kind: RemovePortable}); err == nil {
		t.Fatal("unexpected uninstall")
	}
	if _, err := os.Lstat(sentinel); err != nil {
		t.Fatal(err)
	}
}
