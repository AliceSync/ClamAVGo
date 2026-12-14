package app

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clamav-gui/internal/clamav"
	"clamav-gui/internal/installer"
)

func testService(t *testing.T) *Service {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func runTest(t *testing.T, s *Service, r Request) Report {
	t.Helper()
	j, err := s.Start(r)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-j.Done():
	case <-time.After(12 * time.Minute):
		j.Cancel()
		t.Fatal("timeout")
	}
	res := j.Snapshot()
	t.Logf("%s: checked %d findings %d errors %d, %v", r.Kind, res.Checked, res.Findings, res.Errors, res.Lines)
	if res.Failure != "" || res.Canceled {
		t.Fatalf("task failed: %s", res.Failure)
	}
	return res
}

// Both integrations are opt-in. Neither requires root or installs a system package.
func TestLiveDebian(t *testing.T) {
	name := os.Getenv("CLAM_TEST_APT")
	if name == "" {
		t.Skip("set CLAM_TEST_APT to an installed Debian package")
	}
	s := testService(t)
	runTest(t, s, Request{Kind: Verify, Target: name})
	r := runTest(t, s, Request{Kind: Online, Target: name, Proxy: os.Getenv("CLAM_TEST_PROXY")})
	if r.Checked == 0 || r.Findings != 0 {
		t.Fatalf("unexpected list differences for %s", name)
	}
}

func TestOfficialEngine(t *testing.T) {
	path := os.Getenv("CLAM_TEST_DEB")
	if path == "" {
		t.Skip("set CLAM_TEST_DEB to the pinned upstream archive or download")
	}
	s := testService(t)
	s.systemDirs = nil
	s.dbDirs = nil
	if path == "download" {
		runTest(t, s, Request{Kind: Portable, Proxy: os.Getenv("CLAM_TEST_PROXY")})
	} else {
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		if err = (installer.Installer{Dir: s.Dir, Version: s.engine().Version, Log: func(line string) { t.Log(line) }}).FromArchive(context.Background(), file); err != nil {
			t.Fatal(err)
		}
	}
	status := s.Inspect()
	if status.Version != "ClamAV "+installer.Release || status.Updater == "" {
		t.Fatalf("%+v", status)
	}
	// A harmless exact hash signature exercises a real FOUND without malware.
	sample := []byte("Harmless file for ClamAV Desktop integration tests.\n")
	db := filepath.Join(s.DB, "test.hsb")
	file := filepath.Join(s.Home, "example: 文件 with spaces")
	if err := os.WriteFile(db, fmt.Appendf(nil, "%x:%d:Desktop.Test\n", sha256.Sum256(sample), len(sample)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, sample, 0600); err != nil {
		t.Fatal(err)
	}
	req := Request{Kind: Scan, Database: db, Target: file, Recursive: true}
	r := runTest(t, s, req)
	if r.Findings != 1 || r.Checked != 1 || len(r.Threats) != 1 || r.Threats[0].Path != file {
		t.Fatal(r)
	}
	zipPath := filepath.Join(s.Home, "sample.zip")
	out, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(out)
	entry, err := zw.Create("file.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = entry.Write(sample); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{true, false} {
		policy := clamav.DefaultPolicy()
		policy.Archives = enabled
		got := runTest(t, s, Request{Kind: Scan, Target: zipPath, Database: db, Policy: &policy})
		if (got.Findings == 1) != enabled {
			t.Fatalf("archive enabled=%v, got %+v", enabled, got)
		}
	}
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(s.Home, ".config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(s.Home, ".local/share"))
	for _, folder := range []string{"Desktop", "Downloads"} {
		dir := filepath.Join(s.Home, folder)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(dir, "sample"), string(sample))
	}
	quick := runTest(t, s, Request{Kind: Scan, Database: db, Scope: clamav.Quick})
	if quick.Findings != 2 || len(quick.Threats) != 2 || quick.Checked < 2 || quick.Scope != clamav.Quick {
		t.Fatal(quick)
	}
	req.Kind = Isolate
	runTest(t, s, req)
	items, err := s.Items()
	if err != nil || len(items) != 1 {
		t.Fatalf("%v: %v", err, items)
	}
	runTest(t, s, Request{Kind: Restore, Target: items[0].Name})
	if err := os.WriteFile(file, []byte("another safe file"), 0600); err != nil {
		t.Fatal(err)
	}
	req.Kind = Scan
	r = runTest(t, s, req)
	if r.Checked != 1 || r.Findings != 0 {
		t.Fatal(r)
	}
	if os.Getenv("CLAM_TEST_UPDATE") == "yes" {
		runTest(t, s, Request{Kind: Update, Proxy: os.Getenv("CLAM_TEST_PROXY")})
		testWatch(t, s, false)
	}
	if err := os.WriteFile(filepath.Join(installer.RuntimeDir(s.Dir), "lib", "unexpected"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if installer.ValidRuntime(installer.RuntimeDir(s.Dir)) {
		t.Fatal("unexpected library accepted")
	}
	if err := s.run(context.Background(), &Job{}, Request{Kind: RemovePortable}); err == nil {
		t.Fatal("removed modified engine")
	}
	if err := os.Remove(filepath.Join(installer.RuntimeDir(s.Dir), "lib", "unexpected")); err != nil {
		t.Fatal(err)
	}
	runTest(t, s, Request{Kind: RemovePortable})
	if _, err := os.Stat(installer.RuntimeDir(s.Dir)); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if _, err := os.Stat(db); err != nil {
		t.Fatal("personal database lost", err)
	}
}

func TestLiveVerification(t *testing.T) {
	targets := strings.Fields(os.Getenv("CLAM_TEST_VERIFY"))
	if len(targets) == 0 {
		t.Skip("set CLAM_TEST_VERIFY to installed packages")
	}
	s := testService(t)
	for _, name := range targets {
		r := runTest(t, s, Request{Kind: Verify, Target: name})
		t.Logf("%s differences=%d unverified=%d rows=%+v", name, r.Findings, r.Unverified, r.Checks)
	}
}

// Run with TMPDIR under a regular home directory to exercise distribution
// profiles that restrict FreshClam access to home. Never writes the system DB.
func TestSystemFreshClam(t *testing.T) {
	if os.Getenv("CLAM_TEST_SYSTEM") != "yes" {
		t.Skip("requires system ClamAV and a network connection")
	}
	s := testService(t)
	status := s.Inspect()
	if status.Updater == "" || status.Updater != status.SystemUpdater || status.Scanner == "" || status.Scanner != status.SystemScanner {
		t.Fatalf("cannot find system tools: %+v", status)
	}
	t.Log(status.Version, status.Updater)
	j, err := s.Start(Request{Kind: Update, Proxy: os.Getenv("CLAM_TEST_PROXY")})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Cancel()
	sawTransfer := false
	lastStage := ""
	for {
		r := j.Snapshot()
		p := r.UpdateProgress
		if p.Total != "" {
			sawTransfer = true
		}
		if stage := p.Database + " " + p.Stage + " " + p.Total; stage != lastStage {
			t.Log(stage, p.Received, p.Fraction, p.ETA)
			lastStage = stage
		}
		if !r.Ended.IsZero() {
			<-j.Done()
			if r.Failure != "" || r.Canceled {
				t.Fatal(r.Failure, r.Lines)
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Log("byte progress seen", sawTransfer)
	if status = s.Inspect(); status.Database != s.DB || status.UserDaily.IsZero() {
		t.Fatalf("missing personal database: %+v", status)
	}
	sample := filepath.Join(s.Home, "safe.txt")
	put(t, sample, "ClamAV Desktop integration check\n")
	if got := runTest(t, s, Request{Kind: Scan, Target: sample}); got.Checked != 1 || got.Findings != 0 {
		t.Fatal(got)
	}
	testWatch(t, s, false)
}

// A distribution service may answer PING and FILDES even when VERSION is
// disabled. Use only temporary files and an already running local daemon.
func TestSystemScanner(t *testing.T) {
	if os.Getenv("CLAM_TEST_SCANNER") != "yes" {
		t.Skip("requires a running clamd and distribution signatures")
	}
	s := testService(t)
	d := s.Inspect().Daemon
	if !d.Active || d.Socket == "" {
		t.Fatal("missing clamd socket", d)
	}
	t.Logf("connected to %s, version response %q", d.Socket, d.Version)
	dir := t.TempDir()
	file := filepath.Join(dir, "small")
	put(t, file, "ClamAV Desktop local scanner integration test.\n")
	r := runTest(t, s, Request{Kind: Scan, Target: file, Daemon: true})
	if r.Findings != 0 || r.Checked != 1 {
		t.Fatal(r)
	}
	for _, name := range []string{"large-one", "large-two"} {
		p := filepath.Join(dir, name)
		put(t, p, "")
		if err := os.Truncate(p, 128<<20); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 180; i++ {
		if err := os.Symlink("small", filepath.Join(dir, fmt.Sprintf("link-%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	r = runTest(t, s, Request{Kind: Scan, Target: dir, Recursive: true})
	if r.Checked != 1 || r.Findings != 0 || r.Unverified != 2 || r.Errors != 0 || len(r.Issues) != 2 || len(r.Threats) != 0 || r.SkippedLinks != 180 {
		t.Fatal(r)
	}
	t.Logf("coverage gaps %d, skipped links %d", r.Unverified, r.SkippedLinks)
	retry := runTest(t, s, Request{Kind: Scan, Target: r.Issues[0].Path, LargeFile: true})
	if retry.Checked != 1 || retry.Unverified != 0 || retry.Findings != 0 || retry.Errors != 0 {
		t.Fatal(retry)
	}
}

func TestInstalledScannerOptions(t *testing.T) {
	if os.Getenv("CLAM_TEST_SCANNER") != "yes" {
		t.Skip("requires distribution clamscan")
	}
	s := testService(t)
	st := s.Inspect()
	if st.SystemScanner == "" || len(st.Options) == 0 {
		t.Fatal("clamscan --help unavailable")
	}
	t.Logf("detected %d scanner options, legacy watcher %v", len(st.Options), st.Daemon.LegacyAccess)
	db := filepath.Join(s.DB, "sample.hsb")
	bytes := []byte("harmless private signature, used only in tests\n")
	put(t, db, fmt.Sprintf("%x:%d:Private.Test\n", sha256.Sum256(bytes), len(bytes)))
	file := filepath.Join(s.Home, "test.txt")
	put(t, file, "safe\n")
	p := clamav.DefaultPolicy()
	for _, opt := range p.Switches() {
		if st.Options[opt.Name] {
			*opt.Value = !opt.Default
		} else {
			t.Log("not supported", opt.Name)
		}
	}
	for _, l := range p.Limits() {
		if st.Options[l.Name] {
			*l.Value = min(l.Max, 10)
		}
	}
	p.MaxFileMiB, p.MaxScanMiB = 512, 1536
	p.MaxSeconds = 60
	req := Request{Kind: Scan, Target: file, Database: db, Policy: &p}
	res := runTest(t, s, req)
	if res.Checked != 1 || res.Findings > 0 {
		t.Fatal(res)
	}
	p = clamav.DefaultPolicy()
	p.MaxFileMiB = 1
	if err := os.Truncate(file, 2<<20); err != nil {
		t.Fatal(err)
	}
	if r := runTest(t, s, req); r.Unverified != 1 || r.Findings != 0 {
		t.Fatal(r)
	}
}
