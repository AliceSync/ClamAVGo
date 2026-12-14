package app

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testWatch(t *testing.T, s *Service, hit bool) {
	t.Helper()
	dir := t.TempDir()
	j, err := s.StartWatch(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Cancel()
	wait := func(ready func(Report) bool) {
		t.Helper()
		deadline := time.Now().Add(45 * time.Second)
		for time.Now().Before(deadline) {
			r := j.Snapshot()
			if r.Failure != "" || r.Errors > 0 {
				t.Fatal(r)
			}
			if ready(r) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("watch timeout", j.Snapshot())
	}
	wait(func(r Report) bool { return r.Progress.Enumerated })
	if _, err := s.StartWatch(dir, false); err == nil {
		t.Fatal("duplicate watch accepted")
	}
	put(t, filepath.Join(dir, "test.txt"), "A harmless test file.\n")
	wait(func(r Report) bool { return r.Checked == 1 })
	j.Cancel()
	<-j.Done()
	r := j.Snapshot()
	if (r.Findings > 0) != hit || r.Failure != "" || r.Checked != 1 {
		t.Fatal(r)
	}
}

func TestInotify(t *testing.T) {
	s := testService(t)
	fake(t, s, "clamscan", `if [ "$1" = --version ]; then echo "ClamAV 1.5.5";exit 0; fi
cat >/dev/null
echo "stdin: Example.Test FOUND"
exit 1`)
	for _, name := range []string{"daily.cvd", "main.cvd"} {
		put(t, filepath.Join(s.DB, name), "x")
	}
	testWatch(t, s, true)
}

func TestAdminScanAndRPM(t *testing.T) {
	s := testService(t)
	s.dbDirs = []string{t.TempDir()}
	for _, base := range []string{"main.cvd", "daily.cvd"} {
		put(t, filepath.Join(s.DB, base), "user")
		put(t, filepath.Join(s.dbDirs[0], base), "system")
	}
	fake(t, s, "clamscan", "exit 99")
	fake(t, s, "rpm", "exit 99")
	fake(t, s, "pkexec", `[ "$1" = "--disable-internal-agent" ]
case "$2" in
 */clamscan)
  printf '%s\n' "$@" > "$TRACE"
  echo "----------- SCAN SUMMARY -----------"
  echo 'Scanned files: 1'
  echo 'Infected files: 1'
  exit 1 ;;
 */rpm)
  [ "$3" = --verify ]
  [ "$4" = --noscripts ]
  [ "$5" = --all ]
  echo 'S.5....T.  c /etc/os-release'
  exit 1 ;;
esac
exit 99`)
	trace := filepath.Join(s.Home, "trace")
	t.Setenv("TRACE", trace)
	req := Request{Kind: Scan, Target: filepath.Join(s.Home, "regular file"), Privileged: true}
	put(t, req.Target, "x")
	if err := saveJSON(filepath.Join(s.Dir, "engine.json"), enginePreference{UserOnly: true}); err != nil {
		t.Fatal(err)
	}
	r := runTest(t, s, req)
	if !r.Privileged || r.Findings != 1 {
		t.Fatal(r)
	}
	args, _ := os.ReadFile(trace)
	if !strings.Contains(string(args), "--database="+s.dbDirs[0]+"\n") || strings.Contains(string(args), "--database="+s.DB) || !strings.HasSuffix(string(args), "--\n"+req.Target+"\n") {
		t.Fatal(string(args))
	}
	req.Database = s.DB
	if err := s.run(t.Context(), &Job{}, req); err == nil {
		t.Fatal("allowed user database for privileged scan")
	}
	if res := runTest(t, s, Request{Kind: Verify, Privileged: true}); res.Findings != 1 {
		t.Fatal(res)
	}
}

func TestScanProgress(t *testing.T) {
	now := time.Now()
	r := Report{Progress: ScanProgress{Total: 100, Enumerated: true, First: now.Add(-5 * time.Second)}, Checked: 26}
	if f, eta := r.Estimate(now); f != .26 || eta != 15*time.Second {
		t.Fatal(f, eta)
	}
	r.Progress.Partial = true
	if f, eta := r.Estimate(now); f != 0 || eta != 0 {
		t.Fatal("incomplete enumeration had ETA")
	}
	r.Progress.Partial = false
	r.Checked = 101
	if f, eta := r.Estimate(now); f >= 1 || eta != 0 {
		t.Fatal("false completion")
	}
	r.Ended = now
	if f, _ := r.Estimate(now); f != 1 {
		t.Fatal(f)
	}
}

func TestServiceActions(t *testing.T) {
	s := testService(t)
	fake(t, s, "apt-get", "exit 99")
	s.dbDirs = []string{t.TempDir()}
	for _, file := range []string{"main.cvd", "daily.cld"} {
		put(t, filepath.Join(s.dbDirs[0], file), "data")
	}
	fake(t, s, "systemctl", `case "$*" in
 *"--property=ActiveState,InvocationID,ExecStart clamav-desktop-onaccess.service") echo ActiveState=inactive ;;
 *clamav-freshclam.service|*clamav-daemon.service) echo active ;;
 *) echo inactive ;; esac`)
	fake(t, s, "pkexec", `echo "$*" >> "$TRACE"`)
	trace := filepath.Join(s.Home, "trace")
	t.Setenv("TRACE", trace)
	for _, kind := range []Kind{ServiceStart, ServiceStop, Unprotect} {
		if err := s.run(t.Context(), &Job{}, Request{Kind: kind}); err == nil {
			t.Fatal(kind)
		}
		runTest(t, s, Request{Kind: kind, Target: "untrusted", Privileged: true})
	}
	j := &Job{}
	fake(t, s, "freshclam", "exit 99")
	if err := s.run(t.Context(), j, Request{Kind: Update, Privileged: true}); err == nil || !strings.Contains(err.Error(), "确认") || j.Snapshot().Deferred {
		t.Fatal(err)
	}
	args, _ := os.ReadFile(trace)
	if strings.Contains(string(args), "SIGUSR1") {
		t.Fatal("signal cannot confirm update completion")
	}
	if err := os.Remove(filepath.Join(s.dbDirs[0], "daily.cld")); err != nil {
		t.Fatal(err)
	}
	if err := s.run(t.Context(), &Job{}, Request{Kind: ServiceStart, Privileged: true}); err == nil || !strings.Contains(err.Error(), "先更新") {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(trace)
	if string(after) != string(args) {
		t.Fatal("started clamd with missing signatures")
	}
	for _, val := range []string{"start clamav-daemon.service", "stop clamav-daemon.service", "stop clamav-desktop-onaccess.service"} {
		if !strings.Contains(string(args), val) || strings.Contains(string(args), "untrusted") {
			t.Fatal(fmt.Sprintf("missing %s in %s", val, args))
		}
	}
}

func TestOptionalDaemonPackages(t *testing.T) {
	for manager, pkg := range map[string]string{"apt-get": "clamav-daemon", "dnf": "clamd", "dnf5": "clamd"} {
		t.Run(manager, func(t *testing.T) {
			s := testService(t)
			for _, bin := range []string{"clamd", "clamscan", "freshclam"} {
				fake(t, s, bin, "echo 'ClamAV 1.5.5'")
			}
			fake(t, s, manager, "exit 99")
			fake(t, s, "pkexec", `echo "$*" >> "$TRACE"`)
			trace := filepath.Join(s.Home, "trace")
			t.Setenv("TRACE", trace)
			runTest(t, s, Request{Kind: Install, Target: manager, WithDaemon: true})
			content, err := os.ReadFile(trace)
			if err != nil || !strings.HasSuffix(strings.TrimSpace(string(content)), "install clamav clamav-freshclam "+pkg) {
				t.Fatal(string(content), err)
			}
		})
	}
}

func TestProgressBeforeCompletion(t *testing.T) {
	s := testService(t)
	base := t.TempDir()
	for _, name := range []string{"main.cvd", "daily.cvd"} {
		put(t, filepath.Join(s.DB, name), "test")
	}
	for _, name := range []string{"one", "two", "three"} {
		put(t, filepath.Join(base, name), "data")
	}
	if err := os.Symlink(filepath.Join(base, "one"), filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	fake(t, s, "clamscan", `if [ "$1" = --version ]; then echo "ClamAV 1.5.5";exit 0; fi
echo '/one: OK'
echo '/two: OK'
sleep 60`)
	j, err := s.Start(Request{Kind: Scan, Target: base, Recursive: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { j.Cancel(); <-j.Done() }()
	until := time.Now().Add(3 * time.Second)
	for time.Now().Before(until) {
		r := j.Snapshot()
		if r.Checked == 2 {
			f, eta := r.Estimate(time.Now())
			if r.Progress.Total != 3 || r.Progress.Current != "/two" || !r.Ended.IsZero() || f <= 0 || f >= 1 || eta <= 0 {
				t.Fatal(r, f, eta)
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("no progress before process exit")
}

func TestMonitorFailureDetails(t *testing.T) {
	s := testService(t)
	fake(t, s, "clamscan", `if [ "$1" = --version ]; then echo 'ClamAV 1.5.5';exit 0;fi
cat >/dev/null
echo 'stdin: Permission denied ERROR'
exit 2`)
	for _, name := range []string{"daily.cvd", "main.cvd"} {
		put(t, filepath.Join(s.DB, name), "x")
	}
	dir := t.TempDir()
	monitor, err := s.StartWatch(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer monitor.Cancel()
	end := time.Now().Add(8 * time.Second)
	for !monitor.Snapshot().Progress.Enumerated && time.Now().Before(end) {
		time.Sleep(15 * time.Millisecond)
	}
	path := filepath.Join(dir, "sample.txt")
	put(t, path, "ordinary document")
	for monitor.Snapshot().Errors == 0 && time.Now().Before(end) {
		time.Sleep(15 * time.Millisecond)
	}
	check := func(r Report) {
		t.Helper()
		if r.Errors != 1 || r.Findings != 0 || len(r.Issues) != 1 || r.Issues[0].Path != path || !strings.Contains(r.Issues[0].Reason, "Permission denied") {
			t.Fatal(r)
		}
	}
	check(monitor.Snapshot())
	monitor.Cancel()
	<-monitor.Done()
	records, err := s.History()
	if err != nil || len(records) != 1 {
		t.Fatal(records, err)
	}
	check(records[0])
}
