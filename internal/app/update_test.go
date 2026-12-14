package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProgressOutput(t *testing.T) {
	for _, admin := range []bool{true, false} {
		j := &Job{report: Report{Kind: Update, Privileged: admin}}
		j.Line("main database available for download (remote version: 63)")
		j.Line("\x1b[?7lTime:    1.2s, ETA:    3.6s [====>              ] 512.00KiB/2.00MiB\x1b[?7h")
		r := j.Snapshot()
		p := r.UpdateProgress
		if len(r.Lines) != 1 || p.Fraction != 0.25 || p.Database != "main" || p.ETA != "3.6s" || p.Stage != "downloading" {
			t.Fatal(r)
		}
		j.Line("Time: 0s [>] 512B/512B")
		if j.Snapshot().UpdateProgress != p {
			t.Fatal("header clobbered transfer")
		}
		j.Line("Testing database: '/var/lib/clamav/main.cvd' ...")
		p = j.Snapshot().UpdateProgress
		if p.Stage != "verifying" || p.Total != "" {
			t.Fatal(p)
		}
		j.Line("验证病毒库 / Testing database…")
		if j.Snapshot().UpdateProgress.Stage != "loading" {
			t.Fatal(j.Snapshot())
		}
	}
}

func TestNoDaemonFallback(t *testing.T) {
	if _, err := os.Stat("/run/clamav/clamd.ctl"); err == nil {
		t.Skip("test requires no local clamd")
	}
	s := testService(t)
	fake(t, s, "clamscan", `if [ "$1" = --version ]; then echo "ClamAV 1.5.5";exit 0;fi
case "$*" in
 *" -") cat >/dev/null;echo 'stdin: OK';exit 0 ;;
esac
echo '--- SCAN SUMMARY ---
Scanned files: 1
Infected files: 0'`)
	for _, name := range []string{"daily.cvd", "main.cvd"} {
		put(t, filepath.Join(s.DB, name), "mock")
	}
	p := filepath.Join(s.Home, "sample.txt")
	put(t, p, "OK")
	r := runTest(t, s, Request{Kind: Scan, Target: p, Daemon: true})
	if r.Daemon || r.Privileged || r.Checked != 1 || !strings.Contains(strings.Join(r.Lines, " "), "clamscan") {
		t.Fatal(r)
	}
	dir := t.TempDir()
	w, err := s.StartWatch(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Cancel()
	deadline := time.Now().Add(8 * time.Second)
	for !w.Snapshot().Progress.Enumerated && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond * 15)
	}
	put(t, filepath.Join(dir, "example"), "content")
	for w.Snapshot().Checked < 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond * 15)
	}
	r = w.Snapshot()
	if r.Checked != 1 || r.Daemon || r.Errors > 0 {
		t.Fatal(r)
	}
}

func TestMonitorReportsReadErrors(t *testing.T) {
	s := testService(t)
	fake(t, s, "journalctl", `echo '{"__REALTIME_TIMESTAMP":"1780000000000000","MESSAGE":"/home/user/data: Not a regular file ERROR"}'
echo '{"__REALTIME_TIMESTAMP":"1780000000000000","MESSAGE":"ClamMisc: Unexpected issue; Daemon failed to scan: /home/user/data"}'`)
	c := s.AccessAlerts(t.Context(), time.Now(), "")
	if r := <-c; r.Errors != 1 || r.Findings > 0 || r.Event != FileCheck || r.Target != "/home/user/data" || len(r.Lines) != 2 {
		t.Fatal(r)
	}
	if _, ok := <-c; ok {
		t.Fatal("duplicate errors")
	}
}
