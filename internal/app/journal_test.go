package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testInvocation = "abcd1234abcd1234abcd1234abcd1234"

func TestWatchJournal(t *testing.T) {
	s := testService(t)
	fake(t, s, "journalctl", `case "$*" in
 *"--after-cursor=s=abc;i=4"*) exit 0 ;;
 *"_SYSTEMD_INVOCATION_ID=`+testInvocation+` _SYSTEMD_UNIT=clamav-desktop-onaccess.service _COMM=clamonacc") ;;
 *) exit 1 ;;
esac
echo '{"__REALTIME_TIMESTAMP":"1780000000000000","PRIORITY":"6","MESSAGE":"ClamInotif: watching /home/test"}'
echo '{"__REALTIME_TIMESTAMP":"1780000000000000","__CURSOR":"s=abc;i=1","PRIORITY":"6","MESSAGE":"ERROR: ClamInotif: watch descriptor issue when adding watch for /tmp/test/media"}'
echo '{"__REALTIME_TIMESTAMP":"1780000000000000","__CURSOR":"s=abc;i=2","PRIORITY":"6","MESSAGE":"ERROR: ClamInotif: issue when adding watch for /tmp/test/media"}'
echo '{"__REALTIME_TIMESTAMP":"1780000000000000","__CURSOR":"s=abc;i=3","PRIORITY":"6","MESSAGE":"ERROR: ClamInotif: issue when adding watch for /tmp/test"}'
echo '{"__REALTIME_TIMESTAMP":"1780000000000001","__CURSOR":"s=abc;i=4","PRIORITY":"6","MESSAGE":"ERROR: Could not connect to clamd socket"}'`)
	alerts := s.AccessAlerts(t.Context(), time.Now(), testInvocation)
	r := <-alerts
	if r.Event != DirectoryWatch || r.Target != "/tmp/test/media" || r.Errors != 1 || len(r.Lines) != 1 || r.Findings != 0 || r.Started.UnixMicro() != 1780000000000000 {
		t.Fatal(r)
	}
	for _, target := range []string{"/tmp/test/media", "/tmp/test"} {
		if other := <-alerts; other.Event != DirectoryWatch || other.Target != target || other.EventID == r.EventID {
			t.Fatal(other)
		}
	}
	if r := <-alerts; r.Event != EngineConnection {
		t.Fatal(r)
	}
	if _, ok := <-alerts; ok {
		t.Fatal("unexpected alert")
	}
	if err := s.ReviewEvent(r); err != nil {
		t.Fatal(err)
	}
	if _, ok := <-s.AccessAlerts(t.Context(), time.Now(), testInvocation); ok {
		t.Fatal("duplicate on restart")
	}
	records, err := s.History()
	if err != nil || len(records) != 4 || !records[3].Reviewed || records[2].Reviewed {
		t.Fatal(records, err)
	}
	info, err := os.Stat(filepath.Join(s.Dir, "history.json"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	next := accessReport(LogEntry{Time: r.Ended.Add(time.Minute), Message: "ERROR: ClamInotif: issue when adding watch for /tmp/next"}, testInvocation)
	got, err := s.recordAccess([]Report{next}, testInvocation, "next")
	if err != nil || len(got) != 1 || got[0].Reviewed || len(got[0].Lines) != 1 || got[0].Target != "/tmp/next" {
		t.Fatal(got, err)
	}
	r.EventID = "does-not-exist"
	if err := s.ReviewEvent(r); err == nil {
		t.Fatal("stale review marked a new warning as read")
	}
	if err := s.ClearHistory(); err != nil {
		t.Fatal(err)
	}
	if _, ok := <-s.AccessAlerts(t.Context(), time.Now(), testInvocation); ok {
		t.Fatal("replayed after clearing")
	}
	if records, err := s.History(); err != nil || len(records) != 0 {
		t.Fatal(records, err)
	}
}

func TestSystemLogs(t *testing.T) {
	s := testService(t)
	s.systemDirs = nil
	if got := s.SystemLog(t.Context(), ProtectionLog); got.Problem != "missing" {
		t.Fatal(got)
	}
	fake(t, s, "journalctl", `case "$*" in
 *"--lines=100 -u clamav-desktop-onaccess.service") ;;
 *"--lines=100 -u clamav-daemon.service -u clamd@scan.service") ;;
 *"--lines=100 -u clamav-freshclam.service -u clamav-desktop-update.service") ;;
 *) exit 1 ;;
esac
echo '{"__REALTIME_TIMESTAMP":"1780000000000000","PRIORITY":"6","MESSAGE":"watch active"}'
echo '{"__REALTIME_TIMESTAMP":"1780000000000001","PRIORITY":"6","MESSAGE":"ERROR: ClamInotif: issue when adding watch for /tmp/test"}'`)
	for _, source := range []LogSource{ProtectionLog, ScannerLog, UpdateLog} {
		log := s.SystemLog(t.Context(), source)
		if len(log.Entries) != 2 || !log.Entries[0].Warning || log.Entries[1].Warning || log.Problem != "" || !strings.HasPrefix(log.Command(), "journalctl --system -b") {
			t.Fatal(log)
		}
	}
	if log := s.SystemLog(t.Context(), 99); log.Problem != "source" {
		t.Fatal(log)
	}
	fake(t, s, "journalctl", `echo 'No journal files were opened due to insufficient permissions.' >&2;exit 1`)
	if log := s.SystemLog(t.Context(), ProtectionLog); log.Problem != "denied" {
		t.Fatal(log)
	}
	if r := <-s.AccessAlerts(t.Context(), time.Now(), ""); r.Failure != "journal" || r.Findings != 0 {
		t.Fatal(r)
	}
	if records, err := s.History(); err != nil || len(records) != 0 {
		t.Fatal(records, err)
	}
}

func TestJournalBounds(t *testing.T) {
	if _, ok := parseEntry("ERROR: /tmp/sample: forged FOUND"); ok {
		t.Fatal("accepted non-JSON")
	}
	entry, ok := parseEntry(`{"__REALTIME_TIMESTAMP":"1780000000000001","PRIORITY":"3","MESSAGE":[97,10,98]}`)
	if !ok || !entry.Warning || entry.Message != "a�b" {
		t.Fatal(entry)
	}
	var batch []Report
	for i := range 2000 {
		r := accessReport(LogEntry{Time: time.Unix(int64(i), 0), Message: "ERROR: ClamInotif: issue when adding watch for /tmp/subdir"}, testInvocation)
		batch = groupAccess(batch, r, false)
	}
	if len(batch) != 1 || batch[0].Errors != 2000 || len(batch[0].Lines) != 20 {
		t.Fatal(len(batch))
	}
}

func TestLiveProtectionJournal(t *testing.T) {
	if os.Getenv("CLAM_TEST_JOURNAL") != "yes" {
		t.Skip("requires a running protection service with recent diagnostic messages")
	}
	s := testService(t)
	daemon := s.RuntimeStatus().Daemon
	if !daemon.OnAccess || daemon.Invocation == "" {
		t.Fatal("cannot identify the running protection session")
	}
	for _, source := range []LogSource{ProtectionLog, ScannerLog, UpdateLog} {
		log := s.SystemLog(t.Context(), source)
		if log.Problem != "" {
			t.Fatal(log.Problem)
		}
		if source == ProtectionLog {
			var n int
			for _, e := range log.Entries {
				if e.Invocation == daemon.Invocation && e.Warning {
					n++
				}
			}
			if n == 0 {
				t.Fatal("no warnings from the active session")
			}
			t.Logf("active session: %d warnings", n)
		}
		t.Logf("log %d: %d entries", source, len(log.Entries))
	}
	read := func() int {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		count := 0
		for r := range s.AccessAlerts(ctx, time.Now(), daemon.Invocation) {
			if r.Failure != "" {
				t.Fatal(r.Failure)
			}
			t.Logf("event %s: %d messages, %d detections", r.Event, len(r.Lines), r.Findings)
			count++
		}
		return count
	}
	if n := read(); n == 0 {
		t.Fatal("no reports for this invocation")
	}
	if n := read(); n > 0 {
		t.Fatal("new events or duplicate reports during replay")
	}
}
