package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestScanLimitsAndErrors(t *testing.T) {
	s := testService(t)
	put(t, filepath.Join(s.DB, "daily.cvd"), "x")
	put(t, filepath.Join(s.DB, "main.cvd"), "x")
	req := Request{Kind: Scan, Target: s.Home}
	const script = `if [ "$1" = --version ]; then echo 'ClamAV 1.5.5';exit 0;fi
echo '/tmp/large: file: Heuristics.Limits.Exceeded.MaxFileSize FOUND'
echo '/tmp/large: file: Virus(es) detected ERROR'
i=0
while [ "$i" -lt 300 ];do echo "/tmp/link$i: Symbolic link"; i=$((i+1));done
`
	for _, tc := range []struct {
		extra                string
		hits, errs           string
		expectHit, expectErr bool
	}{
		{"", "0", "1", false, false},
		{"echo '/tmp/other: Example.Test FOUND'", "1", "1", true, false},
		{"echo '/tmp/other: Access denied ERROR'", "0", "2", false, true},
		{"", "0", "2", false, true},
	} {
		fake(t, s, "clamscan", script+tc.extra+"\necho '----------- SCAN SUMMARY -----------\nScanned files: 12542\nInfected files: "+tc.hits+"\nTotal errors: "+tc.errs+"'\nexit 2")
		j := &Job{report: Report{Kind: Scan}}
		err := s.run(context.Background(), j, req)
		r := j.Snapshot()
		if (err != nil) != tc.expectErr || (r.Findings > 0) != tc.expectHit || (len(r.Threats) > 0) != tc.expectHit || r.Unverified != 1 || r.SkippedLinks != 300 || r.Checked != 12542 || r.Issues[0].Path != "/tmp/large: file" || strings.Contains(strings.Join(r.Lines, "\n"), "Symbolic link") {
			t.Fatal(tc, r, err)
		}
	}
}

func TestLegacyScanLimits(t *testing.T) {
	th := Threat{"/tmp/big", "Heuristics.Limits.Exceeded.MaxFileSize"}
	r := Report{Kind: Scan, Checked: 12542, Findings: 2, Threats: []Threat{th, th}, Errors: 2, Failure: "扫描失败 / clamscan exit 2", Lines: []string{"/tmp/link: Symbolic link", "Infected files: 0", "Total errors: 2"}}
	restoreScan(&r)
	restoreScan(&r)
	if r.Errors != 0 || r.Unverified != 2 || len(r.Issues) != 2 || r.Failure != "" || r.Findings != 0 || len(r.Threats) != 0 || len(r.Lines) != 2 {
		t.Fatal(r)
	}
}

func TestOnAccessAlerts(t *testing.T) {
	s := testService(t)
	fake(t, s, "journalctl", `case "$*" in
 *"_SYSTEMD_UNIT=clamav-desktop-onaccess.service _COMM=clamonacc") ;;
 *) exit 1 ;;
esac
echo 'noise'
echo 'garbage FOUND'
echo '{"__REALTIME_TIMESTAMP":"1780000000000000","MESSAGE":"/tmp/test: file: Desktop.Test FOUND"}'`)
	out := s.AccessAlerts(t.Context(), time.Now(), "")
	r := <-out
	if r.Kind != Watch || !r.Privileged || r.Findings != 1 || len(r.Threats) != 1 || r.Threats[0].Path != "/tmp/test: file" {
		t.Fatal(r)
	}
	if _, ok := <-out; ok {
		t.Fatal("unexpected extra alerts")
	}
	h, err := s.History()
	if err != nil || len(h) != 1 || h[0].Threats[0] != r.Threats[0] || len(WithAccessReport(h, r)) != 1 {
		t.Fatal(h, err)
	}
}

func TestLargeFileScope(t *testing.T) {
	s := testService(t)
	put(t, filepath.Join(s.DB, "main.cvd"), "x")
	put(t, filepath.Join(s.DB, "daily.cvd"), "x")
	fake(t, s, "clamscan", `if [ "$1" = --version ]; then echo 'ClamAV 1.5.5';exit 0;fi
case "$*" in
*"--max-filesize=512M --max-scansize=1536M"*) ;;
*) exit 2 ;;
esac
echo '--- SCAN SUMMARY ---
Scanned files: 1
Infected files: 0'`)
	req := Request{Kind: Scan, LargeFile: true, Target: s.Home}
	if err := s.run(t.Context(), &Job{}, req); err == nil {
		t.Fatal("allowed directory")
	}
	req.Target = filepath.Join(s.Home, "test")
	put(t, req.Target, "sample")
	if r := runTest(t, s, req); r.Checked != 1 || !r.LargeFile {
		t.Fatal(r)
	}
	req.Recursive = true
	if err := s.run(t.Context(), &Job{}, req); err == nil {
		t.Fatal("allowed recursive retry")
	}
}

func TestDuplicateSummaryIsIncomplete(t *testing.T) {
	s := testService(t)
	fake(t, s, "clamscan", `if [ "$1" = --version ]; then echo 'ClamAV 1.5.5';exit 0;fi
echo '/tmp/sample
--- SCAN SUMMARY ---
: OK
--- SCAN SUMMARY ---
Scanned files: 1
Infected files: 0'`)
	if err := s.run(t.Context(), &Job{}, Request{Kind: Scan, Target: s.Home, Database: s.DB}); err == nil || !strings.Contains(err.Error(), "Incomplete scan summary") {
		t.Fatal(err)
	}
}
