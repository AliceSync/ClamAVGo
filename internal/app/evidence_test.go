package app

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"clamav-gui/internal/processcheck"
)

func TestJournalReporterAndPolicy(t *testing.T) {
	s := testService(t)
	log, ok := parseEntry(`{"__REALTIME_TIMESTAMP":"1797280216861687","__CURSOR":"s=x;i=35","_COMM":"clamonacc","_EXE":"/usr/sbin/clamonacc","_SYSTEMD_UNIT":"clamav-desktop-onaccess.service","_PID":"12345","_UID":"0","MESSAGE":"/home/test/a: Eicar-Test-Signature FOUND"}`)
	if !ok || log.Source == nil || log.Source.UID != "0" || log.Source.PID != "12345" || log.Source.Reporter != "/usr/sbin/clamonacc" {
		t.Fatal(log)
	}
	if err := s.record(Report{Kind: Protect, Source: &Source{Kind: "request", Policy: "block"}, Invocation: testInvocation, Ended: log.Time.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	hit := accessReport(log, testInvocation)
	rows, e := s.recordAccess([]Report{hit}, testInvocation, log.cursor)
	if e != nil || len(rows) != 1 || rows[0].Source.Policy != "block" || rows[0].Disposition != "" || rows[0].Source.FileUID != "" || len(rows[0].Lines) != 1 {
		t.Fatal(rows, e)
	}
	if e = s.ReviewEvent(rows[0]); e != nil {
		t.Fatal(e)
	}
	persisted, e := s.History()
	if e != nil || persisted[0].ReviewedAt.IsZero() {
		t.Fatal(persisted, e)
	}
	log.cursor = "s=x;i=36"
	missing, e := s.recordAccess([]Report{accessReport(log, "other")}, "other", log.cursor)
	if e != nil || len(missing) != 1 || missing[0].Source.Policy != "" {
		t.Fatal(e, missing)
	}
}
func TestActivityLimitsAndPrivateProcessRows(t *testing.T) {
	s := testService(t)
	cfg, e := s.LoadSettings()
	if e != nil || !cfg.Activity.PrivateCopy || cfg.Activity.NotifySeconds != 60 || cfg.KeepProcessDetails {
		t.Fatal(cfg, e)
	}
	cfg.Activity.HistoryLimit = 100
	cfg.Activity.JournalLimit = 200
	cfg.Activity.NotifySeconds = 0
	if err := s.SaveSettings(cfg); err != nil {
		t.Fatal(err)
	}
	entries := make([]Report, 70)
	for i := range entries {
		entries[i] = Report{Kind: Watch, Started: time.Now(), Ended: time.Now(), EventID: strconv.Itoa(i), Target: fmt.Sprintf("/home/test/%d", i)}
	}
	if _, e := s.recordAccess(entries, "", ""); e != nil {
		t.Fatal(e)
	}
	rec := Report{Kind: Processes, Inspection: &processcheck.Result{Rows: []processcheck.Entry{{PID: 42, Name: "secret"}}}}
	if e := s.record(rec); e != nil {
		t.Fatal(e)
	}
	h, e := s.History()
	if e != nil || len(h) != 71 || h[0].Inspection.Omitted != 1 || len(h[0].Inspection.Rows) != 0 || len(rec.Inspection.Rows) != 1 {
		t.Fatal(e, len(h))
	}
	cfg.KeepProcessDetails = true
	cfg.Activity.HistoryLimit = 50
	if e := s.SaveSettings(cfg); e != nil {
		t.Fatal(e)
	}
	if e := s.record(rec); e != nil {
		t.Fatal(e)
	}
	h, e = s.History()
	if e != nil || len(h) != 50 || len(h[0].Inspection.Rows) != 1 {
		t.Fatal(e, len(h))
	}
	cfg.Activity.JournalLimit = 5000
	if s.SaveSettings(cfg) == nil {
		t.Fatal("unbounded journal")
	}
}
