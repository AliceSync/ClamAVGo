package app

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"clamav-gui/internal/clamav"
	"clamav-gui/internal/quarantine"
)

func TestLocalAutoQuarantine(t *testing.T) {
	s := testService(t)
	fake(t, s, "clamscan", `if [ "$1" = --version ];then echo "ClamAV 1.5.5";exit 0;fi
case "$(cat)" in
 sample) echo "stdin: Desktop.Test FOUND";exit 1;;
 encrypted) echo "stdin: Heuristics.Encrypted.Zip FOUND";exit 1;;
 *) echo "stdin: OK";;
 esac`)
	for _, db := range []string{"main.cvd", "daily.cld"} {
		put(t, filepath.Join(s.DB, db), "x")
	}
	p := clamav.DefaultProtection(false)
	p.Recursive, p.Auto = true, true
	dir, second := t.TempDir(), t.TempDir()
	sub, skip := filepath.Join(dir, "inner"), filepath.Join(dir, "skip")
	for _, path := range []string{sub, skip} {
		if e := os.Mkdir(path, 0700); e != nil {
			t.Fatal(e)
		}
	}
	p.Include = []string{dir, second}
	p.Exclude = []string{skip}
	j, err := s.StartMonitor(p, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { j.Cancel(); <-j.Done() }()
	for until := time.Now().Add(5 * time.Second); !j.Snapshot().Progress.Enumerated; {
		if time.Now().After(until) {
			t.Fatal(j.Snapshot())
		}
		time.Sleep(time.Millisecond)
	}
	source := filepath.Join(sub, "1")
	ignored := filepath.Join(skip, "2")
	archive := filepath.Join(second, "1")
	put(t, source, "sample")
	put(t, ignored, "sample")
	put(t, archive, "encrypted")
	for range 2 {
		select {
		case event := <-j.Events():
			if event.Target == archive && (event.Kind != ProtectionEvent || event.Event != EncryptedNotice || event.Findings != 0) {
				t.Fatal(event)
			}
		case <-time.After(5 * time.Second):
			t.Fatal(j.Snapshot())
		}
	}
	if _, err = os.Stat(source); !os.IsNotExist(err) {
		t.Fatal(err, j.Snapshot())
	}
	for _, file := range []string{ignored, archive} {
		if _, err = os.Stat(file); err != nil {
			t.Fatal(err)
		}
	}
	records, err := s.AutoRecords(t.Context(), false)
	if err != nil || len(records) != 1 || records[0].State != quarantine.Held || records[0].Original != source {
		t.Fatal(records, err)
	}
}
func TestProtectionDefaults(t *testing.T) {
	s := testService(t)
	put(t, filepath.Join(s.Dir, "settings.json"), `{"Admin":true}`)
	cfg, err := s.LoadSettings()
	if err != nil || !cfg.Prevention || cfg.SystemWatch.Auto || cfg.LocalWatch.Auto {
		t.Fatal(cfg, err)
	}
	cfg.Prevention = false
	if err = s.SaveSettings(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg, err = s.LoadSettings(); err != nil || cfg.Prevention {
		t.Fatal(cfg, err)
	}
}

func TestFindingNotices(t *testing.T) {
	for signature, kind := range map[string]EventType{"Heuristics.Encrypted.Zip": EncryptedNotice, "PUA.Adware.Sample": RiskNotice, "Heuristics.OLE2.ContainsMacros": AdvisoryNotice, "Heuristics.Limits.Exceeded.MaxScanSize": CoverageNotice} {
		r := accessReport(LogEntry{Message: "/home/user/a: b: " + signature + " FOUND", Time: time.Now(), cursor: "test"}, "run")
		if r.Kind != ProtectionEvent || r.Event != kind || r.Target != "/home/user/a: b" || r.Findings != 0 || r.Errors != 0 || len(r.Threats) != 0 || !r.Reviewable() {
			t.Fatal(r)
		}
	}
}

func TestGuardActivity(t *testing.T) {
	for _, state := range []string{"held", "failed"} {
		r := accessReport(LogEntry{Time: time.Now(), cursor: "event", Message: "GUARD " + state + " YGMAGXHUW2AXZJCAZOJL2LHHW4 \"/home/user/下载 目录/test\""}, "run")
		if r.Event != QuarantineNotice || r.Target != "/home/user/下载 目录/test" || r.Disposition != state || r.Reviewed != (state == "held") || r.Findings != 0 {
			t.Fatal(r)
		}
	}
}
