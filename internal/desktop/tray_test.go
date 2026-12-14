package desktop

import (
	"bytes"
	"image/png"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
)

func TestTrayAlerts(t *testing.T) {
	d := testDesktop(t)
	now := time.Now()
	r := app.Report{Kind: app.Verify, Findings: 4, Started: now}
	d.publish(&d.report, r)
	r = app.Report{Kind: app.Scan, Unverified: 2, Started: now.Add(time.Minute)}
	d.publish(&d.report, r)
	if d.alert != nil {
		t.Fatal("non-virus alert")
	}
	r.Findings = 1
	d.publish(&d.report, r)
	if d.alert == nil {
		t.Fatal("missed detection")
	}
	d.showAlert()
	if d.detail != &d.report {
		t.Fatal("wrong report")
	}
	d.acknowledge()
	d.publish(&d.report, r)
	if d.alert != nil {
		t.Fatal("acknowledged finding repeated")
	}
	r.Findings++
	d.publish(&d.report, r)
	if d.alert == nil {
		t.Fatal("missed next detection")
	}
	d.acknowledge()
	r.Kind = app.Watch
	r.Started = now.Add(2 * time.Minute)
	d.publish(&d.watched, r)
	d.showAlert()
	if d.detail != &d.watched {
		t.Fatal("wrong watch report")
	}
	img, err := png.Decode(bytes.NewReader(warningIcon()))
	if err != nil {
		t.Fatal(err)
	}
	red, green, blue, _ := img.At(15, 30).RGBA()
	if red <= 2*green || red <= 2*blue {
		t.Fatal("warning icon is not red")
	}
}

func TestLimitReport(t *testing.T) {
	d := testDesktop(t)
	now := time.Now()
	d.Scanner = "/usr/bin/clamscan"
	d.SystemScanner = d.Scanner
	d.SystemVersion = "ClamAV 1.5.5"
	d.SystemDB = "/var/lib/clamav"
	d.cfg.Admin = true
	r := app.Report{Kind: app.Scan, Scope: "quick", Privileged: true, Checked: 12542, Started: now.Add(-162 * time.Second), Ended: now, SkippedLinks: 180, Unverified: 2, Issues: []app.ScanIssue{{Path: "/home/user/下载/archive.deb", Reason: "Heuristics.Limits.Exceeded.MaxFileSize"}, {Path: "/home/user/下载/example.bin", Reason: "Heuristics.Limits.Exceeded.MaxFileSize"}}, Lines: []string{"Total errors: 2"}}
	d.openRecord(&r)
	tt := ui.NewTester(d.view, 1050, 732)
	if tt.HasText("未发现威胁") || tt.HasText("隔离文件？") || tt.HasText("Total errors: 2") || !tt.HasText("2 项未完整检查") || !tt.HasText(r.Issues[0].Path) {
		t.Fatal(tt.Texts())
	}
	capture(t, tt, "limits")
	if err := tt.Click("复查大文件"); err != nil || !d.asking || d.job != nil || !tt.HasText("512 MiB") {
		t.Fatal(err, tt.Texts())
	}
	if err := tt.Click("取消"); err != nil || d.job != nil {
		t.Fatal(err, tt.Texts())
	}
}
