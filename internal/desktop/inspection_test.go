package desktop

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
	"clamav-gui/internal/processcheck"
)

func TestProcessInspectionUI(t *testing.T) {
	d := testDesktop(t)
	d.page = toolsPage
	d.Scanner = "/usr/bin/clamscan"
	d.Version = "ClamAV 1.5.5"
	d.Database = "/var/lib/clamav"
	d.Daily = time.Now()
	tt := ui.NewTester(d.view, 1050, 886)
	for _, label := range []string{"进程检查", "加扫所有可读的主映像", "列出匿名可执行映射（浏览器可能产生较多条目）"} {
		if err := tt.Click(label); err != nil {
			t.Fatal(err, tt.Texts())
		}
	}
	cfg, e := d.svc.LoadSettings()
	if e != nil || cfg.Inspection.Mode != processcheck.All || !cfg.Inspection.Anonymous || cfg.KeepProcessDetails || !tt.HasText("开始进程检查") {
		t.Fatal(cfg, e, tt.Texts())
	}
	capture(t, tt, "processes")
	d.cfg.Admin = true
	d.GuardInstalled = true
	d.SystemScanner, d.SystemDB = d.Scanner, d.Database
	tt.Frame()
	if e := tt.Click("开始进程检查"); e != nil || !d.asking || d.job != nil {
		t.Fatal(e, tt.Texts())
	}
	d.asking, d.cfg.Admin = false, false
	now := time.Date(2026, 12, 14, 13, 0, 0, 0, time.Local)
	report := app.Report{Kind: app.Processes, Started: now, Ended: now.Add(8 * time.Second), Inspection: &processcheck.Result{
		Options: cfg.Inspection, Processes: 47, Maps: 47, Images: 32, Scanned: 32, Notices: 2,
		Rows: []processcheck.Entry{{Name: "browser", PID: 4132, UID: 1000, Image: "/usr/bin/browser", Anonymous: 12, MemoryFiles: 4, Scanned: true}, {Name: "editor", PID: 4302, UID: 1000, Image: "/opt/editor/bin/editor (deleted)", Unlinked: true, Deleted: 1, Scanned: true}},
	}}
	d.openRecord(&report)
	tt = ui.NewTester(d.view, 1050, 825)
	if !tt.HasText("匿名可执行") || !tt.HasText("主程序已删除") || tt.HasText("隔离文件") || d.alert != nil {
		t.Fatal(tt.Texts())
	}
	capture(t, tt, "process-results")
	if e := tt.Click("引擎命中"); e != nil || tt.HasText("browser") {
		t.Fatal(e, tt.Texts())
	}
	d.publish(&d.report, report)
	if d.alert != nil {
		t.Fatal("mapping treated as a detection")
	}
	report.Findings = 1
	d.publish(&d.report, report)
	if d.alert == nil {
		t.Fatal("missed image detection")
	}
}

func TestEventTransparency(t *testing.T) {
	d := testDesktop(t)
	d.cfg.Admin = true
	d.SystemVersion = "ClamAV 1.5.5"
	d.SystemDB = "/var/lib/clamav"
	d.SystemDaily = time.Now()
	d.page = activityPage
	d.activityTab = protectionActivity
	now := time.Date(2026, 12, 14, 12, 30, 16, 520000000, time.Local)
	source := &app.Source{Kind: "journal", Reporter: "/usr/sbin/clamonacc", Unit: "clamav-desktop-onaccess.service", PID: "12345", UID: "0", Policy: "block"}
	path := "/home/user/Downloads/sample.txt"
	r := app.Report{Source: source, Kind: app.Watch, Privileged: true, Started: now, Ended: now, Invocation: "0ab9e5d702324e38bbcbc00635ad3a2e", Target: path, Findings: 1, EventID: "4ea5cbbc5364a0429a51595ebd7e1f17", Threats: []app.Threat{{Path: path, Signature: "Eicar-Test-Signature"}}, Lines: []string{path + ": Eicar-Test-Signature FOUND"}}
	d.history = []app.Report{r, {Kind: app.ProtectionEvent, Event: app.FileCheck, Target: "/other", EventID: "second", Started: now, Ended: now, Reviewed: true}}
	tt := ui.NewTester(d.view, 1050, 790)
	if !tt.HasText("文件检查失败") {
		t.Fatal(tt.Texts())
	}
	if e := tt.Click("仅未读"); e != nil || tt.HasText("文件检查失败") {
		t.Fatal(e, tt.Texts())
	}
	d.eventQuery = "12345"
	if !d.matchEvent(r) {
		t.Fatal("can't search reporter")
	}
	if strings.Contains(strings.Join(d.facts(r, true), " "), path) || strings.Contains(strings.Join(d.facts(r, true), " "), "12345") {
		t.Fatal("privacy mode leaked source or target")
	}
	d.openEvent(&r)
	tt = ui.NewTester(d.view, 1050, 990)
	if err := tt.Click("详细信息"); err != nil || !tt.HasText("PID 12345") || !tt.HasText("发起文件访问的程序未知") || !tt.HasText("当时策略") {
		t.Fatal(err, tt.Texts())
	}
	capture(t, tt, "evidence")
	if e := tt.Click("查看同路径记录"); e != nil || d.eventQuery != path || d.matchEvent(d.history[1]) {
		t.Fatal(e, tt.Texts())
	}
}
func TestActivitySettings(t *testing.T) {
	d := testDesktop(t)
	d.settingsOpen = true
	d.prefTab = activitySettingsTab
	tt := ui.NewTester(d.settingsWindowView, 790, 752)
	capture(t, tt, "activity-settings")
	if e := tt.Click("威胁告警"); e != nil {
		t.Fatal(e, tt.Texts())
	}
	cfg, e := d.svc.LoadSettings()
	if e != nil || !cfg.Activity.MuteAlerts || cfg.Activity.MuteWarnings {
		t.Fatal(e, cfg)
	}
	if e := tt.Click("恢复记录与提醒默认值"); e != nil || d.cfg.Activity.MuteAlerts {
		t.Fatal(e, tt.Texts())
	}
}

func TestCurrentPathProbe(t *testing.T) {
	d := testDesktop(t)
	path := filepath.Join(t.TempDir(), "item")
	if err := os.WriteFile(path, []byte("temporary"), 0600); err != nil {
		t.Fatal(err)
	}
	r := app.Report{Kind: app.Watch, EventID: "id", Findings: 1, Target: path, Started: time.Now(), Ended: time.Now()}
	d.openEvent(&r)
	tt := ui.NewTester(d.view, 1050, 1050)
	for _, expect := range []string{"9 字节", "当前路径不存在"} {
		if err := tt.Click("核对原路径现状"); err != nil {
			t.Fatal(err, tt.Texts())
		}
		until := time.Now().Add(2 * time.Second)
		for d.pathQuery != nil && time.Now().Before(until) {
			time.Sleep(time.Millisecond)
			tt.Frame()
		}
		if !tt.HasText(expect) || d.job != nil || d.detail.Reviewed {
			t.Fatal(tt.Texts())
		}
		if expect == "9 字节" {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}
	}
}
