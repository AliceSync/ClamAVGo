package desktop

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
	"clamav-gui/internal/clamav"
)

func TestProtectionActivity(t *testing.T) {
	d := testDesktop(t)
	d.cfg.Admin = true
	d.SystemVersion = "ClamAV 1.5.5"
	d.SystemScanner = "/usr/bin/clamscan"
	d.SystemDB = "/var/lib/clamav"
	d.Daemon.OnAccess = true
	d.Daemon.Socket = "/run/clamav/clamd.ctl"
	d.Daemon.Invocation = "example"
	d.page = protectionPage
	now := time.Date(2026, time.December, 13, 16, 17, 22, 0, time.Local)
	r := app.Report{Kind: app.ProtectionEvent, Event: app.DirectoryWatch, Started: now, Ended: now, Target: "/home/user/Downloads/cache", Privileged: true, Invocation: "example", Errors: 2, Lines: []string{
		"2026-12-13 16:17:22.373  ERROR: ClamInotif: watch descriptor issue when adding watch for /home/user/Downloads/cache/images",
		"2026-12-13 16:17:22.373  ERROR: ClamInotif: issue when adding watch for /home/user/Downloads/cache",
	}}
	d.history = []app.Report{{Kind: app.Scan, Started: now.Add(-time.Hour), Ended: now.Add(-time.Minute)}}
	d.receiveAccess(r)
	d.receiveAccess(r)
	if d.alert != nil || len(d.history) != 2 || d.currentWarning() == nil {
		t.Fatal("warning incorrectly classified")
	}
	data, err := json.Marshal(d.history)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(d.svc.Dir, "history.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	tt := ui.NewTester(d.view, 1050, 732)
	click := func(label string) {
		t.Helper()
		if err := tt.Click(label); err != nil {
			t.Fatal(err, tt.Texts())
		}
	}
	if !tt.HasText("目录监控失败") || tt.HasText("文件检查失败") {
		t.Fatal(tt.Texts())
	}
	capture(t, tt, "warning")
	click("查看详情")
	if d.detail == nil || !tt.HasText("原始消息") || !tt.HasText("ClamInotif") || !tt.HasText(r.Target) {
		t.Fatal(tt.Texts())
	}
	capture(t, tt, "events")
	click("标记此提示为已读")
	if d.currentWarning() != nil || !tt.HasText("已读") {
		t.Fatal(tt.Texts())
	}
	click("返回操作记录")
	if d.activityTab != protectionActivity || tt.HasText("快速扫描") {
		t.Fatal(tt.Texts())
	}
	click("目录监控失败")
	click("转到指定扫描")
	if d.page != scanPage || d.scope != clamav.Custom || d.path != r.Target || d.job != nil {
		t.Fatal("unexpected scan")
	}
	d.Daemon.Invocation = "different"
	r.Ended = r.Ended.Add(time.Second)
	d.receiveAccess(r)
	if d.currentWarning() != nil {
		t.Fatal("warning from previous session")
	}
}

func TestLogNavigation(t *testing.T) {
	d := testDesktop(t)
	d.cfg.Admin = true
	d.SystemVersion = "ClamAV 1.5.5"
	d.SystemScanner = "/usr/bin/clamscan"
	d.SystemDB = "/var/lib/clamav"
	d.page = protectionPage
	tt := ui.NewTester(d.view, 1050, 732)
	if err := tt.Click("查看系统日志"); err != nil || d.activityTab != systemActivity || d.logSource != int(app.ProtectionLog) {
		t.Fatal(err, tt.Texts())
	}
	if d.cancelLog != nil {
		d.cancelLog()
	}
	d.logLoading = nil
	d.Daemon.OnAccess = true
	d.Daemon.Invocation = "0123456789abcdef0123456789abcdef"
	now := time.Date(2026, time.December, 13, 16, 17, 22, 0, time.Local)
	d.logResult = &app.ServiceLog{Units: []string{clamav.ProtectionUnit}, Entries: []app.LogEntry{
		{Invocation: d.Daemon.Invocation, Time: now, Warning: true, Message: "ERROR: ClamInotif: issue when adding watch for /home/user/Downloads/cache"},
		{Invocation: d.Daemon.Invocation, Time: now.Add(-time.Minute), Message: "ClamInotif: watching '/home/user/Downloads' (and all sub-directories)"},
		{Invocation: d.Daemon.Invocation, Time: now.Add(-time.Minute), Message: "Started clamav-desktop-onaccess.service."},
		{Invocation: "old", Time: now.Add(-time.Hour), Warning: true, Message: "earlier warning"},
	}}
	tt.Frame()
	if !tt.HasText("watching") || !tt.HasText("需关注") || !tt.HasText("显示查询命令") {
		t.Fatal(tt.Texts())
	}
	capture(t, tt, "journal")
	if err := tt.Click("显示查询命令"); err != nil || !tt.HasText("journalctl") {
		t.Fatal(err, tt.Texts())
	}
	if tt.HasText("earlier warning") {
		t.Fatal("included a previous invocation")
	}
	if err := tt.Click("含之前的防护"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("earlier warning") {
		t.Fatal(tt.Texts())
	}
	if err := tt.Click("只看异常"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if tt.HasText("watching") || !tt.HasText("adding watch") {
		t.Fatal(tt.Texts())
	}
	d.logResult = &app.ServiceLog{Problem: "denied"}
	tt.Frame()
	if !tt.HasText("读取权限") {
		t.Fatal(tt.Texts())
	}
	d.cfg.English = true
	tt.Frame()
	if !tt.HasText("journal access") {
		t.Fatal(tt.Texts())
	}
}
