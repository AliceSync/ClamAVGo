package desktop

import (
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
)

func TestPrivilegeChoices(t *testing.T) {
	d := testDesktop(t)
	d.Version = "ClamAV 1.5.5"
	d.Scanner = "/usr/bin/clamscan"
	d.Updater = "/usr/bin/freshclam"
	d.Database = "/var/lib/clamav"
	d.Daily = time.Now()
	d.SystemDB = d.Database
	d.SystemScanner = d.Scanner
	d.SystemVersion = d.Version
	d.SystemUpdater = d.Updater
	d.HasDaemon = true
	d.Daemon.Socket = "/run/clamav/clamd.ctl"
	d.Daemon.Version = "ClamAV 1.5.5"
	d.Daemon.CanProtect = true
	d.Daemon.Active = true
	d.watchPath = "/home/user/下载"
	tt := ui.NewTester(d.view, 1050, 732)
	click := func(name string) {
		t.Helper()
		if err := tt.Click(name); err != nil {
			t.Fatal(name, err, tt.Texts())
		}
	}
	click("病毒扫描")
	if d.cfg.Admin || tt.HasText("申请管理员权限") || tt.HasText("本机服务 clamd") {
		t.Fatal(tt.Texts())
	}
	req := d.modeRequest(app.Request{Kind: app.Scan})
	if !req.Daemon || req.Privileged || req.Policy != nil {
		t.Fatal(req)
	}
	d.cfg.ScanPolicy.Archives = false
	if got := d.modeRequest(app.Request{Kind: app.Scan}); got.Daemon || got.Policy == nil || got.Policy.Archives {
		t.Fatal(got)
	}
	d.cfg.ScanPolicy.Archives = true
	click("实时防护")
	capture(t, tt, "protection")
	if !tt.HasText("监控文件写入") || tt.HasText("启动扫描服务") || tt.HasText("申请管理员权限") {
		t.Fatal(tt.Texts())
	}
	main := tt
	click("运行模式设置")
	tt = ui.NewTester(d.settingsWindowView, 790, 660)
	click("管理员模式")
	saved, err := d.svc.LoadSettings()
	if err != nil || !saved.Admin || !d.cfg.Admin || d.job != nil {
		t.Fatal(saved, err, tt.Texts())
	}
	for _, kind := range []app.Kind{app.Scan, app.Update, app.Verify, app.Protect, app.Unprotect, app.ServiceStart} {
		if got := d.modeRequest(app.Request{Kind: kind}); !got.Privileged || got.Daemon || got.Proxy != d.cfg.Proxy {
			t.Fatal(got)
		}
	}
	if got := d.modeRequest(app.Request{Kind: app.Online}); got.Privileged {
		t.Fatal("online check elevated")
	}
	d.closeSettings()
	tt = main
	tt.Frame()
	if !d.prevent {
		t.Fatal("prevention off by default")
	}
	click("阻断命中文件的访问")
	if d.prevent {
		t.Fatal("prevention switch stuck")
	}
	click("阻断命中文件的访问")
	click("访问时防护")
	if !d.asking || d.job != nil || !d.prevent {
		t.Fatal(tt.Texts())
	}
	click("取消")
	if d.Daemon.OnAccess {
		t.Fatal("canceled service shown as running")
	}
	capture(t, tt, "onaccess")
	d.Daemon.UpdaterActive = true
	d.SystemDaily = d.Daily
	click("更新管理")
	capture(t, tt, "updates")
	if tt.HasText("请求服务更新") || tt.HasText("申请管理员权限") || tt.HasText("个人病毒库") {
		t.Fatal(tt.Texts())
	}
	click("更新病毒库")
	if !d.asking || d.job != nil {
		t.Fatal(tt.Texts())
	}
	click("取消")
	click("运行模式设置")
	tt = ui.NewTester(d.settingsWindowView, 790, 660)
	click("安装与卸载")
	click("停止扫描服务")
	click("取消")
	if d.job != nil {
		t.Fatal("unexpected privileged task")
	}
	d.HasDaemon = false
	d.Daemon.Active = false
	d.Daemon.Socket = ""
	tt.Frame()
	click("安装系统服务")
	if !d.withDaemon || !d.choosing {
		t.Fatal(tt.Texts())
	}
	click("取消")
}

func TestProtectionRequiresCorrectSignatures(t *testing.T) {
	d := testDesktop(t)
	d.Scanner = "/usr/bin/clamscan"
	d.Updater = "/usr/bin/freshclam"
	d.SystemScanner = d.Scanner
	d.SystemUpdater = d.Updater
	d.HasDaemon = true
	d.Daemon.CanProtect = true
	d.Database = d.svc.DB
	d.Daily = time.Now()
	d.cfg.Admin = true
	tt := ui.NewTester(d.view, 1050, 732)
	for _, page := range []int{homePage, scanPage, protectionPage, updatePage} {
		d.navigate(page)
		tt.Frame()
		if !tt.HasText("更新病毒库") || tt.HasText("启动扫描服务") || tt.HasText("开始扫描") || tt.HasText("访问时防护") {
			t.Fatal(page, tt.Texts())
		}
	}
	d.cfg.Admin = false
	d.navigate(homePage)
	tt.Frame()
	if !tt.HasText("可以开始扫描") {
		t.Fatal(tt.Texts())
	}
	d.cfg.Admin = true
	d.SystemDB = "/var/lib/clamav"
	d.SystemDaily = d.Daily
	d.navigate(protectionPage)
	tt.Frame()
	if !tt.HasText("访问时防护") || !tt.HasText("会先启动实时防护引擎") {
		t.Fatal(tt.Texts())
	}
}

func TestProgressDisplay(t *testing.T) {
	d := testDesktop(t)
	now := time.Now()
	d.Version = "ClamAV 1.5.5"
	d.Scanner = "/usr/bin/clamscan"
	d.Updater = "/usr/bin/freshclam"
	d.Database = "/var/lib/clamav"
	d.openRecord(&d.report)
	d.report = app.Report{Kind: app.Scan, Target: "/home/user/文档", Started: now.Add(-23 * time.Second), Checked: 850, Progress: app.ScanProgress{Total: 2000, Enumerated: true, First: now.Add(-19 * time.Second), Current: "/home/user/文档/合同/租赁协议.pdf"}, Lines: []string{"/home/user/文档/2026/项目清单.xlsx: OK", "/home/user/文档/照片/旅行.jpg: OK", "/home/user/文档/合同/租赁协议.pdf: OK"}}
	d.job = &app.Job{}
	tt := ui.NewTester(d.draw, 1050, 732)
	capture(t, tt, "progress")
	if !tt.HasText(d.report.Progress.Current) || !tt.HasText("暂停扫描") || !tt.HasText("停止扫描") || tt.HasText("取消任务") {
		t.Fatal(tt.Texts())
	}
	d.report.ScanState.Paused = true
	d.navigate(scanPage)
	tt.Frame()
	capture(t, tt, "paused")
	if !tt.HasText("继续扫描") || !tt.HasText("停止扫描") || tt.HasText("预计还需") || tt.HasText("开始扫描") {
		t.Fatal(tt.Texts())
	}
	d.report.ScanState.Problem = "已取消授权 / Authorization dismissed"
	d.report.Privileged = true
	tt.Frame()
	if !tt.HasText("已取消授权") || !tt.HasText("继续扫描") {
		t.Fatal(tt.Texts())
	}
	old := app.Report{Kind: app.Scan, Started: now.Add(-time.Hour), Ended: now, Canceled: true}
	d.openRecord(&old)
	tt.Frame()
	if tt.HasText("停止扫描") || tt.HasText("继续扫描") || tt.HasText("未发现威胁") || !tt.HasText("已停止") {
		t.Fatal(tt.Texts())
	}
}

func TestUpdateNextSteps(t *testing.T) {
	d := testDesktop(t)
	d.Scanner, d.Updater = "/usr/bin/clamscan", "/usr/bin/freshclam"
	d.SystemScanner, d.SystemUpdater = d.Scanner, d.Updater
	d.Database = d.svc.DB
	d.Daily = time.Now()
	r := app.Report{Kind: app.Update, Started: time.Now().Add(-time.Minute), Ended: time.Now(), Lines: []string{"freshclam technical output"}}
	d.openRecord(&r)
	tt := ui.NewTester(d.view, 1050, 732)
	if !tt.HasText("病毒库已就绪") || !tt.HasText("快速扫描") || !tt.HasText("设置实时防护") || tt.HasText(r.Lines[0]) {
		t.Fatal(tt.Texts())
	}
	if err := tt.Click("设置实时防护"); err != nil || d.page != protectionPage || !tt.HasText("监控文件写入") {
		t.Fatal(err, tt.Texts())
	}
	d.openRecord(&r)
	for _, state := range []string{"未完成", "已取消", "未确认更新结果"} {
		r.Failure, r.Deferred, r.Canceled = "", state == "未确认更新结果", state == "已取消"
		if state == "未完成" {
			r.Failure = "freshclam exit 1"
		}
		tt.Frame()
		if !tt.HasText(state) || tt.HasText("病毒库已就绪") || tt.HasText("快速扫描") || !tt.HasText("更新病毒库") || tt.HasText("freshclam exit 1") {
			t.Fatal(state, tt.Texts())
		}
	}
	d.cfg.Admin = true
	tt.Frame()
	if tt.HasText("更新病毒库") || !tt.HasText("查看当前模式的病毒库") {
		t.Fatal(tt.Texts())
	}
	if err := tt.Click("查看当前模式的病毒库"); err != nil || d.page != updatePage || !tt.HasText("需要下载病毒库") {
		t.Fatal(err, tt.Texts())
	}
}

func TestServiceHealthAndUpdateProgress(t *testing.T) {
	d := testDesktop(t)
	d.cfg.Admin = true
	d.SystemVersion = "ClamAV 1.5.5"
	d.SystemScanner = "/usr/bin/clamscan"
	d.SystemUpdater = "/usr/bin/freshclam"
	d.SystemDB = "/var/lib/clamav"
	d.SystemDaily = time.Now()
	d.Daemon.OnAccess = true
	d.Daemon.Socket = "/run/clamav/clamd.ctl"
	d.Daemon.LegacyAccess = true
	tt := ui.NewTester(d.view, 1050, 732)
	if !tt.HasText("实时防护需要检查") {
		t.Fatal(tt.Texts())
	}
	if err := tt.Click("查看防护"); err != nil || !tt.HasText("旧版传输方式") {
		t.Fatal(err, tt.Texts())
	}
	d.Daemon.LegacyAccess = false
	d.history = []app.Report{{Kind: app.ProtectionEvent, Event: app.FileCheck, Started: time.Now(), Ended: time.Now()}}
	tt.Frame()
	if !tt.HasText("文件检查失败") {
		t.Fatal(tt.Texts())
	}
	d.history = nil
	d.report = app.Report{Kind: app.Update, Privileged: true, Started: time.Now().Add(-5 * time.Second), UpdateProgress: app.UpdateProgress{Stage: "downloading", Database: "main", Received: "42.48MiB", Total: "84.95MiB", Fraction: 0.50, ETA: "5.0s"}}
	d.openRecord(&d.report)
	tt.Frame()
	if !tt.HasText("50.0%") || !tt.HasText("42.48MiB") || tt.HasText("病毒库已就绪") {
		t.Fatal(tt.Texts())
	}
	capture(t, tt, "download")
	d.report.UpdateProgress = app.UpdateProgress{Stage: "verifying", Database: "main"}
	tt.Frame()
	if !tt.HasText("正在验证") || tt.HasText("50.0%") {
		t.Fatal(tt.Texts())
	}
}
