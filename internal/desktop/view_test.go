package desktop

import (
	"image/png"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
	"clamav-gui/internal/clamav"
	"clamav-gui/internal/launcher"
)

func testDesktop(t *testing.T) *desktop {
	t.Helper()
	s, err := app.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	t.Setenv("XDG_DATA_HOME", filepath.Join(s.Home, ".local", "share"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(s.Home, ".config"))
	d := newDesktop(s)
	d.shortcuts = launcher.Inspect(s.Home)
	d.path = "/home/user"
	d.Manager = "apt-get"
	d.Managers = []string{d.Manager}
	d.CanElevate = true
	d.GuardBundled = true
	d.Verifier = "dpkg"
	d.Online = true
	return d
}

func capture(t *testing.T, tt *ui.Tester, name string) {
	t.Helper()
	if dir := os.Getenv("CLAM_SCREENSHOTS"); dir != "" {
		f, err := os.Create(filepath.Join(dir, name+".png"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := png.Encode(f, tt.Image()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDesktop(t *testing.T) {
	d := testDesktop(t)
	tt := ui.NewTester(d.view, 1050, 732)
	capture(t, tt, "setup")
	click := func(label string) {
		t.Helper()
		if err := tt.Click(label); err != nil {
			t.Fatalf("%s: %v, visible %v", label, err, tt.Texts())
		}
	}
	click("安装 ClamAV")
	capture(t, tt, "install")
	if !d.choosing || d.method != "apt-get" || d.job != nil || !tt.HasText("申请授权并安装") {
		t.Fatal("installation requires confirmation")
	}
	click("仅当前用户安装")
	if d.method != userMethod || d.job != nil || !tt.HasText("下载并校验") {
		t.Fatal(tt.Texts())
	}
	click("取消")
	if d.job != nil || d.choosing {
		t.Fatal("cancel should leave system alone")
	}
	click("工具")
	capture(t, tt, "integrity")
	click("软件包名")
	tt.Type("bash")
	if d.pkg != "bash" {
		t.Fatal(d.pkg)
	}
	click("清单核对")
	if tt.HasText("检查已安装的软件包") {
		t.Fatal(tt.Texts())
	}
	if !tt.DropFiles(420, 260, "/var/lib/dpkg/info/libc6:amd64.list") || d.listPkg != "libc6:amd64" || d.pkg != "bash" {
		t.Fatal("list drop failed", d.pkg)
	}
	capture(t, tt, "lists")
	click("主菜单")
	capture(t, tt, "menu")
	click("设置")
	if !d.settingsOpen || d.page != toolsPage {
		t.Fatal(tt.Texts())
	}
	main := tt
	tt = ui.NewTester(d.settingsWindowView, 790, 660)
	capture(t, tt, "settings")
	if d.proxy != "http://127.0.0.1:8090" {
		t.Fatal(d.proxy)
	}
	click("清空")
	click("保存")
	cfg, err := d.svc.LoadSettings()
	if err != nil || cfg.Proxy != "" {
		t.Fatal(cfg, err)
	}
	click("安装与卸载")
	click("选择安装方式")
	click("取消")
	click("常规")
	click("English")
	if !tt.HasText("Network proxy") {
		t.Fatal(tt.Texts())
	}
	click("简体中文")
	d.closeSettings()
	tt = main
	tt.Frame()
	click("隔离区")
	click("操作记录")
	click("病毒扫描")
	if !tt.DropFiles(420, 270, "/tmp/a test") || d.path != "/tmp/a test" {
		t.Fatal("drop failed", d.path)
	}
	if d.scope != clamav.Custom {
		t.Fatal(d.scope)
	}
	d.cfg.English = true
	tt.Frame()
	if !tt.HasText("Virus scan") {
		t.Fatal(tt.Texts())
	}
	tt.SetSize(780, 530)
	capture(t, tt, "small")
	click("Main menu")
	click("Settings")
}

func TestResult(t *testing.T) {
	d := testDesktop(t)
	d.Scanner = "/usr/bin/clamscan"
	d.Updater = "/usr/bin/freshclam"
	d.Version = "ClamAV 1.5.5"
	d.Database = d.svc.DB
	d.Daily = time.Now()
	d.history = []app.Report{{Kind: app.Scan, Scope: clamav.Quick, Started: time.Now().Add(-10 * time.Minute), Ended: time.Now().Add(-9 * time.Minute), Checked: 584}}
	tt := ui.NewTester(d.view, 1050, 732)
	capture(t, tt, "desktop")
	tt.SetSize(780, 530)
	capture(t, tt, "smallhome")
	tt.SetSize(1050, 732)
	click := func(label string) {
		t.Helper()
		if err := tt.Click(label); err != nil {
			t.Fatal(label, err, tt.Texts())
		}
	}
	click("病毒扫描")
	if d.scope != clamav.Quick {
		t.Fatal(d.scope)
	}
	click("全盘扫描")
	if d.scope != clamav.Full {
		t.Fatal(d.scope)
	}
	click("指定扫描")
	if d.scope != clamav.Custom {
		t.Fatal(d.scope)
	}
	capture(t, tt, "custom")
	click("快速扫描")
	click("高级选项")
	capture(t, tt, "scan")
	click("扫描限制")
	if !tt.HasText("单文件上限") || !tt.HasText("含解包内容总量") {
		t.Fatal(tt.Texts())
	}
	// Locate the first number editor relative to its stepper. Fonts and
	// wrapping vary between the GTK and headless backends.
	stepper, ok := tt.Find("Decrease")
	if !ok {
		t.Fatal(tt.Texts())
	}
	tt.ClickAt(stepper.X-30, stepper.Y+stepper.H/2)
	tt.Key(ui.Cmd, ui.KeyA)
	tt.Type("512")
	if d.cfg.ScanPolicy.MaxFileMiB != 512 {
		t.Fatal(d.cfg.ScanPolicy, tt.Texts())
	}
	savedSize, e := d.svc.LoadSettings()
	if e != nil || savedSize.ScanPolicy.MaxFileMiB != 512 || savedSize.ScanPolicy.ScanSize() != 1536 {
		t.Fatal(e, savedSize)
	}
	capture(t, tt, "options")
	click("检测")
	click("查找同一文件的全部命中")
	if !d.cfg.ScanPolicy.AllMatches {
		t.Fatal(tt.Texts())
	}
	click("告警")
	click("Office VBA 宏")
	if !d.cfg.ScanPolicy.Macros {
		t.Fatal(tt.Texts())
	}
	click("解析限制")
	if !tt.HasText("字节码超时") {
		t.Fatal(tt.Texts())
	}
	click("敏感信息")
	click("检测银行卡号与美国社保号")
	if !d.cfg.ScanPolicy.Structured {
		t.Fatal(tt.Texts())
	}
	click("文件格式")
	click("扫描压缩包")
	saved, err := d.svc.LoadSettings()
	if err != nil || saved.ScanPolicy.Archives {
		t.Fatal(err, saved)
	}
	click("恢复默认值")
	if d.cfg.ScanPolicy != clamav.DefaultPolicy() {
		t.Fatal(tt.Texts())
	}
	d.report = app.Report{Kind: app.Scan, Started: time.Now(), Ended: time.Now(), Target: "/tmp/test", Findings: 1, Checked: 1, Threats: []app.Threat{{Path: "/tmp/test", Signature: "Desktop.Test.UNOFFICIAL"}}, Lines: []string{"/tmp/test: Desktop.Test.UNOFFICIAL FOUND"}}
	d.openRecord(&d.report)
	tt.Frame()
	capture(t, tt, "result")
	if err := tt.Click("隔离"); err != nil {
		t.Fatal(err)
	}
	if !d.asking || d.job != nil {
		t.Fatal("isolation must require confirmation")
	}
}

func TestTaskLifecycle(t *testing.T) {
	d := testDesktop(t)
	d.Scanner = "/usr/bin/clamscan"
	d.Updater = "/usr/bin/freshclam"
	d.Database = d.svc.DB
	d.page = scanPage
	d.scope = clamav.Custom
	d.path = filepath.Join(d.svc.Home, "absent")
	tt := ui.NewTester(d.view, 1050, 732)
	if err := tt.Click("开始扫描"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for d.busy() && time.Now().Before(deadline) {
		tt.Advance(200 * time.Millisecond)
		time.Sleep(time.Millisecond)
	}
	if d.busy() || d.page != activityPage || d.detail == nil || d.report.Failure == "" || len(d.history) != 1 || !tt.HasText("未完成") {
		t.Fatal(tt.Texts())
	}
	if err := tt.Click("操作记录"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText(d.path) {
		t.Fatal(tt.Texts())
	}
}

func TestFallbackRequiresChoice(t *testing.T) {
	d := testDesktop(t)
	d.CanElevate = false
	tt := ui.NewTester(d.view, 1050, 732)
	if err := tt.Click("安装 ClamAV"); err != nil {
		t.Fatal(err)
	}
	if !d.choosing || d.method != userMethod || d.job != nil || !tt.HasText("下载并校验") {
		t.Fatal(tt.Texts())
	}
}
func TestActivityNavigation(t *testing.T) {
	d := testDesktop(t)
	d.Scanner = "/usr/bin/clamscan"
	d.Updater = "/usr/bin/freshclam"
	d.Database = "/var/lib/clamav"
	d.Version = "ClamAV 1.5.5"
	now := time.Now().Truncate(time.Second)
	d.history = []app.Report{
		{Kind: app.Scan, Scope: clamav.Quick, Started: now.Add(-3 * time.Minute), Ended: now.Add(-2 * time.Minute), Checked: 584, Lines: []string{"quick scan log"}},
		{Kind: app.Update, Started: now.Add(-12 * time.Minute), Ended: now.Add(-10 * time.Minute), Lines: []string{"signature update log"}},
		{Kind: app.Verify, Target: "bash", Started: now.Add(-20 * time.Minute), Ended: now.Add(-19 * time.Minute)},
		{Kind: app.Install, Target: "apt-get", Started: now.Add(-30 * time.Minute), Ended: now.Add(-28 * time.Minute)},
	}
	tt := ui.NewTester(d.view, 1050, 732)
	click := func(s string) {
		t.Helper()
		if err := tt.Click(s); err != nil {
			t.Fatal(s, err, tt.Texts())
		}
	}
	click("操作记录")
	if d.page != activityPage || d.detail != nil || tt.HasText("任务详情") || tt.HasText("历史记录") {
		t.Fatal(tt.Texts())
	}
	capture(t, tt, "activity")
	click("快速扫描")
	if d.detail == nil || d.detail.Kind != app.Scan || d.page != activityPage || tt.HasText("quick scan log") || tt.HasText("任务详情") {
		t.Fatal(tt.Texts())
	}
	click("查看技术日志")
	if !tt.HasText("quick scan log") {
		t.Fatal(tt.Texts())
	}
	click("返回操作记录")
	if d.detail != nil || tt.HasText("quick scan log") {
		t.Fatal(tt.Texts())
	}
	click("病毒库更新")
	if tt.HasText("signature update log") {
		t.Fatal("technical output should be collapsed")
	}
	click("查看技术日志")
	if d.detail == nil || d.detail.Kind != app.Update || !tt.HasText("signature update log") {
		t.Fatal(tt.Texts())
	}
	click("操作记录")
	click("清空记录")
	click("取消")
	if len(d.history) != 4 {
		t.Fatal(tt.Texts())
	}
	d.cfg.English = true
	tt.Frame()
	if !tt.HasText("Activity log") || tt.HasText("Task details") {
		t.Fatal(tt.Texts())
	}
}

func TestViewPreviousRecordWhileRunning(t *testing.T) {
	d := testDesktop(t)
	d.history = []app.Report{{Kind: app.Update, Started: time.Now().Add(-time.Hour), Ended: time.Now().Add(-time.Minute), Lines: []string{"previous record"}}}
	d.job = &app.Job{}
	d.navigate(activityPage)
	tt := ui.NewTester(d.view, 1050, 732)
	if !tt.HasText("正在进行") {
		t.Fatal(tt.Texts())
	}
	if err := tt.Click("病毒库更新"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("查看技术日志"); err != nil {
		t.Fatal(err)
	}
	d.job.Counts(55, 1, 0)
	tt.Frame()
	if d.detail == nil || d.detail.Checked != 0 || !tt.HasText("previous record") || tt.HasText("取消任务") {
		t.Fatal(tt.Texts())
	}
	if err := tt.Click("查看进行中的任务"); err != nil || d.detail != &d.report || d.detail.Checked != 55 {
		t.Fatal(err, tt.Texts())
	}
	if err := tt.Click("返回操作记录"); err != nil || !tt.HasText("正在进行") {
		t.Fatal(err, tt.Texts())
	}
}
