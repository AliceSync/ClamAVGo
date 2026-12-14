package desktop

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
	"clamav-gui/internal/quarantine"
)

func TestIndividualThreatRead(t *testing.T) {
	d := testDesktop(t)
	d.page = activityPage
	d.activityTab = protectionActivity
	d.cfg.Admin = true
	d.SystemVersion = "ClamAV 1.5.5"
	d.Daemon.OnAccess = true
	d.Daemon.Socket = "/run/clamav/clamd.ctl"
	base := time.Date(2026, 12, 14, 12, 27, 26, 215702000, time.Local)
	file := "/home/user/Downloads/eicar_test.txt"
	for i := range 3 {
		ts := base.Add(time.Duration(i) * time.Millisecond * 4)
		d.history = append(d.history, app.Report{Kind: app.Watch, EventID: fmt.Sprint(i), Findings: 1, Checked: 1, Privileged: true, Started: ts, Ended: ts, Target: file, Threats: []app.Threat{{Path: file, Signature: "Eicar-Test-Signature"}}})
	}
	d.alert = &d.history[0]
	data, _ := json.Marshal(d.history)
	if err := os.WriteFile(filepath.Join(d.svc.Dir, "history.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	tt := ui.NewTester(d.view, 1050, 732)
	for i, which := range []int{1, 0, 2} {
		label := "标为已读 · " + d.history[which].Started.Format("15:04:05.000000")
		if err := tt.Click(label); err != nil {
			t.Fatal(err, tt.Texts())
		}
		saved, err := d.svc.History()
		if err != nil || len(saved) != 3 || !saved[which].Reviewed {
			t.Fatal(saved, err)
		}
		n := 0
		for _, r := range saved {
			if r.Reviewed {
				n++
			}
		}
		if n != i+1 || (d.alert == nil) != (n == 3) {
			t.Fatal(n, d.alert, tt.Texts())
		}
		if i == 0 {
			capture(t, tt, "review")
		}
	}
}

func TestWatchOptionsAndSystemVault(t *testing.T) {
	d := testDesktop(t)
	d.cfg.Admin = true
	d.SystemScanner = "/usr/bin/clamscan"
	d.SystemDB = "/var/lib/clamav"
	d.SystemVersion = "ClamAV 1.5.5"
	d.HasDaemon = true
	d.Daemon.CanProtect = true
	d.Daemon.Active = true
	d.Daemon.Socket = "/run/clamav/clamd.ctl"
	d.page = protectionPage
	d.watchPath = "/home/user/Downloads"
	d.GuardInstalled = true
	d.Daemon.Limits.Threads = 12
	d.Daemon.Limits.StreamBytes = 25 << 20
	d.Daemon.Limits.FileBytes = 25 << 20
	d.cfg.SystemWatch.Include = []string{"/home/user/Documents"}
	d.cfg.SystemWatch.Exclude = []string{"/home/user/Downloads/cache"}
	tt := ui.NewTester(d.view, 1050, 1180)
	for _, label := range []string{"增强 · 额外检查写入和移入", "自动隔离", "防护高级设置"} {
		if e := tt.Click(label); e != nil {
			t.Fatal(e, tt.Texts())
		}
	}
	cfg, e := d.svc.LoadSettings()
	if e != nil || !cfg.Prevention || !cfg.SystemWatch.Auto || !cfg.SystemWatch.Extra || !cfg.SystemWatch.Recursive || cfg.LocalWatch.Auto {
		t.Fatal(cfg, e)
	}
	if !tt.HasText("MaxThreads 12") || !tt.HasText("通信超时") || !tt.HasText("失败重试次数") {
		t.Fatal(tt.Texts())
	}
	capture(t, tt, "watch-options")
	if err := tt.Click("阻断命中文件的访问"); err != nil || d.cfg.SystemWatch.Auto || d.prevent {
		t.Fatal(err, tt.Texts())
	}
	d.page = vaultPage
	d.vaultTab = 1
	d.systemLoaded = true
	ts := time.Date(2026, 12, 14, 12, 30, 16, 0, time.Local)
	d.systemAuto = []quarantine.Record{{ID: "YGMAGXHUW2AXZJCAZOJL2LHHW4", Original: "/home/user/Downloads/sample.txt", UID: 1000, When: ts, Signature: "Desktop.Test", SHA256: "57fd5e189baec6734dd7f775a352483cd3dffcc9df90afc84f15bcc45f373d82", State: quarantine.Held, Size: 36}}
	tt = ui.NewTester(d.view, 1050, 732)
	capture(t, tt, "system-vault")
	if err := tt.Click("还原"); err != nil || !d.asking || d.job != nil {
		t.Fatal(err, tt.Texts())
	}
}

func TestGuardInstallationConsent(t *testing.T) {
	d := testDesktop(t)
	d.cfg.Admin = true
	d.cfg.SystemWatch.Auto = true
	d.settingsOpen = true
	d.prefTab = engineTab
	tt := ui.NewTester(d.settingsWindowView, 790, 660)
	if err := tt.Click("安装系统组件"); err != nil || !d.asking || d.job != nil {
		t.Fatal(err, tt.Texts())
	}
}
