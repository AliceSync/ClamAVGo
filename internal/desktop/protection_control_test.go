package desktop

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
)

func TestProtectionControls(t *testing.T) {
	d := testDesktop(t)
	d.cfg.Admin = true
	d.page = protectionPage
	d.SystemScanner = "/usr/bin/clamscan"
	d.SystemDB = "/var/lib/clamav"
	d.SystemVersion = "ClamAV 1.5.5"
	d.Daemon.OnAccess = true
	d.Daemon.Socket = "/run/clamav/clamd.ctl"
	d.history = []app.Report{{Kind: app.Protect, Privileged: true, Started: time.Now().Add(-time.Hour), Ended: time.Now().Add(-time.Hour + time.Second), Target: "/home/user/下载"}}
	tt := ui.NewTester(d.view, 1050, 732)
	capture(t, tt, "controls")
	for _, admin := range []bool{true, false} {
		d.cfg.Admin = admin
		tt.Frame()
		if tt.HasText("重启防护") || tt.HasText("关闭防护") {
			t.Fatal("unexpected buttons")
		}
		for _, offset := range []float32{16, 28, 40} {
			clickSwitch(t, tt, "访问时防护", offset)
			if !d.asking || d.control != nil {
				t.Fatal(offset, tt.Texts())
			}
			if !tt.HasText("管理员授权") {
				t.Fatal(tt.Texts())
			}
			if err := tt.Click("取消"); err != nil || d.asking || d.control != nil || d.job != nil || d.cfg.Admin != admin || !d.Daemon.OnAccess {
				t.Fatal("cancel", err, tt.Texts())
			}
		}
	}
	d.CanElevate = false
	tt.Frame()
	if !tt.HasText("pkexec") {
		t.Fatal(tt.Texts())
	}
	d.CanElevate = true
	d.cfg.Admin = true
	d.Daemon.Socket = ""
	d.job = &app.Job{}
	d.report.Kind = app.Scan
	if !d.canManageProtection() {
		t.Fatal("controls blocked by foreground scan")
	}
	d.report.Kind = app.Update
	if d.canManageProtection() {
		t.Fatal("raced update")
	}
	d.job = nil
	d.controlReport = app.Report{Kind: app.Unprotect, Privileged: true, Ended: time.Now(), Canceled: true}
	tt.Frame()
	if !tt.HasText("已取消授权") || tt.HasText("防护已关闭") {
		t.Fatal(tt.Texts())
	}
	d.controlReport = app.Report{Kind: app.Unprotect, Privileged: true, Ended: time.Now(), Failure: "stop failed"}
	tt.Frame()
	if !tt.HasText("stop failed") || tt.HasText("防护已关闭") {
		t.Fatal(tt.Texts())
	}
	d.controlReport = app.Report{}
	d.cfg.English = true
	tt = ui.NewTester(d.view, 780, 530)
	if !tt.HasText("On-access protection") || tt.HasText("Restart protection") {
		t.Fatal(tt.Texts())
	}
}

func clickSwitch(t *testing.T, tt *ui.Tester, label string, offset float32) {
	t.Helper()
	box, ok := tt.Find(label)
	if !ok {
		t.Fatal(label, tt.Texts())
	}
	// Find can return the caption or the whole switch. Use the track itself.
	x := box.X + box.W + 12 + offset
	if box.H >= 40 {
		x = box.X + box.W - 50 + offset
	}
	tt.ClickAt(x, box.Y+box.H/2)
}

func TestEnableProtectionByTrack(t *testing.T) {
	d := testDesktop(t)
	d.cfg.Admin = true
	d.page = protectionPage
	d.SystemDB = "/var/lib/clamav"
	d.SystemScanner = "/usr/bin/clamscan"
	d.HasDaemon = true
	d.Daemon.CanProtect = true
	d.Daemon.Socket = "/run/clamav/clamd.ctl"
	d.watchPath = "/home/example"
	tt := ui.NewTester(d.view, 1050, 732)
	for _, offset := range []float32{8, 23, 36} {
		clickSwitch(t, tt, "访问时防护", offset)
		if !d.asking || d.control != nil {
			t.Fatal(offset, tt.Texts())
		}
		if err := tt.Click("取消"); err != nil || d.Daemon.OnAccess {
			t.Fatal(err)
		}
	}
}

// Exercise a genuine inotify monitor against a private temporary directory.
func TestLocalMonitorControls(t *testing.T) {
	if os.Getenv("CLAM_TEST_MONITOR") != "yes" {
		t.Skip("needs an installed scanner and local signatures")
	}
	d := testDesktop(t)
	d.Status = d.svc.Inspect()
	d.Daemon.OnAccess = false
	d.page = protectionPage
	d.watchPath = t.TempDir()
	d.startMonitor(d.watchPath)
	old := d.monitor
	tt := ui.NewTester(d.view, 1050, 732)
	wait := func(ready func() bool) {
		t.Helper()
		deadline := time.Now().Add(22 * time.Second)
		for time.Now().Before(deadline) {
			tt.Frame()
			if ready() {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatal(d.notice, tt.Texts())
	}
	wait(func() bool { return d.watched.Progress.Enumerated })
	on, _ := tt.Find("监控文件写入")
	clickSwitch(t, tt, "监控文件写入", 32)
	wait(func() bool { return !d.busy() && d.monitor == nil })
	// Simulate a standalone desktop on hosts with an unrelated active unit.
	d.Daemon.OnAccess = false
	tt.Frame()
	off, ok := tt.Find("监控文件写入")
	if !ok || on.X != off.X || on.Y != off.Y {
		t.Fatalf("monitor switch moved from %v to %v", on, off)
	}
	clickSwitch(t, tt, "监控文件写入", 9)
	wait(func() bool { return !d.busy() && d.monitor != nil && d.monitor != old && d.watched.Progress.Enumerated })
	select {
	case <-old.Done():
	default:
		t.Fatal("overlapping monitors")
	}
	if d.watched.Target != d.watchPath || d.watched.Privileged || d.control != nil || d.asking {
		t.Fatal("unexpected scope or authorization")
	}
	if err := os.WriteFile(filepath.Join(d.watchPath, "sample.txt"), []byte("Test monitor restart."), 0600); err != nil {
		t.Fatal(err)
	}
	wait(func() bool { return d.watched.Checked == 1 })
	clickSwitch(t, tt, "监控文件写入", 30)
	wait(func() bool { return !d.busy() && d.monitor == nil })
	if d.control != nil || d.asking || len(d.history) != 2 || d.history[0].Checked != 1 || d.history[0].Failure != "" {
		t.Fatal(d.history)
	}
}
