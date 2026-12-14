package desktop

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
)

// Run with the local, unprivileged scanner and a private scan target.
func TestLiveScanActions(t *testing.T) {
	if os.Getenv("CLAM_TEST_MONITOR") != "yes" {
		t.Skip("needs an installed scanner and local signatures")
	}
	d := testDesktop(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "example.txt"), []byte("A small sample for local scan controls."), 0600); err != nil {
		t.Fatal(err)
	}
	j, err := d.svc.Start(app.Request{Kind: app.Scan, Target: dir, Recursive: true})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Cancel()
	d.job, d.report = j, j.Snapshot()
	d.openRecord(&d.report)
	tt := ui.NewTester(d.view, 1050, 732)
	wait := func(ready func() bool) {
		t.Helper()
		deadline := time.Now().Add(12 * time.Second)
		for time.Now().Before(deadline) {
			tt.Frame()
			if ready() {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatal(d.report, tt.Texts())
	}
	click := func(label string) {
		t.Helper()
		if err := tt.Click(label); err != nil {
			t.Fatal(err, tt.Texts())
		}
	}
	wait(func() bool { return len(d.report.Lines) > 0 })
	time.Sleep(75 * time.Millisecond)
	click("暂停扫描")
	wait(func() bool { return d.report.ScanState.Paused })
	d.navigate(protectionPage)
	d.Daemon.OnAccess = true // Only test opening and dismissing the confirmation.
	d.CanElevate = true
	tt.Frame()
	clickSwitch(t, tt, "访问时防护", 32)
	if !d.asking {
		t.Fatal(tt.Texts())
	}
	click("取消")
	if d.control != nil || !d.report.ScanState.Paused {
		t.Fatal("changed scan or protection")
	}
	d.navigate(scanPage)
	tt.Frame()
	click("继续扫描")
	wait(func() bool { return !d.report.ScanState.Paused })
	click("暂停扫描")
	wait(func() bool { return d.report.ScanState.Paused })
	click("停止扫描")
	wait(func() bool { return !d.busy() })
	if !d.report.Canceled || d.report.PausedFor <= 0 || d.report.Failure != "" || !tt.HasText("已停止") || tt.HasText("未发现威胁") || tt.HasText("继续扫描") {
		t.Fatal(d.report, tt.Texts())
	}
}
