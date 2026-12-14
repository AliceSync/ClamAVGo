package desktop

import (
	"os"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
)

func TestShortcutActions(t *testing.T) {
	d := testDesktop(t)
	tt := ui.NewTester(d.settingsWindowView, 790, 660)
	click := func(label string) {
		t.Helper()
		if err := tt.Click(label); err != nil {
			t.Fatal(label, err, tt.Texts())
		}
	}
	wait := func() {
		t.Helper()
		deadline := time.Now().Add(6 * time.Second)
		for d.busy() && time.Now().Before(deadline) {
			tt.Advance(200 * time.Millisecond)
			time.Sleep(5 * time.Millisecond)
		}
		if d.busy() || d.notice != "" {
			t.Fatal(tt.Texts())
		}
	}
	click("桌面快捷方式")
	if d.prefTab != shortcutsTab || !tt.HasText("安装快捷方式") {
		t.Fatal(tt.Texts())
	}
	click("安装快捷方式")
	wait()
	if !d.shortcuts.Current || !tt.HasText("卸载快捷方式") {
		t.Fatal(tt.Texts())
	}
	click("卸载快捷方式")
	click("取消")
	if !d.shortcuts.Status().Current {
		t.Fatal("removed before confirmation")
	}
	if err := os.Remove(d.shortcuts.Desktop); err != nil {
		t.Fatal(err)
	}
	click("重新检测")
	wait()
	click("更新快捷方式")
	wait()
	if !d.shortcuts.Current {
		t.Fatal(tt.Texts())
	}
	click("卸载快捷方式")
	click("确认卸载")
	wait()
	if d.shortcuts.Present || !tt.HasText("安装快捷方式") {
		t.Fatal(tt.Texts())
	}
	tt.SetSize(780, 530)
	click("常规")
	click("English")
	click("Shortcuts")
	if !tt.HasText("Install shortcuts") {
		t.Fatal(tt.Texts())
	}
}

func TestShortcutPreview(t *testing.T) {
	d := testDesktop(t)
	d.prefTab = shortcutsTab
	s := &d.shortcuts
	s.Executable = "/home/user/下载/clamav-gui-linux-amd64"
	s.Menu = "/home/user/.local/share/applications/clamav-gui.desktop"
	s.Desktop = "/home/user/桌面/clamav-gui.desktop"
	s.Icon = "/home/user/.local/share/icons/hicolor/scalable/apps/clamav-gui.svg"
	tt := ui.NewTester(d.settingsWindowView, 790, 660)
	capture(t, tt, "shortcuts")
}
