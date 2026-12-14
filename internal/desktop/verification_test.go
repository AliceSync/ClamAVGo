package desktop

import (
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
	"clamav-gui/internal/integrity"
)

func TestVerificationView(t *testing.T) {
	d := testDesktop(t)
	now := time.Now()
	r := app.Report{Kind: app.Verify, Started: now.Add(-36 * time.Second), Ended: now, Findings: 3, Unverified: 1, Lines: []string{
		"dpkg --verify --verify-format=rpm",
		"??5?????? c /etc/bash.bashrc",
		"?????????   /boot/vmlinuz-7.0.0-43-generic",
		"?M.??????   /usr/bin/portmaster",
		"??5??????   /var/lib/portmaster/intel/base.dsdl",
	}}
	for _, line := range r.Lines[1:] {
		entry, ok := integrity.Parse(line)
		if !ok {
			t.Fatal(line)
		}
		entry.Symlink = entry.Path == "/usr/bin/portmaster"
		entry.Denied = entry.Flags == "?????????"
		r.Checks = append(r.Checks, entry)
	}
	d.report = r
	d.openRecord(&d.report)
	tt := ui.NewTester(d.view, 1050, 732)
	capture(t, tt, "verification")
	if !tt.HasText("未校验 · 权限不足") || !tt.HasText("文件类型不同，当前为符号链接 · 内容摘要一致") || tt.HasText(r.Lines[1]) {
		t.Fatal(tt.Texts())
	}
	if err := tt.Click("显示原始输出"); err != nil || !tt.HasText(r.Lines[1]) {
		t.Fatal(err, tt.Texts())
	}
	if err := tt.Click("隐藏原始输出"); err != nil {
		t.Fatal(err)
	}
	if tt.HasText("管理员复查") {
		t.Fatal("unexpected elevation after check")
	}
	if err := tt.Click("继续检查"); err != nil {
		t.Fatal(err)
	}
	if tt.HasText("申请管理员权限") || d.modeRequest(app.Request{Kind: app.Verify}).Privileged {
		t.Fatal(tt.Texts())
	}
	d.cfg.Admin = true
	if !d.modeRequest(app.Request{Kind: app.Verify}).Privileged || d.job != nil {
		t.Fatal(tt.Texts())
	}
}

func TestUnverifiedIsNotSuccess(t *testing.T) {
	d := testDesktop(t)
	label, color := d.outcome(app.Report{Kind: app.Verify, Ended: time.Now(), Unverified: 1})
	if color == accent || !strings.Contains(label, "未校验") {
		t.Fatal(label)
	}
	d.cfg.English = true
	if result := d.meaning(integrity.Entry{Flags: "S.5....T.", Config: true}); !strings.Contains(result, "Size differs") || !strings.Contains(result, "Content differs") || !strings.Contains(result, "Modification time differs") {
		t.Fatal(result)
	}
}
