package desktop

import (
	"fmt"
	"strings"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
	"clamav-gui/internal/integrity"
)

func (d *desktop) meaning(e integrity.Entry) string {
	switch {
	case e.Denied:
		return d.tr("未校验 · 权限不足", "Unverified · Permission denied")
	case e.Unverified():
		return d.tr("未校验 · 无法完成检查", "Unverified · Check unavailable")
	case e.Flags == "missing":
		return d.tr("文件缺失或无法读取属性", "File missing or metadata unavailable")
	}
	var notes []string
	if e.Config {
		notes = append(notes, d.tr("配置文件", "Configuration file"))
	}
	for _, f := range e.Flags {
		var label string
		switch f {
		case '?', '.':
			continue
		case '5':
			label = d.tr("内容与软件包记录不符", "Content differs from package record")
		case 'M':
			label = d.tr("文件类型或权限不同", "Type or mode differs")
			if e.Symlink {
				label = d.tr("文件类型不同，当前为符号链接", "Type differs, now a symbolic link")
			}
		case 'S':
			label = d.tr("大小不同", "Size differs")
		case 'U':
			label = d.tr("所有者不同", "Owner differs")
		case 'G':
			label = d.tr("所属组不同", "Group differs")
		case 'T':
			label = d.tr("修改时间不同", "Modification time differs")
		case 'L':
			label = d.tr("链接目标不同", "Link target differs")
		case 'D':
			label = d.tr("设备号不同", "Device number differs")
		case 'P':
			label = d.tr("文件能力不同", "File capabilities differ")
		default:
			label = d.tr("属性不同 ", "Attribute differs ") + string(f)
		}
		notes = append(notes, label)
	}
	if len(e.Flags) == 9 && e.Flags[2] == '.' {
		notes = append(notes, d.tr("内容摘要一致", "Digest matches"))
	}
	return strings.Join(notes, " · ")
}

func (d *desktop) verificationRows(c *ui.Context, r app.Report) {
	ui.Row(c).Gap(12).Children(func() {
		title(c, d.tr("校验明细", "Verification details"))
		ui.Spacer(c)
		button := d.tr("显示原始输出", "Show raw output")
		if d.rawOutput {
			button = d.tr("隐藏原始输出", "Hide raw output")
		}
		if ui.Button(c, button).Clicked() {
			d.rawOutput = !d.rawOutput
		}
	})
	if d.rawOutput {
		return
	}
	hint(c, d.tr("配置修改和软件更新都可能产生差异。可在开始校验前选择权限。", "Local edits and updates may explain differences. Choose permissions before starting a check."))
	ui.Column(c).Gap(1).Background(line).Border(1, line).Radius(10).Shrink(0).Children(func() {
		for i, entry := range r.Checks {
			ui.Column(c.Key(i)).Gap(5).Padding(12, 16).Background(paper).Children(func() {
				ui.Text(c, entry.Path).Bold().MaxLines(2).Selectable().Tooltip(entry.Path)
				color := amber
				if entry.Unverified() {
					color = muted
				}
				hint(c, d.meaning(entry)).TextColor(color)
			})
		}
	})
	if n := r.Findings + r.Unverified - len(r.Checks); n > 0 {
		hint(c, fmt.Sprintf(d.tr("还有 %d 项未显示，请按包名缩小检查范围。", "%d additional entries. Check specific packages for details."), n))
	}
}
