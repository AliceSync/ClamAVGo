package desktop

import (
	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/launcher"
)

type shortcutResult struct {
	status      launcher.Status
	manualTrust bool
	err         error
}

func (d *desktop) changeShortcuts(remove bool) {
	if d.busy() {
		return
	}
	d.notice = ""
	ch := make(chan shortcutResult, 1)
	d.shortcutChange = ch
	p := d.shortcuts.Paths
	go func() {
		var result shortcutResult
		if remove {
			result.err = p.Remove()
		} else {
			result.manualTrust, result.err = p.Install()
		}
		result.status = p.Status()
		ch <- result
	}()
}

func (d *desktop) shortcutsView(c *ui.Context) {
	s := d.shortcuts
	panel(c).Children(func() {
		ui.Row(c).Gap(14).Children(func() {
			ui.Box(c).Size(52, 52).Radius(14).Background(navy).Center().Children(func() {
				ui.Icon(c, shield).Size(31, 31).TextColor(mint)
			})
			ui.Column(c).Grow(1).Gap(5).Children(func() {
				title(c, "ClamAV Desktop")
				hint(c, d.tr("当前用户  ·  无需管理员权限", "Current user  ·  No administrator access required"))
			})
			switch {
			case d.shortcutChange != nil || d.loading != nil:
				ui.Spinner(c)
			case s.Problem != nil:
				ui.Text(c, d.tr("请检查路径", "Review paths")).TextColor(amber)
			case s.Current:
				ui.Text(c, d.tr("已安装", "Installed")).TextColor(accent).Bold()
			case s.Present:
				ui.Text(c, d.tr("需要更新", "Update needed")).TextColor(amber).Bold()
			default:
				hint(c, d.tr("未安装", "Not installed"))
			}
		})
		detail := d.tr("在应用启动器和桌面创建快捷方式，直接打开下面的程序。请将程序保留在当前位置。", "Create shortcuts in the application launcher and on the desktop. Keep the executable at the path below.")
		if s.Desktop == "" {
			detail = d.tr("系统未启用独立桌面目录。只在应用启动器中添加入口。", "No separate desktop directory is enabled. Only the application launcher will be updated.")
		}
		ui.Text(c, detail)
		if s.Problem != nil {
			hint(c, s.Problem.Error()).TextColor(amber).Selectable()
		}
		if d.manualTrust && s.Current {
			hint(c, d.tr("如果桌面图标无法打开，请右键选择“允许启动”。", "If needed, right-click the desktop icon and choose Allow Launching.")).TextColor(amber)
		}
		ui.Row(c).Gap(10).Wrap().Children(func() {
			if !s.Current {
				label := d.tr("安装快捷方式", "Install shortcuts")
				if s.Present {
					label = d.tr("更新快捷方式", "Update shortcuts")
				}
				if primary(c, label, d.busy() || s.Problem != nil || s.Executable == "") {
					d.changeShortcuts(false)
				}
			}
			if s.Present && ui.Button(c, d.tr("卸载快捷方式", "Remove shortcuts")).Height(38).TextColor(red).Disabled(d.busy()).Clicked() {
				d.ask(d.tr("卸载桌面快捷方式？", "Remove shortcuts?"), d.tr("移除应用列表入口、桌面快捷方式和图标。保留程序、ClamAV 引擎、病毒库和个人数据。", "Remove the launcher entry, desktop shortcut and icon. Keep the executable, ClamAV engine, signatures and user data."), d.tr("确认卸载", "Remove"), func() { d.changeShortcuts(true) })
			}
		})
	})
	panel(c).Children(func() {
		title(c, d.tr("文件位置", "File locations"))
		for _, row := range [][2]string{
			{d.tr("当前程序", "Executable"), s.Executable},
			{d.tr("应用列表", "Applications"), s.Menu},
			{d.tr("桌面", "Desktop"), s.Desktop},
			{d.tr("应用图标", "Icon"), s.Icon},
		} {
			if row[1] == "" {
				continue
			}
			ui.Row(c).Gap(14).Children(func() {
				hint(c, row[0]).Width(96)
				ui.Text(c, row[1]).Grow(1).MinWidth(0).Selectable().Tooltip(row[1])
			})
		}
	})
	hint(c, d.tr("移动或重命名程序后，从新位置打开并更新快捷方式。需要常驻 Dock 时，可在启动器中手动固定。", "After moving or renaming the executable, open it from the new location and update shortcuts. You can pin it to your dock from the launcher."))
}
