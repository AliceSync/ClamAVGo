package desktop

import (
	"strings"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
	"clamav-gui/internal/clamav"
)

func (d *desktop) scanName(scope clamav.Scope) string {
	switch scope {
	case clamav.Quick:
		return d.tr("快速扫描", "Quick scan")
	case clamav.Full:
		return d.tr("全盘扫描", "Full scan")
	default:
		return d.tr("指定扫描", "Custom scan")
	}
}

var quickIcon = icon("M14 2 4 14H11L10 22 20 10H13Z")
var driveIcon = icon("M3 13L6 4H18L21 13V20H3ZM3 13H21M7 16.5H10M17 16.5H17.2")

func (d *desktop) scanType(c *ui.Context, scope clamav.Scope, art *ui.SVG) {
	label := d.scanName(scope)
	btn := ui.ButtonBase(c.Key(label)).Label(label).Height(84).Grow(1).Basis(0).Radius(13).Gap(10).PaddingX(8).Border(1, line).Background(paper)
	color := muted
	if d.scope == scope {
		btn.Background(pale).Border(2, accent)
		color = accent
	} else if btn.Hovered() {
		btn.Border(1, accent)
	}
	btn.Children(func() {
		ui.Icon(c, art).Size(23, 23).TextColor(color)
		ui.Text(c, label).Bold().FontSize(15).TextColor(color)
	})
	if btn.Clicked() {
		d.scope = scope
	}
}

func (d *desktop) scanActive() bool {
	return d.job != nil && d.report.Kind == app.Scan
}

func (d *desktop) scanControls(c *ui.Context, r app.Report) {
	st := r.ScanState
	pending := st.Pending != ""
	ui.Row(c).Gap(12).Children(func() {
		if st.Paused {
			if primary(c, d.tr("继续扫描", "Resume scan"), pending) {
				d.job.Resume()
			}
		} else if ui.Button(c, d.tr("暂停扫描", "Pause scan")).Height(38).PaddingX(19).Disabled(pending).Clicked() {
			d.job.Pause()
		}
		if ui.Button(c, d.tr("停止扫描", "Stop scan")).TextColor(red).Height(38).PaddingX(19).Disabled(pending).Clicked() {
			d.job.Cancel()
		}
	})
	switch {
	case st.Problem != "":
		msg := st.Problem
		if zh, en, ok := strings.Cut(msg, " / "); ok {
			msg = d.tr(zh, en)
		}
		hint(c, msg).TextColor(amber).Selectable()
	case r.Privileged:
		hint(c, d.tr("控制管理员扫描时，系统可能会再次请求授权。", "Controlling an administrator scan may require authorization again."))
	case r.Daemon && st.Paused:
		hint(c, d.tr("已暂停提交新文件，本机服务可能仍在检查当前文件。", "No more files will be sent. The service may finish the current file."))
	}
}

func (d *desktop) scanView(c *ui.Context) {
	if d.scanActive() {
		d.recordView(c, &d.report)
		return
	}
	ui.Row(c).Gap(12).Shrink(0).Children(func() {
		d.scanType(c, clamav.Quick, quickIcon)
		d.scanType(c, clamav.Full, driveIcon)
		d.scanType(c, clamav.Custom, folderIcon)
	})
	box := panel(c)
	if paths := box.DroppedFiles(); len(paths) > 0 {
		if len(paths) == 1 {
			d.path = paths[0]
			d.scope = clamav.Custom
		} else {
			d.notice = d.tr("一次请选择一个文件或目录。", "Select one file or folder at a time.")
		}
	}
	if box.FileDragOver() {
		box.Border(2, accent)
	}
	box.Children(func() {
		switch d.scope {
		case clamav.Quick:
			title(c, d.tr("常见下载与启动位置", "Download and startup locations"))
			hint(c, d.tr("检查当前用户的下载、桌面、本地程序与应用入口，以及用户和系统自启动目录。", "Check downloads, desktop, local programs, launchers, and user and system startup locations."))
		case clamav.Full:
			title(c, d.tr("本机文件系统", "Local file systems"))
			hint(c, d.tr("从根目录开始，包含识别到的独立本地分区。跳过虚拟目录、网络挂载和应用数据。普通用户可能无法读取部分文件。", "Scan from / including recognized local partitions. Skip virtual directories, network mounts and app data. Some files may require admin access."))
		default:
			d.chooseTarget(c)
		}
		ui.Box(c).Height(1).Background(line)
		if d.scope == clamav.Custom {
			ui.Checkbox(c, &d.recursive, d.tr("包含子目录", "Recursive"))
		}
		d.scanActions(c)
	})
	d.advancedView(c)
	ui.Row(c).Wrap().Gap(12).Children(func() {
		if ui.Button(c, d.tr("进程与内存映射检查", "Process and memory map inspection")).Clicked() {
			d.navigate(toolsPage)
			d.toolTab = 2
		}
		hint(c, d.tr("只读检查运行中的程序", "Read-only inspection of running programs"))
	})
}

func (d *desktop) chooseTarget(c *ui.Context) {
	ui.Row(c).Children(func() {
		title(c, d.tr("扫描目标", "Scan target"))
		ui.Spacer(c)
		hint(c, d.tr("可将文件或目录拖到这里", "Drop a file or folder here"))
	})
	ui.Row(c).Gap(8).Children(func() {
		ui.TextInput(c, &d.path).Label(d.tr("路径", "Path")).Placeholder("/home/…").Grow(1).MinWidth(80).Height(38).MaxLength(4096)
		if withIcon(c, fileIcon, d.tr("文件", "File")) {
			d.pick(false)
		}
		if withIcon(c, folderIcon, d.tr("目录", "Folder")) {
			d.pick(true)
		}
	})
	ui.Row(c).Gap(10).Wrap().Children(func() {
		hint(c, d.tr("快速选择", "Shortcuts"))
		for i, p := range []string{d.svc.Home, d.downloads, "/tmp"} {
			if p == "" {
				continue
			}
			label := []string{d.tr("主目录", "Home"), d.tr("下载", "Downloads"), "/tmp"}[i]
			btn := ui.ButtonBase(c.Key(label)).Label(label).Gap(5).Padding(6, 10).Radius(7).Background(fog).Tooltip(p)
			if btn.Hovered() || d.path == p {
				btn.Background(pale)
			}
			btn.Children(func() {
				img := folderIcon
				if i == 0 {
					img = homeIcon
				}
				ui.Icon(c, img).TextColor(accent).Size(15, 15)
				ui.Text(c, label).FontSize(13).TextColor(accent)
			})
			if btn.Clicked() {
				d.path = p
			}
		}
	})

}

func (d *desktop) scanActions(c *ui.Context) {
	mode := d.mode()
	if d.needAuth() {
		d.modeHelp(c)
		return
	}
	label := d.tr("开始扫描", "Start scan")
	action := d.beginScan
	disabled := d.scope == clamav.Custom && d.path == ""
	note := d.tr("使用独立引擎 clamscan。发现可疑文件后，由你决定是否隔离。", "Using clamscan. Review alerts before quarantine.")
	switch {
	case mode.scanner == "":
		label = d.tr("安装 ClamAV", "Install ClamAV")
		note = d.tr("请先安装扫描引擎。", "Install the scanner first.")
		action = d.install
		disabled = false
	case mode.database == "":
		label = d.tr("更新病毒库", "Update signatures")
		note = d.tr("首次扫描前需要下载病毒库。", "Download signatures before your first scan.")
		action = d.updateAction
		disabled = false
	case d.cfg.Admin:
		note = d.tr("使用系统版 clamscan，无需启动服务。暂停、继续或停止可能需要再次授权。", "System clamscan runs without a service. Pausing, resuming or stopping may require authorization.")
	case mode.daemon && d.cfg.ScanPolicy == clamav.DefaultPolicy():
		note = d.tr("使用本机 clamd 的扫描规则。连接不可用时切换到 clamscan。", "Using local clamd rules. If unavailable, scans use clamscan.")
	}
	ui.Row(c).Gap(14).Children(func() {
		hint(c, note).Grow(1)
		if primary(c, label, d.busy() || disabled) {
			action()
		}
	})
}

func (d *desktop) beginScan() {
	p := d.cfg.ScanPolicy
	caps := d.Options
	if d.cfg.Admin {
		caps = d.SystemOptions
	}
	if p.MaxScanMiB > 0 && p.MaxScanMiB < p.MaxFileMiB || p.Unsupported(caps) != "" {
		d.navigate(scanPage)
		d.advanced, d.advancedTab = true, limitsTab
		d.notice = d.tr("请检查高级选项中标注的问题，或恢复默认值。", "Review highlighted advanced options or reset defaults.")
		return
	}
	r := app.Request{Kind: app.Scan, Scope: d.scope, Recursive: true}
	if d.scope == clamav.Custom {
		r.Target = d.path
		r.Recursive = d.recursive
	}
	d.start(r)
}
