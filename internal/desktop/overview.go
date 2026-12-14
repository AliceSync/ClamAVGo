package desktop

import (
	"fmt"
	"time"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
	"clamav-gui/internal/clamav"
)

var attentionIcon = icon("M12 2 21 6V11Q21 18 12 22Q3 18 3 11V6Z M12 7V12 M12 16V16.2")

func (d *desktop) protectionState() string {
	switch {
	case d.control != nil && d.controlReport.Kind == app.Protect:
		return d.tr("正在启动…", "Starting…")
	case d.control != nil || d.stoppingMonitor:
		return d.tr("正在关闭…", "Stopping…")
	case d.cfg.Admin && d.Daemon.AccessUnknown:
		return d.tr("状态未知", "Status unknown")
	case d.currentWarning() != nil && !d.Daemon.LegacyAccess && d.Daemon.Socket != "" && !d.accessUnavailable:
		return d.tr("运行中 · 有提示", "Active · Review")
	case d.protectionTrouble():
		return d.tr("防护需要检查", "Check protection")
	case d.Daemon.OnAccess:
		return d.tr("访问时服务运行中", "On-access active")
	case d.monitor != nil && d.watched.Progress.Enumerated:
		return d.tr("正在监控写入", "Watching writes")
	case d.monitor != nil:
		return d.tr("正在启动…", "Starting…")
	case d.loading != nil:
		return d.tr("正在检测…", "Checking…")
	default:
		return d.tr("未开启", "Off")
	}
}

func (d *desktop) overview(c *ui.Context) {
	mode := d.mode()
	label := d.tr("可以开始扫描", "Ready to scan")
	detail := d.tr("检查下载、桌面和自启动目录。", "Check downloads, desktop and startup locations.")
	action := d.tr("快速扫描", "Quick scan")
	run := func() { d.scope = clamav.Quick; d.beginScan() }
	art := shield
	bg, fg := pale, accent
	switch {
	case d.loading != nil:
		label = d.tr("正在检测扫描环境…", "Checking your scanner…")
		detail = "ClamAV  ·  FreshClam  ·  clamd"
	case d.job != nil:
		label = d.tr("任务进行中", "Task in progress")
		if d.scanActive() {
			state, color := d.outcome(d.report)
			label, fg = d.tr("病毒扫描 · ", "Virus scan · ")+state, color
		}
		detail = d.reportName(d.report)
		action = d.tr("查看进度", "View progress")
		run = func() { d.openRecord(&d.report) }
	case d.needAuth():
		label = d.tr("无法申请系统授权", "Authorization unavailable")
		detail = d.tr("请切换到普通模式，或安装 pkexec。", "Switch to standard mode or install pkexec.")
		action = d.tr("打开设置", "Open settings")
		run = func() { d.openSettings(generalTab) }
		art = attentionIcon
	case mode.scanner == "" || mode.updater == "":
		detail = d.tr("可仅为当前用户安装官方版，无需管理员权限。", "Install the official build for your account without administrator access.")
		label = d.tr("需要安装 ClamAV", "ClamAV setup required")
		if mode.scanner != "" {
			label = d.tr("缺少更新工具 FreshClam", "FreshClam missing")
		}
		if d.Manager != "" && d.CanElevate {
			detail = d.tr("选择系统包安装，或仅为当前用户安装官方版。", "Use your package manager or install the official build for your account.")
		}
		if d.cfg.Admin {
			detail = d.tr("管理员模式需要系统安装的 ClamAV。", "Administrator mode needs a system installation.")
		}
		action = d.tr("安装 ClamAV", "Install ClamAV")
		run = d.install
		art = attentionIcon
	case mode.database == "" || mode.daily.IsZero() || time.Since(mode.daily) > 7*24*time.Hour:
		label = d.tr("请更新病毒库", "Update signatures")
		detail = d.tr("病毒库已超过 7 天未更新。", "Signatures are over seven days old.")
		if mode.database == "" || mode.daily.IsZero() {
			detail = d.tr("首次扫描前需要下载病毒库。", "Download signatures before your first scan.")
		}
		action = d.tr("更新病毒库", "Update signatures")
		run = d.updateAction
		art = attentionIcon
	case d.protectionTrouble():
		label = d.tr("实时防护需要检查", "Check real-time protection")
		detail = d.tr("请查看防护服务的运行状态和系统日志。", "Check protection status and system logs.")
		action = d.tr("查看防护", "View protection")
		run = func() { d.navigate(protectionPage) }
		if r := d.currentWarning(); r != nil && !d.Daemon.LegacyAccess && d.Daemon.Socket != "" {
			detail = d.eventName(r.Event) + "  ·  " + r.Ended.Local().Format("01-02 15:04:05")
			action = d.tr("查看详情", "View details")
			run = func() { d.openEvent(r) }
		}
		art = attentionIcon
	case d.monitor != nil && d.watched.Findings+d.watched.Errors > 0:
		label = d.tr("文件监控需要处理", "Monitor needs attention")
		detail = fmt.Sprintf(d.tr("告警 %d 项，错误 %d 项", "%d alerts, %d errors"), d.watched.Findings, d.watched.Errors)
		action = d.tr("查看监控", "View monitor")
		run = func() { d.page = protectionPage }
		art = attentionIcon
	}
	if art == attentionIcon {
		bg, fg = ui.Hex("#fff2df"), amber
	}
	w, _ := c.Size()
	size := float32(86)
	if w < 940 {
		size = 58
	}
	ui.Row(c).Shrink(0).Radius(16).Gap(18).Padding(26, 22).Background(bg).Children(func() {
		ui.Box(c).Size(size, size).Radius(size / 2).Background(paper).Center().Children(func() {
			ui.Icon(c, art).Size(size*0.57, size*0.57).TextColor(fg)
		})
		ui.Column(c).Grow(1).MinWidth(0).Gap(8).Children(func() {
			ui.Text(c, label).Bold().FontSize(22).TextColor(fg)
			hint(c, detail)
		})
		if primary(c, action, d.loading != nil) {
			run()
		}
	})
	stamp := d.tr("无病毒库", "Missing")
	if !mode.daily.IsZero() {
		stamp = mode.daily.Local().Format("2006-01-02")
	}
	if d.loading != nil {
		stamp = d.tr("正在检测…", "Checking…")
	}
	ui.Row(c).Gap(12).Shrink(0).Children(func() {
		d.statusTile(c, protectionPage, shield, d.protectionState())
		d.statusTile(c, updatePage, dbIcon, stamp)
		count := fmt.Sprintf(d.tr("%d 个文件", "%d files"), len(d.items))
		if d.loading != nil {
			count = d.tr("正在检测…", "Checking…")
		} else if d.problem != nil {
			count = d.tr("读取失败", "Unavailable")
		}
		d.statusTile(c, vaultPage, navIcons[vaultPage], count)
	})
	ui.Row(c).Margin(10, 0, 0, 0).Children(func() {
		title(c, d.tr("最近一次病毒扫描", "Last virus scan"))
		ui.Spacer(c)
		if ui.Button(c, d.tr("全部记录", "All records")).Clicked() {
			d.navigate(activityPage)
		}
	})
	for _, r := range d.history {
		if r.Kind == app.Scan {
			d.recordRow(c, &r)
			return
		}
	}
	panel(c).Children(func() {
		ui.Row(c).Gap(13).Children(func() {
			ui.Icon(c, navIcons[scanPage]).Size(24, 24).TextColor(muted)
			hint(c, d.tr("暂无扫描记录", "No scans yet")).Grow(1)
			if ui.Button(c, d.tr("选择扫描方式", "Choose scan type")).Clicked() {
				d.page = scanPage
			}
		})
	})
}

func (d *desktop) statusTile(c *ui.Context, page int, art *ui.SVG, value string) {
	label := d.pages()[page]
	if page == updatePage {
		label = d.tr("病毒库修改日期", "Signatures modified")
	}
	b := ui.ButtonBase(c.Key(page)).Label(label).Grow(1).Basis(0).MinWidth(0).Padding(17).Radius(13).Background(paper).Border(1, line)
	if b.Hovered() {
		b.Border(1, accent)
	}
	b.Children(func() {
		ui.Column(c).Grow(1).MinWidth(0).Gap(9).Children(func() {
			ui.Row(c).Children(func() {
				ui.Icon(c, art).Size(23, 23).TextColor(accent)
				ui.Spacer(c)
				ui.Text(c, "›").FontSize(20).TextColor(muted)
			})
			hint(c, label)
			ui.Text(c, value).Bold().FontSize(16)
		})
	})
	if b.Clicked() {
		d.page = page
	}
}
