package desktop

import (
	"fmt"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
	"clamav-gui/internal/clamav"
)

func protectionRecord(r app.Report) bool {
	switch r.Kind {
	case app.Watch, app.ProtectionEvent, app.Protect, app.Unprotect, app.RestartProtection, app.ServiceStart, app.ServiceStop, app.Isolate, app.Restore, app.Delete, app.InstallGuard, app.RemoveGuard:
		return true
	}
	return false
}

func (d *desktop) currentWarning() *app.Report {
	if !d.cfg.Admin || !d.Daemon.OnAccess {
		return nil
	}
	for _, r := range d.history {
		if r.Kind == app.ProtectionEvent && !r.Reviewed && r.Invocation == d.Daemon.Invocation && (r.Invocation != "" || !r.Ended.Before(d.accessSince)) {
			return &r
		}
	}
	return nil
}

func (d *desktop) openEvent(r *app.Report) {
	d.openRecord(r)
	d.activityTab = protectionActivity
}

func (d *desktop) eventName(event app.EventType) string {
	switch event {
	case app.EncryptedNotice:
		return d.tr("加密文件提示", "Encrypted content")
	case app.RiskNotice:
		return d.tr("潜在风险程序", "Potentially unwanted application")
	case app.AdvisoryNotice:
		return d.tr("需人工判断", "Review recommended")
	case app.QuarantineNotice:
		return d.tr("自动隔离记录", "Auto-quarantine")
	case app.CoverageNotice:
		return d.tr("超出扫描限制", "Scan limit reached")
	case app.DirectoryWatch:
		return d.tr("目录监控失败", "Folder watch failed")
	case app.FileCheck:
		return d.tr("文件检查失败", "File check failed")
	case app.EngineConnection:
		return d.tr("扫描引擎连接失败", "Scanner connection failed")
	}
	return d.tr("实时防护提示", "Protection warning")
}

func (d *desktop) eventHelp(r app.Report) string {
	switch r.Event {
	case app.EncryptedNotice:
		return d.tr("文件含受密码保护的内容，无法确认内部文件是否安全。请在可信环境中解密后复查。未自动隔离。", "Password-protected content cannot be fully checked. Decrypt in a trusted environment and rescan. No automatic quarantine.")
	case app.RiskNotice:
		return d.tr("检测到可能不需要的程序。请核实来源和用途。未自动隔离。", "Check whether this program comes from a trusted source and you intended to install it. No automatic quarantine.")
	case app.AdvisoryNotice:
		return d.tr("引擎报告了需要人工判断的内容，例如可疑特征、宏或敏感数据。未自动隔离。", "Review this engine alert for suspicious features, macros or sensitive data. No automatic quarantine.")
	case app.QuarantineNotice:
		return d.tr("打开隔离区的系统隔离记录查看处置结果。", "See system quarantine for the outcome.")
	case app.CoverageNotice:
		return d.tr("文件未完整检查，未自动隔离。请检查大小和解包限制。", "Scan incomplete. No quarantine. Check size and extraction limits.")
	case app.DirectoryWatch:
		return d.tr("防护服务未能为目录添加监控。临时目录可能已被移动或删除。这条消息本身不代表发现病毒。若目录仍在，请手动扫描该目录。如果问题反复出现，请检查目录权限和系统监控数量限制。", "The service could not watch a directory. A temporary folder may have moved or disappeared. This does not indicate an infection. If the folder still exists, scan it. For recurring issues, check permissions and system watch limits.")
	case app.FileCheck:
		for i := len(r.Lines) - 1; i >= 0; i-- {
			line := r.Lines[i]
			switch {
			case strings.HasSuffix(line, ": Not a regular file ERROR"):
				return d.tr("引擎没有将该对象识别为普通文件，未能完成检查。请确认路径是否仍指向普通文件，再决定是否复查。", "The scanner did not recognize this object as a regular file. Check what the path points to before rescanning.")
			case strings.HasSuffix(line, "Permission denied ERROR"):
				return d.tr("引擎没有读取权限。请检查路径和权限，再用指定扫描复查。", "The scanner could not read this file. Check its path and permissions before rescanning.")
			case strings.HasSuffix(line, "No such file or directory ERROR"):
				return d.tr("检查时路径已不存在。文件可能被移动或删除，可对仍存在的上级目录执行指定扫描。", "The path was missing at scan time. The file may have moved or been deleted. Consider scanning its parent folder.")
			}
		}
		return d.tr("防护服务未能完成文件检查，安全性未知。如果文件仍存在，请确认读取权限后再用指定扫描复查。", "Protection could not check the file. Its safety is unknown. If it still exists, check permissions and run a custom scan.")
	case app.EngineConnection:
		return d.tr("防护服务无法连接本机扫描引擎。请在设置中查看 clamd 的运行状态，恢复后手动扫描受影响的目录。", "Protection could not reach the scanner. Check clamd in Settings, then scan affected folders after it reconnects.")
	}
	return d.tr("防护服务报告了异常。请查看下方消息和相邻的系统日志，确认服务是否仍在运行。", "Protection reported a problem. Review the messages below and nearby system logs, then check service status.")
}

func (d *desktop) protectionRecords(c *ui.Context) {
	panel(c).Gap(12).Children(func() {
		ui.Row(c).Gap(10).Wrap().Children(func() {
			title(c, d.tr("防护记录", "Protection activity"))
			ui.Spacer(c)
			if ui.Button(c, d.tr("全部防护事件", "All protection events")).Clicked() {
				d.navigate(activityPage)
				d.activityTab = protectionActivity
			}
			if d.cfg.Admin || d.Daemon.OnAccess {
				d.systemLogButton(c, app.ProtectionLog)
			}
		})
		warning := d.currentWarning()
		if r := warning; r != nil {
			ui.Column(c).Background(ui.Hex("#fff3df")).Radius(10).Padding(16).Gap(8).Children(func() {
				ui.Row(c).Gap(10).Wrap().Children(func() {
					ui.Text(c, d.eventName(r.Event)).Bold().TextColor(amber)
					hint(c, r.Ended.Local().Format("01-02 15:04:05"))
					ui.Spacer(c)
					if ui.Button(c, d.tr("查看详情", "View details")).Clicked() {
						d.openEvent(r)
					}
				})
				if r.Target != "" {
					hint(c, r.Target).SingleLine().Tooltip(r.Target).Selectable()
				}
				hint(c, d.eventHelp(*r))
				d.reviewControl(c, *r)
			})
		}
		shown := 0
		if d.monitor != nil {
			d.recordRow(c, &d.watched)
			shown++
		}
		for _, r := range d.history {
			if protectionRecord(r) && (warning == nil || !r.SameEvent(*warning)) {
				d.recordRow(c, &r)
				shown++
				if shown == 4 {
					return
				}
			}
		}
		if shown > 0 || warning != nil {
			return
		}
		hint(c, d.tr("开启防护后，可在这里查看监控结果、告警和异常。", "Monitor results, alerts and warnings will appear here."))
	})
}

func (d *desktop) markReviewed(r app.Report) {
	if err := d.svc.ReviewEvent(r); err != nil {
		d.notice = err.Error()
		return
	}
	r.Reviewed = true
	r.ReviewedAt = time.Now()
	for i := range d.history {
		if d.history[i].SameEvent(r) {
			d.history[i].Reviewed = true
			d.history[i].ReviewedAt = r.ReviewedAt
		}
	}
	if d.detail != nil && d.detail.SameEvent(r) {
		d.detail = &r
	}
	if d.watched.SameEvent(r) {
		d.watched.Reviewed = true
	}
	if d.alert != nil && d.alert.SameEvent(r) {
		d.alert = nil
		for _, other := range d.history {
			if other.Kind == app.Watch && other.Reviewable() && !other.Reviewed {
				d.alert = &other
				break
			}
		}
		d.updateTrayIcon()
	}
	d.updateTrayMenu()
}

func (d *desktop) reviewControl(c *ui.Context, r app.Report) {
	if !r.Reviewable() {
		return
	}
	if r.Reviewed {
		hint(c, d.tr("已读", "Read"))
		return
	}
	label := d.tr("标为已读", "Mark as read")
	if ui.Button(c, label).Label(label + " · " + r.Started.Local().Format("15:04:05.000000")).Disabled(d.loading != nil).Clicked() {
		d.markReviewed(r)
	}
}

func (d *desktop) eventDetail(c *ui.Context, r app.Report) {
	panel(c).Gap(14).Children(func() {
		ui.Row(c).Gap(12).Wrap().Children(func() {
			ui.Icon(c, attentionIcon).Size(22, 22).TextColor(amber)
			title(c, d.eventName(r.Event))
			status, color := d.outcome(r)
			ui.Text(c, status).Bold().TextColor(color)
			ui.Spacer(c)
			if !r.Reviewed && ui.Button(c, d.tr("标记此提示为已读", "Mark warning as read")).Disabled(d.loading != nil).Clicked() {
				d.markReviewed(r)
			}
		})
		stamp := r.Started.Local().Format("2006-01-02 15:04:05")
		if r.Ended.Sub(r.Started) >= time.Second {
			stamp += " – " + r.Ended.Local().Format("2006-01-02 15:04:05")
		}
		source := d.tr("普通用户监控", "Local monitor")
		if r.Privileged || r.Invocation != "" {
			source = clamav.ProtectionUnit
		}
		hint(c, stamp+"   ·   "+source).Selectable()
		if r.Event == app.QuarantineNotice {
			if primary(c, d.tr("打开系统隔离区", "Open system quarantine"), false) {
				d.navigate(vaultPage)
				d.vaultTab = 1
			}
		}
		if r.Target != "" {
			ui.Column(c).Gap(6).Children(func() {
				hint(c, d.tr("最近涉及的路径", "Latest affected path"))
				ui.Text(c, r.Target).Bold().Selectable().Tooltip(r.Target)
			})
		}
		ui.Text(c, d.eventHelp(r)).Selectable()
		ui.Row(c).Gap(10).Wrap().Children(func() {
			if r.Target != "" && (r.Event == app.DirectoryWatch || r.Event == app.FileCheck) && strings.HasPrefix(r.Target, "/") {
				if primary(c, d.tr("转到指定扫描", "Set up custom scan"), d.busy()) {
					d.scope, d.path, d.recursive = clamav.Custom, r.Target, true
					d.navigate(scanPage)
				}
			}
			if source == clamav.ProtectionUnit && ui.Button(c, d.tr("查看系统日志", "View system logs")).Clicked() {
				d.openSystemLog(app.ProtectionLog)
				d.allSessions = r.Invocation != d.Daemon.Invocation
				d.logQuery = r.Target
			}
			if ui.Button(c, d.tr("返回实时防护", "Back to protection")).Clicked() {
				d.navigate(protectionPage)
			}
		})
	})
	d.evidenceView(c, r)
	ui.Row(c).Gap(12).Children(func() {
		title(c, d.tr("原始消息", "Original messages"))
		hint(c, fmt.Sprintf(d.tr("保留最近 %d 条", "Last %d retained"), len(r.Lines)))
		ui.Spacer(c)
		if ui.Button(c, d.tr("复制消息", "Copy messages")).Clicked() {
			c.WriteClipboard(strings.Join(r.Lines, "\n"))
		}
	})
	ui.Column(c).Background(navy).Radius(10).Padding(16).Gap(12).Children(func() {
		for _, line := range r.Lines {
			ui.Text(c, line).TextColor(ui.Hex("#d9edea")).FontSize(13).Selectable()
		}
	})
}
