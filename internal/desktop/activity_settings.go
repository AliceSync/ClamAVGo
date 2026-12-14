package desktop

import (
	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
)

func (d *desktop) activitySettings(c *ui.Context) {
	cfg := d.cfg
	opts := &cfg.Activity
	number := func(label string, value *int, low, high, step float64) {
		ui.Row(c.Key(label)).Gap(12).Children(func() {
			ui.Text(c, label).Grow(1)
			n := float64(*value)
			ui.NumberInput(c, &n, low, high, step).Label(label).Width(160)
			*value = int(n)
		})
	}
	panel(c).Gap(14).Children(func() {
		title(c, d.tr("桌面通知", "Desktop notifications"))
		threats, warnings := !opts.MuteAlerts, !opts.MuteWarnings
		ui.Row(c).Wrap().Gap(20).Children(func() {
			ui.Checkbox(c, &threats, d.tr("威胁告警", "Threat alerts"))
			ui.Checkbox(c, &warnings, d.tr("检查失败与防护提示", "Scan failures and protection notices"))
		})
		opts.MuteAlerts, opts.MuteWarnings = !threats, !warnings
		number(d.tr("同类通知最短间隔（秒）", "Minimum interval per category (seconds)"), &opts.NotifySeconds, 0, 3600, 15)
		hint(c, d.tr("0 表示每次都请求通知。系统可能合并消息。关闭弹窗仍会保存事件，未读威胁仍会让托盘变红。", "0 requests a notification for each event. Your desktop may group them. Muting pop-ups keeps activity records and the red tray indicator."))
	})
	panel(c).Gap(14).Children(func() {
		title(c, d.tr("记录与隐私", "Activity and privacy"))
		number(d.tr("本机操作记录上限", "Maximum saved activity entries"), &opts.HistoryLimit, 50, 500, 50)
		number(d.tr("每次读取系统日志条数", "Journal entries per request"), &opts.JournalLimit, 50, 500, 50)
		hint(c, d.tr("下次写入记录时按新上限保留最近的条目，总量最多 30 MiB。隔离记录单独保存。系统日志只在查看时读取。", "The next write retains the newest entries up to the limit and 30 MiB. Quarantine records are separate. The journal viewer works on demand."))
		ui.Checkbox(c, &opts.PrivateCopy, d.tr("复制事件摘要时隐藏路径和身份信息", "Hide paths and identities in copied summaries"))
		hint(c, d.tr("复制原始消息和系统日志仍会包含原始路径，请在分享前检查。", "Raw messages and journal copies can still contain paths. Review before sharing."))
	})
	ui.Row(c).Gap(12).Children(func() {
		if ui.Button(c, d.tr("恢复记录与提醒默认值", "Reset activity defaults")).Clicked() {
			*opts = app.DefaultActivity()
		}
		hint(c, d.tr("更改会自动保存", "Changes are saved automatically"))
	})
	if *opts != d.cfg.Activity && opts.Valid() {
		d.save(cfg)
	}
}
