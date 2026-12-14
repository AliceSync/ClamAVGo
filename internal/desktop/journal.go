package desktop

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
)

const (
	allActivity = iota
	protectionActivity
	systemActivity
)

type activityState struct {
	pathQuery                  <-chan string
	pathStatus                 string
	activityTab, logSource     int
	warningsOnly, allSessions  bool
	showCommand                bool
	logQuery, eventQuery       string
	onlyUnread, currentSession bool
	eventCategory              int
	expandSource               bool
	logResult                  *app.ServiceLog
	logLoading                 <-chan app.ServiceLog
	cancelLog                  context.CancelFunc
}

func (d *desktop) loadLog() {
	if d.cancelLog != nil {
		d.cancelLog()
	}
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan app.ServiceLog, 1)
	d.cancelLog, d.logLoading, d.logResult = cancel, ch, nil
	source := app.LogSource(d.logSource)
	go func() { defer cancel(); ch <- d.svc.SystemLog(ctx, source) }()
}

func (d *desktop) openSystemLog(source app.LogSource) {
	d.navigate(activityPage)
	d.activityTab, d.logSource = systemActivity, int(source)
	d.warningsOnly, d.allSessions = false, false
	d.logQuery = ""
	d.loadLog()
}

func (d *desktop) systemLogButton(c *ui.Context, source app.LogSource) {
	if ui.Button(c, d.tr("查看系统日志", "View system logs")).Clicked() {
		d.openSystemLog(source)
	}
}

func (d *desktop) journalProblem(problem string) string {
	switch problem {
	case "denied":
		return d.tr("当前账户没有完整的系统日志读取权限。请联系系统管理员查看下方服务，或由管理员授予日志读取权限。", "Your account has limited journal access. Ask an administrator to check these services or grant journal access.")
	case "missing":
		return d.tr("系统未提供 journalctl。此页面需要 systemd 日志服务。应用内的防护事件仍可单独查看。", "journalctl is unavailable. This view needs the systemd journal. Saved protection events remain available.")
	case "timeout":
		return d.tr("读取系统日志超时，请稍后刷新。", "The journal request timed out. Try refreshing later.")
	}
	return d.tr("读取系统日志时遇到问题 · ", "Could not read system logs · ") + problem
}

func (d *desktop) journalView(c *ui.Context) {
	old := d.logSource
	ui.Tabs(c, &d.logSource, d.tr("访问时防护", "On-access"), d.tr("扫描引擎", "Scanner"), d.tr("病毒库更新", "Updates"))
	if old != d.logSource {
		d.loadLog()
	}
	select {
	case result := <-d.logLoading:
		d.logResult = &result
		d.logLoading = nil
	default:
	}
	if d.logLoading != nil || d.logResult == nil {
		ui.Row(c).Gap(10).Children(func() { ui.Spinner(c); hint(c, d.tr("正在读取系统日志…", "Reading the journal…")) })
		c.After(120 * time.Millisecond)
		return
	}
	log := d.logResult
	active := app.LogSource(d.logSource) == app.ProtectionLog && d.Daemon.OnAccess && d.Daemon.Invocation != ""
	var entries []app.LogEntry
	for _, e := range log.Entries {
		if active && !d.allSessions && e.Invocation != d.Daemon.Invocation {
			continue
		}
		if (!d.warningsOnly || e.Warning) && matchesText(d.logQuery, e.Message, e.Unit, sourceLabel(e.Source)) {
			entries = append(entries, e)
		}
	}
	panel(c).Gap(12).Children(func() {
		ui.Row(c).Gap(10).Wrap().Children(func() {
			if active && !d.allSessions {
				title(c, d.tr("本次防护", "Current session"))
			} else {
				title(c, d.tr("本次开机", "Current boot"))
			}
			hint(c, fmt.Sprintf(d.tr("最近 %d 条 · 匹配 %d 条", "Last %d · %d matches"), log.Window(), len(entries)))
			ui.Spacer(c)
			if active {
				ui.Checkbox(c, &d.allSessions, d.tr("含之前的防护", "Include earlier sessions"))
			}
			ui.Checkbox(c, &d.warningsOnly, d.tr("只看异常", "Warnings only"))
			if ui.Button(c, d.tr("刷新日志", "Refresh log")).Clicked() {
				d.loadLog()
			}
			if ui.Button(c, d.tr("复制日志", "Copy log")).Disabled(len(entries) == 0).Clicked() {
				var text strings.Builder
				for _, e := range entries {
					fmt.Fprintln(&text, e.Time.Local().Format("2006-01-02 15:04:05"), e.Unit, sourceLabel(e.Source), e.Message)
				}
				c.WriteClipboard(text.String())
			}
		})
		d.searchBar(c, &d.logQuery, d.tr("搜索系统日志、服务、报告进程或 PID", "Search logs, unit, reporter or PID"))
		if log.Problem != "" {
			ui.Text(c, d.journalProblem(log.Problem)).TextColor(amber).Selectable()
		}
		command := log.Command()
		if active && !d.allSessions {
			command += " _SYSTEMD_INVOCATION_ID=" + d.Daemon.Invocation
		}
		ui.Row(c).Gap(12).Children(func() {
			hint(c, strings.Join(log.Units, "  ·  ")).Grow(1).MinWidth(0).Selectable()
			label := d.tr("显示查询命令", "Show command")
			if d.showCommand {
				label = d.tr("收起查询命令", "Hide command")
			}
			if ui.Button(c, label).Clicked() {
				d.showCommand = !d.showCommand
			}
		})
		if d.showCommand {
			hint(c, command).Selectable()
		}
	})
	if len(entries) == 0 && log.Problem == "" {
		msg := d.tr("没有可见的服务日志。服务可能未启动，或当前账户没有读取权限。", "No visible entries. The service may not have run or journal access may be restricted.")
		if len(log.Entries) > 0 {
			msg = d.tr("没有符合当前筛选条件的消息。", "No messages match these filters.")
		}
		hint(c, msg)
	}
	if len(entries) > 0 {
		panel(c).Gap(14).Children(func() {
			for i, e := range entries {
				if i > 0 {
					ui.Box(c).Height(1).Background(line)
				}
				ui.Row(c.Key(i)).Gap(14).AlignItems(ui.Start).Children(func() {
					color, label := muted, d.tr("信息", "Info")
					if e.Warning {
						color, label = amber, d.tr("需关注", "Review")
					}
					ui.Column(c).Width(108).Gap(4).Children(func() {
						ui.Text(c, label).Bold().TextColor(color).FontSize(13)
						hint(c, e.Time.Local().Format("01-02 15:04:05"))
					})
					ui.Column(c).Grow(1).MinWidth(0).Gap(5).Children(func() {
						parts := []string{}
						if len(log.Units) > 1 && e.Unit != "" {
							parts = append(parts, e.Unit)
						}
						if who := sourceLabel(e.Source); who != "" {
							parts = append(parts, d.tr("日志来源  ", "Reporter  ")+who)
						}
						if len(parts) > 0 {
							hint(c, strings.Join(parts, "  ·  ")).Selectable()
						}
						ui.Text(c, e.Message).Selectable()
					})
				})
			}
		})
	}
}
