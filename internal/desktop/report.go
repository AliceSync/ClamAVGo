package desktop

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
	"clamav-gui/internal/clamav"
	"clamav-gui/internal/system"
)

func (d *desktop) kind(k app.Kind) string {
	switch k {
	case app.Processes:
		return d.tr("进程检查", "Process inspection")
	case app.InstallGuard:
		return d.tr("安装隔离服务", "Install guard")
	case app.RemoveGuard:
		return d.tr("移除隔离服务", "Remove guard")
	case app.Watch:
		return d.tr("文件监控", "File monitor")
	case app.ServiceStart:
		return d.tr("启动 clamd", "Start clamd")
	case app.ServiceStop:
		return d.tr("停止 clamd", "Stop clamd")
	case app.Protect:
		return d.tr("启动访问时防护", "Start on-access")
	case app.Unprotect:
		return d.tr("关闭防护", "Turn off protection")
	case app.RestartProtection:
		return d.tr("重启防护", "Restart protection")
	case app.Scan:
		return d.tr("病毒扫描", "Virus scan")
	case app.Verify:
		return d.tr("本地校验", "Local check")
	case app.Online:
		return d.tr("清单核对", "List comparison")
	case app.Install:
		return d.tr("系统安装", "System install")
	case app.RemovePortable:
		return d.tr("卸载用户版", "Remove per-user engine")
	case app.Portable:
		return d.tr("官方版安装", "Official install")
	case app.Update:
		return d.tr("病毒库更新", "Signature update")
	case app.Isolate:
		return d.tr("隔离文件", "Quarantine")
	case app.Restore:
		return d.tr("还原文件", "Restore")
	case app.Delete:
		return d.tr("删除隔离文件", "Delete")
	}
	return string(k)
}

func (d *desktop) outcome(r app.Report) (string, ui.Color) {
	switch {
	case r.Kind == app.ProtectionEvent && r.Disposition == "held":
		return d.tr("已自动隔离", "Quarantined"), accent
	case r.Kind == app.ProtectionEvent:
		if r.Reviewed {
			return d.tr("已读", "Reviewed"), muted
		}
		return d.tr("需关注", "Needs review"), amber
	case r.Ended.IsZero():
		switch r.ScanState.Pending {
		case system.Pause:
			return d.tr("正在暂停…", "Pausing…"), amber
		case system.Resume:
			return d.tr("正在继续…", "Resuming…"), accent
		case system.Stop:
			return d.tr("正在停止…", "Stopping…"), amber
		}
		if r.ScanState.Paused {
			return d.tr("已暂停", "Paused"), amber
		}
		return d.tr("进行中", "Running"), accent
	case r.Kind == app.Processes && r.Findings > 0:
		return fmt.Sprintf(d.tr("%d 个映像命中", "%d image detections"), r.Findings), red
	case (r.Kind == app.Scan || r.Kind == app.Watch) && r.Findings > 0:
		label := fmt.Sprintf(d.tr("%d 项告警", "%d alerts"), r.Findings)
		if r.Canceled || r.Failure != "" || r.Unverified > 0 || r.Errors > 0 {
			label += d.tr(" · 检查不完整", " · Incomplete")
		}
		return label, red
	case r.Canceled && r.Kind == app.Scan:
		return d.tr("已停止 · 检查不完整", "Stopped · Incomplete"), muted
	case r.Canceled:
		return d.tr("已取消", "Canceled"), muted
	case r.Failure != "":
		return d.tr("未完成", "Incomplete"), red
	case r.Kind == app.Processes:
		if r.Unverified > 0 {
			return d.tr("部分未检查", "Partial inspection"), amber
		}
		if r.Inspection != nil && r.Inspection.Notices > 0 {
			return d.tr("有待复核项", "Review suggested"), amber
		}
		return d.tr("检查结束", "Inspection finished"), accent
	case r.Kind == app.Protect:
		return d.tr("防护已开启", "Protection on"), accent
	case r.Kind == app.Unprotect:
		return d.tr("防护已关闭", "Protection off"), muted
	case r.Kind == app.RestartProtection:
		return d.tr("防护已重启", "Protection restarted"), accent
	case r.Deferred:
		return d.tr("未确认更新结果", "Update unconfirmed"), amber
	case (r.Kind == app.Scan || r.Kind == app.Watch) && r.Unverified > 0:
		return fmt.Sprintf(d.tr("%d 项未完整检查", "%d incomplete"), r.Unverified), amber
	case r.Kind == app.Watch && r.Errors > 0:
		return d.tr("存在监控错误", "Monitor errors"), amber
	case r.Kind == app.Verify && r.Unverified > 0:
		return fmt.Sprintf(d.tr("%d 处差异 · %d 项未校验", "%d differences · %d unverified"), r.Findings, r.Unverified), amber
	case r.Findings > 0:
		return fmt.Sprintf(d.tr("%d 处差异", "%d differences"), r.Findings), amber
	case r.Kind == app.Update:
		return d.tr("病毒库已就绪", "Signatures ready"), accent
	case r.Kind == app.Scan:
		return d.tr("未发现威胁", "No detections"), accent
	case r.Kind == app.Verify || r.Kind == app.Online:
		return d.tr("未发现差异", "No differences"), accent
	}
	return d.tr("已完成", "Completed"), accent
}

func (d *desktop) recordView(c *ui.Context, record *app.Report) {
	r := *record
	if r.Kind == app.ProtectionEvent {
		d.eventDetail(c, r)
		return
	}
	live := record == &d.report && d.job != nil && r.Ended.IsZero()
	status, color := d.outcome(r)
	panel(c).Children(func() {
		ui.Row(c).Gap(12).Children(func() {
			if live && (!r.ScanState.Paused || r.ScanState.Pending != "") {
				ui.Spinner(c)
			}
			title(c, d.reportName(r))
			ui.Text(c, status).Bold().TextColor(color)
			ui.Spacer(c)
			end := r.Ended
			if end.IsZero() {
				end = time.Now()
			}
			hint(c, r.Started.Local().Format("15:04:05")+"   ·   "+(end.Sub(r.Started)-r.PausedFor).Round(time.Second).String())
			if live && r.Kind != app.Scan && d.job.CanCancel() && ui.Button(c, d.tr("取消任务", "Cancel task")).Clicked() {
				d.job.Cancel()
			}
		})
		if r.Kind == app.Watch && r.Reviewable() {
			ui.Row(c).Gap(12).Children(func() {
				d.reviewControl(c, r)
				if r.Disposition != "" {
					hint(c, r.Disposition).Grow(1)
				}
			})
		}
		if r.Target != "" {
			ui.Text(c, r.Target).Selectable().MaxLines(3).Tooltip(r.Target)
		}
		if r.Kind == app.Scan {
			d.scanProgress(c, r)
			if live {
				d.scanControls(c, r)
			}
		}
		if r.Kind == app.Update || r.Kind == app.Watch || r.Kind == app.Scan {
			mode := d.tr("普通模式", "Standard mode")
			if r.Privileged {
				mode = d.tr("管理员模式", "Administrator mode")
			}
			if r.Daemon {
				mode = d.tr("普通模式 · 本机扫描服务", "Standard mode · local scanner")
			}
			hint(c, mode)
		}
		if r.Kind == app.Verify {
			ui.Row(c).Gap(18).Wrap().Children(func() {
				scope := d.tr("普通模式", "Standard mode")
				if r.Privileged {
					scope = d.tr("管理员模式", "Administrator mode")
				}
				hint(c, scope)
				if r.Target == "" {
					hint(c, d.tr("全部已安装软件包", "All installed packages"))
				}
				if r.Errors > 0 {
					hint(c, fmt.Sprintf(d.tr("诊断  %d", "Diagnostics  %d"), r.Errors))
				}
				if r.Failure != "" || r.Ended.IsZero() || r.Canceled {
					hint(c, fmt.Sprintf(d.tr("差异  %d    未校验  %d", "Differences  %d    Unverified  %d"), r.Findings, r.Unverified))
				}
			})
		} else if r.Kind == app.Scan || r.Kind == app.Online {
			ui.Row(c).Gap(25).Children(func() {
				hint(c, fmt.Sprintf(d.tr("已检查  %d", "Checked  %d"), r.Checked))
				metric := d.tr("告警  %d", "Alerts  %d")
				if r.Kind == app.Online {
					metric = d.tr("差异  %d", "Differences  %d")
				}
				ui.Textf(c, metric, r.Findings).Bold()
				hint(c, fmt.Sprintf(d.tr("诊断  %d", "Diagnostics  %d"), r.Errors))
			})
		}
		if r.Kind == app.Protect && r.Ended.IsZero() {
			hint(c, d.tr("正在连接实时防护引擎并开启目录监控，首次加载病毒库需要一些时间。", "Connecting to the protection engine and starting folder monitoring. Loading signatures may take a moment."))
		}
		if r.Kind == app.Update && r.Ended.IsZero() {
			d.updateProgress(c, r)
		}
		if r.Failure != "" {
			ui.Text(c, d.failureMessage(r)).TextColor(red).Selectable()
		}
		if !d.busy() && !r.Ended.IsZero() {
			ui.Row(c).Gap(10).Wrap().Children(func() {
				if (r.Kind == app.Install || r.Kind == app.Portable) && (r.Failure != "" || r.Canceled) {
					if primary(c, d.tr("重新选择安装方式", "Change installation method"), false) {
						d.install()
					}
				} else if (r.Kind == app.Install || r.Kind == app.Portable) && r.Failure == "" && !r.Canceled && d.mode().updater != "" {
					if primary(c, d.tr("更新病毒库", "Update signatures"), false) {
						d.updateAction()
					}
				}
				if r.Kind == app.Update {
					d.updateResultActions(c, r)
				} else if (r.Kind == app.ServiceStart || r.Kind == app.Protect) && d.cfg.Admin && d.mode().database == "" {
					if primary(c, d.tr("更新病毒库", "Update signatures"), false) {
						d.updateAction()
					}
				}
				if (r.Kind == app.Scan || r.Kind == app.Install || r.Kind == app.Portable) && ui.Button(c, d.tr("返回扫描", "Back to scan")).Clicked() {
					d.navigate(scanPage)
				}

				if r.Kind == app.Isolate || r.Kind == app.Restore || r.Kind == app.Delete {
					if ui.Button(c, d.tr("打开隔离区", "Open quarantine")).Clicked() {
						d.navigate(vaultPage)
					}
				}
				if r.Kind == app.RemovePortable && ui.Button(c, d.tr("返回概览", "Back to overview")).Clicked() {
					d.navigate(homePage)
				}
				if r.Privileged {
					switch r.Kind {
					case app.Protect, app.Unprotect, app.RestartProtection, app.Watch:
						if ui.Button(c, d.tr("查看系统日志", "View system logs")).Clicked() {
							d.openSystemLog(app.ProtectionLog)
							d.allSessions = r.Invocation != d.Daemon.Invocation
							if r.Kind == app.Watch && r.Reviewable() {
								d.logQuery = r.Target
							}
						}
					case app.ServiceStart, app.ServiceStop:
						d.systemLogButton(c, app.ScannerLog)
					case app.Update:
						d.systemLogButton(c, app.UpdateLog)
					}
				}
				if protectionRecord(r) {
					if ui.Button(c, d.tr("返回实时防护", "Back to protection")).Clicked() {
						d.navigate(protectionPage)
					}
				}
				if r.Kind == app.Processes && ui.Button(c, d.tr("返回进程检查", "Back to processes")).Clicked() {
					d.navigate(toolsPage)
					d.toolTab = 2
				}
				if r.Kind == app.Online || r.Kind == app.Verify {
					if ui.Button(c, d.tr("继续检查", "More checks")).Clicked() {
						d.navigate(toolsPage)
						d.toolTab = 0
						if r.Kind == app.Online {
							d.toolTab = 1
						}
					}
				}
				if r.Failure != "" && (r.Kind == app.Update && !d.needAuth() && r.Privileged == d.cfg.Admin || r.Kind == app.Install || r.Kind == app.Portable || r.Kind == app.Online || r.Kind == app.Scan) && ui.Button(c, d.tr("打开设置", "Open settings")).Clicked() {
					d.openSettings(generalTab)
				}
			})
		}
	})
	if r.Kind == app.Processes {
		d.processReport(c, r)
		return
	}
	if protectionRecord(r) && !r.Ended.IsZero() {
		d.evidenceView(c, r)
	}
	if (r.Kind == app.Scan || r.Kind == app.Watch) && r.Findings > 0 {
		hint(c, d.tr("告警可能包括风险程序和加密文件。隔离前会复扫。", "Alerts can include unwanted software or encrypted files. Files are rescanned before quarantine."))
		for i, th := range r.Threats {
			ui.Row(c.Key(i)).Background(paper).Border(1, line).Padding(16).Radius(10).Gap(12).Children(func() {
				ui.Column(c).Grow(1).Gap(7).Children(func() {
					color := red
					if clamav.Classify(th.Signature) != clamav.Malware {
						color = amber
					}
					ui.Text(c, th.Signature).Bold().TextColor(color)
					if r.Kind == app.Watch {
						hint(c, d.findingType(th.Signature))
					}
					hint(c, th.Path).Selectable().MaxLines(3).Tooltip(th.Path)
				})
				if r.Kind == app.Watch && (r.Privileged || r.Disposition != "") {
					if ui.Button(c, d.tr("查看隔离区", "View vault")).Clicked() {
						d.navigate(vaultPage)
						d.vaultTab = 0
						if r.Privileged {
							d.vaultTab = 1
						}
					}
				}
				if !strings.Contains(r.Disposition, "已自动隔离") && ui.Button(c, d.tr("隔离", "Quarantine")).Disabled(d.busy()).Clicked() {
					d.ask(d.tr("复扫并隔离文件？", "Rescan and quarantine?"), th.Path, d.tr("隔离", "Quarantine"), func() {
						policy := clamav.DefaultPolicy()
						if r.Policy != nil {
							policy = *r.Policy
						}
						policy.Encrypted, policy.PUA = true, true
						d.start(app.Request{Kind: app.Isolate, Target: th.Path, Policy: &policy, LargeFile: r.LargeFile})
					})
				}
			})
		}
		if r.Findings > len(r.Threats) {
			hint(c, d.tr("这里只显示部分告警，请缩小范围重新扫描。", "Only some alerts are shown. Scan a smaller target to review more."))
		}
	}
	if r.Kind == app.Scan || r.Kind == app.Watch {
		d.scanIssues(c, r)
	}
	if r.Kind == app.Verify && len(r.Checks) > 0 {
		d.verificationRows(c, r)
		if !d.rawOutput {
			return
		}
	}
	if r.Kind == app.Update || r.Kind == app.ServiceStart || r.Kind == app.Protect || r.Kind == app.Scan && len(r.Lines) > 0 {
		label := d.tr("查看技术日志", "Show technical log")
		if d.rawOutput {
			label = d.tr("收起技术日志", "Hide technical log")
		}
		if ui.Button(c, label).AlignSelf(ui.Start).Clicked() {
			d.rawOutput = !d.rawOutput
		}
		if !d.rawOutput {
			return
		}
	}
	if len(r.Lines) == 0 {
		return
	}
	ui.Row(c).Children(func() {
		title(c, d.tr("最近输出", "Recent output"))
		ui.Spacer(c)
		if ui.Button(c, d.tr("复制", "Copy")).Clicked() {
			c.WriteClipboard(strings.Join(r.Lines, "\n"))
		}
	})
	if d.logScroll.Y >= d.logScroll.MaxY {
		d.logScroll.Y = math.MaxFloat32
	}
	ui.Scroll(c).TrackScroll(&d.logScroll).Selectable().Height(230).Padding(16).Gap(5).Background(navy).Radius(10).Children(func() {
		for _, s := range r.Lines {
			ui.Text(c, s).TextColor(ui.Hex("#d9edea")).FontSize(13)
		}
	})
}

func (d *desktop) scanProgress(c *ui.Context, r app.Report) {
	p := r.Progress
	if !r.Ended.IsZero() && (r.Canceled || r.Failure != "" || r.Unverified > 0) {
		return
	}
	ratio, eta := r.Estimate(time.Now())
	label := fmt.Sprintf(d.tr("正在统计文件 · %d", "Counting files · %d"), p.Total)
	timing := d.tr("正在估算剩余时间", "Estimating remaining time")
	switch {
	case !r.Ended.IsZero():
		label = d.tr("扫描完成", "Scan complete")
		timing = (r.Ended.Sub(r.Started) - r.PausedFor).Round(time.Second).String()
	case p.Partial || p.Enumerated && p.Total == 0:
		label = d.tr("文件总数未知", "Total unknown")
		timing = d.tr("无法估算剩余时间", "ETA unavailable")
	case p.Enumerated:
		label = fmt.Sprintf(d.tr("%.0f%%  ·  约 %d 个文件", "%.0f%%  ·  ~%d files"), ratio*100, p.Total)
		if eta > 0 {
			timing = d.tr("预计还需 ", "About ") + eta.String() + d.tr("", " remaining")
		}
		if r.Checked >= p.Total {
			timing = d.tr("正在确认扫描结果", "Finalizing results")
		}
	}
	if r.ScanState.Paused {
		timing = d.tr("已暂停计时", "Timer paused")
	} else if r.ScanState.Pending == system.Stop {
		timing = ""
	}
	ui.Row(c).Gap(12).Wrap().Children(func() {
		ui.Text(c, label).Bold().TextColor(accent)
		ui.Spacer(c)
		hint(c, timing)
	})
	if !r.Ended.IsZero() || p.Enumerated && !p.Partial && p.Total > 0 {
		ui.Progress(c, ratio)
	}
	if r.Ended.IsZero() && p.Current != "" {
		hint(c, p.Current).SingleLine().Tooltip(p.Current)
	}
}

func (d *desktop) reportName(r app.Report) string {
	if r.Kind == app.ProtectionEvent {
		return d.eventName(r.Event)
	}
	if r.Kind == app.Watch && r.Privileged {
		return d.tr("实时防护告警", "Protection alert")
	}
	if r.Kind == app.Scan && r.LargeFile {
		return d.tr("大文件复查", "Large-file rescan")
	}
	if r.Kind == app.Scan && r.Scope != clamav.Custom {
		return d.scanName(r.Scope)
	}
	return d.kind(r.Kind)
}

func (d *desktop) updateResultActions(c *ui.Context, r app.Report) {
	m := d.mode()
	switch {
	case r.Privileged != d.cfg.Admin:
		if ui.Button(c, d.tr("查看当前模式的病毒库", "View signatures for current mode")).Clicked() {
			d.navigate(updatePage)
		}
	case d.needAuth():
		d.modeHelp(c)
	case m.scanner == "" || m.updater == "":
		if primary(c, d.tr("安装 ClamAV", "Install ClamAV"), false) {
			d.install()
		}
	case r.Failure != "" || r.Canceled || r.Deferred || m.database == "":
		if primary(c, d.tr("更新病毒库", "Update signatures"), false) {
			d.updateAction()
		}
	default:
		if primary(c, d.tr("快速扫描", "Quick scan"), false) {
			d.scope = clamav.Quick
			d.beginScan()
		}
		if ui.Button(c, d.tr("设置实时防护", "Set up protection")).Clicked() {
			d.navigate(protectionPage)
		}
	}
}

func (d *desktop) failureMessage(r app.Report) string {
	if r.Kind == app.Unprotect {
		if zh, en, ok := strings.Cut(r.Failure, " / "); ok {
			return d.tr(zh, en)
		}
		if strings.HasPrefix(r.Failure, "systemctl exit") {
			return d.tr("系统未能完成防护操作。请查看下方输出和系统日志。", "The protection operation failed. Check the output and system logs.")
		}
		return r.Failure
	}
	if r.Kind == app.Scan && !d.rawOutput {
		if zh, en, ok := strings.Cut(r.Failure, " / "); ok {
			return d.tr(zh, en)
		}
	}
	if d.rawOutput || r.Kind != app.Update && r.Kind != app.ServiceStart && r.Kind != app.Protect {
		return r.Failure
	}
	if strings.Contains(r.Failure, "自动更新服务已恢复") {
		return d.tr("暂时无法确认系统自动更新已恢复，请检查后台服务。", "Check whether automatic updates have resumed.")
	}
	if r.Kind != app.Update && d.SystemDB == "" && d.cfg.Admin {
		return d.tr("还没有可用的病毒库。请先更新病毒库，再开启防护。", "Download signatures before enabling protection.")
	}
	if zh, en, ok := strings.Cut(r.Failure, " / "); ok && !strings.Contains(zh, "\n") {
		return d.tr(zh, en)
	}
	if r.Kind != app.Update {
		return d.tr("暂时无法启动防护，请在实时防护页检查所需组件。", "Open Protection to check the required components.")
	}
	if r.Privileged && strings.HasPrefix(r.Failure, "systemd-run exit ") {
		return d.tr("系统病毒库更新失败。可以在设置中切换到普通模式，先更新并扫描。", "System update failed. Switch to standard mode in Settings to update and scan your files.")
	}
	return d.tr("更新未完成。请检查网络和代理设置后重试。", "Update incomplete. Check your connection and proxy and retry.")
}

func (d *desktop) scanIssues(c *ui.Context, r app.Report) {
	if r.SkippedLinks > 0 {
		hint(c, fmt.Sprintf(d.tr("已按扫描规则跳过 %d 个符号链接。", "Skipped %d symbolic links by policy."), r.SkippedLinks))
	}
	if len(r.Issues) == 0 {
		return
	}
	panel(c).Gap(12).Children(func() {
		title(c, d.tr("未完整检查", "Incomplete checks"))
		if r.Unverified > 0 {
			hint(c, d.tr("部分文件超出引擎限制，无法确认是否安全。超限本身不代表感染。", "Some files exceed engine limits. Their safety is unknown. A limit alone does not indicate infection."))
		}
		for i, issue := range r.Issues {
			reason := issue.Reason
			switch reason {
			case "Heuristics.Limits.Exceeded.MaxFileSize":
				reason = d.tr("文件超过大小限制", "File exceeds the file size limit")
			case "Heuristics.Limits.Exceeded.MaxScanSize":
				reason = d.tr("处理数据量超出扫描上限", "Scan size limit reached")
			case "Heuristics.Limits.Exceeded.MaxRecursion":
				reason = d.tr("嵌套层数超过限制", "Nesting limit reached")
			default:
				if clamav.IsLimit(reason) {
					reason = d.tr("超过引擎处理限制", "Engine limit reached")
				}
			}
			ui.Column(c.Key(i)).Gap(4).Children(func() {
				ui.Row(c).Gap(10).Children(func() {
					ui.Text(c, reason).Grow(1).TextColor(amber).Selectable().Tooltip(issue.Reason)
					if !r.LargeFile && issue.Reason == "Heuristics.Limits.Exceeded.MaxFileSize" && issue.Path != "" && !r.Ended.IsZero() && !d.needAuth() && d.mode().scanner != "" && d.mode().database != "" {
						if ui.Button(c, d.tr("复查大文件", "Retry large file")).Disabled(d.busy()).Clicked() {
							target := issue.Path
							policy := d.cfg.ScanPolicy
							policy.MaxFileMiB = max(policy.MaxFileMiB, 512)
							total := max(1536, policy.MaxFileMiB, policy.ScanSize())
							d.ask(d.tr("单独复查这个文件？", "Scan this file separately?"), target+"\n"+d.modeName()+"\n"+fmt.Sprintf(d.tr("本次单文件上限为 %d MiB，累计处理上限为 %d MiB。可能需要更多时间和内存。", "Allow %d MiB per file and %d MiB in total for this scan. This can use more memory and time."), policy.MaxFileMiB, total), d.tr("开始复查", "Rescan"), func() {
								d.start(app.Request{Kind: app.Scan, Target: target, LargeFile: true})
							})
						}
					}
				})
				if issue.Path != "" {
					hint(c, issue.Path).Selectable().Tooltip(issue.Path)
				}
			})
		}
		if r.Errors+r.Unverified > len(r.Issues) {
			hint(c, d.tr("这里只能显示部分原因。", "Only some issues are available."))
		}
	})
}

func (d *desktop) findingType(sig string) string {
	switch clamav.Classify(sig) {
	case clamav.Encrypted:
		return d.tr("加密内容 · 仅提示", "Encrypted content · review only")
	case clamav.Riskware:
		return d.tr("潜在风险程序 · 请人工确认", "Potentially unwanted · manual review")
	case clamav.Advisory:
		return d.tr("启发式或内容提示 · 请人工确认", "Heuristic or content alert · review")
	case clamav.ScanLimit:
		return d.tr("未完整扫描", "Incomplete scan")
	}
	return d.tr("病毒特征命中", "Malware signature")
}
