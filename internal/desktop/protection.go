package desktop

import (
	"fmt"
	"strings"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
)

func (d *desktop) protectionTrouble() bool {
	return d.Daemon.OnAccess && (d.currentWarning() != nil || d.Daemon.LegacyAccess || d.Daemon.Socket == "" || d.accessUnavailable)
}

func (d *desktop) protectionView(c *ui.Context) {
	panel(c).Gap(16).Children(func() {
		ui.Row(c).Gap(14).Children(func() {
			ui.Box(c).Size(46, 46).Background(pale).Radius(12).Center().Children(func() { ui.Icon(c, shield).Size(27, 27).TextColor(accent) })
			title(c, d.tr("防护状态", "Protection status"))
			ui.Spacer(c)
			color := muted
			if d.Daemon.OnAccess || d.monitor != nil && d.watched.Progress.Enumerated {
				color = accent
			}
			if d.protectionTrouble() {
				color = amber
			}
			ui.Text(c, d.protectionState()).Bold().TextColor(color)
		})
		m := d.mode()
		switch {
		case d.control != nil && d.controlReport.Kind == app.Protect:
			d.adminWatch(c)
		case d.monitor != nil:
			d.userWatch(c)
			if d.Daemon.OnAccess {
				d.adminWatch(c)
			}
		case d.Daemon.OnAccess:
			d.adminWatch(c)
		case d.Daemon.AccessUnknown && d.cfg.Admin:
			hint(c, d.tr("暂时无法读取系统防护状态，请刷新后重试。", "Could not read system protection status. Try refreshing.")).TextColor(amber)
			if ui.Button(c, d.tr("刷新状态", "Refresh status")).Disabled(d.busy()).Clicked() {
				d.refresh()
			}
		case d.needAuth():
			d.modeHelp(c)
		case d.loading != nil:
			ui.Spinner(c)
		case m.scanner == "" || d.cfg.Admin && !d.HasDaemon:
			hint(c, d.tr("请先安装实时防护需要的组件。", "Install the required protection components first."))
			if primary(c, d.tr("安装防护组件", "Install protection components"), d.busy()) {
				d.install()
				d.withDaemon = d.cfg.Admin
			}
		case m.database == "":
			hint(c, d.tr("还没有可用的病毒库。请先下载，再开启防护。", "Download signatures before enabling protection."))
			if primary(c, d.tr("更新病毒库", "Update signatures"), d.busy()) {
				d.updateAction()
			}
		case d.cfg.Admin && !d.Daemon.CanProtect:
			hint(c, d.tr("系统缺少访问时防护组件。请检查 clamonacc 和 systemd，或切换到普通模式。", "Check clamonacc and systemd, or use standard mode.")).TextColor(amber)
			if ui.Button(c, d.tr("打开设置", "Open settings")).Clicked() {
				d.openSettings(generalTab)
			}
		case d.cfg.Admin && d.Daemon.Active && d.Daemon.Socket == "":
			hint(c, d.tr("扫描服务已启动，正在等待连接。若持续无法连接，请检查本机套接字权限。", "Waiting for the running scanner. If it stays unavailable, check socket permissions."))
			if ui.Button(c, d.tr("刷新状态", "Refresh status")).Disabled(d.busy()).Clicked() {
				d.refresh()
			}
		case d.cfg.Admin:
			d.adminWatch(c)
		default:
			d.userWatch(c)
		}
		d.controlResult(c)
	})
	d.protectionRecords(c)
}

func (d *desktop) servicePanel(c *ui.Context) {
	panel(c).Gap(12).Children(func() {
		ui.Row(c).Gap(14).Children(func() {
			title(c, d.tr("本机扫描服务", "Local scanner"))
			ui.Spacer(c)
			state := d.tr("未连接", "Disconnected")
			if d.Daemon.Active {
				state = d.tr("已运行，套接字不可用", "Active, socket unavailable")
			}
			if d.Daemon.Socket != "" {
				state = d.tr("已连接", "Connected")
			}
			ui.Text(c, "clamd  ·  "+state).Bold()
		})
		if d.Daemon.Socket != "" {
			detail := d.Daemon.Socket
			if d.Daemon.Version != "" {
				detail = d.Daemon.Version + "  ·  " + detail
			}
			hint(c, detail).Selectable()
		} else {
			hint(c, d.tr("管理员实时防护需要后台扫描服务。开启防护时会自动尝试启动。", "Administrator protection starts the local scanning service when needed."))
		}
		ui.Row(c).Gap(12).Wrap().Children(func() {
			if !d.HasDaemon && (d.Manager == "" || !d.CanElevate) {
				hint(c, d.tr("安装服务需要 APT 或 DNF 和 pkexec。", "Service installation needs APT or DNF and pkexec."))
			}
			if d.HasDaemon && !d.Daemon.Active && d.SystemDB == "" {
				hint(c, d.tr("请先在更新管理中下载病毒库。", "Download signatures in Updates first.")).TextColor(amber)
			} else if d.HasDaemon {
				start := !d.Daemon.Active
				label := d.tr("启动扫描服务", "Start scanner")
				kind := app.ServiceStart
				if !start {
					label = d.tr("停止扫描服务", "Stop scanner")
					kind = app.ServiceStop
				}
				if d.Daemon.OnAccess && !start {
					if ui.Button(c, d.tr("管理实时防护", "Manage protection")).Clicked() {
						d.closeSettings()
						d.navigate(protectionPage)
					}
				} else if ui.Button(c, label).Disabled(d.busy() || !d.CanElevate || d.Daemon.OnAccess || d.monitor != nil).Clicked() {
					d.ask(label, d.Daemon.Unit+"\n"+d.tr("将申请系统授权。此操作影响所有使用该服务的应用。", "Requires authorization and affects all clients of this service."), d.tr("申请授权", "Authorize"), func() { d.start(app.Request{Kind: kind, Privileged: true}) })
				}
			}
			if !d.HasDaemon && d.Manager != "" && d.CanElevate && ui.Button(c, d.tr("安装系统服务", "Install service")).Disabled(d.busy() || d.monitor != nil).Clicked() {
				d.install()
				d.withDaemon = true
			}
			if ui.Button(c, d.tr("刷新状态", "Refresh status")).Disabled(d.busy()).Clicked() {
				d.refresh()
			}
		})
	})
}

func (d *desktop) watchDirectory(c *ui.Context) {
	ui.Row(c).Gap(10).Children(func() {
		ui.TextInput(c, &d.watchPath).Label(d.tr("监控路径", "Watch path")).MaxLength(3000).Grow(1).Height(36)
		if withIcon(c, folderIcon, d.tr("选择目录", "Choose folder")) {
			d.choose(mygo.OpenDialogOptions{Directory: true, ShowHiddenFiles: true}, func(path string) { d.watchPath = path })
		}
	})
}

func (d *desktop) userWatch(c *ui.Context) {
	if d.monitor != nil {
		d.runningControls(c, false)
	} else if d.enableSwitch(c, false) {
		cfg := d.cfg
		cfg.WatchPath = d.watchPath
		if d.save(cfg) {
			d.startMonitor(d.watchPath)
		}
	}
	hint(c, d.tr("关闭窗口后继续监控，退出应用后停止。", "Monitoring continues in the tray and stops when the app exits."))
	service := d.mode().daemon
	if d.monitor != nil {
		service = d.watched.Daemon
	}
	if service {
		hint(c, d.tr("由本机 clamd 检查文件。服务不可用时自动改用 clamscan。", "Uses local clamd, falling back to clamscan when unavailable."))
	} else {
		hint(c, d.tr("使用独立引擎 clamscan。每次检查需要加载病毒库，文件较多时可能有延迟。", "Using clamscan. Loading signatures for each file may delay checks."))
	}
	if d.monitor == nil {
		d.folders(c, false)
		d.protectionOptions(c, false)
	} else {
		ui.Text(c, d.watched.Target).Selectable()
	}
	if d.watched.Kind == app.Watch && !d.watched.Privileged {
		r := d.watched
		ui.Textf(c, d.tr("已扫描 %d    告警 %d    错误 %d", "Checked %d    Alerts %d    Errors %d"), r.Checked, r.Findings, r.Errors)
		if r.Unverified > 0 {
			hint(c, fmt.Sprintf(d.tr("%d 项超出引擎限制，未完整检查", "%d incomplete due to engine limits"), r.Unverified)).TextColor(amber)
		}
		if len(r.Threats) > 0 {
			hit := r.Threats[len(r.Threats)-1]
			ui.Text(c, hit.Signature+"  ·  "+hit.Path).TextColor(red).Selectable()
		}
		if r.Errors+r.Unverified+r.Findings > 0 && ui.Button(c, d.tr("查看监控详情", "View monitor details")).Clicked() {
			d.openEvent(&d.watched)
		}
	}
}

func (d *desktop) adminWatch(c *ui.Context) {
	if d.Daemon.OnAccess {
		d.runningControls(c, true)
		if !d.cfg.Admin {
			hint(c, d.tr("当前运行的是系统防护。管理它需要授权，其他任务仍使用普通模式。", "The active system service requires authorization. Other tasks remain in standard mode."))
		}
		switch {
		case d.Daemon.LegacyAccess:
			hint(c, d.tr("正在使用旧版传输方式，部分文件可能检查失败。请先关闭防护，再重新开启，以切换到本地流式检查。", "The old transfer method can fail on some files. Turn protection off and back on to use local streaming.")).TextColor(amber)
		case d.Daemon.Socket == "":
			hint(c, d.tr("防护进程正在运行，但扫描引擎没有响应。请检查本机扫描服务。", "Protection is running but the scanner did not respond. Check the local scanner.")).TextColor(amber)
		}
		if d.accessUnavailable {
			hint(c, d.tr("当前账户无法读取实时防护日志，托盘可能收不到系统防护告警。", "System protection alerts may not reach the tray. Check journal access.")).TextColor(amber)
		}
		for _, report := range d.history {
			if report.Kind == app.Protect && !report.Canceled && report.Failure == "" {
				hint(c, d.tr("上次配置目录  ", "Last configured path  ")+report.Target).Selectable()
				break
			}
		}
		if d.Daemon.Guard {
			ui.Text(c, d.tr("系统自动隔离服务已启用", "System quarantine service active")).Bold().TextColor(accent)
		}
		hint(c, d.tr("退出应用后继续运行，重启系统后需重新开启。关掉开关后可调整策略。", "Active after exit until reboot. Turn off protection to edit the policy."))
		return
	}
	if d.enableSwitch(c, true) {
		p := d.cfg.SystemWatch.Clone()
		p.Include = append([]string{d.watchPath}, p.Include...)
		req := app.Request{Kind: app.Protect, Privileged: true, Target: strings.Join(p.Include, "\n"), Prevention: d.prevent, Protection: p}
		mode := d.tr("仅记录告警", "Log only")
		if d.prevent {
			mode = d.tr("阻断访问，可能影响其他进程", "Block access, potentially affecting other processes")
		}
		if p.Auto {
			mode = d.tr("阻断访问并自动隔离，影响所有用户", "Block and quarantine for all users")
		}
		if len(p.Exclude) > 0 {
			mode += "\n" + d.tr("排除  ", "Exclude  ") + strings.Join(p.Exclude, "\n")
		}
		d.ask(d.tr("启动访问时防护？", "Start on-access protection?"), fmt.Sprintf("%s\n%s\n%s", req.Target, mode, d.tr("退出应用后继续运行，重启后失效。", "Continues after closing until stopped or rebooted.")), d.tr("申请授权", "Authorize"), func() {
			cfg := d.cfg
			cfg.WatchPath = req.Protection.Include[0]
			cfg.Prevention = req.Prevention
			if d.save(cfg) {
				d.changeSystemProtection(req)
			}
		})
	}
	if d.control != nil {
		hint(c, d.tr("正在申请授权并启动防护…", "Authorizing and starting protection…"))
		return
	}
	hint(c, d.tr("系统防护 · 退出应用后仍运行，重启系统后需重新开启。", "System protection stays active after exit until reboot."))
	if !d.Daemon.Active && d.Daemon.Socket == "" {
		hint(c, d.tr("开启时会先启动实时防护引擎，系统可能请求两次授权。", "The protection engine starts first. You may see two authorization prompts."))
	}
	d.folders(c, true)
	d.protectionOptions(c, true)
}
