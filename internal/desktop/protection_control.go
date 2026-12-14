package desktop

import (
	"strings"
	"time"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
)

type protectionControl struct {
	control         *app.Job
	controlReport   app.Report
	stoppingMonitor bool
}

func (d *desktop) canManageProtection() bool {
	return d.loading == nil && d.control == nil && !d.stoppingMonitor && (d.job == nil || d.report.Kind.CanRunWithProtectionControl())
}

// The complete caption, track, thumb and padding are one keyboard- and
// pointer-accessible switch. Only the worker can change the observed state.
func (d *desktop) protectionSwitch(c *ui.Context, system, active, disabled bool) bool {
	label := d.tr("监控文件写入", "Watch writes")
	if system {
		label = d.tr("访问时防护", "On-access protection")
	}
	target := float32(0)
	if active {
		target = 1
	}
	key := "monitor"
	if system {
		key = "on-access"
	}
	value := active
	sw := ui.SwitchBase(c.Key(key), &value).Label(label).Disabled(disabled).AlignSelf(ui.Start).Gap(12).Height(44).PaddingX(6).Radius(8)
	pos := sw.Animate("position", target, 140*time.Millisecond)
	sw.Children(func() {
		ui.Text(c, label).Bold()
		ui.Box(c).Size(44, 24).Radius(12).Background(ui.Hex("#a6b5c3").Mix(accent, pos)).Draw(func(p *ui.Painter, r ui.Rect) {
			p.Fill(ui.Rect{X: r.X + 2 + 20*pos, Y: r.Y + 2, W: 20, H: 20}, paper, 10)
		})
	})
	return sw.Changed() && !disabled
}

func (d *desktop) enableSwitch(c *ui.Context, system bool) bool {
	empty := strings.TrimSpace(d.watchPath) == ""
	busy := !d.canManageProtection()
	changed := d.protectionSwitch(c, system, false, empty || busy || system && d.cfg.SystemWatch.Auto && (!d.GuardInstalled || d.GuardOutdated))
	switch {
	case system && d.cfg.SystemWatch.Auto && (!d.GuardInstalled || d.GuardOutdated):
		hint(c, d.tr("请先安装或更新系统组件，或取消勾选自动隔离。", "Install or update the system component, or clear Auto-quarantine.")).TextColor(amber)
	case empty:
		hint(c, d.tr("请先选择监控目录。", "Choose a folder to monitor first."))
	case busy && d.control == nil:
		hint(c, d.tr("当前操作完成后可开启防护。", "Finish the current operation to enable protection."))
	}
	return changed
}

func (d *desktop) runningControls(c *ui.Context, system bool) {
	disabled := !d.canManageProtection() || system && !d.CanElevate
	if d.protectionSwitch(c, system, true, disabled) {
		if system {
			d.ask(d.tr("关闭系统实时防护？", "Turn off system protection?"), d.tr("关闭后，系统将停止检查文件访问，直到你重新开启防护。手动扫描和病毒库更新会继续。此操作影响所有用户，需要管理员授权。", "Access checks will stop until you turn protection back on. Manual scans and signature updates will continue. This affects all users and requires administrator authorization."), d.tr("申请授权", "Authorize"), func() { d.changeSystemProtection(app.Request{Kind: app.Unprotect}) })
		} else if d.monitor != nil {
			d.stoppingMonitor = true
			d.monitor.Cancel()
		}
	}
	switch {
	case system && d.control != nil || !system && d.stoppingMonitor:
		ui.Spinner(c)
	case system && !d.CanElevate:
		hint(c, d.tr("管理系统防护需要管理员授权。未找到 pkexec，请安装后刷新状态。", "System protection requires authorization. Install pkexec and refresh.")).TextColor(amber)
	case disabled:
		hint(c, d.tr("请等当前操作完成后再管理防护。", "Wait for the current operation to finish."))
	}
}

func (d *desktop) changeSystemProtection(req app.Request) {
	if !d.canManageProtection() || !d.CanElevate || d.Daemon.OnAccess != (req.Kind == app.Unprotect) || req.Kind == app.Protect && !d.cfg.Admin {
		d.notice = d.tr("防护状态已变化，请刷新后重试。", "Protection status changed. Refresh and retry.")
		return
	}
	req.Privileged = true
	j, err := d.svc.Start(req)
	if err != nil {
		d.notice = err.Error()
		return
	}
	d.notice = ""
	d.control, d.controlReport = j, j.Snapshot()
	d.serviceCheck = nil
}

func (d *desktop) pollProtectionControl() {
	if d.control == nil {
		return
	}
	select {
	case <-d.control.Done():
		r := d.control.Snapshot()
		d.control, d.controlReport = nil, r
		if !r.Canceled && r.Failure == "" {
			d.Daemon.OnAccess = r.Kind == app.Protect
			d.Daemon.Invocation = r.Invocation
			d.Daemon.Guard = d.Daemon.OnAccess && d.cfg.SystemWatch.Auto
			d.Daemon.AccessUnknown = false
			d.interrupted = false
			d.Daemon.LegacyAccess = false
		}
		d.history = append([]app.Report{r}, d.history[:min(d.cfg.Activity.HistoryLimit-1, len(d.history))]...)
		d.lastCheck = time.Now().Add(-10 * time.Second)
		d.updateTrayMenu()
		d.refresh()
	default:
		d.controlReport = d.control.Snapshot()
	}
}

func (d *desktop) controlResult(c *ui.Context) {
	r := d.controlReport
	if d.control != nil || !r.Kind.ProtectionControl() || r.Ended.IsZero() {
		return
	}
	if r.Failure == "" && !r.Canceled && (d.Daemon.AccessUnknown || d.Daemon.OnAccess != (r.Kind == app.Protect) || r.Invocation != "" && d.Daemon.Invocation != r.Invocation) {
		return
	}
	label, color := d.outcome(r)
	if r.Canceled {
		label = d.tr("已取消授权，未执行防护操作。", "Authorization canceled. No action was taken.")
	}
	if r.Failure != "" {
		label = d.failureMessage(r)
	}
	ui.Row(c).Gap(10).Children(func() {
		ui.Text(c, label).TextColor(color).Grow(1).MinWidth(0).Selectable()
		if ui.Button(c, d.tr("查看操作详情", "View operation")).Clicked() {
			d.openEvent(&r)
		}
		if ui.Button(c, "×").Label(d.tr("关闭操作结果", "Dismiss result")).Clicked() {
			d.controlReport = app.Report{}
		}
	})
}

func (d *desktop) startMonitor(path string) {
	p := d.cfg.LocalWatch.Clone()
	p.Include = append([]string{path}, p.Include...)
	j, err := d.svc.StartMonitor(p, d.mode().daemon)
	if err != nil {
		d.notice = err.Error()
		return
	}
	d.controlReport = app.Report{}
	d.monitor = j
	d.publish(&d.watched, j.Snapshot())
}

func (d *desktop) finishMonitor() {
	r := d.monitor.Snapshot()
	d.drainMonitorEvents()
	d.watched = r
	d.monitor = nil
	d.stoppingMonitor = false
	if r.Failure != "" {
		d.notice = r.Failure
		d.notify(r, false)
	}
	if d.job != nil {
		d.history = append([]app.Report{r}, d.history[:min(d.cfg.Activity.HistoryLimit-1, len(d.history))]...)
	}
	d.refresh()
}

func (d *desktop) drainMonitorEvents() {
	for {
		select {
		case event := <-d.monitor.Events():
			d.history = app.WithAccessReport(d.history, event, d.cfg.Activity.HistoryLimit)
			if event.Kind == app.ProtectionEvent {
				d.notify(event, false)
				continue
			}
			d.alert = &event
			d.notify(event, true)
			d.updateTrayIcon()
			d.localAutoDirty = true
		default:
			return
		}
	}
}
