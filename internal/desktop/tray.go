package desktop

import (
	"bytes"
	"context"
	"image"
	"image/color"
	"image/png"
	"os"
	"strings"
	"time"

	"github.com/egoist/mygo"

	"clamav-gui/internal/app"
	"clamav-gui/internal/launcher"
	"clamav-gui/internal/system"
)

type trayActions struct {
	open, warning, alert, read, quit *mygo.MenuItem
	english                          bool
}

type trayState struct {
	restoredAlerts          bool
	actions                 trayActions
	tray                    *mygo.Tray
	alert                   *app.Report
	quitting                bool
	access                  <-chan app.Report
	stopAccess              context.CancelFunc
	accessUnavailable       bool
	accessInvocation        string
	accessRetry, clearedAt  time.Time
	lastWarning, lastThreat time.Time
	interrupted             bool
	accessSince             time.Time
}

// A different silhouette remains recognizable on small or monochrome panels.
func warningIcon() []byte {
	img := image.NewRGBA(image.Rect(0, 0, 64, 64))
	for y := 0; y < 64; y++ {
		for x := 0; x < 64; x++ {
			dx, dy := x-32, y-32
			if dx*dx+dy*dy <= 31*31 {
				col := color.RGBA{224, 34, 50, 255}
				if dx >= -4 && dx <= 4 && y >= 12 && y <= 37 || dx*dx+(y-47)*(y-47) <= 25 {
					col = color.RGBA{255, 255, 255, 255}
				}
				img.SetRGBA(x, y, col)
			}
		}
	}
	var b bytes.Buffer
	_ = png.Encode(&b, img)
	return b.Bytes()
}

func (d *desktop) showMain() {
	if d.win == nil || d.quitting {
		return
	}
	d.win.Show()
	if d.win.IsMinimized() {
		d.win.Restore()
	}
	w := d.win
	if d.prefs != nil {
		w = d.prefs
	}
	w.Focus()
	w.Invalidate()
}

// On Wayland the XEmbed fallback provided by libayatana cannot provide
// a visible tray icon. Only skip the tray when the session confirms this.
func waylandWithoutPanel() bool {
	if os.Getenv("WAYLAND_DISPLAY") == "" || strings.HasPrefix(os.Getenv("GDK_BACKEND"), "x11") {
		return false
	}
	bin := system.Tools{"/usr/bin", "/bin"}.Find("gdbus")
	if bin == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	out, err := system.Output(ctx, system.Command(ctx, bin, "call", "--session", "--dest", "org.freedesktop.DBus", "--object-path", "/org/freedesktop/DBus", "--method", "org.freedesktop.DBus.NameHasOwner", "org.kde.StatusNotifierWatcher"))
	return err == nil && out == "(false,)"
}

func (d *desktop) startTray() {
	d.accessSince = time.Now()
	if !waylandWithoutPanel() {
		if tray, err := mygo.NewTray(mygo.TrayOptions{ID: "clamav-desktop", Icon: launcher.WindowIcon, ToolTip: "ClamAV Desktop", Menu: d.trayMenu()}); err == nil {
			d.tray = tray
			tray.OnClick(d.showMain)
		}
	}
	if d.tray == nil {
		d.notice = d.tr("系统托盘不可用，关闭窗口将最小化。可从主菜单退出。", "Tray unavailable. Closing minimizes the window. Use the main menu to quit.")
	}
	d.win.OnClose(func(e *mygo.CloseEvent) {
		if d.quitting {
			return
		}
		e.PreventDefault()
		if d.prefs != nil {
			d.prefs.Focus()
			return
		}
		d.lockSystemVault()
		if d.tray != nil {
			d.win.Hide()
		} else {
			d.win.Minimize()
		}
	})
	mygo.App.OnBeforeQuit(func(e *mygo.QuitEvent) {
		if d.job != nil || d.control != nil || d.shortcutChange != nil {
			e.PreventDefault()
			if d.job != nil {
				d.openRecord(&d.report)
			} else if d.control != nil {
				d.navigate(protectionPage)
			}
			d.notice = d.tr("请先等当前操作结束或取消任务，再退出应用。", "Finish or cancel the current task before quitting.")
			d.showMain()
			return
		}
		d.quitting = true
	})
	mygo.App.OnQuitCanceled(func() { d.quitting = false })
	done := make(chan struct{})
	mygo.App.OnWillQuit(func(*mygo.QuitEvent) {
		close(done)
		if d.cancelLog != nil {
			d.cancelLog()
		}
		if d.stopAccess != nil {
			d.stopAccess()
		}
		if d.tray != nil {
			d.tray.Destroy()
			d.tray = nil
		}
	})
	// GTK can suspend rendering while hidden. Service events, job completion
	// and alert colors must not depend on a window drawing another frame.
	go func() {
		tick := time.NewTicker(500 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				mygo.RunOnMain(func() {
					if d.quitting {
						return
					}
					if !d.win.IsVisible() || d.win.IsMinimized() || d.Daemon.OnAccess || d.access != nil || d.control != nil || d.job != nil || d.monitor != nil {
						d.poll(func(time.Duration) {})
					}
				})
			}
		}
	}()
}

func (d *desktop) trayMenu() *mygo.Menu {
	item := func(label string, action func()) *mygo.MenuItem {
		return &mygo.MenuItem{Label: label, Click: func(*mygo.MenuItem, *mygo.Window) { action() }}
	}
	a := &d.actions
	a.english = d.cfg.English
	a.open = item(d.tr("打开主窗口", "Open ClamAV Desktop"), d.showMain)
	a.warning = item(d.tr("查看防护提示", "Review protection"), func() {
		if r := d.currentWarning(); r != nil {
			d.openEvent(r)
		} else {
			d.navigate(protectionPage)
		}
		d.showMain()
	})
	a.alert = item(d.tr("查看告警", "View alert"), d.showAlert)
	a.read = item(d.tr("标为已读", "Mark as read"), d.acknowledge)
	a.quit = item(d.tr("退出应用", "Quit"), mygo.App.Quit)
	a.warning.Hidden = d.currentWarning() == nil
	a.alert.Hidden, a.read.Hidden = d.alert == nil, d.alert == nil
	return mygo.NewMenu([]*mygo.MenuItem{a.open, a.warning, a.alert, a.read, mygo.Separator(), a.quit})
}

// Keep the AppIndicator menu attached. Replacing it for every journal
// message can invalidate widgets while the panel still references them.
func (d *desktop) updateTrayMenu() {
	if d.tray == nil {
		return
	}
	a := &d.actions
	warning, threat := d.currentWarning() != nil, d.alert != nil
	changed := a.english != d.cfg.English
	if changed {
		a.english = d.cfg.English
		a.open.SetLabel(d.tr("打开主窗口", "Open ClamAV Desktop"))
		a.warning.SetLabel(d.tr("查看防护提示", "Review protection"))
		a.alert.SetLabel(d.tr("查看告警", "View alert"))
		a.read.SetLabel(d.tr("标为已读", "Mark as read"))
		a.quit.SetLabel(d.tr("退出应用", "Quit"))
	}
	if warning != a.warning.IsVisible() {
		a.warning.SetVisible(warning)
		changed = true
	}
	if threat != a.alert.IsVisible() {
		a.alert.SetVisible(threat)
		a.read.SetVisible(threat)
		changed = true
	}
	if !changed {
		return
	}
	title := "ClamAV Desktop"
	if threat {
		title += d.tr(" · 发现可疑文件", " · Threat detected")
	} else if warning {
		title += d.tr(" · 有防护提示", " · Protection warning")
	}
	d.tray.SetToolTip(title)
}

func (d *desktop) updateTrayIcon() {
	if d.tray != nil {
		icon := launcher.WindowIcon
		if d.alert != nil {
			icon = warningIcon()
		}
		if err := d.tray.SetIcon(icon, false); err != nil {
			d.notice = err.Error()
		}
		d.updateTrayMenu()
	}
	if d.win != nil {
		d.win.Invalidate()
	}
}

func (d *desktop) publish(dst *app.Report, r app.Report) {
	before := 0
	if dst.Started.Equal(r.Started) {
		before = dst.Findings
	}
	*dst = r
	if r.Kind != app.Scan && r.Kind != app.Watch && r.Kind != app.Processes {
		return
	}
	if r.Findings > before {
		d.notify(r, true)
		fresh := d.alert == nil
		d.alert = &r
		if fresh {
			d.updateTrayIcon()
		}
	} else if d.alert != nil && r.Started.Equal(d.alert.Started) {
		d.alert = &r
	}
}

func (d *desktop) acknowledge() {
	if d.alert != nil && d.alert.Reviewable() {
		d.markReviewed(*d.alert)
		return
	}
	d.alert = nil
	d.updateTrayIcon()
}

func (d *desktop) showAlert() {
	if d.alert != nil {
		switch {
		case d.alert.Started.Equal(d.report.Started):
			d.openRecord(&d.report)
		case d.alert.SameEvent(d.watched):
			d.openRecord(&d.watched)
		default:
			d.openRecord(d.alert)
		}
	}
	d.showMain()
}

func (d *desktop) notify(r app.Report, threat bool) {
	if d.win == nil || d.quitting || !r.Ended.IsZero() && r.Ended.Before(d.accessSince) {
		return
	}
	last, id := &d.lastWarning, "protection-warning"
	title := d.reportName(r)
	if r.Kind == app.Watch {
		title = d.tr("监控文件时遇到问题", "File monitor needs attention")
	}
	if threat {
		last, id = &d.lastThreat, "threat"
		title = d.tr("发现可疑文件", "Threat detected")
	}
	prefs := d.cfg.Activity
	if threat && prefs.MuteAlerts || !threat && prefs.MuteWarnings || time.Since(*last) < time.Duration(prefs.NotifySeconds)*time.Second || !mygo.NotificationsSupported() {
		return
	}
	*last = time.Now()
	n := mygo.NewNotification(mygo.NotificationOptions{ID: id, Title: "ClamAV Desktop · " + title, Body: d.tr("打开操作记录查看详情和处理建议。", "Open the activity log to review details and next steps."), Silent: !threat})
	n.OnClick(func() {
		if d.quitting {
			return
		}
		switch {
		case r.Kind == app.Watch && r.SameEvent(d.watched):
			d.openEvent(&d.watched)
		case r.Kind == d.report.Kind && r.Started.Equal(d.report.Started):
			d.openRecord(&d.report)
		default:
			d.navigate(activityPage)
			for _, saved := range d.history {
				if saved.SameEvent(r) {
					d.openRecord(&saved)
					break
				}
			}
		}
		d.showMain()
	})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = n.ShowContext(ctx)
	}()
}

func (d *desktop) pollAccess() {
	if d.win == nil || d.quitting || d.accessSince.IsZero() || d.loading != nil {
		return
	}
	active := d.Daemon.OnAccess && d.cfg.Admin
	if !active || d.accessInvocation != d.Daemon.Invocation {
		if d.stopAccess != nil {
			d.stopAccess()
		}
		d.stopAccess, d.access = nil, nil
		d.accessUnavailable = false
		d.accessRetry = time.Time{}
		d.accessInvocation = d.Daemon.Invocation
		if !active {
			return
		}
	}
	if d.stopAccess == nil && !time.Now().Before(d.accessRetry) {
		ctx, cancel := context.WithCancel(context.Background())
		d.stopAccess = cancel
		d.access = d.svc.AccessAlerts(ctx, d.accessSince, d.accessInvocation, d.Daemon.Guard)
	}
	for i := 0; i < 16; i++ {
		select {
		case r, ok := <-d.access:
			if !ok || r.Kind == "" {
				d.accessUnavailable = true
				if !ok {
					d.stopAccess()
					d.stopAccess, d.access = nil, nil
					d.accessRetry = time.Now().Add(time.Minute)
				}
				d.win.Invalidate()
				return
			}
			d.receiveAccess(r)
			d.win.Invalidate()
		default:
			return
		}
	}
}

func (d *desktop) receiveAccess(r app.Report) {
	if !r.Started.After(d.clearedAt) {
		return
	}
	d.accessUnavailable = false
	if r.Failure != "" {
		d.notice = d.tr("防护记录保存失败 · ", "Could not save activity · ") + r.Failure
	}
	if r.Kind == app.ProtectionEvent {
		if r.Event == app.QuarantineNotice {
			d.systemStale = true
		}
		if !r.Reviewed {
			d.notify(r, false)
		}
		if old := d.detail; old != nil && old.SameEvent(r) {
			d.detail = &r
		}
	} else {
		d.publish(&d.watched, r)
	}
	d.history = app.WithAccessReport(d.history, r, d.cfg.Activity.HistoryLimit)
	d.updateTrayMenu()
}
