package desktop

import (
	"fmt"
	"path/filepath"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
	"clamav-gui/internal/clamav"
	"clamav-gui/internal/integrity"
	"clamav-gui/internal/launcher"
	"clamav-gui/internal/xdg"
)

func Run(service *app.Service, args []string) error {
	d := newDesktop(service)
	if len(args) == 1 {
		if path, e := filepath.Abs(args[0]); e == nil {
			d.path = path
			d.page = scanPage
			d.scope = clamav.Custom
		}
	}
	mygo.App.OnSecondInstance(func(args []string, dir string) {
		if len(args) == 1 && !d.busy() && !d.settingsOpen && !d.asking && !d.choosing {
			path := args[0]
			if !filepath.IsAbs(path) {
				path = filepath.Join(dir, path)
			}
			if filepath.IsAbs(path) {
				d.path, d.scope = filepath.Clean(path), clamav.Custom
				d.navigate(scanPage)
			}
		}
		d.showMain()
	})
	mygo.App.WhenReady(func() {
		d.refresh()
		d.win = mygo.NewWindow(mygo.WindowOptions{
			Title: "ClamAV Desktop", Width: 1050, Height: 732, MinWidth: 780, MinHeight: 530, Content: ui.View(d.view),
		})
		if err := d.win.SetIcon(launcher.WindowIcon); err != nil {
			d.notice = err.Error()
		}
		d.startTray()
	})
	if err := mygo.App.Run(); err != nil {
		return fmt.Errorf("请检查图形会话与 GTK 3 / Check the desktop session and GTK 3 runtime: %w\nDebian / Ubuntu  ·  apt install libgtk-3-0 (or libgtk-3-0t64)\nFedora  ·  dnf install gtk3", err)
	}
	return nil
}

type inventory struct {
	app.Status
	shortcuts launcher.Status
	history   []app.Report
	items     []app.Item
	problem   error
}

type desktop struct {
	trayState
	activityState
	protectionControl
	vaultState
	processQuery           string
	processFilter          int
	watchOptions           bool
	svc                    *app.Service
	win, prefs             *mygo.Window
	page, prefTab, toolTab int
	menuOpen, settingsOpen bool
	cfg                    app.Settings
	proxy, notice          string
	inventory
	loading      chan inventory
	serviceCheck chan app.RuntimeStatus
	lastCheck    time.Time

	job       *app.Job
	report    app.Report
	detail    *app.Report
	logScroll ui.ScrollState
	rawOutput bool

	scope               clamav.Scope
	path, downloads     string
	recursive, advanced bool
	advancedTab         int
	pkg, listPkg        string

	prevent   bool
	watchPath string
	monitor   *app.Job
	watched   app.Report

	choosing, withDaemon                     bool
	method                                   string
	shortcutChange                           chan shortcutResult
	manualTrust                              bool
	asking                                   bool
	confirmTitle, confirmBody, confirmButton string
	confirmAction                            func()
}

func newDesktop(s *app.Service) *desktop {
	cfg, err := s.LoadSettings()
	d := &desktop{svc: s, cfg: cfg, proxy: cfg.Proxy, recursive: true, path: s.Home, scope: clamav.Quick}
	d.downloads, _ = xdg.Downloads(s.Home)
	d.watchPath = cfg.WatchPath
	d.prevent = cfg.Prevention
	if d.watchPath == "" {
		d.watchPath = d.downloads
	}
	if err != nil {
		d.notice = err.Error()
	}
	return d
}

func (d *desktop) tr(zh, en string) string {
	if d.cfg.English {
		return en
	}
	return zh
}

func (d *desktop) busy() bool {
	return d.vaultLoading != nil || d.loading != nil || d.job != nil || d.control != nil || d.stoppingMonitor || d.shortcutChange != nil
}
func (d *desktop) refresh() {
	if d.busy() {
		return
	}
	ch := make(chan inventory, 1)
	d.loading = ch
	d.serviceCheck = nil
	go func() {
		i := inventory{Status: d.svc.Inspect(), shortcuts: launcher.Inspect(d.svc.Home)}
		i.history, i.problem = d.svc.History()
		var err error
		i.items, err = d.svc.Items()
		if i.problem == nil {
			i.problem = err
		}
		ch <- i
	}()
}

func (d *desktop) poll(after func(time.Duration)) {
	d.pollVault()
	d.pollProtectionControl()
	d.pollAccess()

	select {
	case result := <-d.shortcutChange:
		d.shortcutChange = nil
		d.shortcuts = result.status
		d.manualTrust = result.manualTrust
		if result.err != nil {
			d.notice = result.err.Error()
		}
	default:
	}
	if d.monitor != nil {
		d.drainMonitorEvents()
		select {
		case <-d.monitor.Done():
			d.finishMonitor()
		default:
			snapshot := d.monitor.Snapshot()
			if snapshot.Errors > d.watched.Errors {
				d.notify(snapshot, false)
			}
			d.watched = snapshot
			after(400 * time.Millisecond)
		}
	}
	if d.job != nil {
		select {
		case <-d.job.Done():
			d.publish(&d.report, d.job.Snapshot())
			if d.page == scanPage && d.scanActive() {
				d.openRecord(&d.report)
			}
			d.job = nil
			d.refresh()
		default:
			d.publish(&d.report, d.job.Snapshot())
		}
	}
	if d.loading != nil {
		select {
		case d.inventory = <-d.loading:
			d.loading = nil
			d.localAutoDirty = true
			if !d.restoredAlerts {
				d.restoredAlerts = true
				for _, event := range d.history {
					if event.Kind == app.Watch && event.Reviewable() && !event.Reviewed {
						d.alert = &event
						d.updateTrayIcon()
						break
					}
				}
			}
			if d.Daemon.OnAccess {
				d.interrupted = false
			}
			d.updateTrayMenu()
			d.lastCheck = time.Now()
			if d.problem != nil {
				d.notice = d.problem.Error()
			}
		default:
		}
	}
	if d.busy() {
		after(140 * time.Millisecond)
		if !d.canManageProtection() {
			return
		}
	}
	if d.serviceCheck != nil {
		select {
		case status := <-d.serviceCheck:
			if d.Daemon.OnAccess && !status.Daemon.OnAccess && !status.Daemon.AccessUnknown {
				d.interrupted = true
			}
			if status.Daemon.OnAccess {
				d.interrupted = false
			}
			d.RuntimeStatus = status
			d.updateTrayMenu()
			d.serviceCheck = nil
			d.lastCheck = time.Now()
		default:
			after(200 * time.Millisecond)
			return
		}
	}
	if d.Daemon.OnAccess || d.page == homePage || d.page == updatePage || d.page == protectionPage || d.page == scanPage {
		if d.lastCheck.IsZero() {
			d.lastCheck = time.Now()
		}
		if time.Since(d.lastCheck) > 10*time.Second {
			ch := make(chan app.RuntimeStatus, 1)
			d.serviceCheck = ch
			go func() { ch <- d.svc.RuntimeStatus() }()
			after(200 * time.Millisecond)
		} else {
			after(time.Second)
		}
	}
}

func (d *desktop) navigate(page int) {
	if page == activityPage {
		d.activityTab = allActivity
	}
	d.page = page
	d.detail = nil
}

func (d *desktop) openRecord(record *app.Report) {
	d.expandSource = false
	d.pathQuery, d.pathStatus = nil, ""
	d.processQuery, d.processFilter = "", 0
	if record.Kind == app.Processes && record.Started.Equal(d.report.Started) && d.report.Kind == app.Processes {
		record = &d.report
	}
	if d.page != activityPage || d.activityTab == systemActivity {
		d.activityTab = allActivity
	}
	d.page = activityPage
	d.detail = record
	d.rawOutput = false
	d.logScroll = ui.ScrollState{}
}

func (d *desktop) start(req app.Request) {
	if d.busy() {
		return
	}
	req = d.modeRequest(req)
	j, err := d.svc.Start(req)
	if err != nil {
		d.notice = err.Error()
		return
	}
	d.job = j
	d.publish(&d.report, j.Snapshot())
	d.openRecord(&d.report)
	d.closeSettings()
	d.notice = ""
}

func (d *desktop) ask(title, detail, action string, fn func()) {
	d.confirmTitle = title
	d.confirmBody = detail
	d.confirmButton = action
	d.confirmAction = fn
	d.asking = true
}

func (d *desktop) pick(folder bool) {
	d.choose(mygo.OpenDialogOptions{Directory: folder, ShowHiddenFiles: true}, func(path string) { d.path = path })
}

func (d *desktop) pickList() {
	d.choose(mygo.OpenDialogOptions{DefaultPath: integrity.ListDirectory + "/", Filters: []mygo.FileFilter{{Name: "dpkg", Extensions: []string{"list"}}}}, d.selectList)
}

func (d *desktop) selectList(path string) {
	if name, ok := integrity.ListPackage(path); ok {
		d.listPkg = name
		d.notice = ""
		return
	}
	d.notice = d.tr("请选择此目录中的软件包清单  ", "Choose a package list under  ") + integrity.ListDirectory
}

func (d *desktop) choose(opts mygo.OpenDialogOptions, selectPath func(string)) {
	win := d.win
	opts.Parent = win
	go func() {
		paths, err := mygo.Dialog.Open(opts)
		win.Update(func() {
			if err != nil {
				d.notice = err.Error()
			} else if len(paths) > 0 {
				selectPath(paths[0])
			}
		})
	}()
}

func (d *desktop) save(cfg app.Settings) bool {
	if err := d.svc.SaveSettings(cfg); err != nil {
		d.notice = err.Error()
		return false
	}
	languageChanged := d.cfg.English != cfg.English
	d.cfg = cfg
	if languageChanged {
		d.updateTrayMenu()
	}
	d.notice = ""
	return true
}
