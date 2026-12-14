package desktop

import (
	"time"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
	"clamav-gui/internal/clamav"
)

// All entry points, including quick scan and actions from a previous
// record, resolve the same current mode. Stored reports never grant access.
type modeStatus struct {
	scanner, updater, database string
	daily                      time.Time
	daemon                     bool
}

func (d *desktop) mode() modeStatus {
	if d.cfg.Admin {
		return modeStatus{scanner: d.SystemScanner, updater: d.SystemUpdater, database: d.SystemDB, daily: d.SystemDaily}
	}
	return modeStatus{scanner: d.Scanner, updater: d.Updater, database: d.Database, daily: d.Daily,
		daemon: d.Database != "" && d.Database == d.SystemDB && d.Daemon.Socket != ""}
}

func (d *desktop) modeName() string {
	if d.cfg.Admin {
		return d.tr("管理员模式", "Administrator mode")
	}
	return d.tr("普通模式", "Standard mode")
}

func (d *desktop) modeRequest(req app.Request) app.Request {
	req.Proxy = d.cfg.Proxy
	switch req.Kind {
	case app.Processes, app.Scan, app.Update, app.Verify, app.Protect, app.Unprotect, app.ServiceStart, app.ServiceStop:
		req.Privileged = d.cfg.Admin
		if req.Kind == app.Scan {
			policy := d.cfg.ScanPolicy
			req.Daemon = !req.LargeFile && d.mode().daemon && policy == clamav.DefaultPolicy()
			if req.Daemon {
				req.Policy = nil
			} else {
				req.Policy = &policy
			}
		}
	}
	return req
}

func (d *desktop) modeSettings(c *ui.Context) {
	panel(c).Gap(12).Children(func() {
		title(c, d.tr("运行模式", "Operating mode"))
		cfg := d.cfg
		blocked := d.busy() || d.monitor != nil || cfg.Admin && d.Daemon.OnAccess
		ui.RadioGroup(c, func() {
			ui.Radio(c, &cfg.Admin, false, d.tr("普通模式", "Standard mode")).Disabled(blocked)
			ui.Radio(c, &cfg.Admin, true, d.tr("管理员模式", "Administrator mode")).Disabled(blocked || !d.CanElevate)
		}).Row().Gap(18).Wrap()
		if cfg.Admin != d.cfg.Admin && d.save(cfg) {
			d.prevent = cfg.Prevention
			if d.win != nil {
				d.win.Invalidate()
			}
		}
		msg := d.tr("适合日常使用。扫描可读取的文件，更新个人病毒库，监控指定目录的新文件。", "Scan readable files, update personal signatures and monitor new files in one folder.")
		if d.cfg.Admin {
			msg = d.tr("使用系统病毒库和访问时防护。扫描、更新、防护和软件包校验需要时会弹出系统授权窗口。", "Use system signatures and on-access protection. The system requests authorization for scans, updates, protection and package checks.")
		}
		hint(c, msg)
		switch {
		case d.busy():
			hint(c, d.tr("请等待当前操作结束后切换模式。", "Wait for the current operation to finish."))
		case blocked:
			hint(c, d.tr("切换模式前，请先在实时防护页关闭正在运行的防护。", "Turn off protection before switching modes.")).TextColor(amber)
		case !d.CanElevate:
			hint(c, d.tr("未检测到 pkexec，无法申请管理员权限。", "Administrator mode requires pkexec.")).TextColor(amber)
		}
	})
}

func (d *desktop) needAuth() bool { return d.cfg.Admin && !d.CanElevate }

func (d *desktop) modeHelp(c *ui.Context) {
	ui.Row(c).Gap(12).Children(func() {
		hint(c, d.tr("无法申请系统授权。请切换到普通模式，或安装 pkexec。", "Switch to standard mode or install pkexec.")).Grow(1).TextColor(amber)
		if ui.Button(c, d.tr("打开设置", "Open settings")).Clicked() {
			d.openSettings(generalTab)
		}
	})
}
