package desktop

import (
	"fmt"
	"time"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
)

func (d *desktop) updateAction() {
	mode := d.mode()
	switch {
	case d.needAuth():
		d.openSettings(generalTab)
	case mode.scanner == "" || mode.updater == "":
		d.install()
	case d.cfg.Admin && d.Daemon.UpdaterActive:
		d.ask(d.tr("更新系统病毒库？", "Update system signatures?"), d.tr("将临时暂停病毒库自动更新，下载结束后尝试恢复。扫描和实时防护可以继续运行。", "Temporarily pause automatic signature updates and try to resume them after the download. Scanning and protection can continue."), d.tr("授权更新", "Authorize update"), func() { d.start(app.Request{Kind: app.Update, AllowPause: true}) })
	default:
		d.start(app.Request{Kind: app.Update})
	}
}

func (d *desktop) updatesView(c *ui.Context) {
	m := d.mode()
	if d.job != nil && d.report.Kind == app.Update {
		panel(c).Gap(12).Children(func() { d.updateProgress(c, d.report) })
	}
	label := d.tr("更新病毒库", "Update signatures")
	state := d.tr("病毒库可用", "Signatures available")
	description := d.tr("检查更新并验证下载的病毒库。", "Check for updates and verify the downloaded signatures.")
	color := accent
	if m.database == "" {
		state = d.tr("需要下载病毒库", "Signatures required")
		description = d.tr("下载完成后即可扫描文件和开启实时防护。", "Download signatures to scan files and enable protection.")
		color = amber
	} else if !m.daily.IsZero() && time.Since(m.daily) > 7*24*time.Hour {
		state = d.tr("病毒库已超过 7 天未更新", "Signatures are over seven days old")
		color = amber
	}
	if d.loading != nil {
		state = d.tr("正在检测…", "Checking…")
	} else if m.scanner == "" || m.updater == "" {
		state = d.tr("缺少扫描或更新组件", "Missing scanner or updater")
		description = d.tr("先安装 ClamAV，再下载病毒库。", "Install ClamAV before downloading signatures.")
		label = d.tr("安装 ClamAV", "Install ClamAV")
		color = amber
	}
	panel(c).Children(func() {
		ui.Row(c).Gap(16).Children(func() {
			ui.Icon(c, dbIcon).Size(38, 38).TextColor(color)
			ui.Column(c).Grow(1).MinWidth(0).Gap(6).Children(func() {
				ui.Text(c, state).Bold().FontSize(20).TextColor(color)
				if !m.daily.IsZero() {
					hint(c, d.tr("病毒库修改时间  ", "Signatures modified  ")+m.daily.Local().Format("2006-01-02  15:04"))
				}
				hint(c, description)
			})
			if !d.needAuth() && primary(c, label, d.busy()) {
				d.updateAction()
			}
		})
		if d.needAuth() {
			d.modeHelp(c)
		}
	})
	panel(c).Gap(12).Children(func() {
		ui.Row(c).Gap(10).Children(func() {
			title(c, d.tr("更新网络", "Update network"))
			ui.Spacer(c)
			if ui.Button(c, d.tr("代理设置", "Proxy settings")).Clicked() {
				d.openSettings(generalTab)
			}
		})
		proxy := d.cfg.Proxy
		if proxy == "" {
			proxy = d.tr("系统默认", "System default")
		}
		hint(c, d.tr("网络代理  ", "Proxy  ")+proxy).Selectable()
		if d.cfg.Admin {
			hint(c, d.tr("如果系统为病毒库更新单独设置了代理，将优先使用该代理。", "A proxy set specifically for system signature updates takes priority."))
		}
	})
	for _, r := range d.history {
		if r.Kind == app.Update && r.Privileged == d.cfg.Admin {
			title(c, d.tr("上次更新", "Last update"))
			d.recordRow(c, &r)
			break
		}
	}
}

func (d *desktop) updateProgress(c *ui.Context, r app.Report) {
	p := r.UpdateProgress
	phase := d.tr("正在检查病毒库版本…", "Checking for signature updates…")
	switch p.Stage {
	case "":
		phase = d.tr("正在准备更新…", "Preparing update…")
		if r.Privileged {
			phase = d.tr("正在申请授权并准备更新系统病毒库…", "Requesting authorization and preparing signature updates…")
		}
	case "verifying":
		phase = d.tr("正在验证已下载的病毒库…", "Verifying downloaded signatures…")
	case "loading":
		phase = d.tr("正在用引擎测试病毒库…", "Testing signatures with the scanner…")
	case "downloading":
		phase = d.tr("正在下载病毒库…", "Downloading signatures…")
	}
	if p.Database != "" {
		phase += "  ·  " + p.Database
	}
	ui.Row(c).Gap(10).Children(func() {
		ui.Text(c, phase).Grow(1).Bold()
		if p.Total != "" {
			ui.Textf(c, "%.1f%%", p.Fraction*100).Bold().TextColor(accent)
		}
	})
	if p.Total != "" {
		ui.Progress(c, p.Fraction)
		caption := fmt.Sprintf(d.tr("当前文件  %s / %s", "Current file  %s / %s"), p.Received, p.Total)
		if p.ETA != "" && p.Fraction < 1 {
			caption += d.tr("  ·  预计剩余 ", "  ·  ETA ") + p.ETA
		}
		hint(c, caption)
	} else if p.Stage == "downloading" {
		hint(c, d.tr("等待下载工具报告文件大小…", "Waiting for the updater to report file size…"))
	}
}
