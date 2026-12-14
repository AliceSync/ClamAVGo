package desktop

import (
	"github.com/egoist/mygo/ui"
)

const (
	homePage = iota
	scanPage
	protectionPage
	updatePage
	vaultPage
	toolsPage
	activityPage
)

var (
	ink    = ui.Hex("#16283c")
	muted  = ui.Hex("#52677b")
	accent = ui.Hex("#08766d")
	line   = ui.Hex("#dce5ec")
	paper  = ui.Hex("#ffffff")
	pale   = ui.Hex("#e5f5f0")
	fog    = ui.Hex("#f3f6f9")
	navy   = ui.Hex("#11263a")
	amber  = ui.Hex("#a25a11")
	red    = ui.Hex("#b7353d")
	mint   = ui.Hex("#70e7cb")
	theme  = desktopTheme()
)

func desktopTheme() *ui.Theme {
	t := ui.LightTheme().WithAccent(accent)
	t.Background = fog
	t.Text = ink
	t.TextMuted = muted
	t.Surface = paper
	t.Border = ui.Hex("#ccd9e2")
	t.FontSize = 14
	t.Radius = 8
	t.InactiveAccent = accent
	return t
}

func icon(path string) *ui.SVG {
	return ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="` + path + `"/></svg>`))
}

var (
	shield       = icon("M12 2 21 6V11Q21 18 12 22Q3 18 3 11V6Z M8 12l3 3 5-6")
	menuIcon     = icon("M3 5H21M3 12H21M3 19H21")
	settingsIcon = icon("M3 6H6M10 6H21M3 12H14M18 12H21M3 18H8M12 18H21M8 4A2 2 0 1 0 8.01 4ZM16 10A2 2 0 1 0 16.01 10ZM10 16A2 2 0 1 0 10.01 16Z")
	navIcons     = []*ui.SVG{
		homeIcon,
		icon("M3 8V5Q3 3 5 3H8M16 3H19Q21 3 21 5V8M21 16V19Q21 21 19 21H16M8 21H5Q3 21 3 19V16M2 12H22M8 8H16M8 16H16"),
		shield,
		refreshIcon,
		icon("M3 8H21V20H3ZM2 4H22V8H2ZM9 12H15"),
		icon("M12 2 21 7V17L12 22 3 17V7ZM3 7 12 12 21 7M12 12V22M7.5 4.5 16.5 9.5"),
		icon("M3 10A9 9 0 1 1 4 16M3 5V10H8M12 7V12L16 14"),
	}
	installIcon = icon("M12 3V15M7 10L12 15 17 10M3 15V20H21V15")
	dbIcon      = icon("M3 6C3 1 21 1 21 6C21 11 3 11 3 6V18C3 23 21 23 21 18V6M3 12C3 17 21 17 21 12")
	refreshIcon = icon("M4 11A8 8 0 0 1 18 7L21 10M21 4V10H15M20 13A8 8 0 0 1 6 17L3 14M3 20V14H9")
	folderIcon  = icon("M2 6Q2 4 4 4H9L12 7H20Q22 7 22 9V18Q22 20 20 20H4Q2 20 2 18ZM2 10H22")
	homeIcon    = icon("M2 11L12 3 22 11M5 9V21H19V9M10 21V14H14V21")
	fileIcon    = icon("M5 2H14L19 7V22H5ZM13 3V8H19M9 13H15M9 17H13")
)

func hint(c *ui.Context, text string) ui.Element {
	return ui.Text(c, text).FontSize(13).TextColor(muted)
}

func title(c *ui.Context, text string) { ui.Text(c, text).FontSize(17).Bold() }
func panel(c *ui.Context) ui.Element {
	return ui.Column(c).Background(paper).Border(1, line).Radius(14).Padding(22).Gap(16).Shrink(0)
}

func primary(c *ui.Context, label string, disabled bool) bool {
	return ui.PrimaryButton(c, label).Height(38).PaddingX(19).Disabled(disabled).Clicked()
}

func withIcon(c *ui.Context, s *ui.SVG, label string) bool {
	return ui.Button(c, "").Label(label).Height(36).Gap(7).Children(func() {
		ui.Icon(c, s).Size(16, 16)
		ui.Text(c, label).SingleLine()
	}).Clicked()
}

func (d *desktop) pages() []string {
	return []string{d.tr("系统概览", "Overview"), d.tr("病毒扫描", "Virus scan"), d.tr("实时防护", "Protection"), d.tr("更新管理", "Updates"), d.tr("隔离区", "Quarantine"), d.tr("工具", "Tools"), d.tr("操作记录", "Activity log")}
}

func (d *desktop) view(c *ui.Context) {
	if !d.settingsOpen {
		d.poll(c.After)
	}
	d.draw(c)
}

func (d *desktop) draw(c *ui.Context) {
	c.SetTheme(theme)
	pages := d.pages()
	ui.Row(c).Fill().AlignItems(ui.Stretch).Background(fog).Children(func() {
		d.sidebar(c, pages)
		ui.Column(c).Grow(1).MinWidth(0).Children(func() {
			ui.Row(c).Padding(25, 30, 19, 30).Gap(10).Children(func() {
				if d.page == activityPage && d.detail != nil {
					if ui.Button(c, d.tr("返回操作记录", "Back to activity log")).Height(34).Clicked() {
						d.detail = nil
					}
					ui.Text(c, d.tr("操作详情", "Activity details")).Bold().FontSize(23)
				} else {
					ui.Text(c, pages[d.page]).Bold().FontSize(26)
				}
				ui.Spacer(c)
				if d.loading != nil {
					ui.Spinner(c)
				}
				scanVisible := d.page == scanPage && d.scanActive()
				if d.job != nil && !scanVisible && (d.page != activityPage || d.detail != &d.report) {
					if ui.Button(c, d.tr("查看进行中的任务", "Show active task")).Clicked() {
						d.openRecord(&d.report)
					}
				} else if !scanVisible && (d.page != activityPage || d.detail == nil) {
					if ui.Button(c, "").Label(d.tr("重新检测", "Refresh")).Tooltip(d.tr("重新检测", "Refresh")).Size(34, 34).Padding(0).Center().Disabled(d.busy()).Children(func() { ui.Icon(c, refreshIcon).Size(17, 17) }).Clicked() {
						if d.page == activityPage && d.activityTab == systemActivity {
							d.loadLog()
						} else {
							d.refresh()
						}
					}
				}
			})
			if !d.settingsOpen {
				d.banner(c)
			}
			scroll := c.Key(d.page)
			if d.page == scanPage && d.scanActive() {
				scroll = c.Key(d.report.Started.UnixNano())
			} else if d.page == activityPage && d.detail != nil {
				scroll = c.Key(d.detail.Started.UnixNano())
			} else if d.page == activityPage {
				scroll = scroll.Key(d.activityTab)
			}
			ui.Scroll(scroll).Grow(1).Gap(17).Padding(0, 30, 28, 30).Children(func() {
				switch d.page {
				case homePage:
					d.overview(c)
				case scanPage:
					d.scanView(c)
				case toolsPage:
					d.verifyView(c)
				case protectionPage:
					d.protectionView(c)
				case vaultPage:
					d.vaultView(c)
				case activityPage:
					if d.detail != nil {
						d.recordView(c, d.detail)
					} else {
						d.activityView(c)
					}
				case updatePage:
					d.updatesView(c)
				}
			})
		})
	})
	if !d.settingsOpen {
		d.dialogs(c)
	}
}

func (d *desktop) banner(c *ui.Context) {
	if d.alert != nil && !d.settingsOpen {
		ui.Row(c).Margin(0, 30, 14, 30).Background(ui.Hex("#ffebeb")).Radius(9).Padding(10, 14).Gap(10).Children(func() {
			ui.Text(c, d.tr("发现可疑文件，请查看告警", "Threat detected. Review the alert.")).Grow(1).Bold().TextColor(red)
			if ui.Button(c, d.tr("查看告警", "View alert")).Clicked() {
				d.showAlert()
			}
			if ui.Button(c, d.tr("标为已读", "Mark as read")).Clicked() {
				d.acknowledge()
			}
		})
	}
	if d.interrupted {
		ui.Row(c).Margin(0, 30, 14, 30).Background(ui.Hex("#fff0e0")).Radius(9).Padding(10, 14).Gap(10).Children(func() {
			ui.Text(c, d.tr("未检测到正在运行的访问时防护服务。", "On-access protection is no longer reported as active.")).Grow(1).TextColor(amber)
			if ui.Button(c, d.tr("查看服务日志", "View service log")).Clicked() {
				d.openSystemLog(0)
			}
			if ui.Button(c, "×").Label(d.tr("关闭防护提示", "Dismiss warning")).Clicked() {
				d.interrupted = false
			}
		})
	}
	if d.notice != "" {
		ui.Row(c).Margin(0, 30, 14, 30).Background(ui.Hex("#fff0e0")).Radius(9).Padding(10, 14).Children(func() {
			ui.Text(c, d.notice).Grow(1).MaxLines(3).TextColor(amber).Selectable()
			if d.watched.Failure == d.notice && ui.Button(c, d.tr("查看监控详情", "View monitor details")).Clicked() {
				d.openEvent(&d.watched)
				d.notice = ""
			}
			if ui.Button(c, "×").Label(d.tr("关闭提示", "Dismiss")).Clicked() {
				d.notice = ""
			}
		})
	}

}

func (d *desktop) dialogs(c *ui.Context) {
	d.installDialog(c)
	if ui.AlertDialogWith(c, &d.asking, d.confirmTitle, d.confirmBody, ui.AlertButton{Label: d.tr("取消", "Cancel")}, ui.AlertButton{Label: d.confirmButton, Destructive: true}) == 1 && d.confirmAction != nil {
		d.confirmAction()
		d.confirmAction = nil
	}
}

func (d *desktop) sidebar(c *ui.Context, pages []string) {
	w, h := c.Size()
	rowHeight := float32(45)
	if h < 590 {
		rowHeight = 32
	}
	width := float32(210)
	if w < 910 {
		width = 194
	}
	ui.Column(c).Width(width).Shrink(0).Background(navy).Padding(26, 14, 20, 14).Gap(6).Children(func() {
		ui.Row(c).Padding(0, 9, 24, 9).Gap(10).Children(func() {
			d.menu(c)
			ui.Column(c).Gap(1).Children(func() {
				ui.Text(c, "ClamAV").Bold().FontSize(22).TextColor(paper)
				ui.Text(c, "DESKTOP").LetterSpacing(2.3).FontSize(10).TextColor(mint)
			})
		})
		for i, label := range pages {
			if i == activityPage {
				ui.Box(c).Height(1).Background(ui.Hex("#2c4053")).Margin(10, 9)
			}
			btn := ui.ButtonBase(c.Key(label)).Label(label).Height(rowHeight).Gap(10).Radius(9).PaddingX(11).AlignItems(ui.Center).Justify(ui.Start)
			color := ui.Hex("#c1d1e0")
			if d.page == i {
				btn.Background(ui.Hex("#18494e"))
				color = mint
			} else if btn.Hovered() {
				btn.Background(ui.Hex("#243c51"))
				color = paper
			}
			btn.Children(func() {
				ui.Icon(c, navIcons[i]).Size(19, 19).TextColor(color)
				ui.Text(c, label).FontSize(14).TextColor(color).SingleLine()
				if i == protectionPage && (d.monitor != nil || d.Daemon.OnAccess) {
					color := mint
					if d.protectionTrouble() || d.watched.Errors+d.watched.Findings > 0 {
						color = ui.Hex("#f9bd76")
					}
					ui.Box(c).Size(7, 7).Radius(4).Background(color)
				}
				if i == activityPage && d.job != nil && !d.report.ScanState.Paused {
					ui.Spinner(c).Size(15, 15)
				}
			})
			if btn.Clicked() {
				d.navigate(i)
				d.notice = ""
			}
		}
		ui.Spacer(c)
		ui.Column(c).Gap(10).PaddingX(9).Children(func() {
			version := d.Version
			if d.cfg.Admin {
				version = d.SystemVersion
				if version == "" && d.SystemScanner != "" {
					version = d.tr("系统引擎", "System engine")
				}
			}
			if version == "" {
				version = d.tr("未检测到引擎", "Engine missing")
			}
			if d.loading != nil {
				version = d.tr("正在检测…", "Checking…")
			}
			ui.Row(c).Gap(8).Children(func() {
				color := mint
				mode := d.mode()
				if mode.scanner == "" || mode.database == "" || d.loading != nil {
					color = ui.Hex("#f9bd76")
				}
				ui.Box(c).Size(7, 7).Radius(4).Background(color)
				ui.Text(c, version).TextColor(paper).FontSize(13).SingleLine()
			})
			if ui.ButtonBase(c).Label(d.tr("运行模式设置", "Operating mode settings")).Gap(7).Justify(ui.Start).PaddingY(6).Children(func() {
				ui.Icon(c, settingsIcon).Size(16, 16).TextColor(mint)
				ui.Text(c, d.modeName()).TextColor(paper).FontSize(13)
			}).Clicked() {
				d.openSettings(generalTab)
			}
		})
	})
}
