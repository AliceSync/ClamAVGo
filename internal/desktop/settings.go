package desktop

import (
	"strings"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
	"clamav-gui/internal/launcher"
)

const (
	generalTab = iota
	engineTab
	shortcutsTab
	activitySettingsTab
)

func (d *desktop) menu(c *ui.Context) {
	label := d.tr("主菜单", "Main menu")
	anchor := ui.ButtonBase(c).Label(label).Tooltip(label).Size(36, 36).Radius(9).Background(ui.Hex("#223e54")).Center().Children(func() {
		ui.Icon(c, menuIcon).Size(21, 21).TextColor(mint)
	})
	if anchor.Clicked() {
		d.menuOpen = !d.menuOpen
	}
	ui.Popover(c, anchor, &d.menuOpen, func() {
		ui.Column(c).Width(192).Gap(6).Children(func() {
			if withIcon(c, settingsIcon, d.tr("设置", "Settings")) {
				d.openSettings(generalTab)
			}
			if withIcon(c, installIcon, d.tr("安装与卸载", "Installation")) {
				d.openSettings(engineTab)
			}
			if withIcon(c, navIcons[activityPage], d.tr("查看操作记录", "View activity log")) {
				d.menuOpen = false
				d.navigate(activityPage)
			}
			if ui.Button(c, d.tr("退出应用", "Quit")).Clicked() {
				d.menuOpen = false
				mygo.App.Quit()
			}
		})
	})
}

func (d *desktop) settingsTitle() string { return d.tr("设置", "Settings") + "  ·  ClamAV Desktop" }
func (d *desktop) openSettings(tab int) {
	d.menuOpen = false
	d.prefTab = tab
	if d.settingsOpen {
		return
	}
	d.settingsOpen = true
	d.proxy = d.cfg.Proxy
	if d.win == nil {
		return
	}
	d.win.Update(func() {
		if !d.settingsOpen {
			return
		}
		w := mygo.NewWindow(mygo.WindowOptions{Parent: d.win, Modal: true, Title: d.settingsTitle(), Width: 790, Height: 660, MinWidth: 650, MinHeight: 490, Content: ui.View(d.settingsWindowView)})
		d.prefs = w
		_ = w.SetIcon(launcher.WindowIcon)
		w.OnClose(func(e *mygo.CloseEvent) {
			if d.shortcutChange != nil {
				e.PreventDefault()
			}
		})
		w.OnClosed(func() {
			d.prefs = nil
			d.resetSettings()
			d.win.Invalidate()
		})
	})
}

func (d *desktop) resetSettings() {
	d.settingsOpen = false
	d.proxy = d.cfg.Proxy
	d.choosing = false
	d.asking = false
	d.confirmAction = nil
}

func (d *desktop) closeSettings() {
	if !d.settingsOpen {
		return
	}
	if w := d.prefs; w != nil {
		d.win.Update(w.Close)
	} else {
		d.resetSettings()
	}
}

func (d *desktop) settingsWindowView(c *ui.Context) {
	c.SetTheme(theme)
	d.poll(c.After)
	ui.Column(c).Fill().Background(fog).Gap(14).Children(func() {
		ui.Row(c).Padding(20, 28, 0, 28).Gap(12).Children(func() {
			ui.Icon(c, settingsIcon).Size(22, 22).TextColor(accent)
			ui.Text(c, d.tr("设置", "Settings")).Bold().FontSize(23)
			ui.Spacer(c)
			if ui.Button(c, d.tr("重新检测", "Refresh")).Disabled(d.busy()).Clicked() {
				d.refresh()
			}
		})
		ui.Tabs(c, &d.prefTab, d.tr("常规", "General"), d.tr("安装与卸载", "Installation"), d.tr("桌面快捷方式", "Shortcuts"), d.tr("记录与提醒", "Activity & alerts")).Margin(0, 28)
		d.banner(c)
		ui.Scroll(c.Key(d.prefTab)).Grow(1).Gap(14).Padding(0, 28, 22, 28).Children(func() {
			switch d.prefTab {
			case generalTab:
				d.settingsView(c)
			case engineTab:
				d.engineView(c)
			case shortcutsTab:
				d.shortcutsView(c)
			case activitySettingsTab:
				d.activitySettings(c)
			}
		})
	})
	d.dialogs(c)
}

func (d *desktop) settingsView(c *ui.Context) {
	d.modeSettings(c)
	panel(c).Children(func() {
		title(c, d.tr("界面语言", "Language"))
		cfg := d.cfg
		ui.RadioGroup(c, func() {
			ui.Radio(c, &cfg.English, false, "简体中文")
			ui.Radio(c, &cfg.English, true, "English")
		}).Row().Gap(24)
		if cfg.English != d.cfg.English && d.save(cfg) && d.prefs != nil {
			d.prefs.SetTitle(d.settingsTitle())
			d.win.Invalidate()
		}
	})
	panel(c).Children(func() {
		title(c, d.tr("网络代理", "Network proxy"))
		hint(c, d.tr("用于安装、病毒库更新和联网核对。支持 HTTP 和 SOCKS5H，不接受账号密码。留空使用系统默认设置。", "Applies to installation, updates and online checks. HTTP or SOCKS5H without credentials. Leave blank for system defaults."))
		ui.Row(c).Gap(10).Children(func() {
			ui.TextInput(c, &d.proxy).Grow(1).Height(38).Label(d.tr("代理地址", "Proxy URL")).Placeholder("http://127.0.0.1:8090").MaxLength(256)
			if ui.Button(c, d.tr("清空", "Clear")).Height(38).Clicked() {
				d.proxy = ""
			}
			if primary(c, d.tr("保存", "Save"), d.busy() || d.proxy == d.cfg.Proxy) {
				cfg := d.cfg
				cfg.Proxy = strings.TrimSpace(d.proxy)
				if d.save(cfg) {
					d.proxy = cfg.Proxy
				}
			}
		})
		state := d.tr("已保存", "Saved")
		if d.proxy != d.cfg.Proxy {
			state = d.tr("尚未保存。联网任务仍使用原设置。", "Unsaved. Network tasks still use the saved settings.")
		}
		hint(c, state)
	})
}

func (d *desktop) engineView(c *ui.Context) {
	guardFirst := d.cfg.Admin && (d.cfg.SystemWatch.Auto || d.page == toolsPage && d.toolTab == 2) && (!d.GuardInstalled || d.GuardOutdated)
	if guardFirst {
		d.guardPanel(c)
	}
	panel(c).Children(func() {
		title(c, d.tr("本机环境", "Environment"))
		for i, key := range []string{"clamscan", "freshclam", d.tr("病毒库", "Signatures"), d.tr("包管理器", "Installer"), d.tr("本地数据", "Local data")} {
			mode := d.mode()
			value := []string{mode.scanner, mode.updater, mode.database, d.Manager, d.svc.Dir}[i]
			if value == "" {
				value = d.tr("未检测到", "Not found")
			}
			ui.Row(c).Gap(15).Children(func() {
				hint(c, key).Width(96)
				ui.Text(c, value).Grow(1).Selectable()
			})
		}
		if d.PortableInstalled && d.monitor != nil {
			hint(c, d.tr("请先停止文件监控，再卸载用户版引擎。", "Stop watching before removing the per-user engine.")).TextColor(amber)
		}
		if d.proxy != d.cfg.Proxy {
			hint(c, d.tr("请先保存代理设置。", "Save the proxy first.")).TextColor(amber)
		}
		ui.Row(c).Gap(12).Wrap().Children(func() {
			if ui.Button(c, d.tr("选择安装方式", "Installation options")).Disabled(d.busy() || d.proxy != d.cfg.Proxy).Clicked() {
				d.install()
			}
			if d.PortableInstalled && ui.Button(c, d.tr("卸载用户版引擎", "Remove per-user engine")).TextColor(red).Disabled(d.busy() || d.monitor != nil).Clicked() {
				d.ask(d.tr("卸载用户版 ClamAV？", "Remove per-user ClamAV?"), d.tr("仅移除本应用安装的用户版引擎，保留病毒库、隔离文件、设置和系统软件包。", "Keep signatures, quarantine, preferences and system packages."), d.tr("确认卸载", "Remove"), func() { d.start(app.Request{Kind: app.RemovePortable}) })
			}
		})
		hint(c, d.tr("系统版由发行版包管理器维护，卸载请使用系统软件管理工具。", "Use your distribution’s package manager to remove system packages."))
	})
	if d.cfg.Admin {
		d.servicePanel(c)
		if !guardFirst {
			d.guardPanel(c)
		}
	}
}
