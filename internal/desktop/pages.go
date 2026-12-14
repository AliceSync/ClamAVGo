package desktop

import (
	"fmt"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
	"clamav-gui/internal/integrity"
)

func (d *desktop) verifyView(c *ui.Context) {
	local := "dpkg / RPM"
	if d.Verifier != "" {
		local = d.Verifier
	}
	ui.Tabs(c, &d.toolTab, local+d.tr(" 检查", " verification"), d.tr("清单核对", "Package lists"), d.tr("进程检查", "Processes"))
	if d.toolTab == 0 {
		d.localCheck(c)
	} else if d.toolTab == 1 {
		d.listCheck(c)
	} else {
		d.processView(c)
	}
}

func (d *desktop) localCheck(c *ui.Context) {
	panel(c).Children(func() {
		title(c, d.tr("检查已安装的软件包", "Check installed packages"))
		hint(c, d.tr("输入一个包名，或留空检查全部。检查结果可能包含你主动修改过的配置文件。", "Enter a package name or leave blank for all. Results can include intentional configuration changes."))
		if d.needAuth() {
			d.modeHelp(c)
		}
		ui.TextInput(c, &d.pkg).Label(d.tr("软件包名", "Package name")).MaxLength(255).Placeholder(d.tr("例如 bash 或 libc6:amd64", "e.g. bash or libc6:amd64")).Height(38)
		ui.Row(c).Gap(14).Children(func() {
			status := d.tr("未检测到 dpkg 或 RPM", "No dpkg or RPM found")
			if d.Verifier != "" {
				status = d.Verifier + d.tr("  ·  使用本机软件包数据库", "  ·  Local package database")
			}
			hint(c, status).Grow(1)
			if primary(c, d.tr("本地校验", "Verify locally"), d.busy() || d.Verifier == "" || d.needAuth()) {
				d.start(app.Request{Kind: app.Verify, Target: d.pkg})
			}
		})
	})
}

func (d *desktop) listCheck(c *ui.Context) {
	listBox := panel(c)
	if paths := listBox.DroppedFiles(); len(paths) == 1 {
		d.selectList(paths[0])
	}
	if listBox.FileDragOver() {
		listBox.Border(2, accent)
	}
	listBox.Children(func() {
		title(c, d.tr("联网核对 .list 清单", "Compare .list with the repository"))
		hint(c, d.tr("从独立的 APT 签名索引下载与本机版本、架构相同的包，核对文件路径。不会安装或修改软件包。", "Fetch fresh signed APT indexes and the exact installed version and architecture. Compare paths without installing or changing packages."))
		ui.TextInput(c, &d.listPkg).Label(d.tr("清单包名", "Package for comparison")).MaxLength(255).Placeholder(d.tr("输入包名或拖入 .list 文件", "Enter package name or drop a .list file")).Height(38)
		name := strings.TrimSpace(d.listPkg)
		if name == "" {
			name = "<package>"
		}
		if n, ok := integrity.ListPackage(name); ok {
			name = n
		}
		ui.Row(c).Gap(12).Children(func() {
			ui.Text(c, integrity.ListDirectory+"/"+name+".list").Grow(1).Padding(12).Background(fog).Radius(7).SingleLine().TextColor(muted)
			if ui.Button(c, d.tr("选择清单", "Choose .list")).Disabled(!d.Online).Clicked() {
				d.pickList()
			}
		})
		ui.Row(c).Gap(10).Children(func() {
			msg := d.tr("仅支持 Debian 系列，需输入一个包名。", "Debian family only. Enter one package name.")
			if !d.Online {
				msg = d.tr("缺少 APT 或 dpkg 工具。", "APT or dpkg tools missing.")
			}
			hint(c, msg).Grow(1)
			if primary(c, d.tr("联网核对", "Compare online"), d.busy() || !d.Online || strings.TrimSpace(d.listPkg) == "") {
				d.start(app.Request{Kind: app.Online, Target: d.listPkg})
			}
		})
	})
	hint(c, d.tr("差异需要人工复核。清单比对只验证路径，文件内容由本地校验检查。", "Review differences manually. The online check compares paths. Local verification checks file contents."))
}

func (d *desktop) vaultView(c *ui.Context) {
	ui.Tabs(c, &d.vaultTab, d.tr("个人隔离区", "Personal"), d.tr("系统隔离区", "System"))
	if d.vaultLoading != nil {
		ui.Spinner(c)
	}
	if d.vaultTab == 1 {
		d.automaticVault(c, true)
		return
	}
	hint(c, d.tr("隔离前复扫。还原不会覆盖同名文件，也不会恢复执行权限。", "Files are rechecked before quarantine. Restore never overwrites or grants execute permission."))
	d.automaticVault(c, false)
	if len(d.items) == 0 && len(d.localAuto) == 0 && d.vaultLoading == nil {
		empty(c, navIcons[vaultPage], d.tr("隔离区为空", "Quarantine is empty"))
		return
	}
	for _, item := range d.items {
		panel(c.Key(item.Name)).Children(func() {
			ui.Text(c, item.Original).Bold().Selectable()
			hint(c, item.Signature+"  ·  "+item.When.Local().Format("2006-01-02 15:04"))
			message := item.Original
			if item.Proof != nil {
				hint(c, "SHA-256  "+item.Proof.SHA256).Selectable()
			} else {
				warning := d.tr("缺少隔离时的摘要和目录信息，无法核实内容及原目录。", "Original digest and folder identity unavailable. File and folder cannot be verified.")
				hint(c, warning).TextColor(amber)
				message += "\n" + warning
			}
			ui.Row(c).Gap(10).Children(func() {
				if ui.Button(c, d.tr("还原", "Restore")).Disabled(d.busy()).Clicked() {
					d.ask(d.tr("还原潜在威胁？", "Restore potential threat?"), message, d.tr("还原", "Restore"), func() { d.start(app.Request{Kind: app.Restore, Target: item.Name}) })
				}
				if ui.Button(c, d.tr("永久删除", "Delete permanently")).TextColor(red).Disabled(d.busy()).Clicked() {
					d.ask(d.tr("永久删除隔离文件？", "Delete permanently?"), item.Original, d.tr("删除", "Delete"), func() { d.start(app.Request{Kind: app.Delete, Target: item.Name}) })
				}
			})
		})
	}
}

func empty(c *ui.Context, image *ui.SVG, label string) {
	panel(c).Center().Height(210).Children(func() {
		ui.Icon(c, image).Size(36, 36).TextColor(muted)
		hint(c, label)
	})
}

func (d *desktop) activityView(c *ui.Context) {
	previous := d.activityTab
	ui.Tabs(c, &d.activityTab, d.tr("全部记录", "All activity"), d.tr("防护事件", "Protection events"), d.tr("系统日志", "System logs"))
	if d.activityTab == systemActivity {
		if previous != systemActivity || d.logResult == nil && d.logLoading == nil {
			d.loadLog()
		}
		d.journalView(c)
		return
	}
	filtered := d.activityTab == protectionActivity
	job := d.job != nil && (!filtered || protectionRecord(d.report))
	if job || d.control != nil || d.monitor != nil {
		title(c, d.tr("正在进行", "In progress"))
		if d.control != nil {
			d.recordRow(c, &d.controlReport)
		}
		if job {
			d.recordRow(c, &d.report)
		}
		if d.monitor != nil {
			d.recordRow(c, &d.watched)
		}
		if len(d.history) == 0 {
			return
		}
	}
	if filtered {
		d.protectionHistory(c)
		return
	}
	if len(d.history) == 0 {
		empty(c, navIcons[activityPage], d.tr("暂无操作记录", "No activity yet"))
		return
	}
	ui.Row(c).Children(func() {
		hint(c, fmt.Sprintf(d.tr("本机已保存 %d 条记录，最多保留 %d 条。", "%d local records, up to %d retained."), len(d.history), d.cfg.Activity.HistoryLimit))
		ui.Spacer(c)
		if ui.Button(c, d.tr("清空记录", "Clear log")).Disabled(d.busy()).Clicked() {
			d.ask(d.tr("清空本机操作记录？", "Clear the local activity log?"), d.tr("保留隔离文件和系统日志。", "Quarantined files and system logs will be kept."), d.tr("清空", "Clear"), func() {
				if err := d.svc.ClearHistory(); err != nil {
					d.notice = err.Error()
					return
				}
				d.clearedAt = time.Now()
				d.history = nil
				if d.alert != nil && d.alert.Reviewable() {
					d.alert = nil
					d.updateTrayIcon()
				}
				d.updateTrayMenu()
				d.report = app.Report{}
			})
		}
	})
	for _, r := range d.history {
		d.recordRow(c, &r)
	}
}

func (d *desktop) recordRow(c *ui.Context, record *app.Report) {
	r := *record
	status, color := d.outcome(r)
	label := d.tr("查看记录", "View record") + " · " + d.reportName(r) + " · " + r.Started.Local().Format("01-02 15:04:05")
	key := r.EventID
	if key == "" {
		key = fmt.Sprintf("%d/%s/%s/%s/%s", r.Started.UnixNano(), r.Kind, r.Event, r.Invocation, r.Target)
	}
	ui.Row(c.Key(key)).Gap(8).Children(func() {
		row := ui.ButtonBase(c).Grow(1).MinWidth(0).Label(label).Radius(10).Background(paper).Border(1, line).Gap(13).Justify(ui.Start).Padding(16)
		if row.Hovered() {
			row.Border(1, accent)
		}
		row.Children(func() {
			ui.Text(c, d.reportName(r)).Bold().Width(134)
			hint(c, r.Started.Local().Format("01-02 15:04:05.000"))
			summary := r.Target
			if r.Kind == app.Watch && len(r.Threats) == 1 {
				summary = r.Threats[0].Signature + " · " + r.Threats[0].Path
			}
			if r.Kind == app.Scan && summary == "" {
				summary = fmt.Sprintf(d.tr("已检查 %d 个文件", "%d files checked"), r.Checked)
			}
			hint(c, summary).Grow(1).MinWidth(0).SingleLine().Tooltip(summary)
			ui.Text(c, status).TextColor(color).Bold()
			ui.Text(c, "›").TextColor(muted).FontSize(18)
		})
		if row.Clicked() {
			d.openRecord(record)
		}
		d.reviewControl(c, r)
	})
}
