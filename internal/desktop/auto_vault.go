package desktop

import (
	"context"
	"fmt"
	"time"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
	"clamav-gui/internal/quarantine"
)

type vaultResult struct {
	records []quarantine.Record
	system  bool
	err     error
}
type vaultState struct {
	vaultTab                                               int
	localAuto, systemAuto                                  []quarantine.Record
	localLoaded, localAutoDirty, systemLoaded, systemStale bool
	vaultLoading                                           chan vaultResult
}

func (d *desktop) loadVault(system bool) {
	if d.vaultLoading != nil {
		return
	}
	ch := make(chan vaultResult, 1)
	d.vaultLoading = ch
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		list, err := d.svc.AutoRecords(ctx, system)
		ch <- vaultResult{list, system, err}
	}()
}

func (d *desktop) lockSystemVault() {
	d.systemAuto = nil
	d.systemLoaded = false
}
func (d *desktop) pollVault() {
	if d.systemLoaded && (d.page != vaultPage || d.vaultTab != 1) {
		d.lockSystemVault()
	}
	select {
	case v := <-d.vaultLoading:
		d.vaultLoading = nil
		if v.system && (d.page != vaultPage || d.vaultTab != 1) {
			return
		}
		if v.err != nil {
			if !v.system {
				d.localLoaded, d.localAutoDirty = true, false
			}
			d.notice = v.err.Error()
			return
		}
		if v.system {
			d.systemAuto, d.systemLoaded, d.systemStale = v.records, true, false
		} else {
			d.localAuto, d.localLoaded, d.localAutoDirty = v.records, true, false
		}
	default:
	}
}

func (d *desktop) automaticVault(c *ui.Context, system bool) {
	list := d.localAuto
	if system {
		list = d.systemAuto
		if !d.GuardInstalled || d.GuardOutdated {
			hint(c, d.tr("管理员自动隔离需要安装或更新可选系统组件。", "Install or update the system component for automatic quarantine."))
			if !d.cfg.Admin {
				hint(c, d.tr("请在设置的常规页切换至管理员模式，再打开安装与卸载。", "Switch to administrator mode under General, then open Installation."))
				if ui.Button(c, d.tr("打开常规设置", "Open general settings")).Clicked() {
					d.openSettings(generalTab)
				}
			} else if ui.Button(c, d.tr("打开安装设置", "Open installation settings")).Clicked() {
				d.openSettings(engineTab)
			}
			return
		}
		ui.Row(c).Gap(12).Children(func() {
			hint(c, d.tr("系统记录由管理员保管。查看、还原和删除均需要授权。", "Authorization is required to list, restore or delete system items.")).Grow(1)
			if primary(c, d.tr("授权查看", "Authorize and view"), d.busy() || !d.CanElevate) {
				d.loadVault(true)
			}
		})
		if d.systemStale {
			hint(c, d.tr("记录有变化，请重新授权查看。", "Records changed. Authorize to refresh.")).TextColor(amber)
		}

	} else if (!d.localLoaded || d.localAutoDirty) && d.vaultLoading == nil {
		d.loadVault(false)
	}
	if d.vaultLoading != nil {
		c.After(120 * time.Millisecond)
	}
	if system && !d.systemLoaded {
		return
	}
	if len(list) == 0 {
		if system && d.systemLoaded && d.vaultLoading == nil {
			empty(c, navIcons[vaultPage], d.tr("暂无系统隔离记录", "No system quarantine records"))
		}
		return
	}
	title(c, d.tr("自动隔离与处置记录", "Automatic quarantine history"))
	for _, r := range list {
		panel(c.Key(r.ID)).Gap(9).Children(func() {
			ui.Row(c).Gap(10).Children(func() {
				status, color := d.tr("未完成", "Incomplete"), amber
				switch r.State {
				case quarantine.Held:
					status, color = d.tr("已隔离", "Quarantined"), accent
				case quarantine.Restored:
					status, color = d.tr("已还原", "Restored"), muted
				case quarantine.Deleted:
					status, color = d.tr("已删除", "Deleted"), muted
				case quarantine.Failed:
					status = d.tr("隔离失败", "Quarantine failed")
				}
				ui.Text(c, status).Bold().TextColor(color)
				hint(c, r.When.Local().Format("2006-01-02 15:04:05"))
				ui.Spacer(c)
				hint(c, fmt.Sprintf("UID %d · %d B", r.UID, r.Size))
			})
			ui.Text(c, r.Original).Bold().Selectable()
			hint(c, r.Signature+" · "+r.ID).Selectable()
			if r.SHA256 != "" {
				hint(c, "SHA-256  "+r.SHA256).Selectable()
			}
			if r.Problem != "" {
				hint(c, r.Problem).TextColor(amber).Selectable()
			}
			if r.State != quarantine.Held {
				if !r.Updated.IsZero() {
					hint(c, d.tr("最后操作  ", "Last action  ")+r.Updated.Local().Format("2006-01-02 15:04:05"))
				}
				return
			}
			ui.Row(c).Gap(10).Children(func() {
				for _, kind := range []app.Kind{app.Restore, app.Delete} {
					action := d.tr("还原", "Restore")
					msg := d.tr("还原可能有风险。先停止对应目录的防护，以免再次隔离。还原时会验证摘要，不覆盖文件，不恢复执行权限。", "Restore may be unsafe. Stop monitoring this folder to avoid immediate re-quarantine. The digest is verified. No overwrite or execute permissions.")
					if kind == app.Delete {
						action = d.tr("永久删除", "Permanently delete")
						msg = d.tr("删除后无法还原，处置记录会保留。", "This cannot be undone. The audit record is retained.")
					}
					if ui.Button(c, action).Disabled(d.busy()).Clicked() {
						d.ask(action+"？", r.Original+"\n"+msg, action, func() {
							d.start(app.Request{Kind: kind, Target: r.ID, Privileged: system, Automatic: true})
							if system {
								d.systemAuto = nil
								d.systemLoaded = false
							} else {
								d.localAutoDirty = true
							}
						})
					}
				}
			})
		})
	}
}
