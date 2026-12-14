package desktop

import (
	"path/filepath"
	"strings"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
	"clamav-gui/internal/installer"
)

const userMethod = "user"

func (d *desktop) install() {
	d.withDaemon = d.cfg.Admin
	d.method = userMethod
	if d.Manager != "" && d.CanElevate {
		d.method = d.Manager
	}
	d.choosing = true
}

func (d *desktop) installDialog(c *ui.Context) {
	if !d.choosing {
		return
	}
	ui.Modal(c, &d.choosing, func() {
		ui.Column(c).Width(462).Gap(14).Children(func() {
			title(c, d.tr("选择 ClamAV 安装方式", "Choose how to install ClamAV"))
			ui.RadioGroup(c, func() {
				for _, m := range d.Managers {
					label := strings.ToUpper(strings.TrimSuffix(m, "-get")) + d.tr("  ·  系统安装", "  ·  System install")
					if d.CanElevate && m == d.Manager {
						label += d.tr("（推荐）", " (recommended)")
					}
					ui.Radio(c.Key(m), &d.method, m, label).Disabled(!d.CanElevate)
				}
				ui.Radio(c, &d.method, userMethod, d.tr("仅当前用户安装", "Install for me only")).Disabled(d.cfg.Admin)
			})
			if d.cfg.Admin {
				hint(c, d.tr("管理员模式需要系统安装。若要只为自己安装，请先切换到普通模式。", "Administrator mode requires system packages. Switch to standard mode for a personal installation."))
			} else if len(d.Managers) == 0 {
				hint(c, d.tr("未检测到 APT 或 DNF，可直接使用官方版。", "APT and DNF are unavailable. You can use the official build."))
			} else if !d.CanElevate {
				hint(c, d.tr("未找到 pkexec，无法申请系统授权。", "Missing pkexec. System installation is unavailable.")).TextColor(amber)
			}
			user := d.method == userMethod
			label := d.tr("申请授权并安装", "Authorize and install")
			ui.Column(c).Gap(8).Radius(10).Padding(16).Background(paper).Children(func() {
				if user && d.cfg.Admin {
					hint(c, d.tr("未找到可用的系统包管理器或授权工具。", "System package manager or authorization is unavailable."))
					return
				}
				if user {
					label = d.tr("下载并校验", "Download and verify")
					ui.Text(c, d.tr("无需管理员权限", "No administrator access required")).Bold().TextColor(accent)
					hint(c, d.tr("从 Cisco Talos 下载 ClamAV ", "Download ClamAV ")+installer.Release+d.tr("，校验安装包和组件的 SHA-256，仅供本应用使用。", " from Cisco Talos. Verify the package and component hashes for use in this app."))
					hint(c, "~/.clamav-gui/desktop/"+filepath.Base(installer.RuntimeDir(d.svc.Dir))).Selectable()
				} else {
					ui.Text(c, d.tr("需要管理员授权", "Administrator authorization required")).Bold().TextColor(amber)
					if d.method == "apt-get" {
						hint(c, d.tr("先刷新 APT 索引，再为所有用户安装软件包和依赖。系统可能弹出两次授权窗口。", "Refresh APT indexes, then install packages and dependencies for all users. You may see two prompts."))
					} else {
						hint(c, d.tr("刷新 DNF 索引，为所有用户安装软件包和依赖。请在系统授权窗口确认。", "Refresh DNF metadata and install packages and dependencies for all users. Confirm in the system prompt."))
					}
					ui.Checkbox(c, &d.withDaemon, d.tr("同时安装后台扫描服务", "Include scan service")+" ("+installer.DaemonPackage(d.method)+")")
					args := d.method + " install clamav clamav-freshclam"
					if d.withDaemon {
						args += " " + installer.DaemonPackage(d.method)
					}
					hint(c, args).Selectable()
					hint(c, d.tr("由系统 polkit 验证身份，应用不接收密码。", "System polkit handles passwords outside this app."))
				}
			})
			proxy := d.cfg.Proxy
			if proxy == "" {
				proxy = d.tr("系统默认", "System default")
			}
			if d.monitor != nil {
				hint(c, d.tr("请先停止文件监控", "Stop monitoring before installation")).TextColor(amber)
			}
			hint(c, d.tr("网络代理  ", "Proxy  ")+proxy).SingleLine().Tooltip(proxy)
			ui.Row(c).Gap(10).Children(func() {
				ui.Spacer(c)
				if ui.Button(c, d.tr("取消", "Cancel")).Clicked() {
					d.choosing = false
				}
				if primary(c, label, d.busy() || d.monitor != nil || user && d.cfg.Admin || !user && !d.CanElevate) {
					d.choosing = false
					if user {
						d.start(app.Request{Kind: app.Portable})
					} else {
						d.start(app.Request{Kind: app.Install, Target: d.method, WithDaemon: d.withDaemon})
					}
				}
			})
		})
	})
}
