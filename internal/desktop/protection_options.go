package desktop

import (
	"fmt"
	"slices"
	"strings"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
	"clamav-gui/internal/clamav"
)

func (d *desktop) guardPanel(c *ui.Context) {
	panel(c).Gap(12).Children(func() {
		ui.Row(c).Gap(10).Children(func() {
			title(c, d.tr("系统防护组件", "System protection component"))
			ui.Spacer(c)
			state := d.tr("可选 · 未安装", "Optional · Not installed")
			if d.GuardInstalled {
				state = d.tr("已安装", "Installed")
			}
			if d.GuardOutdated {
				state = d.tr("需要更新", "Update needed")
			}
			hint(c, state)
		})
		hint(c, d.tr("用于管理员进程检查和系统自动隔离。进程检查按次运行，自动隔离可在退出桌面后继续，重启系统后需重新开启。卸载保留隔离记录和文件。", "Bundled for one-time system process checks and automatic quarantine. Monitoring continues after exit until reboot. Uninstall keeps records and files."))
		if !d.GuardBundled {
			hint(c, d.tr("当前构建未包含系统组件，请使用发行包或 make build 构建。", "This build lacks the worker. Use a release or make build.")).TextColor(amber)
		}
		disabled := d.Daemon.OnAccess || d.Daemon.AccessUnknown || !d.CanElevate || d.busy()
		if d.Daemon.OnAccess {
			hint(c, d.tr("请先关闭访问时防护。", "Turn off on-access protection first."))
		}
		ui.Row(c).Wrap().Gap(10).Children(func() {
			label := d.tr("安装系统组件", "Install component")
			if d.GuardInstalled {
				label = d.tr("更新系统组件", "Update component")
			}
			if ui.Button(c, label).Disabled(disabled || !d.GuardBundled).Clicked() {
				d.ask(label+"？", clamav.GuardPath+"\n"+d.tr("安装包内的后台组件，安装后验证摘要。此操作不会开启防护。", "Install the bundled worker and verify its digest. Protection stays off."), d.tr("申请授权", "Authorize"), func() { d.start(app.Request{Kind: app.InstallGuard, Privileged: true}) })
			}
			if d.GuardInstalled && ui.Button(c, d.tr("卸载系统组件", "Uninstall component")).Disabled(disabled).Clicked() {
				d.ask(d.tr("卸载系统组件？", "Remove service component?"), d.tr("仅移除后台程序。再次查看系统隔离区需要重新安装。", "Removes only the worker. Reinstall to access the system vault again."), d.tr("申请授权", "Authorize"), func() { d.start(app.Request{Kind: app.RemoveGuard, Privileged: true}) })
			}
		})
	})
}

func (d *desktop) watchConfig(system bool) clamav.Protection {
	if system {
		return d.cfg.SystemWatch.Clone()
	}
	return d.cfg.LocalWatch.Clone()
}

func (d *desktop) saveWatch(p clamav.Protection, system bool) {
	cfg := d.cfg
	cfg.WatchPath = d.watchPath
	if system {
		cfg.SystemWatch = p
		cfg.Prevention = d.prevent
	} else {
		cfg.LocalWatch = p
	}
	if !d.save(cfg) {
		d.prevent = d.cfg.Prevention
	}
}

func (d *desktop) watchFolderList(c *ui.Context, exclude bool, p *clamav.Protection) bool {
	paths := &p.Include

	if exclude {
		paths = &p.Exclude

	}
	changed := false
	remove := -1
	for i, path := range *paths {
		ui.Row(c.Key(fmt.Sprintf("%t/%d", exclude, i))).Gap(10).Children(func() {
			prefix := d.tr("监控", "Watch")
			if exclude {
				prefix = d.tr("排除", "Exclude")
			}
			hint(c, prefix)
			ui.Text(c, path).SingleLine().Tooltip(path).Grow(1).MinWidth(0)
			if ui.Button(c, d.tr("移除", "Remove")).Clicked() {
				remove = i
			}
		})
	}
	if remove >= 0 {
		*paths = slices.Delete(*paths, remove, remove+1)
		changed = true
	}
	return changed
}

func (d *desktop) addWatchFolder(c *ui.Context, system, exclude bool) {
	label := d.tr("添加监控目录", "Add watched folder")
	if exclude {
		label = d.tr("添加排除目录", "Exclude subfolder")
	}
	if ui.Button(c, label).Clicked() {
		d.choose(mygo.OpenDialogOptions{Directory: true, ShowHiddenFiles: true}, func(path string) {
			next := d.watchConfig(system)
			if d.Daemon.OnAccess || d.monitor != nil || d.control != nil {
				return
			}
			if exclude {
				if !next.Recursive || slices.Contains(next.Exclude, path) {
					return
				}
				if !slices.ContainsFunc(append([]string{d.watchPath}, next.Include...), func(root string) bool { return root != "" && strings.HasPrefix(path, strings.TrimRight(root, "/")+"/") }) {
					d.notice = d.tr("只能排除监控目录内的子目录。", "Choose a subfolder of a watched folder.")
					return
				}
				next.Exclude = append(next.Exclude, path)
			} else {
				if d.watchPath == "" {
					d.watchPath = path
				} else if path != d.watchPath && !slices.Contains(next.Include, path) {
					next.Include = append(next.Include, path)
				}
			}
			d.saveWatch(next, system)
		})
	}
}

func (d *desktop) protectionOptions(c *ui.Context, system bool) {
	p := d.watchConfig(system)
	changed := false
	ui.Box(c).Height(1).Background(line)
	ui.Row(c).Gap(12).Wrap().Children(func() {
		title(c, d.tr("扫描策略", "Scan policy"))
		ui.Spacer(c)
		if ui.Button(c, d.tr("恢复默认设置", "Reset defaults")).Clicked() {
			old := p
			p = clamav.DefaultProtection(system)
			p.Include, p.Exclude = old.Include, old.Exclude
			if len(p.Exclude) > 0 {
				p.Recursive = true
			}
			if system {
				d.prevent = true
			}
			changed = true
		}
	})
	if system {
		ui.RadioGroup(c, func() {
			ui.Radio(c, &p.Extra, false, d.tr("标准 · 打开和读取", "Standard · open and read"))
			ui.Radio(c, &p.Extra, true, d.tr("增强 · 额外检查写入和移入", "Enhanced · also scan writes and moves"))
		}).Row().Gap(18).Wrap()
		if p.Extra && !d.cfg.SystemWatch.Extra {
			p.Recursive = true
		}
		if p.Extra != d.cfg.SystemWatch.Extra {
			changed = true
		}
	} else {
		hint(c, d.tr("轻量防护 · 检查写入完成和移入的文件，无法拦截首次访问。", "Light protection · completed writes and moved files. Cannot block first access."))
	}
	ui.Row(c).Gap(18).Wrap().Children(func() {
		if ui.Checkbox(c, &p.Recursive, d.tr("监控子目录", "Include subfolders")).Disabled(p.Extra || len(p.Exclude) > 0).Changed() {
			changed = true
		}
		if system && ui.Checkbox(c, &d.prevent, d.tr("阻断命中文件的访问", "Block detected files")).Changed() {
			if !d.prevent {
				p.Auto = false
				p.DenyOnError = false
			}
			changed = true
		}
		if ui.Checkbox(c, &p.Auto, d.tr("自动隔离", "Auto-quarantine")).Changed() {
			if system && p.Auto {
				d.prevent = true
			}
			changed = true
		}
	})
	if p.Extra || len(p.Exclude) > 0 {
		hint(c, d.tr("增强扫描和目录排除需要监控子目录。", "Enhanced scanning and exclusions require subfolder monitoring."))
	}
	mode := d.tr("仅通知", "Notify only")
	if system && d.prevent {
		mode = d.tr("阻止访问", "Block access")
	}
	if p.Auto {
		mode = d.tr("复扫并自动隔离", "Verify and quarantine")
		if system {
			mode = d.tr("阻止访问并自动隔离", "Block and quarantine")
		}
	}
	ui.Text(c, d.tr("命中处理  ·  ", "On detection  ·  ")+mode).TextColor(accent).Bold()
	if system && p.Auto && (!d.GuardInstalled || d.GuardOutdated) {
		ui.Row(c).Gap(12).Children(func() {
			hint(c, d.tr("开启前需安装或更新系统隔离服务。", "Install or update the optional service before enabling.")).Grow(1).TextColor(amber)
			if ui.Button(c, d.tr("打开安装设置", "Open installation settings")).Clicked() {
				d.openSettings(engineTab)
			}
		})
	}
	if p.Auto {
		hint(c, d.tr("仅复扫确认的恶意文件会自动移入同一文件系统的隔离区。加密、超限、启发式和潜在风险程序保留原文件。", "Requires a confirmed malware match on the same filesystem. Encrypted, limited, heuristic and potentially unwanted items stay in place."))
	}
	ui.Row(c).Gap(10).Wrap().Children(func() {
		if withIcon(c, settingsIcon, d.tr("防护高级设置", "Protection settings")) {
			d.watchOptions = !d.watchOptions
		}
		hint(c, fmt.Sprintf(d.tr("单文件 %d MiB · 监控 %d · 排除 %d", "%d MiB per file · %d watched · %d excluded"), p.MaxMiB, 1+len(p.Include), len(p.Exclude)))
	})
	if d.watchOptions {
		type field struct {
			zh, en, option  string
			val             *int
			low, high, step float64
		}
		fields := []field{{"单文件上限（MiB）", "File limit (MiB)", "OnAccessMaxFileSize", &p.MaxMiB, 1, 4095, 1}}
		if system {
			fields = append(fields, field{"扫描线程数", "Scan threads", "OnAccessMaxThreads", &p.Threads, 1, 32, 1}, field{"通信超时（毫秒）", "Timeout (ms)", "OnAccessCurlTimeout", &p.TimeoutMS, 500, 120000, 500}, field{"失败重试次数", "Retries", "OnAccessRetryAttempts", &p.Retries, 0, 5, 1})
		}
		for _, f := range fields {
			ui.Row(c.Key(f.option)).Gap(10).Children(func() {
				name := d.tr(f.zh, f.en)
				ui.Text(c, name).Grow(1)
				n := float64(*f.val)
				ui.NumberInput(c, &n, f.low, f.high, f.step).Width(170).Label(name).Tooltip(f.option)
				if *f.val != int(n) {
					*f.val = int(n)
					changed = true
				}
			})
		}
		if system {
			if ui.Checkbox(c, &p.DenyOnError, d.tr("扫描失败时也阻止访问", "Deny access on scan errors")).Disabled(!d.prevent).Changed() {
				changed = true
			}
			d.serviceLimits(c, p)
			hint(c, d.tr("线程数应低于 clamd 的 MaxThreads。提高文件上限仍受系统引擎和流式传输上限约束。引擎出错时阻断可能影响正常程序。", "Keep threads below clamd MaxThreads. Server and stream limits still apply. Denying access on errors can interrupt normal applications."))
		}
	}
	if changed {
		d.saveWatch(p, system)
	}
}

func (d *desktop) folders(c *ui.Context, system bool) {
	d.watchDirectory(c)
	p := d.watchConfig(system)
	changed := d.watchFolderList(c, false, &p)
	if p.Recursive {
		changed = d.watchFolderList(c, true, &p) || changed
	}
	ui.Row(c).Wrap().Gap(10).Children(func() {
		d.addWatchFolder(c, system, false)
		if p.Recursive {
			d.addWatchFolder(c, system, true)
		}
	})
	if changed {
		d.saveWatch(p, system)
	}
}

func (d *desktop) serviceLimits(c *ui.Context, p clamav.Protection) {
	l := d.Daemon.Limits
	var parts []string
	over := false
	for _, limit := range []struct {
		name string
		size int64
	}{{"MaxFileSize", l.FileBytes}, {"StreamMaxLength", l.StreamBytes}, {"MaxScanSize", l.ScanBytes}} {
		if limit.size > 0 {
			parts = append(parts, fmt.Sprintf("%s %g MiB", limit.name, float64(limit.size)/(1<<20)))
			over = over || int64(p.MaxMiB)<<20 > limit.size
		}
	}
	if l.Threads > 0 {
		parts = append(parts, fmt.Sprintf("MaxThreads %d", l.Threads))
		over = over || p.Threads >= l.Threads
	}
	if len(parts) > 0 {
		hint(c, d.tr("本机 clamd 配置  ·  ", "Local clamd configuration  ·  ")+strings.Join(parts, "  ·  "))
	}
	if over {
		hint(c, d.tr("设置可能超过服务能力，部分文件可能无法完整检查。建议降低文件上限或线程数。", "Some files may not be fully scanned. Reduce the file or thread limit to fit this service.")).TextColor(amber)
	}
}
