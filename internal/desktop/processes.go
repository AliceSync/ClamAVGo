package desktop

import (
	"fmt"
	"strings"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
	"clamav-gui/internal/processcheck"
)

func (d *desktop) inspectionMode(mode processcheck.Mode) string {
	switch mode {
	case processcheck.Maps:
		return d.tr("仅检查可执行映射", "Executable mappings only")
	case processcheck.Volatile:
		return d.tr("加扫内存文件与已删除的主映像", "Also scan memory-backed and unlinked main images")
	case processcheck.All:
		return d.tr("加扫所有可读的主映像", "Also scan all readable main images")
	}
	return ""
}

func (d *desktop) processView(c *ui.Context) {
	cfg := d.cfg
	p := &cfg.Inspection
	panel(c).Gap(14).Children(func() {
		ui.Row(c).Gap(10).Wrap().Children(func() {
			title(c, d.tr("运行中的程序与内存映射", "Running processes and memory maps"))
			ui.Spacer(c)
			hint(c, d.modeName())
		})
		hint(c, d.tr("查看 Linux 进程的可执行映射，标出同时可写和可执行的区域、内存文件和已删除的程序或模块。浏览器即时编译和软件升级也会产生这些现象。", "Review executable mappings for writable code, memory files and deleted programs or modules. Browser JIT compilation and software updates can also cause these observations."))
		ui.RadioGroup(c, func() {
			for _, opt := range []processcheck.Mode{processcheck.Maps, processcheck.Volatile, processcheck.All} {
				ui.Radio(c.Key(string(opt)), &p.Mode, opt, d.inspectionMode(opt))
			}
		}).Gap(10)
		ui.Checkbox(c, &p.Anonymous, d.tr("列出匿名可执行映射（浏览器可能产生较多条目）", "Include anonymous executable mappings (common in browsers)"))
		ui.Checkbox(c, &p.IncludeNormal, d.tr("同时显示没有复核项的进程", "Also show processes without observations"))
		if p.Mode != processcheck.Maps {
			ui.Row(c).Gap(10).Children(func() {
				label := d.tr("主映像大小上限（MiB）", "Maximum main image size (MiB)")
				ui.Text(c, label).Grow(1)
				n := float64(p.MaxMiB)
				ui.NumberInput(c, &n, 1, 1024, 1).Width(166).Label(label)
				if n >= 1 && n <= 1024 {
					p.MaxMiB = int(n)
				}
			})
		}
		ui.Checkbox(c, &cfg.KeepProcessDetails, d.tr("在操作记录中保存最多 50 条进程明细", "Retain up to 50 process details in local history"))
		if cfg.Inspection != d.cfg.Inspection || cfg.KeepProcessDetails != d.cfg.KeepProcessDetails {
			d.save(cfg)
		}
		if p.Mode != processcheck.Maps {
			hint(c, d.tr("ClamAV 从进程的主程序文件读取内容，按文件去重。共享库映射与匿名代码只检查映射属性。", "ClamAV checks each distinct main executable within the limit. Shared library and anonymous mapping contents are excluded."))
		}
		if cfg.KeepProcessDetails {
			hint(c, d.tr("明细可能包含其他用户的进程名称、UID 和路径，请谨慎分享。", "Details may include process names, UIDs and paths belonging to other users.")).TextColor(amber)
		}
		ui.Box(c).Height(1).Background(line)
		if d.cfg.Admin && (!d.GuardInstalled || d.GuardOutdated) {
			ui.Row(c).Gap(10).Children(func() {
				hint(c, d.tr("检查系统进程需要安装或更新系统防护组件。", "Install or update the protection component for a system-wide check.")).Grow(1)
				if ui.Button(c, d.tr("打开安装设置", "Open installation settings")).Clicked() {
					d.openSettings(engineTab)
				}
			})
		} else if d.needAuth() {
			d.modeHelp(c)
		} else if p.Mode != processcheck.Maps && (d.mode().scanner == "" || d.mode().database == "") {
			ui.Row(c).Gap(10).Children(func() {
				hint(c, d.tr("扫描映像需要 ClamAV 和病毒库，仍可选择仅检查映射。", "Image scanning requires ClamAV and signatures. You can still check mappings.")).Grow(1)
				if d.mode().scanner == "" {
					if ui.Button(c, d.tr("安装 ClamAV", "Install ClamAV")).Clicked() {
						d.install()
					}
				} else if ui.Button(c, d.tr("更新病毒库", "Update signatures")).Clicked() {
					d.navigate(updatePage)
				}
			})
		} else {
			ui.Row(c).Gap(12).Children(func() {
				scope := d.tr("当前账户的进程", "Current account’s processes")
				if d.cfg.Admin {
					scope = d.tr("所有可见用户进程 · 需要授权", "All visible user processes · authorization required")
				}
				hint(c, scope).Grow(1)
				if primary(c, d.tr("开始进程检查", "Inspect processes"), d.busy()) {
					req := app.Request{Kind: app.Processes, Inspection: d.cfg.Inspection}
					if d.cfg.Admin {
						d.ask(d.tr("检查系统进程？", "Inspect system processes?"), d.inspectionMode(req.Inspection.Mode)+"\n"+d.tr("将读取其他账户可见的进程名、文件路径和内存映射属性。不会终止进程或修改文件。", "Reads process names, image paths and mapping attributes across accounts. No processes will be stopped or files changed."), d.tr("申请授权", "Authorize"), func() { d.start(req) })
					} else {
						d.start(req)
					}
				}
			})
		}
	})
	panel(c).Gap(10).Children(func() {
		title(c, d.tr("检查范围", "Coverage"))
		hint(c, d.tr("这是一次只读快照。不会读取浏览器页面、密码或进程私有内存，不会结束进程或自动隔离。无法据此排除沙箱逃逸、运行时注入或已结束的攻击。", "This read-only snapshot does not inspect browser pages, passwords or private process memory, terminate programs or quarantine files. It cannot rule out sandbox escapes, runtime injection or past activity."))
	})
}

func (d *desktop) processReport(c *ui.Context, r app.Report) {
	v := r.Inspection
	if v == nil {
		return
	}
	mode := d.tr("普通模式", "Standard")
	if r.Privileged {
		mode = d.tr("管理员模式", "Administrator")
	}
	panel(c).Gap(11).Children(func() {
		title(c, d.inspectionMode(v.Options.Mode))
		if v.Options.Mode != processcheck.Maps {
			mode += fmt.Sprintf("  ·  clamscan  ·  %d MiB", v.Options.MaxMiB)
		}
		hint(c, mode+"  ·  "+r.Started.Local().Format("2006-01-02 15:04:05"))
		ui.Textf(c, d.tr("纳入 %d 个进程  ·  读到 %d 份映射  ·  %d 个进程有复核项", "%d processes  ·  %d maps available  ·  %d with observations"), v.Processes, v.Maps, v.Notices).Bold()
		if v.Options.Mode != processcheck.Maps {
			ui.Textf(c, d.tr("主映像去重后 %d 个  ·  完成 %d 个  ·  命中 %d 个", "%d distinct images  ·  %d completed  ·  %d detections"), v.Images, v.Scanned, v.Hits)
		}
		if r.Ended.IsZero() {
			hint(c, d.tr("正在收集映射或等待 ClamAV 返回批量检查结果…", "Collecting mappings or waiting for ClamAV batch results…"))
			return
		}
		hint(c, fmt.Sprintf(d.tr("映射未读到 %d · 映像未完整检查 %d · 身份未知 %d · 采集前已退出 %d", "Maps missing %d · Image checks incomplete %d · Unknown identity %d · Exited before check %d"), v.Processes-v.Maps, v.Incomplete, v.Skipped, v.Vanished))
		hint(c, d.tr("可写可执行、匿名、内存文件及已删除的映射均为复核线索。浏览器即时编译和程序升级时也很常见。快照无法排除沙箱逃逸。", "Writable, anonymous, memory-backed and deleted mappings are observations, often caused by JITs or updates. A snapshot cannot rule out sandbox escape."))
		if v.Omitted > 0 {
			hint(c, fmt.Sprintf(d.tr("%d 条明细未保留。可在进程检查页调整保存选项。", "%d rows were not retained. Review the storage option in Processes."), v.Omitted)).TextColor(amber)
		}
	})
	if len(v.Rows) == 0 {
		return
	}
	d.searchBar(c, &d.processQuery, d.tr("搜索进程名、PID、UID、映像或签名", "Search name, PID, UID, image or signature"))
	ui.RadioGroup(c, func() {
		for i, label := range []string{d.tr("全部明细", "All details"), d.tr("引擎命中", "Detections"), d.tr("映射复核", "Observations"), d.tr("未完整检查", "Incomplete")} {
			ui.Radio(c.Key(i), &d.processFilter, i, label)
		}
	}).Row().Wrap().Gap(14)
	n := 0
	for _, item := range v.Rows {
		if d.processFilter == 1 && item.Signature == "" || d.processFilter == 2 && !item.Notable() || d.processFilter == 3 && item.Problem == "" {
			continue
		}
		id := fmt.Sprintf("PID %d  ·  UID %d", item.PID, item.UID)
		if !matchesText(d.processQuery, item.Name, item.Image, id, item.Signature, item.Problem) {
			continue
		}
		n++
		panel(c.Key(item.PID)).Gap(9).Children(func() {
			ui.Row(c).Gap(12).Wrap().Children(func() {
				ui.Text(c, item.Name).Bold().Selectable()
				hint(c, id).Selectable()
				ui.Spacer(c)
				switch {
				case item.Signature != "":
					ui.Text(c, item.Signature).TextColor(red).Bold().Selectable()
				case item.Scanned:
					hint(c, d.tr("主映像未命中", "No main image match")).TextColor(accent)
				default:
					hint(c, d.tr("无映像扫描结论", "No main image verdict"))
				}
			})
			if item.Image != "" {
				hint(c, item.Image).Selectable()
			}
			var flags []string
			if item.MemoryImage {
				flags = append(flags, d.tr("内存主映像", "Memory-backed image"))
			}
			if item.Unlinked {
				flags = append(flags, d.tr("主程序已删除", "Unlinked image"))
			}
			for _, m := range []struct {
				name  string
				count int
			}{{d.tr("可写且可执行", "Writable executable"), item.Writable}, {d.tr("匿名可执行", "Anonymous executable"), item.Anonymous}, {d.tr("内存文件映射", "Memory-backed"), item.MemoryFiles}, {d.tr("已删除映射", "Deleted"), item.Deleted}} {
				if m.count > 0 {
					flags = append(flags, fmt.Sprintf("%s × %d", m.name, m.count))
				}
			}
			if len(flags) > 0 {
				ui.Text(c, strings.Join(flags, "  ·  ")).TextColor(amber)
			}
			if item.Problem != "" {
				hint(c, item.Problem).Selectable()
			}
		})
	}
	if n == 0 {
		hint(c, d.tr("没有匹配的明细", "No matching rows"))
	}
}
