package desktop

import (
	"fmt"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/clamav"
)

const (
	formatTab = iota
	limitsTab
	detectionTab
	alertTab
	parserTab
	privacyTab
)

var scanLabels = map[string]struct {
	tab    int
	zh, en string
}{
	"scan-archive":                 {formatTab, "扫描压缩包", "Archives"},
	"scan-mail":                    {formatTab, "电子邮件", "Email"},
	"scan-ole2":                    {formatTab, "Office / OLE2", "Office / OLE2"},
	"scan-pdf":                     {formatTab, "PDF", "PDF"},
	"scan-html":                    {formatTab, "HTML", "HTML"},
	"scan-pe":                      {formatTab, "Windows PE", "Windows PE"},
	"scan-elf":                     {formatTab, "Linux ELF", "Linux ELF"},
	"scan-xmldocs":                 {formatTab, "XML 文档", "XML documents"},
	"scan-onenote":                 {formatTab, "OneNote", "OneNote"},
	"scan-swf":                     {formatTab, "Flash / SWF", "Flash / SWF"},
	"scan-hwp3":                    {formatTab, "HWP3", "HWP3"},
	"scan-image":                   {formatTab, "图片", "Images"},
	"scan-image-fuzzy-hash":        {formatTab, "图片模糊哈希", "Image fuzzy hashes"},
	"normalize":                    {formatTab, "规范化脚本与文本", "Normalize scripts and text"},
	"detect-pua":                   {detectionTab, "潜在不受欢迎的应用", "Potentially unwanted apps"},
	"allmatch":                     {detectionTab, "查找同一文件的全部命中", "All matches per file"},
	"bytecode":                     {detectionTab, "签名字节码", "Signed bytecode"},
	"heuristic-scan-precedence":    {detectionTab, "启发式命中后提前停止", "Stop on heuristic detection"},
	"phishing-sigs":                {detectionTab, "邮件钓鱼特征", "Phishing signatures"},
	"phishing-scan-urls":           {detectionTab, "钓鱼网址识别", "Phishing URLs"},
	"disable-cache":                {detectionTab, "禁用扫描缓存", "Disable scan cache"},
	"alert-encrypted":              {alertTab, "提示所有加密文件", "All encrypted files"},
	"alert-encrypted-archive":      {alertTab, "加密压缩包", "Encrypted archives"},
	"alert-encrypted-doc":          {alertTab, "加密文档", "Encrypted documents"},
	"alert-macros":                 {alertTab, "Office VBA 宏", "Office VBA macros"},
	"alert-broken":                 {alertTab, "损坏的可执行文件", "Broken executables"},
	"alert-broken-media":           {alertTab, "损坏的图片", "Broken images"},
	"alert-phishing-ssl":           {alertTab, "链接加密方式不符", "Mismatched HTTPS links"},
	"alert-phishing-cloak":         {alertTab, "伪装链接", "Cloaked links"},
	"alert-partition-intersection": {alertTab, "磁盘镜像分区重叠", "Overlapping DMG partitions"},
	"detect-structured":            {privacyTab, "检测银行卡号与美国社保号", "Detect payment cards and US SSNs"},
	"structured-cc-mode":           {privacyTab, "银行卡仅检测信用卡", "Credit cards only"},
	"max-filesize":                 {limitsTab, "单文件上限", "File size"},
	"max-scansize":                 {limitsTab, "含解包内容总量", "Total per file"},
	"max-files":                    {limitsTab, "容器内文件数", "Files per container"},
	"max-recursion":                {limitsTab, "嵌套解包层数", "Archive depth"},
	"max-dir-recursion":            {limitsTab, "目录层数", "Directory depth"},
	"max-scantime":                 {limitsTab, "单文件时限", "Seconds per file"},
	"bytecode-timeout":             {parserTab, "字节码超时", "Bytecode timeout"},
	"max-embeddedpe":               {parserTab, "嵌入式 PE", "Embedded PE"},
	"max-htmlnormalize":            {parserTab, "HTML 规范化", "Normalize HTML"},
	"max-htmlnotags":               {parserTab, "无标签 HTML", "Stripped HTML"},
	"max-scriptnormalize":          {parserTab, "脚本规范化", "Normalize scripts"},
	"max-ziptypercg":               {parserTab, "ZIP 类型识别", "ZIP type check"},
	"max-partitions":               {parserTab, "磁盘分区数", "Disk partitions"},
	"max-iconspe":                  {parserTab, "PE 图标数", "PE icons"},
	"max-rechwp3":                  {parserTab, "HWP3 递归层数", "HWP3 depth"},
	"pcre-match-limit":             {parserTab, "正则匹配次数", "PCRE matches"},
	"pcre-recmatch-limit":          {parserTab, "正则递归次数", "PCRE recursion"},
	"pcre-max-filesize":            {parserTab, "正则文件大小", "PCRE file size"},
	"structured-cc-count":          {privacyTab, "银行卡号最少数量", "Min. card count"},
	"structured-ssn-count":         {privacyTab, "社保号最少数量", "Min. SSN count"},
	"structured-ssn-format":        {privacyTab, "社保号格式", "SSN format"},
}

func (d *desktop) advancedView(c *ui.Context) {
	cfg := d.cfg
	p := &cfg.ScanPolicy
	defaults := clamav.DefaultPolicy()
	caps := d.Options
	if cfg.Admin {
		caps = d.SystemOptions
	}
	panel(c).Gap(12).Children(func() {
		ui.Row(c).Gap(10).Children(func() {
			if withIcon(c, settingsIcon, d.tr("高级选项", "Advanced")) {
				d.advanced = !d.advanced
			}
			desc := d.tr("默认扫描规则", "Default rules")
			if *p != defaults {
				desc = d.tr("已自定义扫描规则", "Custom rules")
			}
			if p.MaxFileMiB > 0 {
				desc += fmt.Sprintf(d.tr(" · 单文件 %d MiB", " · %d MiB per file"), p.MaxFileMiB)
			}
			hint(c, desc).Grow(1)
			if d.advanced {
				if ui.Button(c, d.tr("恢复默认值", "Reset defaults")).Clicked() {
					*p = defaults
				}
			} else if ui.Button(c, d.tr("展开", "Show")).Clicked() {
				d.advanced = true
			}
		})
		if !d.advanced {
			return
		}
		ui.Tabs(c, &d.advancedTab, d.tr("文件格式", "Formats"), d.tr("扫描限制", "Limits"), d.tr("检测", "Detection"), d.tr("告警", "Alerts"), d.tr("解析限制", "Parsers"), d.tr("敏感信息", "Data"))
		ui.Column(c.Key(d.advancedTab)).Gap(10).Children(func() {
			if flag := p.Unsupported(caps); flag != "" {
				hint(c, d.tr("此引擎不支持已保存的选项，请恢复默认值。 ", "Reset defaults to remove an unsupported option. ")+flag).TextColor(amber)
			}
			if d.advancedTab == limitsTab || d.advancedTab == parserTab {
				info := d.tr("填 0 使用默认值。上限越高，扫描可能越慢、越占内存。", "Zero keeps engine defaults. Larger limits may require more time and memory.")
				hint(c, info)
			}
			if d.advancedTab == privacyTab {
				hint(c, d.tr("匹配敏感信息只表示文件可能含有这些数据，不能据此判断感染。", "A data match indicates potential sensitive content, not necessarily an infection."))
			}
			ui.Row(c).Gap(15).Wrap().Children(func() {
				for _, opt := range p.Switches() {
					label := scanLabels[opt.Name]
					if label.tab != d.advancedTab || len(caps) > 0 && !caps[opt.Name] {
						continue
					}
					disable := opt.Name == "structured-cc-mode" && !p.Structured || (opt.Name == "alert-encrypted-archive" || opt.Name == "alert-encrypted-doc") && p.Encrypted || opt.Name == "scan-image-fuzzy-hash" && !p.Images
					ui.Checkbox(c.Key(opt.Name), opt.Value, d.tr(label.zh, label.en)).Disabled(disable).Tooltip("--" + opt.Name)
				}
			})
			if d.advancedTab == limitsTab || d.advancedTab == parserTab || d.advancedTab == privacyTab {
				d.limitControls(c, p, caps)
			}
			switch d.advancedTab {
			case formatTab:
				hint(c, d.tr("关闭格式解析可能漏检嵌入内容。", "Turning off parsers can miss embedded content."))
			case detectionTab:
				if p.AllMatches && p.HeuristicFirst {
					hint(c, d.tr("启发式命中后提前停止可能使部分匹配无法显示。", "Stopping on a heuristic detection may omit other matches.")).TextColor(amber)
				}
			case alertTab:
				hint(c, d.tr("风险提示可能涉及正常文件，隔离前请核实。超出扫描限制的项目始终单独显示。", "Review alerts before quarantine. Files exceeding engine limits are listed separately."))
			case limitsTab:
				if p.MaxScanMiB > 0 && p.MaxScanMiB < p.MaxFileMiB {
					hint(c, d.tr("累计上限小于单文件上限，请调整后再扫描。", "Set the total size limit at least as high as the per-file limit.")).TextColor(amber)
				} else if p.ScanSize() > 0 {
					hint(c, fmt.Sprintf(d.tr("实际累计上限 %d MiB，包含原文件和解包内容。", "Effective per-file limit including extracted content is %d MiB."), p.ScanSize()))
				}
				hint(c, d.tr("目录深度默认 256 层。设置时限可能使引擎提前跳过内容。", "Directory depth defaults to 256. Time limits may skip content."))
			case privacyTab:
				hint(c, d.tr("格式 0 为标准社保号，1 为纯数字，2 为两者。数量 0 使用引擎默认值。", "SSN format 0 uses separators, 1 uses digits, 2 accepts both. Zero counts use engine defaults."))
			}
			msg := d.tr("自动保存。手动扫描使用独立引擎，实时防护沿用自己的规则。", "Saved automatically. Manual scans use clamscan. Protection uses its own rules.")
			if d.mode().daemon && *p == defaults {
				msg = d.tr("默认规则下使用本机扫描服务。更改选项后自动使用独立引擎，不修改系统服务。", "Default rules use the local service. Custom rules use clamscan without changing the service.")
			}
			hint(c, msg)
		})
		if *p != d.cfg.ScanPolicy {
			d.save(cfg)
		}
	})
}

func (d *desktop) limitControls(c *ui.Context, p *clamav.Policy, caps clamav.Capabilities) {
	w, _ := c.Size()
	cols := 2
	if w < 990 {
		cols = 1
	}
	var limits []clamav.Limit
	for _, lim := range p.Limits() {
		if scanLabels[lim.Name].tab == d.advancedTab && (len(caps) == 0 || caps[lim.Name]) {
			limits = append(limits, lim)
		}
	}
	for i := 0; i < len(limits); i += cols {
		ui.Row(c.Key(i)).Gap(20).Children(func() {
			for _, lim := range limits[i:min(i+cols, len(limits))] {
				label := scanLabels[lim.Name]
				name := d.tr(label.zh, label.en)
				unit := lim.Unit
				if unit == "M" {
					unit = "MiB"
				}
				ui.Row(c.Key(lim.Name)).Gap(6).Grow(1).Basis(0).MinWidth(0).Children(func() {
					ui.Text(c, name).FontSize(13).Grow(1).Tooltip(fmt.Sprintf("--%s  ·  0–%d %s", lim.Name, lim.Max, unit))
					n := float64(*lim.Value)
					ui.NumberInput(c, &n, 0, float64(lim.Max), 1).Label(name).Width(146).Disabled(d.advancedTab == privacyTab && !p.Structured)
					*lim.Value = int(n)
					hint(c, unit).Width(30)
				})
			}
			if len(limits)-i < cols {
				ui.Spacer(c).Grow(1).Basis(0)
			}
		})
	}
}
