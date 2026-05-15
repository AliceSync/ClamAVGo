// i18n.go —— 配置指令的多语言注解。
//
// 设计原则：
// - 每条注解都对照 clamd.conf.sample / freshclam.conf.sample 中的英文原版说明撰写，
//   严格保持语义一致，不作扭曲性增删。
// - 当前覆盖：zh-CN（简体中文），en-US 直接复用 .sample 文件中的英文原文。
// - 后续可在 `directiveTranslations` 中追加任意语种。
package main

// directiveTranslations[lang][directiveName] = 翻译文本。
// "en-US" 留空 —— 前端拿到时如果语言是 en-US，直接展示从 .sample 提取出的英文原文即可。
var directiveTranslations = map[string]map[string]string{
	"zh-CN": mergeMaps(clamdZH, freshclamZH),
}

func mergeMaps(maps ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, m := range maps {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

// lookupDirectiveTranslation 在指定语言下查找指令译文。空字符串表示无翻译，
// 前端应回落到 English（直接来自 .sample 原文）。
func lookupDirectiveTranslation(lang, name string) string {
	if m, ok := directiveTranslations[lang]; ok {
		return m[name]
	}
	return ""
}

// =============================================================================
// clamd.conf —— 全部 130 个指令的中文说明
// =============================================================================
var clamdZH = map[string]string{
	// --- 日志 ---
	"LogFile":               "启用日志输出的日志文件路径。LogFile 必须对运行 clamd 的用户可写，且必须是绝对路径。",
	"LogFileUnlock":         "默认情况下日志文件会被加写锁（防止同一台机器同时跑多个 clamd 实例）。本选项关闭日志锁。",
	"LogFileMaxSize":        "日志文件的最大大小。0 表示不限。可用 'M'/'m' (1M=1048576B) 或 'K'/'k' (1K=1024B) 后缀；纯数字按字节计。一旦启用本项，日志轮转 (LogRotate) 总是生效。",
	"LogTime":               "在每条日志消息中加入时间戳。",
	"LogClean":              "把判定为干净的文件也记入日志。利于调试，但会显著增加日志体积。",
	"LogSyslog":             "使用系统 syslog（可与 LogFile 并存）。",
	"LogFacility":           "syslog 消息的 facility 类型，名称请参考 syslog(3) 手册。",
	"LogVerbose":            "启用更详细的日志输出。",
	"LogRotate":             "启用日志轮转。一旦 LogFileMaxSize 启用，本项总是生效。",
	"PreludeEnable":         "启用 Prelude（SIEM）输出。",
	"PreludeAnalyzerName":   "Prelude 中 prelude-admin 显示的分析器名称。",
	"ExtendedDetectionInfo": "命中时除病毒名外，附加记录被感染文件的额外信息（大小、哈希）。",

	// --- 进程与路径 ---
	"PidFile":             "保存监听守护进程的 PID 的文件。若 clamd 由 root 启动，则该文件属 root；建议把所在目录也设为 root 拥有，防止他人篡改。",
	"TemporaryDirectory":  "全局临时目录路径（可选）。默认依系统而定，通常是 /tmp 或 /var/tmp。",
	"DatabaseDirectory":   "病毒库目录的路径。默认值由编译时安装选项决定。",
	"CVDCertsDirectory":   "用于验证 CVD 数字签名的 CA 证书目录。",
	"FIPSCryptoHashLimits": "施加类 FIPS 的加密哈希限制：禁用 MD5/SHA1 误报签名，要求用 .sign 文件验证 CVD 真实性。",
	"OfficialDatabaseOnly": "仅加载 ClamAV 项目官方发布的签名。",
	"FailIfCvdOlderThan":   "若病毒库的版本日期早于指定天数，启动时以非零退出码返回。",

	// --- 监听 / 协议 ---
	"LocalSocket":              "本地 UNIX 套接字路径，clamd 在此监听 clamdscan 等客户端的请求。",
	"LocalSocketGroup":         "本地套接字的属组。",
	"LocalSocketMode":          "本地套接字的访问权限（八进制 mode）。",
	"FixStaleSocket":           "异常退出后启动时，先清理残留的旧套接字。",
	"TCPSocket":                "TCP 监听端口。",
	"TCPAddr":                  "TCP 监听绑定的地址。默认绑定 INADDR_ANY（不建议）。可重复出现以监听多个 IP，支持 IPv6。",
	"EnableShutdownCommand":    "允许通过协议发送 SHUTDOWN 命令停止 clamd。关闭可提高安全性。",
	"EnableReloadCommand":      "允许通过协议发送 RELOAD 命令重载病毒库。",
	"EnableStatsCommand":       "允许通过协议发送 STATS 命令查询统计信息。",
	"EnableVersionCommand":     "允许通过协议查询版本信息。",
	"MaxConnectionQueueLength": "待处理连接队列的最大长度。",
	"StreamMaxLength":          "INSTREAM/STREAM 命令接受的最大数据长度。值应与 MTA 的最大附件限制相当。",
	"StreamMinPort":            "STREAM 命令使用的端口范围下界。",
	"StreamMaxPort":            "STREAM 命令使用的端口范围上界。",

	// --- 线程 / 超时 ---
	"MaxThreads":         "同时运行的扫描线程数上限。",
	"ReadTimeout":        "从客户端 socket 读取数据的超时（秒）。",
	"CommandReadTimeout": "客户端连接后必须在该时间内发送首条命令，否则超时（秒）。",
	"SendBufTimeout":     "发送缓冲区已满时的等待时间（毫秒）。值不应过大，防止 clamd 挂起。",
	"MaxQueue":           "排队作业的最大数量（含正在处理的）。建议至少为 MaxThreads 的两倍；过大可能耗尽文件描述符。",
	"IdleTimeout":        "等待新作业的超时（秒）。",

	// --- 扫描范围 ---
	"ExcludePath":              "扫描时排除匹配此正则的路径。可重复出现以指定多个模式。",
	"MaxDirectoryRecursion":    "目录最大递归深度。",
	"FollowDirectorySymlinks":  "跟随目录的符号链接。",
	"FollowFileSymlinks":       "跟随普通文件的符号链接。",
	"CrossFilesystems":         "跨文件系统扫描。",
	"SelfCheck":                "执行病毒库自检（重载等）的间隔（秒）。",
	"ConcurrentDatabaseReload": "启用非阻塞（并发）病毒库重载：临时加载第二个引擎用于新扫描，旧引擎在所有已开始的扫描完成后释放。此特性更耗内存。",
	"VirusEvent":               "命中病毒时执行的命令。可通过环境变量 CLAM_VIRUSEVENT_FILENAME / CLAM_VIRUSEVENT_VIRUSNAME 获取文件名与病毒名；命令字符串中的 '%v' 也会被替换为病毒名。出于注入安全考虑，'%f' 已被禁用。",
	"User":                     "降权运行身份（要求 clamd 由 root 启动方有效）。",
	"ExitOnOOM":                "当 libclamav 报告内存不足时让守护进程直接退出。",
	"Foreground":               "不 fork 到后台，前台运行。",
	"Debug":                    "启用 libclamav 调试消息。",
	"LeaveTemporaryFiles":      "不删除临时文件（用于调试）。",
	"GenerateMetadataJson":     "记录被扫描文件的元数据。Debug 开启时扫描完成后会打印 JSON；LeaveTemporaryFiles 开启时会在临时目录写出 metadata.json。",
	"JsonStoreHTMLURIs":        "把 HTML 文件中提取到的 URI 存入 JSON 元数据的 'URIs' 数组。需先启用 GenerateMetadataJson。",
	"JsonStorePDFURIs":         "把 PDF 文件中提取到的 URI 存入 JSON 元数据的 'URIs' 数组。需先启用 GenerateMetadataJson。",
	"JsonStoreExtraHashes":     "在 SHA2-256 之外，额外计算 MD5 与 SHA1 哈希并存入 JSON 元数据。需先启用 GenerateMetadataJson。",
	"AllowAllMatchScan":        "允许使用 ALLMATCHSCAN 命令。设为 no 则拒绝任何 ALLMATCHSCAN 请求。",
	"DetectPUA":                "检测潜在不需要的应用（PUA）。",
	"ExcludePUA":               "排除某一类 PUA。可重复出现。类别清单见官方 clamav-faq。",
	"IncludePUA":               "仅检测特定类别的 PUA。可重复出现。",
	"ForceToDisk":              "对内存内或嵌套映射的扫描，强制把内容写入磁盘。配合 LeaveTemporaryFiles 时可保留更多数据。",
	"DisableCache":             "禁用扫描结果缓存。默认引擎会对未命中也不超限的文件缓存其 MD5；禁用后大规模扫描的性能会下降。",
	"CacheSize":                "缓存可存储条目数。值应为平方数（否则向上取整到最近平方数）。",
	"HeuristicAlerts":          "启用基于启发式的告警。对于复杂恶意软件、图像文件中的漏洞等异常模式，ClamAV 用专用算法识别可疑行为。",
	"HeuristicScanPrecedence":  "启用后，启发式扫描一旦检出可疑（如钓鱼），立即中止扫描，节省 CPU。关闭时启发式检测仅在扫描结尾汇报；若同一压缩包内既含启发式可疑文件又含真实恶意，会优先报告真实恶意。希望区分处理 'Heuristics.*' 与真实恶意时建议关闭。",

	// --- 启发式告警 ---
	"AlertBrokenExecutables":     "尝试检测结构损坏的可执行文件（PE/ELF），命中时报 Broken.Executable 启发式签名。",
	"AlertBrokenMedia":           "尝试检测损坏的媒体文件（JPEG/TIFF/PNG/GIF），命中时报 Broken.Media 启发式签名。",
	"AlertEncrypted":             "对加密的压缩包与文档（zip/7z/rar/pdf 等）触发告警。",
	"AlertEncryptedArchive":      "仅对加密的压缩包（zip/7z/rar）触发告警。",
	"AlertEncryptedDoc":          "仅对加密的文档（pdf）触发告警。",
	"AlertOLE2Macros":            "对未被签名识别但含 VBA 宏的 OLE2 文档，标记为 Heuristics.OLE2.ContainsMacros。",
	"AlertPhishingSSLMismatch":   "对显示文本与实际 SSL 域名不匹配的 URL 触发告警，即便该 URL 未入库。可能产生误报。",
	"AlertPhishingCloak":         "对 URL 隐藏式钓鱼触发告警，即便该 URL 未入库。可能产生误报。",
	"AlertPartitionIntersection": "DMG 原始磁盘镜像中分区相互重叠时触发告警。",

	// --- 可执行 / 文档 / 媒体 ---
	"ScanPE":            "扫描 PE（Windows 32/64 位可执行）。关闭后仍扫描原文件，但无加壳还原（UPX/FSG/Petite）等深度分析。",
	"DisableCertCheck":  "关闭 PE Authenticode 数字签名校验。默认在文件被判定为病毒时还会比对证书链：可信链且不命中吊销证书则标记为可信；命中吊销则维持病毒判定。",
	"ScanELF":           "扫描 ELF（UN*X 可执行）。关闭后仍扫描原文件，但无深度分析。",
	"ScanOLE2":          "扫描 OLE2（Microsoft Office、msi 等）。关闭后仍扫描原文件但无附加处理。",
	"ScanPDF":           "扫描 PDF 内部。关闭后仍扫描原文件但不解码。",
	"ScanSWF":           "扫描 SWF (Flash)。关闭后仍扫描原文件但不解码。",
	"ScanXMLDOCS":       "扫描 libclamav 支持的 XML 类文档（如 Office 新格式）。",
	"ScanHWP3":          "扫描 HWP3（韩文办公文档）。",
	"ScanOneNote":       "扫描 OneNote 文件。",
	"ScanImage":         "扫描图像/图形文件。",
	"ScanImageFuzzyHash": "启用图像模糊哈希检测；签名通常通过图像识别嵌入到其他文件中的图片。关闭可能使部分文件不再被识别。",

	// --- 邮件 / 钓鱼 ---
	"ScanMail":            "启用内置邮件扫描器。关闭后仍扫描原文件但不解析其中的消息/附件。",
	"ScanPartialMessages": "扫描跨多封邮件的 RFC1341 分片消息。需定期清理 $TemporaryDirectory/clamav-partial。警告：可能让系统暴露在拒绝服务攻击下，繁忙服务器请勿启用。",
	"PhishingSignatures":  "启用钓鱼检测：HTML.Phishing 与 Email.Phishing NDB 签名。",
	"PhishingScanURLs":    "通过 WDB/PDB 签名分析邮件中的 URL 来检测钓鱼。",

	// --- DLP ---
	"StructuredDataDetection":      "启用 DLP（数据丢失防护）模块。",
	"StructuredMinCreditCardCount": "DLP 视为命中所需的最少信用卡号数量。",
	"StructuredCCOnly":             "仅搜索有效信用卡号；不搜索借记卡和 Private Label。",
	"StructuredMinSSNCount":        "DLP 视为命中所需的最少社保号 (SSN) 数量。",
	"StructuredSSNFormatNormal":    "DLP 搜索 xxx-yy-zzzz 形式（带连字符）的有效 SSN。",
	"StructuredSSNFormatStripped":  "DLP 搜索 xxxyyzzzz 形式（去分隔符）的有效 SSN。",

	// --- HTML / 归档 ---
	"ScanHTML":    "执行 HTML 归一化并解密 MS Script Encoder 编码。关闭后仍扫描原文件但无附加处理。",
	"ScanArchive": "扫描压缩包与压缩文件内部。关闭后仍扫描原文件但不解包。",

	// --- 限制（保护系统） ---
	"MaxScanTime":        "单次扫描所允许的最长时间（毫秒）。当前版本仅影响 ZIP 归档。0 = 不限制。禁用或调得过高可能让特定文件锁住扫描线程，导致拒绝服务。",
	"MaxScanSize":        "单次扫描中累计读取数据上限。归档/容器会递归展开后累计。0 = 不限。设过高有严重风险。",
	"MaxFileSize":        "超过该尺寸的文件不再扫描，对输入文件和容器内文件都生效。0 = 不限。受限于设计，当前 ClamAV 无法扫描 > 2GB 的文件。",
	"MaxRecursion":       "归档递归扫描的最大深度（如 ZIP 内含 RAR）。设过高有严重风险。最大 100，默认 17。",
	"MaxFiles":           "归档/文档/容器内允许扫描的最大文件数。0 = 不限。设过高有严重风险。",
	"MaxEmbeddedPE":      "用于嵌入 PE 检测的文件大小上限。超过则跳过该附加分析步骤。",
	"MaxHTMLNormalize":   "HTML 归一化处理的最大文件大小。超过则不归一化也不扫描。",
	"MaxHTMLNoTags":      "去标签后 HTML 扫描的最大大小。超过则不扫描。",
	"MaxScriptNormalize": "脚本归一化处理的最大文件大小。超过则不归一化也不扫描。",
	"MaxZipTypeRcg":      "对 ZIP 文件再次进行类型识别（潜在 PE 重判定）的最大大小。",
	"MaxPartitions":      "原始磁盘镜像中最多扫描的分区数。超过则只扫描前 N 个分区。负值不允许。",
	"MaxIconsPE":         "PE 文件中处理的图标数量上限（启发式所用）。负值不允许。",
	"MaxRecHWP3":         "HWP3 解析中允许的最大递归调用次数。超过则终止 HWP3 解析并告警用户。",
	"PCREMatchLimit":     "一次正则匹配中 PCRE match 函数的调用次数上限。超过则终止该次匹配并告警，但扫描继续。",
	"PCRERecMatchLimit":  "一次正则匹配中 PCRE match 的递归调用上限。超过则终止该次匹配并告警，但扫描继续。",
	"PCREMaxFileSize":    "对 PCRE 子签名应用的最大文件大小。超过则跳过 PCRE 子签名（除非该子签名被限制在更小缓冲）。0 = 不限。设过高对性能影响显著。",
	"AlertExceedsMax":    "启用后，超过 MaxFileSize / MaxScanSize / MaxRecursion 限制的文件会用 'Heuristics.Limits.Exceeded' 开头的病毒名标记。",

	// --- On-Access (clamonacc) ---
	"OnAccessMaxFileSize":    "On-Access 扫描中超过该体积的文件不再扫描。0 = 不限。",
	"OnAccessMaxThreads":     "On-Access 线程池启动时分配的扫描线程数上限。为避免 clamonacc 占满 clamd 资源，应低于 clamd 的 MaxThreads。",
	"OnAccessDisableDDD":     "关闭动态目录探测 (DDD)。DDD 允许递归监控包含路径。",
	"OnAccessIncludePath":    "On-Access 包含监控的路径（其内全部文件参与扫描）。可重复出现，每个目录一行。",
	"OnAccessExcludePath":    "On-Access 排除路径。其所有子目录也排除。",
	"OnAccessPrevention":     "改变 fanotify 阻塞行为：关闭时 fanotify 仅在命中病毒时通知，不实际阻塞文件操作。",
	"OnAccessDenyOnError":    "在启用 prevention 时，扫描出错则拒绝该次访问事件。默认关闭以避免误伤系统。",
	"OnAccessExtraScanning":  "对新建或移动的文件/目录额外执行扫描和通知。依赖 DDD。",
	"OnAccessMountPath":      "要监控的挂载点。指定后会监控该挂载点（或包含该路径的挂载点）的全部 mount。一旦使用本项，则禁用 DDD 系统及其相关选项；本模式仅做判定不做阻断（明确禁用 prevention 以避免常见致命误配置，如对 '/' 启用 prevention 而未排除关键目录）。可多次使用。",
	"OnAccessExcludeRootUID": "On-Access 排除 root UID (0)：root 进程访问任何文件均不会触发扫描或拒绝事件。注意：若 clamd 无法获知触发进程的 UID（如 OnAccessPrevention 未启用且进程已退出），仍会执行扫描。",
	"OnAccessExcludeUID":     "On-Access 排除指定 UID。可重复出现。任意一行使用 0 会完全禁用本项；排除 root UID 请用 OnAccessExcludeRootUID。同样存在 UID 难以确认时的兜底扫描行为。",
	"OnAccessExcludeUname":   "通过用户名排除 On-Access 客户端的扫描事件。可重复出现。与 OnAccessExcludeUID 存在相同的竞态局限。",
	"OnAccessRetryAttempts":  "On-Access 客户端因连接等问题失败时的重试次数。",

	// --- Bytecode ---
	"Bytecode":         "从病毒库加载字节码签名。强烈建议保持开启，否则会漏掉很多新病毒的检测。",
	"BytecodeSecurity": "字节码安全等级。None = 完全无防护，仅用于调试，禁用于生产，且仅在 --enable-debug 构建中可用；TrustSigned = 信任来自已签名 .c[lv]d 文件的字节码，对其他来源插入运行时安全检查；Paranoid = 任何字节码都不信任，全部插入运行时检查。推荐 TrustSigned —— .cvd 内的字节码本身已带这些检查。默认仅加载已签名字节码，除非用 --enable-debug 构建。",
	"BytecodeUnsigned": "允许加载来自非数字签名的 .c[lv]d 文件之外的字节码。警告：永远不要运行来源不明的字节码签名，否则可能导致任意代码执行。",
}

// =============================================================================
// freshclam.conf —— 全部 38 个指令的中文说明
// =============================================================================
var freshclamZH = map[string]string{
	"DatabaseDirectory":    "病毒库存放目录。警告：必须与 clamd.conf 设置一致；必须是已存在的绝对路径，freshclam 可写，clamd/clamscan 可读。",
	"CVDCertsDirectory":    "用于验证 CVD 数字签名的 CA 证书目录。警告：必须与 clamd.conf 设置一致；必须是已存在的绝对路径，可被 freshclam/clamd/clamscan/sigtool 读取。",
	"FIPSCryptoHashLimits": "施加类 FIPS 的加密哈希限制：禁用 MD5/SHA1 误报签名，要求用 .sign 文件验证 CVD 真实性。",
	"UpdateLogFile":        "日志文件路径。请确保该文件具有合适的权限。",
	"LogFileMaxSize":       "日志文件的最大大小。0 表示不限。可用 'M'/'m' (MiB) 或 'K'/'k' (KiB) 后缀；纯数字按字节计。一旦启用本项，日志轮转 (LogRotate) 总是生效。",
	"LogTime":              "在每条日志消息中加入时间戳。",
	"LogVerbose":           "启用更详细的日志输出。",
	"LogSyslog":            "使用系统 syslog（可与 UpdateLogFile 并存）。",
	"LogFacility":          "syslog 消息的 facility 类型，名称请参考 syslog(3) 手册。",
	"LogRotate":            "启用日志轮转。一旦 LogFileMaxSize 启用，本项总是生效。",
	"PidFile":              "守护模式下，把进程 PID 写入指定文件。需要用 --daemon (-d) 启动 freshclam 才生效。若由 root 启动，该文件属 root；建议同目录也属 root。",
	"DatabaseOwner":        "默认 freshclam 启动后会降权切换到 'clamav' 用户。本项可修改数据库属主。",
	"DNSDatabaseInfo":      "用 DNS TXT 记录验证病毒库版本与软件版本。本项可指定备用验证域。警告：除非你在配置自有验证域，否则不要修改。",
	"DatabaseMirror":       "病毒库下载主域。database.clamav.net 是当前的全球主域，通过 CloudFlare CDN 自动定向最近节点。旧的 db.XY.clamav.net 域名会被 freshclam 自动重写为 database.clamav.net。",
	"MaxAttempts":          "每个镜像放弃前最多重试的次数。",
	"ScriptedUpdates":      "启用脚本式（增量）更新。强烈建议保持开启。",
	"CompressLocalDatabase": "本地 .cld 数据库默认不压缩以加快处理。开启本项后下一次更新生效，会启用压缩。",
	"DatabaseCustomURL":    "通过自定义 URL 提供数据库文件。可重复出现。支持 http(s)://、ftp(s)://、file:// 三类协议。",
	"PrivateMirror":        "把 freshclam 指向私有镜像。一旦设置 PrivateMirror，freshclam 不再用 DNS 检测库版本，而是用 If-Modified-Since 或直接比对远端文件头。每个库 freshclam 先尝试下载 CLD，失败再尝试 CVD。本项会覆盖 DatabaseMirror、DNSDatabaseInfo 与 ScriptedUpdates。可重复出现以指定备用镜像。",
	"Checks":               "每天检查更新的次数。",
	"HTTPProxyServer":      "代理服务器。可在地址前加 [scheme]:// 指定类型：http://（默认）、https://（OpenSSL/GnuTLS/NSS 7.52+）、socks4://、socks4a://（代理解析主机名）、socks5://、socks5h://（代理解析主机名）。",
	"HTTPProxyPort":        "代理服务器端口。",
	"HTTPProxyUsername":    "代理认证用户名。",
	"HTTPProxyPassword":    "代理认证密码。",
	"HTTPUserAgent":        "自定义 User-Agent 头，用于绕过 User-Agent 过滤的防火墙/代理。注意：自 ClamAV 0.103.3 起，此设置不能用于 clamav.net 官方 CDN，只能用于私有镜像。",
	"LocalIPAddress":       "用此 IP 作为下载病毒库时的客户端地址。适用于多网卡主机。",
	"NotifyClamd":          "更新成功后向 clamd 发送 RELOAD 命令。需提供 clamd.conf 路径。",
	"OnUpdateExecute":      "更新成功后执行的命令。命令字符串中可用 'EXIT_1' 强制 freshclam 在成功更新后返回退出码 1。",
	"OnErrorExecute":       "更新失败后执行的命令。",
	"OnOutdatedExecute":    "当 freshclam 报告版本已过期时执行的命令。命令字符串中的 '%v' 会被替换为新版本号。",
	"Foreground":           "不 fork 到后台，前台运行。",
	"Debug":                "启用 libclamav 调试消息。",
	"ConnectTimeout":       "连接病毒库服务器的超时（秒）。",
	"ReceiveTimeout":       "从病毒库服务器接收数据的超时（秒）。0 表示无超时。",
	"TestDatabases":        "启用后，freshclam 会先把新库加载到内存中，确保 libclamav 能正确处理，再替换旧库。提示：本特性占用较多 RAM。若内存不足且更新期间在跑 ClamD 或 ClamScan，可能需要设为 no。",
	"Bytecode":             "下载 bytecode.cvd，包含额外的检测机制与引擎增强。",
	"ExtraDatabase":        "下载额外的可选签名数据库（opt-in）。可重复出现。",
	"ExcludeDatabase":      "排除某个标准签名库（opt-out）。可重复出现。",
}
