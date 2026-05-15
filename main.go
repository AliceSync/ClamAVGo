// clamav-gui —— ClamAV 本地化图形控制台。
// 单文件 Go 后端，零第三方依赖：嵌入静态资源，提供 HTTP API + SSE 实时流。
package main

import (
	"bufio"
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

//go:embed web/*
var webFS embed.FS

//go:embed clamd.conf.sample freshclam.conf.sample
var sampleFS embed.FS

// embeddedSample 取嵌入二进制的 .sample 模板（来源于开发目录）。
// 这样即使系统未安装样本文件，配置编辑器也能完整呈现 130+ 个指令。
func embeddedSample(name string) string {
	if b, err := sampleFS.ReadFile(name); err == nil {
		return string(b)
	}
	return ""
}

// =============================================================================
// 通用工具
// =============================================================================

// ANSI 转义匹配 —— CSI / OSC / 单字符控制序列。
var ansiRE = regexp.MustCompile(`\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07]*\x07|\x1b[=>78NMcDEHM]`)

// stripAnsi 去除字符串中的全部 ANSI 控制码。
func stripAnsi(s string) string { return ansiRE.ReplaceAllString(s, "") }

// writeJSON 以 JSON 形式回应。
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeErr 以 JSON 形式回应错误。
func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// moveFile 跨设备移动文件（rename 失败时回落到 copy+remove）。
func moveFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	out.Close()
	return os.Remove(src)
}

// newID 生成单调递增的任务 ID。
func newID() string {
	return time.Now().UTC().Format("20060102T150405.000000000")
}

// =============================================================================
// 数据类型
// =============================================================================

// Threat 描述一次扫描中命中的威胁。
// 仿照传统杀毒软件，包含定位、签名、文件元信息和处置结果。
type Threat struct {
	Path      string    `json:"path"`
	Signature string    `json:"signature"`
	Action    string    `json:"action,omitempty"` // moved | deleted | kept | <err>
	Size      int64     `json:"size,omitempty"`
	ModTime   time.Time `json:"mod_time,omitempty"`
}

// HistoryEntry 是写入历史记录文件的扫描快照。索引文件中只放元数据，
// 完整输出日志单独存到 ~/.clamav-gui/history/<id>.log。
type HistoryEntry struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Cmd       string    `json:"cmd,omitempty"`
	Args      []string  `json:"args,omitempty"`
	Target    string    `json:"target"`
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at"`
	ExitCode  int       `json:"exit_code"`
	Scanned   int       `json:"scanned"`
	Infected  int       `json:"infected"`
	Errors    int       `json:"errors"`
	Aborted   bool      `json:"aborted,omitempty"`
	Threats   []Threat  `json:"threats"`
}

// Settings 持久化到 ~/.clamav-gui/settings.json。
//
// 权限模型——只有 Profile 一个开关：
//   - "user"   ：使用 ~/.clamav-gui/ 中的配置与库；命令以当前用户身份执行，从不提权。
//   - "system" ：使用 /usr/local/etc 等系统配置与库；非 root 用户在有 pkexec 时自动提权，
//     已是 root 时直接执行，无 pkexec 时直接尝试（失败由 ClamAV 抛出真实错误）。
// 不再设独立的 pkexec 选项——提权是系统级档案的实现细节，不应让用户操心。
type Settings struct {
	Profile string `json:"profile"`
	Lang    string `json:"lang"`

	// 兼容旧版 settings.json，反序列化时仍会读取 use_pkexec，但运行时不再使用。
	LegacyUsePkexec *bool `json:"use_pkexec,omitempty"`
}

// ScanRequest 是 /api/scan POST 请求体。
type ScanRequest struct {
	Target            string `json:"target"`
	UseDaemon         bool   `json:"use_daemon"`
	Recursive         bool   `json:"recursive"`
	ScanArchives      bool   `json:"scan_archives"`
	ScanPDF           bool   `json:"scan_pdf"`
	ScanMail          bool   `json:"scan_mail"`
	ScanOLE2          bool   `json:"scan_ole2"`
	ScanHTML          bool   `json:"scan_html"`
	ScanELF           bool   `json:"scan_elf"`
	ScanPE            bool   `json:"scan_pe"`
	ScanSWF           bool   `json:"scan_swf"`
	DetectPUA         bool   `json:"detect_pua"`
	HeuristicAlerts   bool   `json:"heuristic_alerts"`
	BlockEncrypted    bool   `json:"block_encrypted"`
	Bell              bool   `json:"bell"`
	InfectedOnly      bool   `json:"infected_only"`
	CrossFS           bool   `json:"cross_fs"`
	FollowDirSymlink  bool   `json:"follow_dir_symlink"`
	FollowFileSymlink bool   `json:"follow_file_symlink"`
	MaxFileSize       string `json:"max_filesize"`
	MaxScanSize       string `json:"max_scansize"`
	MaxRecursion      int    `json:"max_recursion"`
	MaxFiles          int    `json:"max_files"`
	ExcludeRegex      string `json:"exclude"`
	IncludeRegex      string `json:"include"`
	Database          string `json:"database"`
	OnFound           string `json:"on_found"` // "" | "quarantine" | "remove"
	AllMatch          bool   `json:"all_match"`
}

// =============================================================================
// 任务（Task）—— 一次外部命令的执行单元。
// 支持有界日志缓冲、订阅式 SSE 推送、合作式取消。
// =============================================================================

const (
	maxTaskLines = 4000             // 任务保留的最近行数（环形缓冲）
	subChanSize  = 512              // 订阅者通道容量
	scanFlushGap = 80 * time.Millisecond // SSE 批量推送间隔
)

// Task 跟踪一次命令执行。日志行用有界环形缓冲存放，避免长扫描内存爆炸。
type Task struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Cmd       string    `json:"cmd"`
	Args      []string  `json:"args"`
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at,omitempty"`
	ExitCode  int       `json:"exit_code"`
	Running   bool      `json:"running"`
	Target    string    `json:"target,omitempty"`

	// 解析得到的扫描统计
	Scanned    int      `json:"scanned"`
	Infected   int      `json:"infected"`
	Errors     int      `json:"errors"`
	TotalFiles int      `json:"total_files"` // 预扫描得到的总文件数（0 表示未知）
	Threats    []Threat `json:"threats"`

	// 控制 / 推送
	cancel context.CancelFunc
	done   chan struct{}
	cmd    *exec.Cmd // 当前正在跑的进程；用于 abort 时拿 PID 杀进程组

	// 是否通过 pkexec 提权运行。abort 时若 true，必须用 `pkexec kill`
	// 才能向 root 进程发信号；否则普通用户会被内核拒绝（EPERM）。
	Elevated bool `json:"elevated"`

	// 有界日志缓冲
	bufMu sync.Mutex
	lines []string // 环形：head 之前为旧，head 开始为新
	head  int
	count int

	// 订阅者
	subsMu sync.Mutex
	subs   map[chan []string]struct{}

	// 后扫描脚本希望被通知的钩子
	infectedOnly bool // 客户端原始请求是否要求只看感染文件
}

// pushLine 将一行追加到环形缓冲并广播给订阅者。
func (t *Task) pushLine(line string) {
	t.bufMu.Lock()
	if t.count < maxTaskLines {
		t.lines = append(t.lines, line)
		t.count++
	} else {
		t.lines[t.head] = line
		t.head = (t.head + 1) % maxTaskLines
	}
	t.bufMu.Unlock()

	// 广播：以单行批的形式发出去，订阅端负责批量聚合。
	t.subsMu.Lock()
	for ch := range t.subs {
		select {
		case ch <- []string{line}:
		default: // 订阅者跟不上 —— 丢弃，避免阻塞扫描
		}
	}
	t.subsMu.Unlock()
}

// snapshot 返回当前缓冲的全部行（按时间顺序）。
func (t *Task) snapshot() []string {
	t.bufMu.Lock()
	defer t.bufMu.Unlock()
	out := make([]string, 0, t.count)
	if t.count < maxTaskLines {
		out = append(out, t.lines...)
		return out
	}
	out = append(out, t.lines[t.head:]...)
	out = append(out, t.lines[:t.head]...)
	return out
}

// subscribe 注册一个订阅者，返回行通道与取消函数。
func (t *Task) subscribe() (chan []string, func()) {
	ch := make(chan []string, subChanSize)
	t.subsMu.Lock()
	if t.subs == nil {
		t.subs = map[chan []string]struct{}{}
	}
	t.subs[ch] = struct{}{}
	t.subsMu.Unlock()
	return ch, func() {
		t.subsMu.Lock()
		if _, ok := t.subs[ch]; ok {
			delete(t.subs, ch)
			close(ch)
		}
		t.subsMu.Unlock()
	}
}

// abort 主动终止任务对应的进程组。
//
// 关键点：
//   1. 我们对子命令设置了 Setpgid，子进程有独立进程组；信号要发给整个组（kill 负号 PID）。
//   2. 若任务是 pkexec 提权启动的，目标进程现在以 root 身份运行；当前用户无权直接发信号。
//      此时改用 `pkexec /bin/kill ...` —— polkit 会再弹一次鉴权对话框（同会话内
//      短时间内通常已缓存）。用户主动点了中止，多一次鉴权是合理代价。
//   3. 同时 cancel ctx，唤醒 exec.CommandContext 的清理路径。
func (t *Task) abort() {
	if t.cmd == nil || t.cmd.Process == nil {
		if t.cancel != nil {
			t.cancel()
		}
		return
	}
	pid := t.cmd.Process.Pid
	pgid, err := syscall.Getpgid(pid)
	if err != nil || pgid <= 0 {
		pgid = pid
	}

	// 优先 SIGTERM，让被扫的工具有机会刷日志/写汇总；2 秒内不退出再升级 SIGKILL。
	// 提权场景下两条命令各自 exec.Command(pkexec, ...) 同步执行 —— 即"密码框关闭后才会
	// 进入下一阶段"，绝不在等密码期间并发派发第二次 pkexec。
	go killProcessGroupGraceful(pid, pgid, t.Elevated)

	if t.cancel != nil {
		t.cancel()
	}
}

// killProcessGroupGraceful 实现「先 TERM 再 KILL」的合作式终止：
//  1. 发 SIGTERM 到进程组
//  2. 等最多 gracePeriod 让进程清理后退出
//  3. 仍存活则发 SIGKILL 兜底
// 提权（elevated=true）时通过 `pkexec /bin/kill ...` 调度；同一次 polkit 会话内
// 通常会缓存认证，第二次 KILL 不会再次弹密码框。
func killProcessGroupGraceful(pid, pgid int, elevated bool) {
	const gracePeriod = 2 * time.Second
	const pollInterval = 200 * time.Millisecond

	termPG := func() {
		if elevated {
			if pkx, err := exec.LookPath("pkexec"); err == nil {
				_ = exec.Command(pkx, "/bin/kill", "-TERM", fmt.Sprintf("-%d", pgid)).Run()
			}
		} else {
			_ = syscall.Kill(-pgid, syscall.SIGTERM)
		}
	}
	killPG := func() {
		if elevated {
			if pkx, err := exec.LookPath("pkexec"); err == nil {
				_ = exec.Command(pkx, "/bin/kill", "-KILL", fmt.Sprintf("-%d", pgid)).Run()
			}
		} else {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
		}
	}

	// 第一发：SIGTERM。提权场景下这条命令会阻塞直到 polkit 完成（用户输完密码）。
	termPG()

	// 等进程组消失。注意：提权场景下"密码输入耗时"已经在 termPG() 里花掉了，
	// 这里的轮询是真正的清理时间，不会与密码框竞速。
	deadline := time.Now().Add(gracePeriod)
	for time.Now().Before(deadline) {
		if !processAlive(pid) {
			return
		}
		time.Sleep(pollInterval)
	}

	// 仍存活，发 KILL。polkit 默认 5 分钟缓存内通常不再弹框。
	killPG()
}

// =============================================================================
// App 全局状态
// =============================================================================

// App 是后端的进程内全局状态。
type App struct {
	// 数据目录
	dataDir       string
	quarantineDir string
	historyFile   string
	settingsFile  string

	// 用户级 ClamAV 路径
	userEtcDir   string
	userDBDir    string
	userLogDir   string
	freshclamCfg string
	clamdCfg     string
	clamdSocket  string
	clamdPidFile string

	// 任务表
	tasks   map[string]*Task
	tasksMu sync.RWMutex

	// 历史与设置
	history    []HistoryEntry
	historyMu  sync.Mutex
	settings   Settings
	settingsMu sync.RWMutex

	// 单扫描互斥锁
	activeScan   atomic.Pointer[string] // 当前正在跑的扫描任务 ID
	activeScanMu sync.Mutex             // 用于"声明"互斥

	// 守护进程停止状态：保证同一时间只有一个停止序列在跑（避免重复 pkexec）。
	daemonStopInProgress atomic.Bool
}

// newApp 初始化数据目录、读取持久化文件、自举默认配置。
func newApp() *App {
	home, _ := os.UserHomeDir()
	dataDir := filepath.Join(home, ".clamav-gui")
	mustMkdir(dataDir, 0o755)
	qd := filepath.Join(dataDir, "quarantine")
	mustMkdir(qd, 0o700)

	etcDir := filepath.Join(dataDir, "etc")
	dbDir := filepath.Join(dataDir, "db")
	logDir := filepath.Join(dataDir, "log")
	mustMkdir(etcDir, 0o755)
	mustMkdir(dbDir, 0o755)
	mustMkdir(logDir, 0o755)

	a := &App{
		dataDir:       dataDir,
		quarantineDir: qd,
		historyFile:   filepath.Join(dataDir, "history.json"),
		settingsFile:  filepath.Join(dataDir, "settings.json"),
		userEtcDir:    etcDir,
		userDBDir:     dbDir,
		userLogDir:    logDir,
		freshclamCfg:  filepath.Join(etcDir, "freshclam.conf"),
		clamdCfg:      filepath.Join(etcDir, "clamd.conf"),
		clamdSocket:   filepath.Join(dataDir, "clamd.sock"),
		clamdPidFile:  filepath.Join(dataDir, "clamd.pid"),
		tasks:         map[string]*Task{},
	}
	a.loadHistory()
	a.loadSettings()
	a.bootstrapConfigs()
	return a
}

func mustMkdir(p string, mode os.FileMode) {
	if err := os.MkdirAll(p, mode); err != nil {
		log.Printf("mkdir %s: %v", p, err)
	}
}

// =============================================================================
// 历史 / 设置 持久化
// =============================================================================

func (a *App) loadHistory() {
	b, err := os.ReadFile(a.historyFile)
	if err != nil {
		return
	}
	_ = json.Unmarshal(b, &a.history)
}

func (a *App) saveHistory() {
	b, _ := json.MarshalIndent(a.history, "", "  ")
	_ = os.WriteFile(a.historyFile, b, 0o644)
}

// recordHistory 在任务结束时写入历史。最多保留 500 条。
// 完整输出日志写入独立文件 ~/.clamav-gui/history/<id>.log；index 文件只放元数据，便于快速加载列表。
func (a *App) recordHistory(t *Task) {
	a.historyMu.Lock()
	defer a.historyMu.Unlock()

	// 写日志文件
	logDir := filepath.Join(a.dataDir, "history")
	_ = os.MkdirAll(logDir, 0o755)
	logPath := filepath.Join(logDir, t.ID+".log")
	if lines := t.snapshot(); len(lines) > 0 {
		_ = os.WriteFile(logPath, []byte(strings.Join(lines, "\n")), 0o644)
	}

	// SIGKILL 退出码典型为 -1 或 137；同时检测 cancel 被调用过的情况。
	aborted := false
	if t.cancel == nil {
		// 不可能：runTask 一定设置过
	} else if t.ExitCode == -1 || t.ExitCode == 137 || t.ExitCode == 143 {
		aborted = true
	}

	a.history = append([]HistoryEntry{{
		ID:        t.ID,
		Kind:      t.Kind,
		Cmd:       t.Cmd,
		Args:      append([]string(nil), t.Args...),
		Target:    t.Target,
		StartedAt: t.StartedAt,
		EndedAt:   t.EndedAt,
		ExitCode:  t.ExitCode,
		Scanned:   t.Scanned,
		Infected:  t.Infected,
		Errors:    t.Errors,
		Aborted:   aborted,
		Threats:   t.Threats,
	}}, a.history...)
	if len(a.history) > 500 {
		// 同时清理被淘汰条目对应的日志文件
		for _, h := range a.history[500:] {
			_ = os.Remove(filepath.Join(logDir, h.ID+".log"))
		}
		a.history = a.history[:500]
	}
	a.saveHistory()
}

// historyLogPath 返回指定历史条目的输出日志文件路径。
func (a *App) historyLogPath(id string) string {
	return filepath.Join(a.dataDir, "history", id+".log")
}

func (a *App) loadSettings() {
	a.settings = Settings{Profile: "user", Lang: "zh-CN"}
	if b, err := os.ReadFile(a.settingsFile); err == nil {
		_ = json.Unmarshal(b, &a.settings)
	}
	if a.settings.Profile != "system" {
		a.settings.Profile = "user"
	}
	if _, ok := uiTranslations[a.settings.Lang]; !ok {
		a.settings.Lang = "zh-CN"
	}
	// 兼容字段读取后丢弃，不再回传给前端
	a.settings.LegacyUsePkexec = nil
}

func (a *App) saveSettings() {
	b, _ := json.MarshalIndent(a.settings, "", "  ")
	_ = os.WriteFile(a.settingsFile, b, 0o644)
}

func (a *App) currentSettings() Settings {
	a.settingsMu.RLock()
	defer a.settingsMu.RUnlock()
	return a.settings
}

// =============================================================================
// ClamAV 配置文件 —— 自举 / 路径解析 / 指令元数据
// =============================================================================

// findSample 查找系统中的 .sample 配置模板。
func findSample(name string) string {
	for _, p := range []string{
		"/usr/local/etc/" + name,
		"/etc/clamav/" + name,
		"/etc/" + name,
		"/usr/local/etc/clamav/" + name,
	} {
		if b, err := os.ReadFile(p); err == nil {
			return string(b)
		}
	}
	return ""
}

// systemFreshclamConf 返回当前系统中可用的 freshclam.conf 路径（无则空字符串）。
func systemFreshclamConf() string {
	for _, p := range []string{
		"/usr/local/etc/freshclam.conf",
		"/etc/clamav/freshclam.conf",
		"/etc/freshclam.conf",
		"/usr/local/etc/clamav/freshclam.conf",
	} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// systemClamdConf 返回当前系统中可用的 clamd.conf 路径。
func systemClamdConf() string {
	for _, p := range []string{
		"/usr/local/etc/clamd.conf",
		"/etc/clamav/clamd.conf",
		"/etc/clamd.conf",
		"/usr/local/etc/clamav/clamd.conf",
	} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// readConfDBDir 从一个 clamd/freshclam 配置文件中读取 DatabaseDirectory 指令。
func readConfDBDir(path string) string {
	return readConfDirective(path, "DatabaseDirectory")
}

// readConfDirective 通用：返回 conf 文件中指令的值（首条非注释命中）。
// 若文件不可读或指令未设置则返回空串。
func readConfDirective(path, name string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "#") || s == "" {
			continue
		}
		if strings.HasPrefix(s, name+" ") || strings.HasPrefix(s, name+"\t") {
			return strings.TrimSpace(s[len(name):])
		}
	}
	return ""
}

// bootstrapConfigs 首次运行时按需创建用户级配置文件。
// 模板优先取嵌入的 .sample（开发目录的权威副本），其次系统副本。
func (a *App) bootstrapConfigs() {
	pickSample := func(name string) string {
		if s := embeddedSample(name); s != "" {
			return s
		}
		return findSample(name)
	}
	if _, err := os.Stat(a.freshclamCfg); os.IsNotExist(err) {
		content := renderFreshclamConf(pickSample("freshclam.conf.sample"), a.userDBDir, a.userLogDir)
		_ = os.WriteFile(a.freshclamCfg, []byte(content), 0o644)
	}
	if _, err := os.Stat(a.clamdCfg); os.IsNotExist(err) {
		content := renderClamdConf(pickSample("clamd.conf.sample"), a.userDBDir, a.userLogDir, a.clamdSocket, a.clamdPidFile)
		_ = os.WriteFile(a.clamdCfg, []byte(content), 0o644)
	}
}

func renderFreshclamConf(tpl, dbDir, logDir string) string {
	if tpl == "" {
		return strings.Join([]string{
			"# auto-generated by clamav-gui",
			"DatabaseDirectory " + dbDir,
			"UpdateLogFile " + filepath.Join(logDir, "freshclam.log"),
			"LogTime yes",
			"DatabaseMirror database.clamav.net",
			"MaxAttempts 5",
			"ScriptedUpdates yes",
			"Bytecode yes",
		}, "\n") + "\n"
	}
	var out []string
	for _, line := range strings.Split(tpl, "\n") {
		trim := strings.TrimSpace(line)
		switch {
		case trim == "Example":
			out = append(out, "# Example   # disabled by clamav-gui")
		case strings.HasPrefix(trim, "#DatabaseDirectory"), strings.HasPrefix(trim, "DatabaseDirectory"):
			out = append(out, "DatabaseDirectory "+dbDir)
		case strings.HasPrefix(trim, "#UpdateLogFile"):
			out = append(out, "UpdateLogFile "+filepath.Join(logDir, "freshclam.log"))
		case strings.HasPrefix(trim, "#LogTime"):
			out = append(out, "LogTime yes")
		case strings.HasPrefix(trim, "#DatabaseOwner"):
			out = append(out, "# DatabaseOwner disabled (running as current user)")
		default:
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

func renderClamdConf(tpl, dbDir, logDir, sock, pid string) string {
	if tpl == "" {
		return strings.Join([]string{
			"# auto-generated by clamav-gui",
			"DatabaseDirectory " + dbDir,
			"LocalSocket " + sock,
			"PidFile " + pid,
			"LogFile " + filepath.Join(logDir, "clamd.log"),
			"LogTime yes",
			"LogFileMaxSize 10M",
			"MaxThreads 12",
			"TCPSocket 3310",
			"TCPAddr 127.0.0.1",
		}, "\n") + "\n"
	}
	var out []string
	for _, line := range strings.Split(tpl, "\n") {
		trim := strings.TrimSpace(line)
		switch {
		case trim == "Example":
			out = append(out, "# Example   # disabled by clamav-gui")
		case strings.HasPrefix(trim, "#DatabaseDirectory"), strings.HasPrefix(trim, "DatabaseDirectory"):
			out = append(out, "DatabaseDirectory "+dbDir)
		case strings.HasPrefix(trim, "#LocalSocket "):
			out = append(out, "LocalSocket "+sock)
		case strings.HasPrefix(trim, "#PidFile "):
			out = append(out, "PidFile "+pid)
		case strings.HasPrefix(trim, "#LogFile "):
			out = append(out, "LogFile "+filepath.Join(logDir, "clamd.log"))
		case strings.HasPrefix(trim, "#LogTime"):
			out = append(out, "LogTime yes")
		case strings.HasPrefix(trim, "User "), strings.HasPrefix(trim, "#User "):
			out = append(out, "# User disabled (running as current user)")
		default:
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// Directive 是一个配置指令的元数据 + 当前值。
type Directive struct {
	Name         string `json:"name"`
	English      string `json:"english"`           // 来自 .sample 注释的英文原版说明
	Chinese      string `json:"chinese,omitempty"` // 精心翻译的中文说明（仅常用项有）
	Default      string `json:"default,omitempty"` // "# Default: xxx" 一行解析得到
	Type         string `json:"type"`              // bool | int | size | path | string
	CurrentValue string `json:"current_value"`     // 当前激活值（空字符串=未启用）
	SampleValue  string `json:"sample_value"`      // .sample 中的示例值（去除前缀 #）
	Optional     bool   `json:"optional"`          // 是否可留空（即注释掉）
}

// directiveType 推断指令的值类型。
func directiveType(name, sample string) string {
	low := strings.ToLower(sample)
	if low == "yes" || low == "no" || low == "true" || low == "false" {
		return "bool"
	}
	switch strings.ToLower(name) {
	case "logfilemaxsize", "maxscansize", "maxfilesize", "streammaxlength",
		"maxembeddedpe", "maxhtmlnormalize", "maxhtmlnotags", "maxscriptnormalize",
		"maxziptypercg":
		return "size"
	case "maxthreads", "maxconnectionqueuelength", "maxqueue", "readtimeout",
		"commandreadtimeout", "sendbuftimeout", "idletimeout", "selfcheck",
		"maxdirectoryrecursion", "maxrecursion", "maxfiles", "maxpartitions",
		"maxiconspe", "tcpsocket", "checks", "maxattempts", "connecttimeout",
		"receivetimeout", "bytecodetimeout", "structuredmincreditcardcount",
		"structuredminssncount":
		return "int"
	case "logfile", "pidfile", "localsocket", "temporarydirectory",
		"databasedirectory", "updatelogfile", "tcpaddr", "user":
		return "path"
	}
	if _, err := strconv.Atoi(sample); err == nil && sample != "" {
		return "int"
	}
	return "string"
}

// parseSample 解析 .sample 文件，返回顺序排列的指令元数据列表。
//
// .sample 文件中的格式约定（ClamAV 官方）：
//   # 一段说明文字...           ← 描述行（# 后有空格）
//   # Default: yes              ← 默认值标记
//   #LogFile /tmp/clamd.log     ← 被注释掉的默认指令（# 后紧跟首字母大写）
//
// 因此我们区分「描述注释」与「注释化的指令」：
//   - `# X...`（# 与名称之间有空格）→ 自然语言说明
//   - `#X...`（# 与名称之间无空格）→ 默认值形式的指令
func parseSample(sample string, chineseMap map[string]string) []Directive {
	lines := strings.Split(sample, "\n")
	var directives []Directive
	var commentBlock []string
	seen := map[string]bool{}

	finalize := func(d Directive) {
		d.English = strings.TrimSpace(strings.Join(filterDescription(commentBlock), " "))
		d.Default = extractDefault(commentBlock)
		d.Type = directiveType(d.Name, d.SampleValue)
		d.Chinese = chineseMap[d.Name]
		directives = append(directives, d)
		seen[d.Name] = true
	}

	for _, raw := range lines {
		line := strings.TrimRight(raw, " \t\r")
		trim := strings.TrimSpace(line)
		switch {
		case trim == "":
			commentBlock = nil
		case strings.HasPrefix(trim, "##"):
			// 章节标题，忽略
		case strings.HasPrefix(trim, "#"):
			// 区分「# 描述」与「#Directive 默认值」
			if len(trim) >= 2 && isUpperLetter(trim[1]) {
				// `#Directive value` —— 注释化的默认指令
				body := strings.TrimPrefix(trim, "#")
				if d, ok := tryParseDirective(body); ok && !seen[d.Name] && d.Name != "Example" {
					d.Optional = true
					finalize(d)
					commentBlock = nil
					continue
				}
			}
			// 否则就是描述文字
			commentBlock = append(commentBlock, strings.TrimSpace(strings.TrimLeft(trim, "#")))
		default:
			// 未注释指令
			if d, ok := tryParseDirective(trim); ok && !seen[d.Name] && d.Name != "Example" {
				d.Optional = false
				finalize(d)
			}
			commentBlock = nil
		}
	}
	return directives
}

func isUpperLetter(b byte) bool { return b >= 'A' && b <= 'Z' }

// filterDescription 把 "Default: ..." 行从注释块里剔除，避免它出现在英文说明中。
func filterDescription(block []string) []string {
	out := block[:0]
	for _, c := range block {
		t := strings.TrimSpace(c)
		if strings.HasPrefix(t, "Default:") || strings.HasPrefix(t, "WARNING:") {
			continue
		}
		out = append(out, c)
	}
	return out
}

// tryParseDirective 从 "#Directive value" 或 "Directive value" 中拆出指令名和示例值。
func tryParseDirective(s string) (Directive, bool) {
	s = strings.TrimSpace(s)
	commented := false
	if strings.HasPrefix(s, "#") {
		commented = true
		s = strings.TrimSpace(strings.TrimLeft(s, "#"))
	}
	if s == "" {
		return Directive{}, false
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return Directive{}, false
	}
	name := fields[0]
	// 指令名约定：首字母大写、仅字母数字
	if !isDirectiveName(name) {
		return Directive{}, false
	}
	val := ""
	if len(fields) > 1 {
		val = strings.Join(fields[1:], " ")
	}
	return Directive{
		Name:        name,
		SampleValue: val,
		Optional:    commented, // 在 sample 中默认被注释 = 可选
	}, true
}

func isDirectiveName(s string) bool {
	if s == "" {
		return false
	}
	if s[0] < 'A' || s[0] > 'Z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

// extractDefault 从注释块中拎出 "Default: xxx" 那一行的内容。
func extractDefault(block []string) string {
	for _, c := range block {
		c = strings.TrimSpace(c)
		if strings.HasPrefix(c, "Default:") {
			return strings.TrimSpace(strings.TrimPrefix(c, "Default:"))
		}
	}
	return ""
}

// readConfValues 从激活的 .conf 文件中提取所有未注释的 "Directive value"。
// 同名指令出现多次时（如 ExtraDatabase）以多值数组的形式保留。
func readConfValues(path string) map[string]string {
	out := map[string]string{}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		fields := strings.Fields(trim)
		if len(fields) == 0 || !isDirectiveName(fields[0]) {
			continue
		}
		v := ""
		if len(fields) > 1 {
			v = strings.Join(fields[1:], " ")
		}
		out[fields[0]] = v
	}
	return out
}

// renderConfFromDirectives 用指令列表 + 注释模板 重新生成一份配置文件文本。
// 优先沿用原 .sample 的注释结构，仅替换 / 启用 / 注释相应指令。
func renderConfFromDirectives(sample string, values map[string]string) string {
	lines := strings.Split(sample, "\n")
	written := map[string]bool{}
	var out []string

	// 替换/启用每个能在 sample 中找到的指令
	for _, raw := range lines {
		line := strings.TrimRight(raw, " \t\r")
		trim := strings.TrimSpace(line)
		if trim == "Example" {
			out = append(out, "# Example   # disabled by clamav-gui")
			continue
		}
		var name string
		// 同时识别注释和未注释行
		probe := trim
		if strings.HasPrefix(probe, "#") && !strings.HasPrefix(probe, "##") {
			probe = strings.TrimSpace(strings.TrimLeft(probe, "#"))
		}
		if d, ok := tryParseDirective(probe); ok {
			name = d.Name
		}
		if name == "" || written[name] {
			out = append(out, line)
			continue
		}
		v, present := values[name]
		if present && v != "" {
			out = append(out, fmt.Sprintf("%s %s", name, v))
		} else if present && v == "" {
			// 显式空值 = 不启用，但保留注释提示
			out = append(out, "# "+name+" "+strings.TrimSpace(probe[len(name):]))
		} else {
			// 未提供 -> 保留原样（通常是被注释的默认）
			out = append(out, line)
		}
		written[name] = true
	}

	// 处理 sample 中没有的自定义指令（用户新增的）
	var extras []string
	for k, v := range values {
		if !written[k] && v != "" {
			extras = append(extras, fmt.Sprintf("%s %s", k, v))
		}
	}
	if len(extras) > 0 {
		sort.Strings(extras)
		out = append(out, "", "# --- Custom directives added via clamav-gui ---")
		out = append(out, extras...)
	}
	return strings.Join(out, "\n")
}

// =============================================================================
// ClamAV 探测：版本、数据库、守护进程
// =============================================================================

func clamavVersion() string {
	out, err := exec.Command("clamscan", "--version").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// findDatabaseDir 在常见系统位置中寻找含有 cvd/cld 的目录。
func findDatabaseDir(extras ...string) string {
	candidates := append([]string{}, extras...)
	candidates = append(candidates,
		"/var/lib/clamav",
		"/usr/local/share/clamav",
		"/usr/share/clamav",
		"/opt/homebrew/var/lib/clamav",
	)
	for _, p := range candidates {
		if entries, err := os.ReadDir(p); err == nil {
			for _, e := range entries {
				name := e.Name()
				if strings.HasSuffix(name, ".cvd") || strings.HasSuffix(name, ".cld") {
					return p
				}
			}
		}
	}
	return ""
}

// findClamdSocket 在常见位置查找系统 clamd 的 UNIX 套接字。
func findClamdSocket() string {
	for _, p := range []string{
		"/var/run/clamav/clamd.ctl",
		"/run/clamav/clamd.ctl",
		"/tmp/clamd.socket",
		"/var/run/clamd.scan/clamd.sock",
	} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// runningClamdInfo 找出当前活跃 clamd 的 PID / 属主 / 加载的配置 / 真实数据库目录。
// 通过两个来源拼装：
//  1. 已知配置文件中的 PidFile / DatabaseDirectory；
//  2. /proc/<pid>/status 拿 UID，pwd.GetentByUid 或解析 /etc/passwd 拿用户名。
// 没找到则返回零值结构；GUI 会显式标识"未知"。
type ClamdInfo struct {
	PID      int    `json:"pid,omitempty"`
	Owner    string `json:"owner,omitempty"`
	UID      int    `json:"uid,omitempty"`
	ConfPath string `json:"conf_path,omitempty"`
	DBDir    string `json:"db_dir,omitempty"`
	PidFile  string `json:"pid_file,omitempty"`
}

func (a *App) runningClamdInfo() ClamdInfo {
	info := ClamdInfo{UID: -1}

	// 一阶段：尝试通过 conf 中的 PidFile 找进程，拿到完整四元组（pid/owner/conf/db）。
	confCandidates := []string{a.clamdCfg, systemClamdConf()}
	for _, c := range confCandidates {
		if c == "" {
			continue
		}
		pidPath := readConfDirective(c, "PidFile")
		dbDir := readConfDirective(c, "DatabaseDirectory")
		if pidPath != "" {
			if b, err := os.ReadFile(pidPath); err == nil {
				pid := 0
				fmt.Sscanf(strings.TrimSpace(string(b)), "%d", &pid)
				if pid > 0 && processAlive(pid) {
					info.PID = pid
					info.UID, info.Owner = processOwner(pid)
					info.ConfPath = c
					info.DBDir = dbDir
					info.PidFile = pidPath
					return info
				}
			}
		}
	}
	// 二阶段：常见 PidFile 位置
	for _, p := range []string{
		"/run/clamav/clamd.pid",
		"/var/run/clamav/clamd.pid",
		"/var/run/clamd.scan/clamd.pid",
		"/tmp/clamd.pid",
	} {
		if b, err := os.ReadFile(p); err == nil {
			pid := 0
			fmt.Sscanf(strings.TrimSpace(string(b)), "%d", &pid)
			if pid > 0 && processAlive(pid) {
				info.PID = pid
				info.UID, info.Owner = processOwner(pid)
				info.PidFile = p
				return info
			}
		}
	}
	// 三阶段：拿不到 PID 也别留空 —— 把当前 profile 下「该用哪份 conf 与 db 目录」回填进去，
	// 至少让 UI 别再显示用户级路径，避免与「实际在跑的系统 clamd」语义不符。
	preferred := systemClamdConf()
	if a.currentSettings().Profile != "system" {
		preferred = a.clamdCfg
	}
	if preferred != "" {
		info.ConfPath = preferred
		info.DBDir = readConfDirective(preferred, "DatabaseDirectory")
	}
	return info
}

// processAlive 测试 PID 是否存活（不发送实际信号）。
// signal 0 是 POSIX 约定的「探测」信号 —— 成功返回表示进程存在；
// 返回 EPERM 同样意味着进程存在（只是当前用户没权限给它发信号）。
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	err = proc.Signal(syscall.Signal(0))
	if err == nil {
		return true
	}
	return errors.Is(err, syscall.EPERM)
}

// processOwner 读取 /proc/<pid>/status 得到 UID，再查 /etc/passwd 得到用户名。
func processOwner(pid int) (uid int, name string) {
	uid = -1
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				fmt.Sscanf(fields[1], "%d", &uid)
			}
			break
		}
	}
	if uid >= 0 {
		if pw, err := os.ReadFile("/etc/passwd"); err == nil {
			needle := fmt.Sprintf(":%d:", uid)
			for _, line := range strings.Split(string(pw), "\n") {
				if strings.Contains(line, needle) {
					parts := strings.SplitN(line, ":", 2)
					if len(parts) >= 1 {
						name = parts[0]
					}
					break
				}
			}
		}
	}
	return
}

// ClamdEndpoint 描述如何连接 clamd。
type ClamdEndpoint struct {
	Network string // "unix" | "tcp"
	Addr    string // socket 路径 或 host:port
}

// detectClamdEndpoint 按当前 profile 找到正在工作的 clamd 端点。
// 顺序：(1) profile 对应的 conf 中声明的 LocalSocket / TCPSocket；(2) 已知系统 socket；
// (3) 探活本地 TCP 3310。任一步骤拿到能 PING 通的连接即返回。
func (a *App) detectClamdEndpoint() (ClamdEndpoint, bool) {
	tryUnix := func(p string) (ClamdEndpoint, bool) {
		if p == "" {
			return ClamdEndpoint{}, false
		}
		if _, err := os.Stat(p); err != nil {
			return ClamdEndpoint{}, false
		}
		if pingUnix(p) {
			return ClamdEndpoint{Network: "unix", Addr: p}, true
		}
		return ClamdEndpoint{}, false
	}

	cs := a.currentSettings()
	confs := []string{}
	if cs.Profile == "system" {
		if s := systemClamdConf(); s != "" {
			confs = append(confs, s)
		}
	} else {
		confs = append(confs, a.clamdCfg)
	}
	// 系统 conf 也作为兜底
	if sc := systemClamdConf(); sc != "" {
		confs = append(confs, sc)
	}

	for _, c := range confs {
		if sock := readConfDirective(c, "LocalSocket"); sock != "" {
			if ep, ok := tryUnix(sock); ok {
				return ep, true
			}
		}
		if port := readConfDirective(c, "TCPSocket"); port != "" {
			addr := readConfDirective(c, "TCPAddr")
			if addr == "" {
				addr = "127.0.0.1"
			}
			ep := ClamdEndpoint{Network: "tcp", Addr: addr + ":" + port}
			if pingTCP(ep.Addr) {
				return ep, true
			}
		}
	}
	// 常见 socket 兜底
	if s := findClamdSocket(); s != "" {
		if ep, ok := tryUnix(s); ok {
			return ep, true
		}
	}
	if pingTCP("127.0.0.1:3310") {
		return ClamdEndpoint{Network: "tcp", Addr: "127.0.0.1:3310"}, true
	}
	return ClamdEndpoint{}, false
}

// dial 按 Network/Addr 建立连接。
func (e ClamdEndpoint) dial(timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout(e.Network, e.Addr, timeout)
}

// runNativeDaemonScan 走"自己遍历 + 逐文件 SCAN"路线，每个文件都拿到 OK 或
// 命中信号。原因：
//   - clamd 的 MULTISCAN / CONTSCAN 协议只回 FOUND 行，对干净文件保持沉默 —— 用户
//     看不到扫描进度，体感像没在干活。
//   - clamdscan 自己虽然会打 OK，但走 stdout 是块缓冲，等到收尾才一次性吐出。
//   - 我们直接读目录、按文件喂给 clamd 的 SCAN 命令，可以在 Go 这边精确控制
//     节奏、进度数字、abort 时机，每个文件都立即出现在终端。
// 缺点：每文件一次连接，确实比 MULTISCAN 慢，但对桌面规模的扫描（几千文件以内）
// 完全可接受，换来的是真正可见的进度。
func (a *App) runNativeDaemonScan(t *Task, req ScanRequest, ep ClamdEndpoint) {
	ctx, cancel := context.WithCancel(context.Background())
	t.cancel = cancel
	t.done = make(chan struct{})
	t.Running = true
	t.StartedAt = time.Now()
	defer func() {
		t.EndedAt = time.Now()
		t.Running = false
		close(t.done)
		a.recordHistory(t)
		a.gcTasks()
	}()

	t.pushLine(fmt.Sprintf("$ Native daemon scan: target=%s  via %s:%s", req.Target, ep.Network, ep.Addr))

	// 走 file tree，对每个常规文件单独 SCAN 一次。返回 ctx.Err 时 WalkDir 会立即停止。
	walkErr := filepath.WalkDir(req.Target, func(path string, d fs.DirEntry, werr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if werr != nil {
			t.pushLine(path + ": Read error - " + werr.Error())
			t.bufMu.Lock()
			t.Errors++
			t.bufMu.Unlock()
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		// 非递归请求时，只扫一级文件
		if !req.Recursive {
			abs, _ := filepath.Abs(req.Target)
			parent := filepath.Dir(path)
			if filepath.Clean(parent) != filepath.Clean(abs) && filepath.Clean(path) != filepath.Clean(abs) {
				return fs.SkipDir
			}
		}
		result, scanErr := scanFileViaClamd(ctx, ep, path)
		if scanErr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			t.pushLine(path + ": Error - " + scanErr.Error())
			t.bufMu.Lock()
			t.Errors++
			t.bufMu.Unlock()
			return nil
		}
		line := path + ": " + result
		t.pushLine(line)
		t.bufMu.Lock()
		t.Scanned++
		if strings.HasSuffix(result, " FOUND") {
			sig := strings.TrimSuffix(result, " FOUND")
			t.Infected++
			th := Threat{Path: path, Signature: sig}
			if fi, e := os.Stat(path); e == nil {
				th.Size = fi.Size()
				th.ModTime = fi.ModTime()
			}
			t.Threats = append(t.Threats, th)
		}
		t.bufMu.Unlock()
		return nil
	})

	switch {
	case errors.Is(walkErr, context.Canceled):
		t.ExitCode = -1
	case walkErr != nil:
		t.pushLine("ERROR: 遍历失败: " + walkErr.Error())
		t.ExitCode = 2
	case t.Infected > 0:
		t.ExitCode = 1
	default:
		t.ExitCode = 0
	}

	t.pushLine("----------- SCAN SUMMARY -----------")
	t.pushLine(fmt.Sprintf("Scanned files: %d", t.Scanned))
	t.pushLine(fmt.Sprintf("Infected files: %d", t.Infected))
	t.pushLine(fmt.Sprintf("Total errors: %d", t.Errors))
	elapsed := time.Since(t.StartedAt).Round(time.Millisecond)
	t.pushLine(fmt.Sprintf("Time: %s", elapsed))
	t.pushLine(fmt.Sprintf("--- exited with code %d in %s ---", t.ExitCode, elapsed))
}

// scanFileViaClamd 让 clamd 扫一个文件，返回 "OK" 或 "SigName FOUND" 这样的尾段。
// 一次连接对应一次 SCAN —— clamd 默认协议是 one-shot：发命令、读响应、关连接。
func scanFileViaClamd(ctx context.Context, ep ClamdEndpoint, path string) (string, error) {
	conn, err := ep.dial(5 * time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	// abort 时关连接，使下方 Read 立刻返回
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	if _, err := conn.Write([]byte("nSCAN " + path + "\n")); err != nil {
		return "", err
	}
	_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	buf := make([]byte, 8192)
	n, err := conn.Read(buf)
	if err != nil {
		return "", err
	}
	line := strings.TrimRight(string(buf[:n]), "\x00\r\n \t")
	// 期望 "path: result" —— 取最后一个 ": " 后的部分
	if i := strings.LastIndex(line, ": "); i >= 0 {
		return strings.TrimSpace(line[i+2:]), nil
	}
	return line, nil
}

// clamdPing 探测 clamd 是否活跃。优先用户级 socket，再尝试系统 socket，最后 TCP。
func (a *App) clamdPing() (bool, string) {
	if a != nil && a.clamdSocket != "" {
		if pingUnix(a.clamdSocket) {
			return true, "socket:" + a.clamdSocket
		}
	}
	if s := findClamdSocket(); s != "" {
		if pingUnix(s) {
			return true, "socket:" + s
		}
	}
	if pingTCP("127.0.0.1:3310") {
		return true, "tcp:127.0.0.1:3310"
	}
	return false, ""
}

func pingUnix(p string) bool {
	c, err := net.DialTimeout("unix", p, 1000*time.Millisecond)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(1000 * time.Millisecond))
	_, _ = c.Write([]byte("nPING\n"))
	buf := make([]byte, 64)
	n, _ := c.Read(buf)
	return strings.Contains(string(buf[:n]), "PONG")
}

func pingTCP(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 1000*time.Millisecond)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(1000 * time.Millisecond))
	_, _ = c.Write([]byte("nPING\n"))
	buf := make([]byte, 64)
	n, _ := c.Read(buf)
	return strings.Contains(string(buf[:n]), "PONG")
}

// effectiveDBDir 给出当前档案下生效的病毒库目录。
func (a *App) effectiveDBDir() string {
	if a.currentSettings().Profile == "system" {
		if conf := systemFreshclamConf(); conf != "" {
			if d := readConfDBDir(conf); d != "" {
				return d
			}
		}
		if d := findDatabaseDir(); d != "" {
			return d
		}
		return ""
	}
	return a.userDBDir
}

// wrap 根据当前 profile 决定是否把命令通过 pkexec 包装提权。
//
// 设计原则（与档案体系保持一致，提权对用户透明）：
//   - 用户级 profile —— 命令以当前用户身份执行，绝不提权。
//   - 系统级 profile —— 提权是实现细节，按运行环境自动选择：
//       * 当前已是 root            → 直接执行，不需要 pkexec
//       * 非 root + 有 pkexec      → 用 pkexec 包装，polkit 弹一次鉴权（短期会缓存）
//       * 非 root + 无 pkexec     → 直接尝试执行，让 ClamAV 自己抛出真实权限错误，
//                                    避免主动报错却挡住合法的可执行场景
//
// 返回 elevated=true 表示命令被 pkexec 包装；此时 abort 流程必须改用
// `pkexec /bin/kill` 才能终止它（普通用户无权 SIGTERM root 进程）。
func (a *App) wrap(bin string, args []string) (cmd string, finalArgs []string, elevated bool) {
	if a.currentSettings().Profile != "system" {
		return bin, args, false
	}
	if os.Geteuid() == 0 {
		return bin, args, false
	}
	p, err := exec.LookPath("pkexec")
	if err != nil {
		return bin, args, false
	}
	return p, append([]string{bin}, args...), true
}

// =============================================================================
// 任务运行器
// =============================================================================

// runTask 执行命令并把 stdout/stderr 行流式喂给 task。parser 在每一行被推送前调用。
func (a *App) runTask(t *Task, parser func(line string)) {
	ctx, cancel := context.WithCancel(context.Background())
	t.cancel = cancel
	t.done = make(chan struct{})
	t.Running = true
	t.StartedAt = time.Now()

	cmd := exec.CommandContext(ctx, t.Cmd, t.Args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// 关闭 exec.CommandContext 的默认 SIGKILL —— 它会在 ctx 取消时直接给 leader 发信号，
	// 但当任务是被 pkexec 拉起的 root 进程时，当前用户没权限发，runtime 会把
	// "exec: canceling Cmd: operation not permitted" 写到 stderr 污染扫描输出。
	// 真正的终止由 abort() 中的 killProcessGroupGraceful 负责（非提权直接 SIGTERM+KILL，
	// 提权场景调 pkexec /bin/kill），所以这里不需要 runtime 自己再做一次。
	cmd.Cancel = func() error { return nil }
	t.cmd = cmd
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()

	if err := cmd.Start(); err != nil {
		t.pushLine("ERROR: " + err.Error())
		t.Running = false
		t.EndedAt = time.Now()
		t.ExitCode = -1
		close(t.done)
		a.recordHistory(t)
		return
	}
	t.pushLine(fmt.Sprintf("$ %s %s", t.Cmd, strings.Join(t.Args, " ")))

	var wg sync.WaitGroup
	consume := func(r io.Reader) {
		defer wg.Done()
		s := bufio.NewScanner(r)
		s.Buffer(make([]byte, 1<<20), 1<<20)
		// 同时按 \n 或 \r 切分，避免进度条把缓冲撑爆。
		s.Split(func(data []byte, atEOF bool) (int, []byte, error) {
			if atEOF && len(data) == 0 {
				return 0, nil, nil
			}
			for i, b := range data {
				if b == '\n' || b == '\r' {
					return i + 1, data[:i], nil
				}
			}
			if atEOF {
				return len(data), data, nil
			}
			return 0, nil, nil
		})
		for s.Scan() {
			line := strings.TrimRight(stripAnsi(s.Text()), " \t")
			if line == "" {
				continue
			}
			if parser != nil {
				parser(line)
			}
			t.pushLine(line)
		}
	}
	wg.Add(2)
	go consume(stdout)
	go consume(stderr)
	wg.Wait()

	err := cmd.Wait()
	t.EndedAt = time.Now()
	t.Running = false
	if err != nil {
		var ee *exec.ExitError
		switch {
		case errors.As(err, &ee):
			t.ExitCode = ee.ExitCode()
		case errors.Is(err, context.Canceled):
			// ctx.cancel 触发的退出 —— 这是用户/我们自己点的"中止"，不是错误。
			// 不要把"ERROR: context canceled"写到终端污染界面。
			t.ExitCode = -1
		default:
			t.ExitCode = -1
			t.pushLine("ERROR: " + err.Error())
		}
	}
	endLine := fmt.Sprintf("--- exited with code %d in %s ---",
		t.ExitCode, t.EndedAt.Sub(t.StartedAt).Round(time.Millisecond))
	t.pushLine(endLine)
	close(t.done)
	a.recordHistory(t)
	a.gcTasks() // 完成后顺便清理过老的任务
}

// gcTasks 控制 a.tasks 上限：保留最近 50 个已结束任务以及全部运行中任务。
func (a *App) gcTasks() {
	a.tasksMu.Lock()
	defer a.tasksMu.Unlock()
	type kv struct {
		id string
		t  *Task
	}
	var done []kv
	for id, t := range a.tasks {
		if !t.Running {
			done = append(done, kv{id, t})
		}
	}
	if len(done) <= 50 {
		return
	}
	sort.Slice(done, func(i, j int) bool { return done[i].t.EndedAt.Before(done[j].t.EndedAt) })
	for _, x := range done[:len(done)-50] {
		delete(a.tasks, x.id)
	}
}

// =============================================================================
// 扫描专用：行解析 + 预扫描计数
// =============================================================================

// 标准 clamscan 输出行：路径 + ": " + 状态。状态可能是 OK / FOUND / Empty file / Read error 等。
var (
	scanLineRE = regexp.MustCompile(`^(.*?): (.+)$`)
	summaryPrefixes = []string{
		"----------- SCAN SUMMARY",
		"Known viruses:", "Engine version:", "Scanned directories:",
		"Scanned files:", "Infected files:", "Data scanned:", "Data read:",
		"Time:", "Start Date:", "End Date:", "Total errors:",
	}
)

func isSummaryLine(line string) bool {
	for _, p := range summaryPrefixes {
		if strings.HasPrefix(line, p) {
			return true
		}
	}
	return false
}

// parseScanLine 返回一个绑定到指定 task 的行解析器。
func parseScanLine(t *Task) func(line string) {
	return func(line string) {
		// 找 FOUND —— 同时尽量记录文件大小与 mtime（仿照传统杀毒软件展示）。
		if strings.HasSuffix(line, " FOUND") {
			s := strings.TrimSuffix(line, " FOUND")
			if i := strings.LastIndex(s, ": "); i > 0 {
				path, sig := s[:i], s[i+2:]
				th := Threat{Path: path, Signature: sig}
				if st, err := os.Stat(path); err == nil {
					th.Size = st.Size()
					th.ModTime = st.ModTime()
				}
				t.bufMu.Lock()
				t.Infected++
				t.Scanned++
				t.Threats = append(t.Threats, th)
				t.bufMu.Unlock()
			}
			return
		}
		// 普通 "path: OK"、"path: Empty file"、"path: Read error" 等都算「处理过一个文件」
		if scanLineRE.MatchString(line) && !isSummaryLine(line) {
			if strings.Contains(line, ": ERROR") || strings.Contains(line, "Error") {
				t.bufMu.Lock()
				t.Errors++
				t.bufMu.Unlock()
			}
			t.bufMu.Lock()
			t.Scanned++
			t.bufMu.Unlock()
			return
		}
		// 最终摘要：用 clamscan 的权威数字覆盖增量统计
		switch {
		case strings.HasPrefix(line, "Scanned files: "):
			if n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "Scanned files:"))); err == nil {
				t.bufMu.Lock()
				t.Scanned = n
				t.bufMu.Unlock()
			}
		case strings.HasPrefix(line, "Infected files: "):
			if n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "Infected files:"))); err == nil {
				t.bufMu.Lock()
				t.Infected = n
				t.bufMu.Unlock()
			}
		case strings.HasPrefix(line, "Total errors: "):
			if n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "Total errors:"))); err == nil {
				t.bufMu.Lock()
				t.Errors = n
				t.bufMu.Unlock()
			}
		}
	}
}

// countFiles 在后台数 target 下的常规文件数，结果异步写入 task.TotalFiles。
// 为避免阻塞过久，可被 ctx 取消。
func countFiles(ctx context.Context, target string, recursive bool, t *Task) {
	count := 0
	walkFn := func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // 忽略权限错误等
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.Type().IsRegular() {
			count++
			if count%5000 == 0 {
				// 间歇性写一次，UI 可以实时看到估算总数变化
				t.bufMu.Lock()
				t.TotalFiles = count
				t.bufMu.Unlock()
			}
		}
		if !recursive && d.IsDir() && path != target {
			return fs.SkipDir
		}
		return nil
	}
	_ = filepath.WalkDir(target, walkFn)
	t.bufMu.Lock()
	t.TotalFiles = count
	t.bufMu.Unlock()
}

// =============================================================================
// HTTP 路由
// =============================================================================

func (a *App) routes() *http.ServeMux {
	mux := http.NewServeMux()
	sub, _ := fs.Sub(webFS, "web")
	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.FS(sub))))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		b, _ := fs.ReadFile(sub, "index.html")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(b)
	})

	mux.HandleFunc("/api/status", a.handleStatus)
	mux.HandleFunc("/api/browse", a.handleBrowse)
	mux.HandleFunc("/api/quick-targets", a.handleQuickTargets)

	mux.HandleFunc("/api/scan", a.handleScan)
	mux.HandleFunc("/api/scan/active", a.handleActiveScan)

	mux.HandleFunc("/api/freshclam", a.handleFreshclam)
	mux.HandleFunc("/api/daemon/start", a.handleDaemonStart)
	mux.HandleFunc("/api/daemon/stop", a.handleDaemonStop)
	mux.HandleFunc("/api/daemon/reload", a.handleDaemonReload)
	mux.HandleFunc("/api/daemon/log", a.handleDaemonLog)
	mux.HandleFunc("/api/daemon/log/stream", a.handleDaemonLogStream)

	mux.HandleFunc("/api/tasks", a.handleTasks)
	mux.HandleFunc("/api/task/", a.handleTaskRouter)

	mux.HandleFunc("/api/history", a.handleHistory)
	mux.HandleFunc("/api/history/", a.handleHistoryDetail)
	mux.HandleFunc("/api/history/clear", a.handleHistoryClear)

	mux.HandleFunc("/api/quarantine", a.handleQuarantineList)
	mux.HandleFunc("/api/quarantine/restore", a.handleQuarantineRestore)
	mux.HandleFunc("/api/quarantine/delete", a.handleQuarantineDelete)

	mux.HandleFunc("/api/config/raw", a.handleConfigRaw)
	mux.HandleFunc("/api/config/directives", a.handleConfigDirectives)
	mux.HandleFunc("/api/config/save", a.handleConfigSave)

	mux.HandleFunc("/api/settings", a.handleSettings)
	mux.HandleFunc("/api/i18n", a.handleI18n)

	return mux
}

// csrfGuard 拒绝来自第三方页面的状态变更请求。
//
// 背景：本服务监听 127.0.0.1，但浏览器内的 Same-Origin Policy 并不会
// 阻断跨源 POST（虽然会阻断响应读取，仍足以触发副作用）。因此对所有
// 非安全方法的 /api/* 请求校验 Origin / Referer，只放行同源调用。
// GET / HEAD / OPTIONS 视为安全方法，无校验。
func csrfGuard(addr string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		// 只对 /api/* 设防；静态资源由 GET 提供，已经豁免。
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		if !sameOrigin(r, addr) {
			http.Error(w, "cross-origin request rejected", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// sameOrigin 校验请求源是否与本服务监听地址一致。
func sameOrigin(r *http.Request, addr string) bool {
	src := r.Header.Get("Origin")
	if src == "" {
		src = r.Header.Get("Referer")
	}
	if src == "" {
		// 无 Origin/Referer：极少数 fetch 调用确实可能没有，
		// 此时回退到 Host 头自检（依赖浏览器不会伪造 Host）。
		return true
	}
	u, err := url.Parse(src)
	if err != nil {
		return false
	}
	host := u.Host
	if host == "" {
		return false
	}
	// addr 形如 "127.0.0.1:7777"；只要 host 部分匹配即可。
	want := addr
	if strings.HasPrefix(addr, ":") {
		want = "127.0.0.1" + addr
	}
	return host == want || host == r.Host
}

// =============================================================================
// /api/status
// =============================================================================

func (a *App) handleStatus(w http.ResponseWriter, r *http.Request) {
	running, endpoint := a.clamdPing()
	binFound := map[string]string{}
	for _, b := range []string{"clamscan", "clamdscan", "freshclam", "clamd", "sigtool"} {
		if p, err := exec.LookPath(b); err == nil {
			binFound[b] = p
		}
	}
	sysFC := systemFreshclamConf()
	sysCD := systemClamdConf()
	sysDB := ""
	if sysFC != "" {
		sysDB = readConfDBDir(sysFC)
	}
	if sysDB == "" {
		sysDB = findDatabaseDir()
	}
	pkexecAvail := false
	if _, err := exec.LookPath("pkexec"); err == nil {
		pkexecAvail = true
	}
	dbi := a.dbInfo()

	var activeScan string
	if p := a.activeScan.Load(); p != nil {
		activeScan = *p
	}

	// 探测实际正在跑的 clamd，把权威信息透传给前端，避免显示与实际不符。
	var daemonInfo any
	if running {
		ci := a.runningClamdInfo()
		daemonInfo = map[string]any{
			"pid":       ci.PID,
			"uid":       ci.UID,
			"owner":     ci.Owner,
			"conf_path": ci.ConfPath,
			"db_dir":    ci.DBDir,
			"pid_file":  ci.PidFile,
		}
	}

	writeJSON(w, 200, map[string]any{
		"version":          clamavVersion(),
		"daemon_running":   running,
		"daemon_endpoint":  endpoint,
		"daemon_info":      daemonInfo,
		"database":         dbi,
		"effective_db":     a.effectiveDBDir(),
		"binaries":         binFound,
		"data_dir":         a.dataDir,
		"quarantine_dir":   a.quarantineDir,
		"os":               runtime.GOOS,
		"home":             os.Getenv("HOME"),
		"is_root":          os.Geteuid() == 0,
		"pkexec_available": pkexecAvail,
		"settings":         a.currentSettings(),
		"active_scan":      activeScan,
		"profiles": map[string]any{
			"user": map[string]any{
				"freshclam_conf": a.freshclamCfg,
				"clamd_conf":     a.clamdCfg,
				"db_dir":         a.userDBDir,
				"log_dir":        a.userLogDir,
				"available":      true,
			},
			"system": map[string]any{
				"freshclam_conf": sysFC,
				"clamd_conf":     sysCD,
				"db_dir":         sysDB,
				"available":      sysFC != "" || sysCD != "",
			},
		},
	})
}

// DBFile / DBInfo —— 病毒库目录摘要。
type DBFile struct {
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
}
type DBInfo struct {
	Dir       string    `json:"dir"`
	Files     []DBFile  `json:"files"`
	NewestMod time.Time `json:"newest_mod"`
}

// dbInfo 返回当前 profile 下应使用的病毒库目录及其文件列表。
// 用户级 → ~/.clamav-gui/db；系统级 → 系统配置或常见系统位置。
// 与 effectiveDBDir() 保持一致，避免概览页与守护进程页显示前后矛盾。
func (a *App) dbInfo() DBInfo {
	dir := a.effectiveDBDir()
	info := DBInfo{Dir: dir}
	if dir == "" {
		return info
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return info
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		name := e.Name()
		if !(strings.HasSuffix(name, ".cvd") || strings.HasSuffix(name, ".cld") ||
			strings.HasSuffix(name, ".ndb") || strings.HasSuffix(name, ".hdb")) {
			continue
		}
		info.Files = append(info.Files, DBFile{Name: name, Size: fi.Size(), ModTime: fi.ModTime()})
		if fi.ModTime().After(info.NewestMod) {
			info.NewestMod = fi.ModTime()
		}
	}
	sort.Slice(info.Files, func(i, j int) bool { return info.Files[i].Name < info.Files[j].Name })
	return info
}

// =============================================================================
// /api/browse —— 目录浏览
// =============================================================================

func (a *App) handleBrowse(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Query().Get("path")
	if p == "" {
		p, _ = os.UserHomeDir()
	}
	p = filepath.Clean(p)
	st, err := os.Stat(p)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !st.IsDir() {
		writeJSON(w, 200, map[string]any{"path": p, "is_file": true})
		return
	}
	entries, err := os.ReadDir(p)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	type Entry struct {
		Name  string `json:"name"`
		IsDir bool   `json:"is_dir"`
		Size  int64  `json:"size"`
	}
	out := []Entry{}
	for _, e := range entries {
		var sz int64
		if fi, err := e.Info(); err == nil {
			sz = fi.Size()
		}
		out = append(out, Entry{Name: e.Name(), IsDir: e.IsDir(), Size: sz})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	writeJSON(w, 200, map[string]any{
		"path":    p,
		"parent":  filepath.Dir(p),
		"entries": out,
	})
}

// =============================================================================
// /api/quick-targets —— 快速扫描卡片
//
// 仅返回实际存在的目录。前端的卡片由 (icon, title_key, path) 三元组拼装；
// title_key 用 i18n 渲染为本地化标题。
// =============================================================================

type quickTarget struct {
	Icon     string `json:"icon"`
	TitleKey string `json:"title_key"`
	Path     string `json:"path"`
}

func (a *App) handleQuickTargets(w http.ResponseWriter, r *http.Request) {
	home, _ := os.UserHomeDir()
	candidates := []quickTarget{
		{"🏠", "quick.home", home},
		{"⬇", "quick.downloads", filepath.Join(home, "Downloads")},
		{"⬇", "quick.downloads", filepath.Join(home, "下载")},
		{"🗂", "quick.desktop", filepath.Join(home, "Desktop")},
		{"🗂", "quick.desktop", filepath.Join(home, "桌面")},
		{"📂", "quick.documents", filepath.Join(home, "Documents")},
		{"📂", "quick.documents", filepath.Join(home, "文档")},
		{"📷", "quick.pictures", filepath.Join(home, "Pictures")},
		{"📷", "quick.pictures", filepath.Join(home, "图片")},
		{"📦", "quick.tmp", "/tmp"},
		{"📦", "quick.vartmp", "/var/tmp"},
		{"🌐", "quick.www", "/var/www"},
		{"🗃", "quick.log", "/var/log"},
	}
	out := make([]quickTarget, 0, len(candidates))
	seen := map[string]bool{}
	for _, c := range candidates {
		if c.Path == "" || seen[c.Path] {
			continue
		}
		if st, err := os.Stat(c.Path); err == nil && st.IsDir() {
			out = append(out, c)
			seen[c.Path] = true
		}
	}
	writeJSON(w, 200, out)
}

// =============================================================================
// /api/scan —— 启动扫描（受单实例锁保护）
// =============================================================================

func (a *App) handleActiveScan(w http.ResponseWriter, r *http.Request) {
	var id string
	if p := a.activeScan.Load(); p != nil {
		id = *p
	}
	writeJSON(w, 200, map[string]string{"active_scan": id})
}

func (a *App) handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeErr(w, 405, "method not allowed")
		return
	}

	// 单扫描互斥
	a.activeScanMu.Lock()
	defer a.activeScanMu.Unlock()
	if cur := a.activeScan.Load(); cur != nil && *cur != "" {
		// 仍在跑？再确认任务实际未结束。
		a.tasksMu.RLock()
		t, ok := a.tasks[*cur]
		a.tasksMu.RUnlock()
		if ok && t.Running {
			writeJSON(w, 409, map[string]any{
				"error":    "扫描已在进行中",
				"task_id":  *cur,
			})
			return
		}
		// 任务已结束但锁未清理 —— 清掉
		empty := ""
		a.activeScan.Store(&empty)
	}

	var req ScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if strings.TrimSpace(req.Target) == "" {
		writeJSON(w, 400, map[string]any{
			"error_code": "target_empty",
			"error":      "target is required",
		})
		return
	}
	if st, err := os.Stat(req.Target); err != nil {
		code := "target_inaccessible"
		if os.IsNotExist(err) {
			code = "target_not_found"
		} else if os.IsPermission(err) {
			code = "target_permission_denied"
		}
		writeJSON(w, 400, map[string]any{
			"error_code": code,
			"path":       req.Target,
			"error":      err.Error(),
		})
		return
	} else if st.Size() == 0 && !st.IsDir() {
		// 文件存在但是空文件 —— 仍然允许扫描，但没必要走完整流程；
		// 这里只是预留，目前不阻断。
		_ = st
	}

	// 守护进程扫描：直接走 MULTISCAN 协议拿到 per-file 流；clamdscan 自己只会
	// 在 stdout 上打印一行汇总，没法给用户看进度，所以我们绕过它。
	if req.UseDaemon {
		ep, ok := a.detectClamdEndpoint()
		if !ok {
			writeJSON(w, 400, map[string]any{
				"error_code": "daemon_unreachable",
				"error":      "无法连接 clamd —— 请先启动守护进程",
			})
			return
		}
		t := &Task{
			ID:           newID(),
			Kind:         "scan",
			Cmd:          "(clamd MULTISCAN over " + ep.Network + ":" + ep.Addr + ")",
			Args:         []string{req.Target},
			Target:       req.Target,
			infectedOnly: req.InfectedOnly,
		}
		a.tasksMu.Lock()
		a.tasks[t.ID] = t
		a.tasksMu.Unlock()
		a.activeScan.Store(&t.ID)

		walkCtx, walkCancel := context.WithCancel(context.Background())
		go countFiles(walkCtx, req.Target, true, t)
		go func() {
			defer walkCancel()
			a.runNativeDaemonScan(t, req, ep)
			a.postScanActions(t, req)
			empty := ""
			a.activeScan.Store(&empty)
		}()
		writeJSON(w, 200, map[string]string{"task_id": t.ID})
		return
	}

	bin := "clamscan"
	if _, err := exec.LookPath(bin); err != nil {
		writeErr(w, 500, bin+" not found in PATH")
		return
	}

	args := a.buildScanArgs(req)
	// 按档案体系决定是否提权：用户级直接跑；系统级 + pkexec 则统一以 root 身份扫描，
	// 让用户能扫描自己读不到的路径。提权扫描的中止流程走 `pkexec kill` —— 见 Task.abort()。
	cmd, args, elevated := a.wrap(bin, args)

	t := &Task{
		ID:           newID(),
		Kind:         "scan",
		Cmd:          cmd,
		Args:         args,
		Elevated:     elevated,
		Target:       req.Target,
		infectedOnly: req.InfectedOnly,
	}
	a.tasksMu.Lock()
	a.tasks[t.ID] = t
	a.tasksMu.Unlock()
	a.activeScan.Store(&t.ID)

	// 预扫描计数（异步，可被任务取消同步取消）
	walkCtx, walkCancel := context.WithCancel(context.Background())
	go func() {
		countFiles(walkCtx, req.Target, req.Recursive, t)
	}()

	// 主执行 goroutine
	go func() {
		defer walkCancel()
		a.runTask(t, parseScanLine(t))
		a.postScanActions(t, req)
		empty := ""
		a.activeScan.Store(&empty)
	}()

	writeJSON(w, 200, map[string]string{"task_id": t.ID})
}

// postScanActions 在扫描任务结束后，按 OnFound 设定隔离或删除命中文件。
// 两条扫描路径（外部 clamscan、本地 MULTISCAN）共用同一份后置处理。
func (a *App) postScanActions(t *Task, req ScanRequest) {
	if req.OnFound == "" || len(t.Threats) == 0 {
		return
	}
	for i := range t.Threats {
		p := t.Threats[i].Path
		switch req.OnFound {
		case "quarantine":
			if err := a.quarantineMove(p); err == nil {
				t.Threats[i].Action = "moved"
			} else {
				t.Threats[i].Action = "quarantine_failed: " + err.Error()
			}
		case "remove":
			if err := os.Remove(p); err == nil {
				t.Threats[i].Action = "deleted"
			} else {
				t.Threats[i].Action = "delete_failed: " + err.Error()
			}
		}
		t.pushLine(fmt.Sprintf("[action] %s -> %s", p, t.Threats[i].Action))
	}
	a.historyMu.Lock()
	if len(a.history) > 0 && a.history[0].ID == t.ID {
		a.history[0].Threats = t.Threats
		a.saveHistory()
	}
	a.historyMu.Unlock()
}

// buildScanArgs 根据请求构造 clamscan / clamdscan 命令行。
// 重要：服务器永远不会把 -i 传给 clamscan，否则没法实时计数。
// 客户端要求"仅显示感染"时，由 SSE 流过滤而不是命令行过滤。
func (a *App) buildScanArgs(req ScanRequest) []string {
	args := []string{"--stdout"}
	if req.UseDaemon {
		// clamdscan 必须用对的 conf 才能连到正确的 socket / TCP。
		// 用户级 → ~/.clamav-gui/etc/clamd.conf（监听 ~/.clamav-gui/clamd.sock）
		// 系统级 → /usr/local/etc/clamd.conf 等
		if a.currentSettings().Profile == "system" {
			if c := systemClamdConf(); c != "" {
				args = append(args, "--config-file="+c)
			}
		} else {
			args = append(args, "--config-file="+a.clamdCfg)
		}
		// --fdpass：clamdscan 自己遍历目录，按文件向 clamd 提交 FILDES，逐文件回报结果。
		// 不加 -m（MULTISCAN）—— 那会让 clamd 在内部并行扫整个目录、只回一行汇总。
		args = append(args, "--fdpass")
		return append(args, req.Target)
	}
	appendYN := func(on bool, yes, no string) {
		if on && yes != "" {
			args = append(args, yes)
		} else if !on && no != "" {
			args = append(args, no)
		}
	}
	if req.Recursive {
		args = append(args, "-r")
	}
	appendYN(req.ScanArchives, "--scan-archive=yes", "--scan-archive=no")
	appendYN(req.ScanPDF, "--scan-pdf=yes", "--scan-pdf=no")
	appendYN(req.ScanMail, "--scan-mail=yes", "--scan-mail=no")
	appendYN(req.ScanOLE2, "--scan-ole2=yes", "--scan-ole2=no")
	appendYN(req.ScanHTML, "--scan-html=yes", "--scan-html=no")
	appendYN(req.ScanELF, "--scan-elf=yes", "--scan-elf=no")
	appendYN(req.ScanPE, "--scan-pe=yes", "--scan-pe=no")
	appendYN(req.ScanSWF, "--scan-swf=yes", "--scan-swf=no")
	if req.DetectPUA {
		args = append(args, "--detect-pua=yes")
	}
	if req.HeuristicAlerts {
		args = append(args, "--heuristic-alerts=yes")
	}
	if req.BlockEncrypted {
		args = append(args, "--alert-encrypted=yes")
	}
	if req.Bell {
		args = append(args, "--bell")
	}
	if req.AllMatch {
		args = append(args, "-z")
	}
	if !req.CrossFS {
		args = append(args, "--cross-fs=no")
	}
	if req.FollowDirSymlink {
		args = append(args, "--follow-dir-symlinks=2")
	}
	if req.FollowFileSymlink {
		args = append(args, "--follow-file-symlinks=2")
	}
	if req.MaxFileSize != "" {
		args = append(args, "--max-filesize="+req.MaxFileSize)
	}
	if req.MaxScanSize != "" {
		args = append(args, "--max-scansize="+req.MaxScanSize)
	}
	if req.MaxRecursion > 0 {
		args = append(args, "--max-recursion="+strconv.Itoa(req.MaxRecursion))
	}
	if req.MaxFiles > 0 {
		args = append(args, "--max-files="+strconv.Itoa(req.MaxFiles))
	}
	if req.ExcludeRegex != "" {
		args = append(args, "--exclude="+req.ExcludeRegex)
	}
	if req.IncludeRegex != "" {
		args = append(args, "--include="+req.IncludeRegex)
	}
	// 病毒库路径：用户档案下，若系统盘无库，则显式指向用户库。
	if req.Database != "" {
		args = append(args, "-d", req.Database)
	} else if a.currentSettings().Profile != "system" {
		if findDatabaseDir() == "" {
			if entries, _ := os.ReadDir(a.userDBDir); len(entries) > 0 {
				args = append(args, "-d", a.userDBDir)
			}
		}
	}
	return append(args, req.Target)
}

// =============================================================================
// /api/freshclam
// =============================================================================

func (a *App) handleFreshclam(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeErr(w, 405, "method not allowed")
		return
	}
	if _, err := exec.LookPath("freshclam"); err != nil {
		writeErr(w, 500, "freshclam not found in PATH")
		return
	}
	s := a.currentSettings()
	var args []string
	if s.Profile == "system" {
		args = []string{"--stdout"}
		if conf := systemFreshclamConf(); conf != "" {
			args = append(args, "--config-file="+conf)
		}
		if d := r.URL.Query().Get("datadir"); d != "" {
			args = append(args, "--datadir="+d)
		}
	} else {
		datadir := a.userDBDir
		if d := r.URL.Query().Get("datadir"); d != "" {
			datadir = d
		}
		args = []string{
			"--stdout",
			"--config-file=" + a.freshclamCfg,
			"--datadir=" + datadir,
		}
	}
	bin, args, elevated := a.wrap("freshclam", args)
	t := &Task{ID: newID(), Kind: "freshclam", Cmd: bin, Args: args, Elevated: elevated}
	a.tasksMu.Lock()
	a.tasks[t.ID] = t
	a.tasksMu.Unlock()
	go a.runTask(t, nil)
	writeJSON(w, 200, map[string]string{"task_id": t.ID})
}

// =============================================================================
// /api/daemon/{start,stop,reload}
// =============================================================================

// handleDaemonStart 启动 clamd 并最多等待 8 秒首次 PING 成功后返回。
// 这样前端不必反复刷新就能立刻看到"已运行"状态。
func (a *App) handleDaemonStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeErr(w, 405, "method not allowed")
		return
	}
	if running, _ := a.clamdPing(); running {
		writeJSON(w, 200, map[string]any{"running": true, "note": "already running"})
		return
	}
	if _, err := exec.LookPath("clamd"); err != nil {
		writeErr(w, 500, "clamd not found in PATH")
		return
	}
	s := a.currentSettings()
	dArgs := []string{"--foreground=yes"}
	if s.Profile == "system" {
		if conf := systemClamdConf(); conf != "" {
			dArgs = append(dArgs, "--config-file="+conf)
		}
	} else {
		dArgs = append(dArgs, "--config-file="+a.clamdCfg)
	}
	bin, dArgs, elevated := a.wrap("clamd", dArgs)
	t := &Task{ID: newID(), Kind: "daemon", Cmd: bin, Args: dArgs, Elevated: elevated}
	a.tasksMu.Lock()
	a.tasks[t.ID] = t
	a.tasksMu.Unlock()
	go a.runTask(t, nil)

	// 等待 PING 最多 8s
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if running, ep := a.clamdPing(); running {
			writeJSON(w, 200, map[string]any{"task_id": t.ID, "started": true, "endpoint": ep})
			return
		}
		if !t.Running {
			writeJSON(w, 500, map[string]any{"task_id": t.ID, "started": false, "exit_code": t.ExitCode})
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
	writeJSON(w, 200, map[string]any{"task_id": t.ID, "started": false, "note": "守护进程仍在启动中"})
}

// handleDaemonStop 试图用「全套手段」让 clamd 真正下线，并通过 PING 复查后才回复成功。
//
// 设计：完整停止流程会同步等待用户输入 sudo 密码（可达几十秒），HTTP 请求不能
// 阻塞这么久。所以本端点只「启动」一个停止任务并立刻返回 task_id；
// 真正的串行步骤在后台 goroutine 里跑，全程把进展写到任务日志，前端订阅 SSE
// 即可实时看见每一步，绝不会再「密码没输完就提示已停止」。
//
// 同一时间只允许一个停止序列在跑（避免重复 pkexec）。
func (a *App) handleDaemonStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeErr(w, 405, "method not allowed")
		return
	}
	if !a.daemonStopInProgress.CompareAndSwap(false, true) {
		writeJSON(w, 409, map[string]any{
			"error_code": "stop_in_progress",
			"error":      "another stop sequence is already running",
		})
		return
	}

	t := &Task{ID: newID(), Kind: "daemon-stop", Cmd: "(internal)", StartedAt: time.Now(), Running: true}
	t.done = make(chan struct{})
	a.tasksMu.Lock()
	a.tasks[t.ID] = t
	a.tasksMu.Unlock()

	go func() {
		defer func() {
			t.EndedAt = time.Now()
			t.Running = false
			close(t.done)
			a.daemonStopInProgress.Store(false)
		}()
		a.runDaemonStopSequence(t)
	}()

	writeJSON(w, 200, map[string]any{"task_id": t.ID})
}

// runDaemonStopSequence 串行执行停 clamd 的完整流程。
// 每步都向 task 的行缓冲写入清晰中文日志，前端订阅 SSE 即可看到全过程。
func (a *App) runDaemonStopSequence(t *Task) {
	const (
		shutdownWindow = 20 * time.Second // 给 clamd 足够时间冲刷库/日志后退出 —— 之前 6s 太紧
		gracePeriod    = 5 * time.Second
		pollInterval   = 250 * time.Millisecond
	)
	log := func(s string) { t.pushLine(s) }

	// 先记下 clamd 的 PID（如能拿到）。后续判断"是否真正死亡"以 PID 为准 ——
	// 比 PING 更可靠：socket 可能短时复用导致 PING 假阳性，或在 clamd 调用 close
	// 之前已对协议消息无响应。
	pidStr, pidPath := readClamdPid()
	pidNum := 0
	if pidStr != "" {
		_, _ = fmt.Sscanf(pidStr, "%d", &pidNum)
		log("已定位 clamd PID = " + pidStr + " （来自 " + pidPath + "）")
	}

	// 不直接 abort() 我们启动的 daemon Task —— abort() 在提权场景下会立刻调用
	// `pkexec /bin/kill`，导致点"停止"瞬间弹出权限框。
	// 取而代之：先用协议 SHUTDOWN（无需 root）让 clamd 自行干净退出；
	// clamd 退出后，runTask 的 cmd.Wait() 会自然返回，本地 daemon Task 的 Running
	// 也会变 false。只有在 SHUTDOWN 完全失效时（远超我们的 20s 等待），才走 pkexec。

	// ① 协议级 SHUTDOWN —— 任何客户端都能发（默认 EnableShutdownCommand=yes），无需 root
	//
	// 重要：clamd 必须看到「客户端已结束写入」才会真正去执行 SHUTDOWN。
	// 单纯 Write 完立刻 Close 会让 clamd 在读到命令前看到连接断开 —— SHUTDOWN 失效。
	// 必须 half-close（CloseWrite）告诉 clamd「我说完了，请处理」，然后阻塞读到 EOF
	// 等 clamd 处理完毕并关闭它那侧，最后再彻底 Close。
	sendShutdown := func(network, addr string) bool {
		c, err := net.DialTimeout(network, addr, 1*time.Second)
		if err != nil {
			return false
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write([]byte("nSHUTDOWN\n")); err != nil {
			_ = c.Close()
			return false
		}
		// 半关写端：发送 FIN 让 clamd 看到 EOF
		switch x := c.(type) {
		case *net.UnixConn:
			_ = x.CloseWrite()
		case *net.TCPConn:
			_ = x.CloseWrite()
		}
		// 读到 EOF（clamd 处理 SHUTDOWN 后会关连接）
		_, _ = io.Copy(io.Discard, c)
		_ = c.Close()
		return true
	}
	endpoints := [][2]string{}
	if a.clamdSocket != "" {
		endpoints = append(endpoints, [2]string{"unix", a.clamdSocket})
	}
	if s := findClamdSocket(); s != "" {
		endpoints = append(endpoints, [2]string{"unix", s})
	}
	endpoints = append(endpoints, [2]string{"tcp", "127.0.0.1:3310"})
	anySent := false
	for _, e := range endpoints {
		if sendShutdown(e[0], e[1]) {
			anySent = true
			log("已通过 " + e[0] + ":" + e[1] + " 发送 SHUTDOWN 协议命令")
		}
	}
	if !anySent {
		log("无法连接任何 clamd 端点 —— 可能 clamd 已经不在运行")
	}

	// ③ 给 SHUTDOWN 充足时间生效。clamd 在大库下可能要好几秒做清理；
	// 这里用进程死亡作为主信号（PID 不存在），辅以 PING 失败。
	if a.waitForDaemonGoneBy(pidNum, shutdownWindow, pollInterval) {
		log("clamd 已响应 SHUTDOWN 干净退出（" + shutdownWindow.String() + " 之内）")
		return
	}

	// ④ 评估是否能升权
	cs := a.currentSettings()
	canElevate := cs.Profile == "system" && os.Geteuid() != 0
	pkexecPath := ""
	if canElevate {
		if p, err := exec.LookPath("pkexec"); err == nil {
			pkexecPath = p
		}
	}
	if pkexecPath == "" {
		if cs.Profile != "system" {
			log("clamd 在 " + shutdownWindow.String() + " 后仍在运行；用户级档案不允许提权终止外部 clamd")
		} else if os.Geteuid() == 0 {
			log("clamd 仍在运行；当前为 root，可直接 kill —— 但未在常见路径找到 PID 文件")
		} else {
			log("clamd 仍在运行；系统未安装 pkexec，无法升权")
		}
		return
	}
	if pidStr == "" {
		log("clamd 仍在运行，但未能在常见路径找到 PID 文件，停止流程终止")
		return
	}

	// ⑤ pkexec SIGTERM —— 同步阻塞直到 polkit 完成（用户输完密码并发送信号才返回）
	log("请求授权，准备发送 SIGTERM 到 PID " + pidStr + "（请在弹出的鉴权对话框中输入密码）")
	if err := exec.Command(pkexecPath, "/bin/kill", "-TERM", pidStr).Run(); err != nil {
		log("pkexec SIGTERM 失败：" + err.Error() + "（很可能用户取消了鉴权）")
		return
	}
	log("SIGTERM 已发出，等待 clamd 清理退出（最长 " + gracePeriod.String() + "）")

	// ⑥ 给 clamd 时间清理后退出
	if a.waitForDaemonGoneBy(pidNum, gracePeriod, pollInterval) {
		log("clamd 已响应 SIGTERM 干净退出")
		return
	}

	// ⑦ 仍未退出，升级到 SIGKILL（polkit 默认会缓存认证，多半不再弹密码框）
	log("SIGTERM 未生效，升级到 SIGKILL")
	if err := exec.Command(pkexecPath, "/bin/kill", "-KILL", pidStr).Run(); err != nil {
		log("pkexec SIGKILL 失败：" + err.Error())
		return
	}
	if a.waitForDaemonGoneBy(pidNum, 3*time.Second, pollInterval) {
		log("clamd 已被 SIGKILL 终止")
		return
	}
	log("⚠ SIGKILL 之后 clamd 仍然在跑，这极不寻常；请人工检查")
}

// readClamdPid 读取已知常见路径中的 clamd PID 文件，返回 (pidString, sourcePath)。
func readClamdPid() (string, string) {
	for _, p := range []string{
		"/run/clamav/clamd.pid",
		"/var/run/clamav/clamd.pid",
		"/var/run/clamd.scan/clamd.pid",
		"/tmp/clamd.pid",
	} {
		if b, err := os.ReadFile(p); err == nil {
			s := strings.TrimSpace(string(b))
			if s != "" {
				return s, p
			}
		}
	}
	return "", ""
}

// waitForDaemonGoneBy 周期性检测 clamd 是否已停。判定顺序：
//  1. 如果传入了 PID（>0），用 /proc/<pid> 是否存活作为主信号（最权威）。
//  2. 否则用 clamdPing 协议探测。
// 任一返回"不在了"即视为停止成功。
func (a *App) waitForDaemonGoneBy(pid int, within, poll time.Duration) bool {
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		gone := false
		if pid > 0 {
			gone = !processAlive(pid)
		} else {
			running, _ := a.clamdPing()
			gone = !running
		}
		if gone {
			return true
		}
		time.Sleep(poll)
	}
	return false
}

func (a *App) handleDaemonReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeErr(w, 405, "method not allowed")
		return
	}
	ok := false
	for _, s := range []string{a.clamdSocket, findClamdSocket()} {
		if s == "" {
			continue
		}
		if c, err := net.DialTimeout("unix", s, 1*time.Second); err == nil {
			_, _ = c.Write([]byte("nRELOAD\n"))
			c.Close()
			ok = true
			break
		}
	}
	if !ok {
		if c, err := net.DialTimeout("tcp", "127.0.0.1:3310", 1*time.Second); err == nil {
			_, _ = c.Write([]byte("nRELOAD\n"))
			c.Close()
			ok = true
		}
	}
	writeJSON(w, 200, map[string]any{"reloaded": ok})
}

// =============================================================================
// /api/daemon/log —— 直接展示 clamd 自身的日志文件
//
// 之前守护进程页只有「我们 fork 出来那个 clamd 进程的 stdout/stderr」。
// clamd 默认安静（错误才输出），而真正的运行日志写在 LogFile 配置里。
// 因此这里直接打开 LogFile 把它的内容（或新增内容）回传给前端。
// =============================================================================

// activeClamdLogFile 返回当前档案下 clamd 实际写入的日志文件路径。
// 解析 clamd.conf 找 LogFile；若没有则回落到我们的默认 ~/.clamav-gui/log/clamd.log。
func (a *App) activeClamdLogFile() string {
	cs := a.currentSettings()
	var confPath string
	if cs.Profile == "system" {
		confPath = systemClamdConf()
	} else {
		confPath = a.clamdCfg
	}
	if confPath != "" {
		if b, err := os.ReadFile(confPath); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				s := strings.TrimSpace(line)
				if s == "" || strings.HasPrefix(s, "#") {
					continue
				}
				if strings.HasPrefix(s, "LogFile ") {
					return strings.TrimSpace(strings.TrimPrefix(s, "LogFile "))
				}
			}
		}
	}
	// 兜底
	return filepath.Join(a.userLogDir, "clamd.log")
}

// handleDaemonLog 一次性返回 clamd 日志文件的尾部 N 行（默认 500）。
func (a *App) handleDaemonLog(w http.ResponseWriter, r *http.Request) {
	logPath := a.activeClamdLogFile()
	n := 500
	if v := r.URL.Query().Get("n"); v != "" {
		if k, err := strconv.Atoi(v); err == nil && k > 0 && k < 10000 {
			n = k
		}
	}
	b, err := os.ReadFile(logPath)
	if err != nil {
		writeJSON(w, 200, map[string]any{
			"path":    logPath,
			"missing": true,
			"lines":   []string{},
		})
		return
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	writeJSON(w, 200, map[string]any{
		"path":  logPath,
		"lines": lines,
	})
}

// handleDaemonLogStream 用 SSE 持续 tail clamd 日志文件。
// 客户端打开后会先收到当前文件全量内容（限 2000 行），随后逐行接收新增。
// 文件被旋转或删除时也能恢复（重新打开同名路径）。
func (a *App) handleDaemonLogStream(w http.ResponseWriter, r *http.Request) {
	logPath := a.activeClamdLogFile()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "stream unsupported")
		return
	}

	send := func(event, data string) {
		fmt.Fprintf(w, "event: %s\n", event)
		for _, line := range strings.Split(data, "\n") {
			fmt.Fprintf(w, "data: %s\n", line)
		}
		fmt.Fprint(w, "\n")
		flusher.Flush()
	}

	// 初始：发送尾部历史
	if b, err := os.ReadFile(logPath); err == nil {
		all := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
		if len(all) > 2000 {
			all = all[len(all)-2000:]
		}
		if len(all) > 0 && all[0] != "" {
			send("batch", strings.Join(all, "\n"))
		}
	} else {
		send("info", "log file not present yet: "+logPath)
	}

	// 轮询新增内容
	var offset int64
	if st, err := os.Stat(logPath); err == nil {
		offset = st.Size()
	}
	ctx := r.Context()
	tick := time.NewTicker(800 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			st, err := os.Stat(logPath)
			if err != nil {
				continue
			}
			if st.Size() < offset {
				// 文件被截断 / 轮转，从头开始
				offset = 0
			}
			if st.Size() == offset {
				continue
			}
			f, err := os.Open(logPath)
			if err != nil {
				continue
			}
			if _, err := f.Seek(offset, 0); err != nil {
				f.Close()
				continue
			}
			buf, err := io.ReadAll(f)
			f.Close()
			if err != nil {
				continue
			}
			offset = st.Size()
			text := strings.TrimRight(string(buf), "\n")
			if text == "" {
				continue
			}
			send("batch", text)
		}
	}
}

// =============================================================================
// /api/task —— 列表、详情、SSE 流、abort
// =============================================================================

func (a *App) handleTasks(w http.ResponseWriter, r *http.Request) {
	a.tasksMu.RLock()
	defer a.tasksMu.RUnlock()
	out := []map[string]any{}
	for _, t := range a.tasks {
		out = append(out, taskSummary(t))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i]["started_at"].(time.Time).After(out[j]["started_at"].(time.Time))
	})
	writeJSON(w, 200, out)
}

func taskSummary(t *Task) map[string]any {
	return map[string]any{
		"id": t.ID, "kind": t.Kind, "cmd": t.Cmd, "running": t.Running,
		"started_at": t.StartedAt, "ended_at": t.EndedAt, "exit_code": t.ExitCode,
		"target": t.Target, "scanned": t.Scanned, "infected": t.Infected,
		"errors": t.Errors, "total_files": t.TotalFiles,
	}
}

func (a *App) handleTaskRouter(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/task/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || parts[0] == "" {
		writeErr(w, 404, "task id required")
		return
	}
	id := parts[0]
	a.tasksMu.RLock()
	t, ok := a.tasks[id]
	a.tasksMu.RUnlock()
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if len(parts) == 1 {
		writeJSON(w, 200, map[string]any{
			"id": t.ID, "kind": t.Kind, "cmd": t.Cmd, "args": t.Args,
			"running": t.Running, "started_at": t.StartedAt, "ended_at": t.EndedAt,
			"exit_code": t.ExitCode, "target": t.Target,
			"scanned": t.Scanned, "infected": t.Infected, "errors": t.Errors,
			"total_files": t.TotalFiles, "threats": t.Threats,
			"lines": t.snapshot(),
		})
		return
	}
	switch parts[1] {
	case "stream":
		a.streamTask(w, r, t)
	case "abort":
		t.abort()
		writeJSON(w, 200, map[string]any{"aborted": true})
	default:
		writeErr(w, 404, "unknown task endpoint")
	}
}

// streamTask 以 SSE 推送任务的日志和统计。
// 关键性能优化：
// 1. 服务器端在 scanFlushGap 内聚合行为一个事件，减少 SSE 包数量。
// 2. 对扫描任务，若客户端要 infected-only，则只转发 FOUND + summary 行。
// 3. 每秒推送一次 stats 事件，包含 scanned / infected / total_files / 速率。
func (a *App) streamTask(w http.ResponseWriter, r *http.Request, t *Task) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "stream unsupported")
		return
	}
	send := func(event, data string) {
		fmt.Fprintf(w, "event: %s\n", event)
		for _, line := range strings.Split(data, "\n") {
			fmt.Fprintf(w, "data: %s\n", line)
		}
		fmt.Fprint(w, "\n")
		flusher.Flush()
	}
	sendJSON := func(event string, v any) {
		b, _ := json.Marshal(v)
		send(event, string(b))
	}

	// 行过滤：仅对扫描任务、且客户端要 infected_only 时启用。
	//
	// 重要：「仅显示感染文件」不应隐藏错误信息。逻辑改为「只丢弃干净行」：
	//   - "path: OK"
	//   - "path: Empty file"
	//   - "path: Excluded"
	//   - "path: Symbolic link" 等无害提示
	// 其它一律放行 —— FOUND、错误、警告、libclamav 报错、ANSI 之外的全部信息都保留。
	keepLine := func(line string) bool {
		if t.Kind != "scan" || !t.infectedOnly {
			return true
		}
		// 始终放行的特殊标记
		if strings.HasPrefix(line, "$ ") ||
			strings.HasPrefix(line, "[action]") ||
			strings.HasPrefix(line, "---") ||
			strings.HasPrefix(line, "ERROR") ||
			strings.HasPrefix(line, "WARNING") ||
			strings.Contains(line, "LibClamAV") ||
			strings.HasSuffix(line, " FOUND") ||
			isSummaryLine(line) {
			return true
		}
		// 丢弃典型的"无事可报"行；其余的都让用户看见。
		if strings.HasSuffix(line, ": OK") ||
			strings.HasSuffix(line, ": Empty file") ||
			strings.HasSuffix(line, ": Excluded") ||
			strings.HasSuffix(line, ": Symbolic link") {
			return false
		}
		return true
	}

	// 推送已有的 backlog（一次性，批量）
	snap := t.snapshot()
	var batch []string
	for _, l := range snap {
		if keepLine(l) {
			batch = append(batch, l)
		}
	}
	if len(batch) > 0 {
		send("batch", strings.Join(batch, "\n"))
	}

	statsOf := func(done bool) map[string]any {
		elapsed := time.Since(t.StartedAt).Seconds()
		rate := 0.0
		if elapsed > 0 {
			rate = float64(t.Scanned) / elapsed
		}
		var eta float64
		if t.TotalFiles > 0 && rate > 0 && t.Scanned < t.TotalFiles {
			eta = float64(t.TotalFiles-t.Scanned) / rate
		}
		m := map[string]any{
			"running":      t.Running && !done,
			"scanned":      t.Scanned,
			"infected":     t.Infected,
			"errors":       t.Errors,
			"total_files":  t.TotalFiles,
			"elapsed_sec":  elapsed,
			"files_per_sec": rate,
			"eta_sec":      eta,
			"threats":      t.Threats,
		}
		if done {
			m["exit_code"] = t.ExitCode
		}
		return m
	}

	if !t.Running {
		sendJSON("done", statsOf(true))
		return
	}

	ch, cancel := t.subscribe()
	defer cancel()

	statsTick := time.NewTicker(1 * time.Second)
	defer statsTick.Stop()
	flushTimer := time.NewTimer(scanFlushGap)
	defer flushTimer.Stop()

	var pending []string
	flushPending := func() {
		if len(pending) == 0 {
			return
		}
		send("batch", strings.Join(pending, "\n"))
		pending = pending[:0]
	}

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case lines, open := <-ch:
			if !open {
				flushPending()
				return
			}
			for _, l := range lines {
				if keepLine(l) {
					pending = append(pending, l)
				}
			}
			if len(pending) >= 200 {
				flushPending()
				flushTimer.Reset(scanFlushGap)
			}
		case <-flushTimer.C:
			flushPending()
			flushTimer.Reset(scanFlushGap)
		case <-statsTick.C:
			sendJSON("stats", statsOf(false))
		case <-t.done:
			flushPending()
			// 把订阅者通道里残余的行也发出去
			drain := true
			for drain {
				select {
				case extra := <-ch:
					var fk []string
					for _, l := range extra {
						if keepLine(l) {
							fk = append(fk, l)
						}
					}
					if len(fk) > 0 {
						send("batch", strings.Join(fk, "\n"))
					}
				default:
					drain = false
				}
			}
			sendJSON("done", statsOf(true))
			return
		}
	}
}

// =============================================================================
// /api/history
// =============================================================================

func (a *App) handleHistory(w http.ResponseWriter, r *http.Request) {
	a.historyMu.Lock()
	defer a.historyMu.Unlock()
	writeJSON(w, 200, a.history)
}

// handleHistoryDetail 返回单条历史记录的元数据 + 完整输出日志。
// 路径形如 /api/history/<id>。/api/history/clear 走自己的处理函数；
// 这里通过路径前缀判断避免冲突。
func (a *App) handleHistoryDetail(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/history/")
	if rest == "" || rest == "clear" {
		// /api/history/clear 已注册到独立 handler；走到这里说明是浏览器误路由
		writeErr(w, 404, "not found")
		return
	}
	id := rest
	a.historyMu.Lock()
	var entry *HistoryEntry
	for i := range a.history {
		if a.history[i].ID == id {
			entry = &a.history[i]
			break
		}
	}
	a.historyMu.Unlock()
	if entry == nil {
		writeErr(w, 404, "history entry not found")
		return
	}
	var lines []string
	if b, err := os.ReadFile(a.historyLogPath(id)); err == nil {
		lines = strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	}
	writeJSON(w, 200, map[string]any{
		"entry": entry,
		"lines": lines,
	})
}

func (a *App) handleHistoryClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeErr(w, 405, "method not allowed")
		return
	}
	a.historyMu.Lock()
	// 同步清理对应的日志文件
	logDir := filepath.Join(a.dataDir, "history")
	if entries, err := os.ReadDir(logDir); err == nil {
		for _, e := range entries {
			_ = os.Remove(filepath.Join(logDir, e.Name()))
		}
	}
	a.history = nil
	a.saveHistory()
	a.historyMu.Unlock()
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// =============================================================================
// /api/quarantine
// =============================================================================

type QuarItem struct {
	Name          string    `json:"name"`
	OriginalPath  string    `json:"original_path"`
	Signature     string    `json:"signature"`
	Size          int64     `json:"size"`
	QuarantinedAt time.Time `json:"quarantined_at"`
}

type QuarMeta struct {
	OriginalPath string    `json:"original_path"`
	Signature    string    `json:"signature"`
	When         time.Time `json:"when"`
}

func (a *App) quarantineMove(src string) error {
	st, err := os.Stat(src)
	if err != nil {
		return err
	}
	if st.IsDir() {
		return errors.New("refusing to quarantine a directory")
	}
	base := filepath.Base(src)
	dst := filepath.Join(a.quarantineDir,
		fmt.Sprintf("%s.%s.quar", time.Now().UTC().Format("20060102T150405"), base))
	if err := moveFile(src, dst); err != nil {
		return err
	}
	_ = os.Chmod(dst, 0o600)
	meta := QuarMeta{OriginalPath: src, When: time.Now()}
	mb, _ := json.MarshalIndent(meta, "", "  ")
	_ = os.WriteFile(dst+".meta.json", mb, 0o600)
	return nil
}

func (a *App) handleQuarantineList(w http.ResponseWriter, r *http.Request) {
	entries, _ := os.ReadDir(a.quarantineDir)
	out := []QuarItem{}
	for _, e := range entries {
		if e.IsDir() || strings.HasSuffix(e.Name(), ".meta.json") {
			continue
		}
		fi, _ := e.Info()
		item := QuarItem{Name: e.Name(), Size: fi.Size(), QuarantinedAt: fi.ModTime()}
		mp := filepath.Join(a.quarantineDir, e.Name()+".meta.json")
		if mb, err := os.ReadFile(mp); err == nil {
			var m QuarMeta
			if json.Unmarshal(mb, &m) == nil {
				item.OriginalPath = m.OriginalPath
				item.Signature = m.Signature
				if !m.When.IsZero() {
					item.QuarantinedAt = m.When
				}
			}
		}
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].QuarantinedAt.After(out[j].QuarantinedAt) })
	writeJSON(w, 200, out)
}

type qReq struct {
	Name string `json:"name"`
	Path string `json:"path,omitempty"`
}

// safeQuarantineName 拒绝任何含路径分隔符或 ".." 的隔离区文件名，
// 防止 filepath.Join 跑出 a.quarantineDir 之外。
func safeQuarantineName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, "/\\") {
		return false
	}
	if strings.Contains(name, "..") {
		return false
	}
	return true
}

func (a *App) handleQuarantineRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeErr(w, 405, "method not allowed")
		return
	}
	var req qReq
	_ = json.NewDecoder(r.Body).Decode(&req)
	if !safeQuarantineName(req.Name) {
		writeErr(w, 400, "invalid name")
		return
	}
	src := filepath.Join(a.quarantineDir, req.Name)
	if _, err := os.Stat(src); err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	dst := req.Path
	if dst == "" {
		mb, _ := os.ReadFile(src + ".meta.json")
		var m QuarMeta
		_ = json.Unmarshal(mb, &m)
		dst = m.OriginalPath
	}
	if dst == "" {
		writeErr(w, 400, "no destination known; supply path")
		return
	}
	_ = os.MkdirAll(filepath.Dir(dst), 0o755)
	if err := moveFile(src, dst); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_ = os.Remove(src + ".meta.json")
	writeJSON(w, 200, map[string]any{"restored": dst})
}

func (a *App) handleQuarantineDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeErr(w, 405, "method not allowed")
		return
	}
	var req qReq
	_ = json.NewDecoder(r.Body).Decode(&req)
	if !safeQuarantineName(req.Name) {
		writeErr(w, 400, "invalid name")
		return
	}
	p := filepath.Join(a.quarantineDir, req.Name)
	if err := os.Remove(p); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_ = os.Remove(p + ".meta.json")
	writeJSON(w, 200, map[string]bool{"deleted": true})
}

// =============================================================================
// /api/config —— 原文 + 指令化 + 保存
// =============================================================================

// resolveConfigID 把前端传过来的 id 映射到 (实际 conf 路径, 对应 sample 路径)。
func (a *App) resolveConfigID(id string) (confPath, samplePath string, err error) {
	switch id {
	case "user-clamd":
		return a.clamdCfg, "", nil
	case "user-freshclam":
		return a.freshclamCfg, "", nil
	case "system-clamd":
		p := systemClamdConf()
		if p == "" {
			return "", "", errors.New("系统 clamd.conf 未找到")
		}
		return p, "", nil
	case "system-freshclam":
		p := systemFreshclamConf()
		if p == "" {
			return "", "", errors.New("系统 freshclam.conf 未找到")
		}
		return p, "", nil
	}
	return "", "", errors.New("未知配置 id: " + id)
}

// resolveSample 返回 id 对应的 sample 模板内容。
// 顺序：嵌入的 .sample（开发目录权威副本）→ 系统中找到的同名文件。
func resolveSample(id string) string {
	var name string
	switch id {
	case "user-clamd", "system-clamd":
		name = "clamd.conf.sample"
	case "user-freshclam", "system-freshclam":
		name = "freshclam.conf.sample"
	default:
		return ""
	}
	if s := embeddedSample(name); s != "" {
		return s
	}
	return findSample(name)
}

// handleConfigRaw 读写原始 conf 文本（保留高级用户编辑能力）。
func (a *App) handleConfigRaw(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	confPath, _, err := a.resolveConfigID(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	switch r.Method {
	case "GET":
		b, err := os.ReadFile(confPath)
		if err != nil {
			writeJSON(w, 200, map[string]any{"path": confPath, "content": "", "missing": true})
			return
		}
		writeJSON(w, 200, map[string]any{"path": confPath, "content": string(b)})
	case "POST":
		var body struct {
			Content string `json:"content"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		elevated, werr := writeFileMaybeElevated(confPath, []byte(body.Content), a.currentSettings().Profile == "system")
		if werr != nil {
			writeErr(w, 500, werr.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"saved": true, "path": confPath, "elevated": elevated})
	default:
		writeErr(w, 405, "method not allowed")
	}
}

// handleConfigDirectives 返回配置文件的指令化视图（form-friendly）。
func (a *App) handleConfigDirectives(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	confPath, _, err := a.resolveConfigID(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	sample := resolveSample(id)
	lang := strings.TrimSpace(r.URL.Query().Get("lang"))
	if lang == "" {
		lang = "zh-CN"
	}
	directives := parseSample(sample, directiveTranslations[lang])
	values := readConfValues(confPath)
	// 把当前值并入指令列表
	for i := range directives {
		directives[i].CurrentValue = values[directives[i].Name]
	}
	// 收集 sample 没列出但 conf 里出现的自定义指令
	known := map[string]bool{}
	for _, d := range directives {
		known[d.Name] = true
	}
	var custom []Directive
	for k, v := range values {
		if !known[k] {
			custom = append(custom, Directive{
				Name:         k,
				CurrentValue: v,
				Type:         "string",
				Optional:     true,
			})
		}
	}
	sort.Slice(custom, func(i, j int) bool { return custom[i].Name < custom[j].Name })
	writeJSON(w, 200, map[string]any{
		"path":       confPath,
		"directives": directives,
		"custom":     custom,
		"writable":   isWritable(confPath),
	})
}

// isWritable 判断当前进程能否写一个文件（按位检查 + 真正尝试 open）。
func isWritable(p string) bool {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

// writeFileMaybeElevated 写入文件；若因权限被拒并且允许 pkexec，则用
// `pkexec tee <path>` 重试。仅当：
//   - 调用方传入 allowElevate = true（用户在设置中勾选了 pkexec）
//   - 当前进程并非 root（root 不需要 pkexec）
//   - 系统中存在 pkexec 可执行文件
// pkexec 会弹出 polkit 鉴权对话框；用户取消则返回错误。
// 使用 exec.Command(name, args...) 形式，不经 shell，杜绝命令注入。
func writeFileMaybeElevated(path string, content []byte, allowElevate bool) (elevated bool, err error) {
	err = os.WriteFile(path, content, 0o644)
	if err == nil {
		return false, nil
	}
	if !os.IsPermission(err) || !allowElevate || os.Geteuid() == 0 {
		return false, err
	}
	pkexec, lookErr := exec.LookPath("pkexec")
	if lookErr != nil {
		return false, err // 维持原始权限错误
	}
	// 用 tee 把 stdin 写入目标文件。tee 自身不解释参数为路径以外的内容。
	// 我们不传 -a，因此 tee 会覆盖文件。注意 path 必须是受控的（这里来自 resolveConfigID 的白名单）。
	cmd := exec.Command(pkexec, "tee", path)
	cmd.Stdin = bytes.NewReader(content)
	cmd.Stdout = io.Discard
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return true, fmt.Errorf("pkexec 写入失败: %s", msg)
	}
	return true, nil
}

// handleConfigSave 把前端提交的指令值合并写回配置文件。
// 当目标文件不可写且用户已勾选 pkexec 提权时，使用 `pkexec tee` 重试。
func (a *App) handleConfigSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeErr(w, 405, "method not allowed")
		return
	}
	var body struct {
		ID     string            `json:"id"`
		Values map[string]string `json:"values"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	confPath, _, err := a.resolveConfigID(body.ID)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	sample := resolveSample(body.ID)
	var content []byte
	if sample == "" {
		// 回退：构建一份仅含已设值的精简 conf
		var sb strings.Builder
		sb.WriteString("# auto-generated by clamav-gui\n")
		keys := make([]string, 0, len(body.Values))
		for k := range body.Values {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if v := strings.TrimSpace(body.Values[k]); v != "" {
				sb.WriteString(k)
				sb.WriteString(" ")
				sb.WriteString(v)
				sb.WriteString("\n")
			}
		}
		content = []byte(sb.String())
	} else {
		content = []byte(renderConfFromDirectives(sample, body.Values))
	}
	// 系统级 profile 隐含「需要时自动提权写入」；用户级永远直接写。
	allowElevate := a.currentSettings().Profile == "system"
	elevated, werr := writeFileMaybeElevated(confPath, content, allowElevate)
	if werr != nil {
		writeErr(w, 500, werr.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"saved": true, "path": confPath, "elevated": elevated})
}

// =============================================================================
// /api/settings
// =============================================================================

func (a *App) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		writeJSON(w, 200, a.currentSettings())
	case "POST":
		var body Settings
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if body.Profile != "system" {
			body.Profile = "user"
		}
		if _, ok := uiTranslations[body.Lang]; !ok {
			body.Lang = "zh-CN"
		}
		// 不再持久化兼容字段
		body.LegacyUsePkexec = nil
		a.settingsMu.Lock()
		a.settings = body
		a.saveSettings()
		a.settingsMu.Unlock()
		writeJSON(w, 200, body)
	default:
		writeErr(w, 405, "method not allowed")
	}
}

// handleI18n 返回某种语言的全部 UI 字符串。
func (a *App) handleI18n(w http.ResponseWriter, r *http.Request) {
	lang := r.URL.Query().Get("lang")
	if lang == "" {
		lang = a.currentSettings().Lang
	}
	if _, ok := uiTranslations[lang]; !ok {
		lang = "zh-CN"
	}
	langs := make([]map[string]string, 0, len(supportedLanguages))
	for _, l := range supportedLanguages {
		langs = append(langs, map[string]string{"code": l.Code, "label": l.Label})
	}
	writeJSON(w, 200, map[string]any{
		"lang":      lang,
		"strings":   uiBundle(lang),
		"languages": langs,
	})
}

// =============================================================================
// main
// =============================================================================

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}

func main() {
	addr := flag.String("addr", "127.0.0.1:7777", "监听地址")
	open := flag.Bool("open", true, "启动后自动打开浏览器")
	flag.Parse()

	app := newApp()
	srv := &http.Server{Addr: *addr, Handler: csrfGuard(*addr, app.routes())}

	log.Printf("ClamAV GUI — listening on http://%s", *addr)
	log.Printf("Data dir: %s", app.dataDir)
	log.Printf("Quarantine dir: %s", app.quarantineDir)

	if *open {
		go func() {
			time.Sleep(500 * time.Millisecond)
			openBrowser("http://" + *addr)
		}()
	}
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
