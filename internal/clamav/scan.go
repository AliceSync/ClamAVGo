package clamav

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"clamav-gui/internal/system"
)

type ScanOptions struct {
	Control            *system.ScanControl
	Scope              Scope
	Home               string
	Policy             *Policy
	roots              []string
	Target, Database   string
	Recursive          bool
	Privileged, Daemon bool
	LargeFile          bool
}
type Progress interface {
	Line(string)
	Counts(int, int, int)
	Detection(string, string)
	ScanIssue(path, reason string)
	SkippedLinks(int)
	UseStandalone()
	Estimate(int, bool, bool)
	Current(string)
}

func (s Engine) ScanCommand(ctx context.Context, r ScanOptions) (*exec.Cmd, error) {
	var scanner, dir string
	if r.Privileged {
		if r.Database != "" || r.Daemon {
			return nil, errors.New("管理员扫描只允许系统引擎和系统病毒库 / System engine and database required")
		}
		scanner = s.Tools.Find("clamscan")
		dir, _ = s.SystemDatabase()
	} else {
		scanner, _ = s.Find(ctx, "clamscan")
		dir, _ = s.Database()
	}
	if scanner == "" {
		return nil, errors.New("请先安装 clamscan / Install clamscan first")
	}

	if r.Database != "" {
		dir = r.Database
	}
	if !filepath.IsAbs(dir) {
		return nil, errors.New("请先更新病毒库 / Update signatures first")
	}
	args := []string{"--stdout", "--database=" + dir, "--follow-dir-symlinks=0", "--follow-file-symlinks=0", "--cross-fs=no", "--alert-exceeds-max=yes"}
	if r.Database == "" {
		args = append(args, "--official-db-only=yes")
	}
	policy := DefaultPolicy()
	if r.Policy != nil {
		policy = *r.Policy
	}
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	if r.LargeFile {
		if r.Recursive || r.Scope != Custom || r.Daemon {
			return nil, errors.New("大文件复查仅适用于单个文件 / Large-file retry requires a single file")
		}
		policy.MaxFileMiB = max(512, policy.MaxFileMiB)
		policy.MaxScanMiB = max(1536, policy.MaxFileMiB, policy.ScanSize())
	}
	if policy.MaxScanMiB > 0 && policy.MaxScanMiB < policy.MaxFileMiB {
		return nil, errors.New("请在高级选项中将累计上限调到不小于单文件上限。 / Set the total limit at least as high as the per-file limit in Advanced.")
	}
	if r.Recursive {
		args = append(args, "--recursive=yes", "--max-dir-recursion="+strconv.Itoa(policy.DirectoryDepth()))
	}
	if policy != DefaultPolicy() {
		if missing := policy.Unsupported(s.Options(ctx, scanner)); missing != "" {
			return nil, fmt.Errorf("当前引擎不支持 %s，请恢复默认值。 / Unsupported option %s. Restore scan defaults.", missing, missing)
		}
	}
	args = append(args, policy.flags()...)
	for _, path := range s.exclusions() {
		args = append(args, "--exclude-dir=^"+regexp.QuoteMeta(path)+"(/|$)")
	}
	args = append(args, "--")
	args = append(args, r.targets()...)
	if r.Privileged {
		return s.Tools.AuthorizedCommand(ctx, "clamscan", args...)
	}
	return s.engineCommand(ctx, scanner, args...), nil
}

// Limits are coverage gaps. ClamAV reports them as heuristic matches
// with --alert-exceeds-max, sometimes followed by an ERROR for the same file.
func IsLimit(signature string) bool {
	return strings.HasPrefix(signature, "Heuristics.Limits.Exceeded.") || signature == "Heuristics.Limits.Exceeded"
}

type scanStats struct {
	checked, hits, errs                     int
	summary, filesSeen, hitsSeen, ambiguous bool
	limits, limitErrors, links              int
	lastLimit                               string
}

func (p *scanStats) parse(j Progress, line string) {
	prevLimit := p.lastLimit
	p.lastLimit = ""
	if strings.Trim(line, " -") == "SCAN SUMMARY" {
		// A path containing line breaks can look like a summary marker.
		// Never accept a clean result from ambiguous output.
		if p.summary {
			p.ambiguous = true
		}
		p.summary = true
		if p.links > 0 {
			j.SkippedLinks(p.links)
		}
	}
	if p.summary {
		k, v, _ := strings.Cut(line, ": ")
		if n, e := strconv.Atoi(strings.TrimSpace(v)); e == nil && n >= 0 {
			switch k {
			case "Scanned files":
				p.checked = n
				p.filesSeen = true
			case "Infected files":
				p.hits = max(p.hits, n-p.limits)
				p.hitsSeen = true
			case "Total errors":
				p.errs = max(p.errs, n-p.limitErrors)
			}
		}
	} else if strings.HasSuffix(line, ": Symbolic link") {
		p.links++
		return
	} else if strings.HasSuffix(line, " FOUND") {
		raw := strings.TrimSuffix(line, " FOUND")
		i := strings.LastIndex(raw, ": ")
		if i > 0 && filepath.IsAbs(raw[:i]) && IsLimit(raw[i+2:]) {
			p.limits++
			p.lastLimit = raw[:i]
			j.Current(p.lastLimit)
			j.ScanIssue(p.lastLimit, raw[i+2:])
			j.Line(line)
			return
		}
		p.hits++
		p.checked++
		if i > 0 && filepath.IsAbs(raw[:i]) {
			j.Detection(raw[:i], raw[i+2:])
			j.Current(raw[:i])
		}
	} else if strings.HasSuffix(line, ": OK") {
		j.Current(strings.TrimSuffix(line, ": OK"))
		p.checked++
	} else if prevLimit != "" && line == prevLimit+": Virus(es) detected ERROR" {
		p.limitErrors++
		j.Line(line)
		return
	} else if strings.HasPrefix(line, "ERROR:") || strings.HasSuffix(line, " ERROR") || strings.HasPrefix(line, "WARNING:") {
		p.errs++
		j.ScanIssue("", line)
	}
	j.Counts(p.checked, p.hits, p.errs)
	if !strings.HasSuffix(line, ": OK") || p.checked%100 == 0 || p.checked < 3 {
		j.Line(line)
	}
}

func (r ScanOptions) retrySize() int {
	if r.Policy != nil {
		return max(512, r.Policy.MaxFileMiB)
	}
	return 512
}

func (r ScanOptions) targets() []string {
	if len(r.roots) == 0 {
		return []string{r.Target}
	}
	return r.roots
}

func (s Engine) Scan(ctx context.Context, j Progress, r ScanOptions) error {
	if r.LargeFile && (r.Scope != Custom || r.Daemon || r.Recursive) {
		return errors.New("大文件复查仅适用于单个文件 / Large-file retry requires a single file")
	}
	if r.Daemon && (r.Privileged || r.Policy != nil || r.Database != "") {
		return errors.New("clamd 使用服务端扫描设置 / Incompatible daemon options")
	}
	switch r.Scope {
	case Quick:
		roots, err := quickTargets(r.Home)
		if err != nil {
			return err
		}
		r.roots = roots
	case Full:
		roots, err := s.fullTargets()
		if err != nil {
			return err
		}
		r.roots = roots
	case Custom:
		r.roots = []string{r.Target}
	default:
		return errors.New("无效的扫描模式 / Invalid scan scope")
	}
	if len(r.roots) == 0 {
		return errors.New("未找到可扫描的目录 / No matching folders")
	}
	if r.Scope != Custom {
		r.Recursive = true
	}
	for i, root := range r.roots {
		if err := r.Control.Wait(ctx); err != nil {
			return err
		}
		if !filepath.IsAbs(root) || strings.ContainsAny(root, "\r\n") {
			return errors.New("请选择绝对路径 / Choose an absolute path")
		}
		path := filepath.Clean(root)
		r.roots[i] = path
		st, err := os.Lstat(path)
		if err != nil && r.Scope != Custom {
			// Keep inaccessible roots in the request. The engine may be elevated,
			// and the remaining roots should still be checked.
			continue
		}
		if err != nil && !(r.Privileged && os.IsPermission(err)) {
			return err
		}
		if r.LargeFile {
			if st == nil || !st.Mode().IsRegular() {
				return errors.New("复查前无法确认目标是普通文件。 / Cannot verify regular file for retry.")
			}
			if st.Size() > int64(r.retrySize())<<20 {
				return fmt.Errorf("文件仍超过 %d MiB，本次未扫描。 / File exceeds %d MiB. Not scanned.", r.retrySize(), r.retrySize())
			}
		}
		if st != nil && !st.IsDir() && !st.Mode().IsRegular() {
			return errors.New("请选择普通文件或目录 / Select a regular file or directory")
		}
	}
	if r.Scope != Custom {
		j.Line("扫描范围 / Scan roots · " + strings.Join(r.roots, " · "))
	}
	partial, err := s.estimate(ctx, j, r)
	tooDeep := errors.Is(err, errTooDeep)
	if err != nil && !tooDeep {
		return err
	}
	if r.Daemon {
		return s.scanDaemon(ctx, j, r)
	}
	cmd, err := s.ScanCommand(ctx, r)
	if err != nil {
		return err
	}
	j.Line(cmd.Path + "  " + strings.Join(cmd.Args[1:], " "))
	var stats scanStats
	code, err := r.Control.Stream(ctx, cmd, func(line string) { stats.parse(j, line) })
	if err != nil {
		return err
	}
	if r.Privileged {
		if err := system.AuthorizationError(code); err != nil {
			return err
		}
	}
	complete := stats.filesSeen && stats.hitsSeen && !stats.ambiguous
	if code > 1 && !(code == 2 && complete && stats.limitErrors > 0 && stats.errs == 0) {
		if code == 2 && complete && stats.checked > 0 && stats.errs > 0 {
			return errors.New("部分文件检查出错，请查看下方原因。 / Some files could not be checked. See details below.")
		}
		return fmt.Errorf("扫描未能完成，请查看技术日志（退出码 %d）。 / Scan could not finish. Check the log (exit %d).", code, code)
	}
	if !complete || code == 1 && stats.hits+stats.limits == 0 || code == 0 && stats.hits > 0 {
		return errors.New("扫描结果不完整 / Incomplete scan summary")
	}
	if stats.errs > 0 {
		return errors.New("扫描出现警告或错误，请查阅记录 / Scan warnings or errors, review log")
	}
	if tooDeep {
		return errTooDeep
	}
	if partial && !r.Privileged {
		return errors.New("未能完整遍历扫描目录，请检查权限和目录深度 / Incomplete directory traversal")
	}
	if stats.checked == 0 && stats.hits == 0 && stats.limits == 0 {
		return errors.New("未扫描到文件 / No files scanned")
	}
	return nil
}
