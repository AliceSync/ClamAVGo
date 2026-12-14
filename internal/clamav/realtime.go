package clamav

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"
)

// Protection is snapshotted when a monitor starts. Auto is opt-in in each mode.
type Protection struct {
	Include, Exclude                    []string
	Recursive, Extra, DenyOnError       bool
	Auto                                bool
	MaxMiB, Threads, TimeoutMS, Retries int
}

func DefaultProtection(system bool) Protection {
	return Protection{Recursive: system, MaxMiB: 5, Threads: 3, TimeoutMS: 5000}
}

func (p Protection) Clone() Protection {
	p.Include = slices.Clone(p.Include)
	p.Exclude = slices.Clone(p.Exclude)
	return p
}

func (p Protection) Validate() error {
	if len(p.Include) > 32 || len(p.Exclude) > 80 || p.MaxMiB < 1 || p.MaxMiB > 4095 || p.Threads < 1 || p.Threads > 32 || p.TimeoutMS < 500 || p.TimeoutMS > 120000 || p.Retries < 0 || p.Retries > 5 {
		return errors.New("防护参数超出范围 / Protection setting out of range")
	}
	if !p.Recursive && (p.Extra || len(p.Exclude) > 0) {
		return errors.New("额外扫描及排除子目录需要先开启递归监控 / Extra scanning and exclusions need recursive monitoring")
	}
	return nil
}

func inside(path, dir string) bool {
	return dir != "" && (path == dir || strings.HasPrefix(path, dir+"/"))
}

func (p Protection) Excluded(path string) bool {
	for _, x := range p.Exclude {
		if inside(path, x) {
			return true
		}
	}
	return false
}

func (p Protection) Covers(path string) bool {
	if filepath.Clean(path) != path || !filepath.IsAbs(path) || p.Excluded(path) {
		return false
	}
	for _, dir := range p.Include {
		if p.Recursive && inside(path, dir) && path != dir || filepath.Dir(path) == dir {
			return true
		}
	}
	return false
}

func (s Engine) ProtectionPaths(p Protection, system bool) (Protection, error) {
	if err := p.Validate(); err != nil {
		return p, err
	}
	if len(p.Include) == 0 {
		return p, errors.New("请选择监控目录 / Choose a watched folder")
	}
	p = p.Clone()
	for i, dir := range p.Include {
		path, err := s.watchPath(dir)
		if err != nil {
			return p, err
		}
		if !safeValue(path) || !utf8.ValidString(path) || len(path) > 3000 {
			return p, errors.New("监控路径包含不支持的字符 / Unsupported watch path")
		}
		if system {
			if err := validateOnAccessPath(path); err != nil {
				return p, err
			}
		}
		for _, old := range p.Include[:i] {
			if old == path || p.Recursive && (inside(old, path) || inside(path, old)) {
				return p, fmt.Errorf("监控目录重复或重叠 / Duplicate or overlapping watch: %s", path)
			}
		}
		p.Include[i] = path
	}
	for i, dir := range p.Exclude {
		path, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return p, err
		}
		st, err := os.Stat(path)
		valid := false
		for _, root := range p.Include {
			if root != path && inside(path, root) {
				valid = true
			}
		}
		if !valid || err != nil || !st.IsDir() || !safeValue(path) || !utf8.ValidString(path) || len(path) > 3000 || slices.Contains(p.Exclude[:i], path) {
			return p, fmt.Errorf("排除项须为监控范围内的独立子目录 / Choose a distinct subfolder to exclude: %s", dir)
		}
		p.Exclude[i] = path
	}
	if p.Recursive {
		for _, skip := range append(s.exclusions(), s.DBDirs...) {
			if skip == "" || p.Excluded(skip) {
				continue
			}
			if st, err := os.Stat(skip); err == nil && st.IsDir() && p.Covers(skip) && safeValue(skip) {
				p.Exclude = append(p.Exclude, skip)
			}
		}
	}
	return p, nil
}

func (p Protection) Config(socket string, uid uint32, block bool) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	if uid == 0 || len(p.Include) == 0 || !safeValue(socket) || filepath.Clean(socket) != socket || (!strings.HasPrefix(socket, "/run/") && !strings.HasPrefix(socket, "/var/run/")) {
		return "", errors.New("无法确认 clamd 账户或套接字 / Invalid daemon identity or socket")
	}
	if !block && (p.Auto || p.DenyOnError) {
		return "", errors.New("自动隔离及出错阻断需要启用访问阻断 / Enable prevention first")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "LocalSocket %s\nOnAccessExcludeUID %d\n", socket, uid)
	for _, root := range p.Include {
		if err := validateOnAccessPath(root); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "OnAccessIncludePath %s\n", root)
	}
	for _, dir := range p.Exclude {
		if err := validateOnAccessPath(dir); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "OnAccessExcludePath %s\n", dir)
	}
	yn := func(v bool) string {
		if v {
			return "yes"
		}
		return "no"
	}
	fmt.Fprintf(&b, "OnAccessPrevention %s\nOnAccessDisableDDD %s\nOnAccessExtraScanning %s\nOnAccessDenyOnError %s\n", yn(block), yn(!p.Recursive), yn(p.Extra), yn(p.DenyOnError))
	fmt.Fprintf(&b, "OnAccessMaxFileSize %dM\nStreamMaxLength %dM\nOnAccessMaxThreads %d\nOnAccessCurlTimeout %d\nOnAccessRetryAttempts %d\n", p.MaxMiB, p.MaxMiB, p.Threads, p.TimeoutMS, p.Retries)
	if b.Len() > 24000 {
		return "", errors.New("监控路径总长度过长 / Watch configuration too long")
	}
	return b.String(), nil
}

const GuardPath = "/usr/local/libexec/clamav-desktop-guard"
const GuardVault = "/var/lib/clamav-desktop-guard"

// A system service must never execute a copy that can be replaced by a desktop user.
func GuardInstalled() bool {
	for path := GuardPath; ; path = filepath.Dir(path) {
		st, err := os.Lstat(path)
		if err != nil || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return false
		}
		if path == GuardPath {
			if !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 || st.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
				return false
			}
		} else if !st.IsDir() {
			return false
		}
		if path == "/" {
			return true
		}
	}
}

type FindingClass string

const (
	Malware   FindingClass = "malware"
	Riskware  FindingClass = "pua"
	Encrypted FindingClass = "encrypted"
	ScanLimit FindingClass = "limit"
	Advisory  FindingClass = "advisory"
)

func Classify(signature string) FindingClass {
	s := strings.ToLower(strings.TrimSpace(signature))
	switch {
	case strings.HasPrefix(s, "heuristics.limits."), strings.HasPrefix(s, "limits.exceeded"), strings.HasPrefix(s, "heuristics.exceeded."):
		return ScanLimit
	case strings.Contains(s, "encrypted"), strings.Contains(s, "password.protected"), strings.Contains(s, "passwordprotected"):
		return Encrypted
	case strings.HasPrefix(s, "pua."), strings.HasPrefix(s, "pua:"), strings.HasPrefix(s, "pup."), strings.Contains(s, ".pua."):
		return Riskware
	case s == "", strings.HasPrefix(s, "heuristics."), strings.HasPrefix(s, "heuristic."), strings.HasPrefix(s, "heur."), strings.HasPrefix(s, "structured."), strings.HasPrefix(s, "safebrowsing."), strings.Contains(s, ".macro."), strings.ContainsAny(s, " \t\r\n"):
		return Advisory
	}
	return Malware
}

func DetectionLine(line string) (string, string, bool) {
	raw, ok := strings.CutSuffix(strings.TrimSpace(line), " FOUND")
	if !ok {
		return "", "", false
	}
	path := raw
	if !filepath.IsAbs(raw) {
		_, path, _ = strings.Cut(raw, " -> ")
	}
	i := strings.LastIndex(path, ": ")
	if i <= 0 || !filepath.IsAbs(path[:i]) || len(path) > 8192 || strings.ContainsAny(path, "\x00\r\n") {
		return "", "", false
	}
	sig := path[i+2:]
	return path[:i], sig, sig != "" && !IsLimit(sig)
}
