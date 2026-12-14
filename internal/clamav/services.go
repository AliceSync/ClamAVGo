package clamav

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"clamav-gui/internal/system"
)

// Only these fixed system units are managed. The desktop never changes
// boot-time enablement or writes files under /etc.
func (s Engine) Control(ctx context.Context, start bool, line func(string)) error {
	unit, _ := daemonUnits(s.Tools)
	action := "start"
	if start {
		if dir, _ := s.SystemDatabase(); dir == "" {
			return errors.New("缺少系统病毒库。请先更新病毒库，再开启实时防护。 / Download system signatures before starting protection.")
		}
	}
	if !start {
		if unitState(ctx, s.Tools, ProtectionUnit) == "active" {
			return errors.New("请先停止访问时防护 / Stop on-access protection first")
		}
		action = "stop"
	}
	line("systemctl " + action + " " + unit)
	args := []string{"--system", action, unit}
	if !start && unit == "clamav-daemon.service" && unitState(ctx, s.Tools, "clamav-daemon.socket") == "active" {
		args = append(args, "clamav-daemon.socket")
	}
	if err := s.Tools.Authorize(ctx, "systemctl", args, line); err != nil {
		return err
	}
	if start && unitState(ctx, s.Tools, unit) != "active" {
		return errors.New("clamd 未启动，请检查系统病毒库和服务配置 / Check system signatures and clamd configuration")
	}
	return nil
}

func credential(name, config string) string {
	// systemd-run C-unescapes the value of SetCredential.
	value := strings.NewReplacer("\\", "\\\\", "\n", "\\n").Replace(config)
	return "--property=SetCredential=" + name + ":" + value
}

// A real one-shot update has a completion status. A signal sent to an
// existing daemon proves neither download nor success. Let systemd serialize
// the writers and request restoration even if the GUI exits mid-update.
func systemUpdateArgs(bin, owner, unit string, proxy *url.URL) []string {
	args := []string{"--system", "--wait", "--pipe", "--quiet", "--collect", "--service-type=exec", "--unit=clamav-desktop-update.service", "--property=User=" + owner, "--property=RuntimeMaxSec=45min"}
	if unit != "" {
		args = append(args, "--property=Conflicts="+unit, "--property=After="+unit, "--property=OnSuccess="+unit, "--property=OnFailure="+unit)
	}
	if proxy != nil {
		// Keep the distribution config and its AppArmor access rules. libcurl
		// consumes these variables only in this transient updater.
		args = append(args, "--setenv=https_proxy="+proxy.String(), "--setenv=http_proxy="+proxy.String(), "--setenv=NO_PROXY=", "--setenv=no_proxy=")
	}
	args = append(args, bin, "--stdout", "--datadir=/var/lib/clamav")
	if proxy != nil {
		args = append(args, "--no-dns")
	}
	return args
}

func (s Engine) UpdateSystem(ctx context.Context, line func(string), proxy *url.URL, allowPause bool) error {
	bin := s.Tools.Find("freshclam")
	if bin == "" {
		return errors.New("请安装系统版 FreshClam / System FreshClam required")
	}
	_, unit := daemonUnits(s.Tools)
	state := unitState(ctx, s.Tools, unit)
	if state == "activating" || state == "deactivating" || state == "reloading" {
		return errors.New("自动更新服务正在切换状态，请稍后重试。 / Automatic updater is busy. Retry shortly.")
	}
	active := state == "active"
	if active && !allowPause {
		return errors.New("自动更新服务已启动。请刷新状态后重新确认更新。 / Refresh and confirm the update again.")
	}
	if !active && proxy == nil {
		if err := s.Tools.Authorize(ctx, "freshclam", s.progressArgs(ctx, bin, []string{"--stdout"}), line); err != nil {
			return err
		}
	} else {
		if s.Tools.Find("systemd-run") == "" || !exists("/run/systemd/system") {
			return errors.New("当前系统无法执行此更新，请在设置中切换到普通模式。 / Switch to standard mode to update without systemd.")
		}
		st, err := os.Lstat("/var/lib/clamav")
		if err != nil {
			return err
		}
		uid := st.Sys().(*syscall.Stat_t).Uid
		owner, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
		if !st.IsDir() || uid == 0 || err != nil || (owner.Username != "clamav" && owner.Username != "clamupdate" && owner.Username != "clamscan") {
			return errors.New("无法确认系统病毒库账户，请改用普通模式。 / Unknown database account. Use standard mode.")
		}
		if !active {
			unit = ""
		}
		args := s.progressArgs(ctx, bin, systemUpdateArgs(bin, owner.Username, unit, proxy))
		err = s.Tools.Authorize(ctx, "systemd-run", args, line)
		if active && !errors.Is(err, system.ErrDismissed) {
			for attempt := 0; attempt < 12; attempt++ {
				if unitState(ctx, s.Tools, unit) == "active" {
					break
				}
				if attempt == 11 {
					return errors.Join(err, errors.New("无法确认自动更新服务已恢复，请检查系统自动更新。 / Could not confirm automatic updater restart."))
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(250 * time.Millisecond):
				}
			}
		}
		if err != nil {
			return err
		}
	}
	dir, _ := s.SystemDatabase()
	if dir == "" || ((active || proxy != nil) && dir != "/var/lib/clamav") {
		return errors.New("未找到完整的系统病毒库，请检查网络代理后重试。 / No complete system signatures. Check the proxy and retry.")
	}
	if scanner := s.Tools.Find("clamscan"); scanner != "" {
		if readable, _ := findDB([]string{dir}); readable != "" {
			return s.testSignatures(ctx, scanner, dir, line)
		}
	}
	return nil
}

func safeValue(value string) bool {
	return !strings.ContainsAny(value, "\\%$\"#") && strings.IndexFunc(value, unicode.IsControl) < 0 && strings.TrimSpace(value) == value
}

func (s Engine) watchPath(target string) (string, error) {
	if !filepath.IsAbs(target) || strings.ContainsAny(target, "\r\n") {
		return "", errors.New("请选择有效目录 / Invalid watch directory")
	}
	path, err := filepath.EvalSymlinks(target)
	if err != nil {
		return "", err
	}
	st, err := os.Stat(path)
	if err != nil || !st.IsDir() {
		return "", errors.New("请选择普通目录 / Choose a directory")
	}
	for _, skip := range append(s.exclusions(), s.DBDirs...) {
		if skip != "" && (path == skip || strings.HasPrefix(path, skip+"/")) {
			return "", errors.New("不可监控特殊目录或应用数据 / Reserved directory")
		}
	}
	if path == "/" {
		return "", errors.New("不可监控根目录 / Cannot monitor the filesystem root")
	}
	return path, nil
}

func validateOnAccessPath(path string) error {
	if !safeValue(path) || filepath.Clean(path) != path || (!strings.HasPrefix(path, "/home/") && !strings.HasPrefix(path, "/srv/") && !strings.HasPrefix(path, "/mnt/") && !strings.HasPrefix(path, "/media/")) {
		return errors.New("请选择 /home、/srv、/mnt 或 /media 下的目录 / Select a directory under /home, /srv, /mnt or /media")
	}
	return nil
}

func OnAccessArgs(file string) []string {
	return []string{"--foreground", "--stream", "--config-file=" + file}
}

func protectionUnitArgs(clamonacc, conf string, automatic bool) []string {
	args := []string{"--system", "--unit=" + ProtectionUnit, "--setenv=no_proxy=*", "--setenv=NO_PROXY=*", "--collect", "--service-type=exec", "--property=StandardOutput=journal", "--property=StandardError=journal", credential("clamd.conf", conf)}
	if automatic {
		return append(args, "--property=UMask=0077", "--property=NoNewPrivileges=yes", "--property=KillMode=mixed", "--property=TimeoutStopSec=45", GuardPath, "serve")
	}
	return append(append(args, clamonacc), OnAccessArgs("${CREDENTIALS_DIRECTORY}/clamd.conf")...)
}

func (s Engine) OnAccess(ctx context.Context, line func(string), policy Protection, block bool) error {
	p, err := s.ProtectionPaths(policy, true)
	if err != nil {
		return err
	}
	if p.Auto && !GuardInstalled() {
		return errors.New("请先安装系统隔离服务 / Install the quarantine service first")
	}
	d := s.Services(ctx)
	if !d.CanProtect {
		return errors.New("缺少系统防护组件 / Missing on-access components")
	}
	if dir, _ := s.SystemDatabase(); dir == "" {
		return errors.New("请先更新系统病毒库。 / Update system signatures first.")
	}
	if !d.Active && d.Socket == "" {
		line("正在准备实时防护引擎 / Preparing real-time protection")
		if err := s.Control(ctx, true, line); err != nil {
			return err
		}
	}
	if d.Socket == "" {
		wait, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		for {
			d = s.Services(wait)
			if d.Socket != "" {
				break
			}
			if !d.Active && wait.Err() == nil {
				return errors.New("实时防护引擎已停止，请检查系统病毒库和服务日志。 / Protection engine stopped. Check system signatures and the service log.")
			}
			select {
			case <-wait.Done():
				return errors.New("实时防护无法连接引擎，请检查 clamd 的本地套接字权限。 / Protection cannot reach clamd. Check local socket permissions.")
			case <-time.After(500 * time.Millisecond):
			}
		}
	}
	if d.OnAccess {
		return errors.New("请先停止已有的防护 / Protection is already active")
	}
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	pong, uid, err := exchange(probe, d.Socket, "PING", nil)
	if err != nil || pong != "PONG" {
		return errors.New("clamd 未响应 / clamd not responding")
	}
	// With systemd socket activation the listener's peer may be PID 1.
	if uid == 0 && d.Active {
		pid, err := system.Output(ctx, system.Command(ctx, s.Tools.Find("systemctl"), "--system", "show", "--property=MainPID", "--value", d.Unit))
		if n, e := strconv.Atoi(pid); err == nil && e == nil && n > 1 {
			if info, e := os.Stat(fmt.Sprintf("/proc/%d", n)); e == nil {
				uid = info.Sys().(*syscall.Stat_t).Uid
			}
		}
	}
	conf, err := p.Config(d.Socket, uid, block)
	if err != nil {
		return err
	}
	line(conf)
	// A fanotify descriptor may be disconnected from clamd's mount namespace.
	// Stream over the configured Unix socket without changing AppArmor policy.
	args := protectionUnitArgs(s.Tools.Find("clamonacc"), conf, p.Auto)
	if err := s.Tools.Authorize(ctx, "systemd-run", args, line); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(1500 * time.Millisecond):
	}
	if unitState(ctx, s.Tools, ProtectionUnit) != "active" {
		return errors.New("防护未运行，请检查 fanotify 和系统日志 / Check fanotify and journalctl -u " + ProtectionUnit)
	}
	line("systemd · " + ProtectionUnit)
	return nil
}
