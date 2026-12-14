package clamav

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"clamav-gui/internal/system"
)

// Discover only local sockets. Never send file contents to TCP endpoints.
type Daemon struct {
	Socket, Version, Unit, UpdaterUnit, Invocation string
	Active, UpdaterActive, OnAccess, CanProtect    bool
	Guard                                          bool
	Limits                                         DaemonLimits
	LegacyAccess, AccessUnknown                    bool
}

const ProtectionUnit = "clamav-desktop-onaccess.service"

func unitState(ctx context.Context, tools system.Tools, unit string) string {
	ctl := tools.Find("systemctl")
	if ctl == "" {
		return ""
	}
	sub, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, _ := system.Output(sub, system.Command(sub, ctl, "--system", "show", "--property=ActiveState", "--value", unit))
	return out
}

func daemonUnits(tools system.Tools) (string, string) {
	if tools.Find("apt-get") != "" || exists("/etc/clamav/clamd.conf") {
		return "clamav-daemon.service", "clamav-freshclam.service"
	}
	return "clamd@scan.service", "clamav-freshclam.service"
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

// Only show explicit limits from the configuration for the connected socket.
// These are hints, since clamd may still have an older configuration loaded.
type DaemonLimits struct {
	FileBytes, StreamBytes, ScanBytes int64
	Threads                           int
}

func configuredSize(value string) int64 {
	value = strings.ToUpper(value)
	scale := int64(1)
	switch {
	case strings.HasSuffix(value, "K"):
		scale = 1 << 10
	case strings.HasSuffix(value, "M"):
		scale = 1 << 20
	case strings.HasSuffix(value, "G"):
		scale = 1 << 30
	}
	if scale != 1 {
		value = value[:len(value)-1]
	}
	n, err := strconv.ParseUint(value, 10, 33)
	if err != nil {
		return 0
	}
	return int64(n) * scale
}

func daemonProfile(text string) (string, DaemonLimits) {
	var socket string
	var limits DaemonLimits
	for line := range strings.Lines(text) {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		v := strings.Trim(fields[1], "\"")
		switch fields[0] {
		case "LocalSocket":
			path := filepath.Clean(v)
			if strings.HasPrefix(path, "/run/") || strings.HasPrefix(path, "/var/run/") {
				socket = path
			}
		case "MaxFileSize":
			limits.FileBytes = configuredSize(v)
		case "MaxScanSize":
			limits.ScanBytes = configuredSize(v)
		case "StreamMaxLength":
			limits.StreamBytes = configuredSize(v)
		case "MaxThreads":
			limits.Threads, _ = strconv.Atoi(v)
		}
	}
	return socket, limits
}
func socketPaths() ([]string, map[string]DaemonLimits) {
	var paths []string
	profiles := make(map[string]DaemonLimits)
	for _, cfg := range []string{"/etc/clamav/clamd.conf", "/etc/clamd.d/scan.conf", "/etc/clamd.conf", "/usr/local/etc/clamd.conf"} {
		b, err := os.ReadFile(cfg)
		if err != nil {
			continue
		}
		if socket, limits := daemonProfile(string(b)); socket != "" {
			paths = append(paths, socket)
			if _, ok := profiles[socket]; !ok {
				profiles[socket] = limits
			}
		}
	}
	return append(paths, "/run/clamav/clamd.ctl", "/run/clamd.scan/clamd.sock", "/run/clamd/clamd.sock", "/run/clamav/clamd.sock"), profiles
}

func (s Engine) Services(ctx context.Context) Daemon {
	var d Daemon
	d.Unit, d.UpdaterUnit = daemonUnits(s.Tools)
	if s.Tools.Find("systemctl") != "" && exists("/run/systemd/system") {
		d.Active = unitState(ctx, s.Tools, d.Unit) == "active"
		d.UpdaterActive = unitState(ctx, s.Tools, d.UpdaterUnit) == "active"
		access, err := s.protectionStatus(ctx)
		d.OnAccess, d.AccessUnknown = access.state == "active", err != nil
		d.Invocation, d.LegacyAccess, d.Guard = access.invocation, access.legacy, access.guard
		d.CanProtect = s.Tools.Find("systemd-run") != "" && s.Tools.Find("clamonacc") != ""
		// Probing a dormant socket unit would start clamd without a user action.
		if !d.Active && d.Unit == "clamav-daemon.service" && unitState(ctx, s.Tools, "clamav-daemon.socket") == "active" {
			return d
		}
	}
	seen := map[string]bool{}
	paths, profiles := socketPaths()
	for _, p := range paths {
		if seen[p] {
			continue
		}
		seen[p] = true
		if st, err := os.Lstat(p); err != nil || st.Mode()&os.ModeSocket == 0 {
			continue
		}
		probe, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		ready := probeDaemon(probe, &d, p)
		cancel()
		if ready {
			d.Limits = profiles[p]
			break
		}
	}
	return d
}

// Distribution configurations can disable VERSION while leaving PING
// and file scanning available. Only PONG determines readiness.
func probeDaemon(ctx context.Context, d *Daemon, path string) bool {
	if reply, _, err := exchange(ctx, path, "PING", nil); err != nil || reply != "PONG" {
		return false
	}
	d.Socket = path
	if version, _, err := exchange(ctx, path, "VERSION", nil); err == nil && strings.HasPrefix(version, "ClamAV ") {
		d.Version = version
	}
	return true
}

// FILDES hands clamd the user's already-open descriptor. It neither grants
// root access nor requires the daemon account to traverse the user's home.
func exchange(ctx context.Context, socket, command string, file *os.File) (string, uint32, error) {
	var dial net.Dialer
	conn, err := dial.DialContext(ctx, "unix", socket)
	if err != nil {
		return "", 0, err
	}
	defer conn.Close()
	c := conn.(*net.UnixConn)
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(5 * time.Minute))
	raw, err := c.SyscallConn()
	if err != nil {
		return "", 0, err
	}
	var cred *syscall.Ucred
	var inner error
	if err = raw.Control(func(fd uintptr) {
		cred, inner = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return "", 0, err
	}
	if inner != nil {
		return "", 0, inner
	}
	// Do not hand a file descriptor to an unrelated local account.
	if cred.Uid != 0 && cred.Uid != uint32(os.Geteuid()) {
		account, e := user.LookupId(strconv.FormatUint(uint64(cred.Uid), 10))
		if e != nil || (account.Username != "clamav" && account.Username != "clamscan" && account.Username != "clamd") {
			return "", 0, errors.New("未知的 clamd 服务账户 / Unexpected local socket owner")
		}
	}
	if _, err = c.Write([]byte("z" + command + "\x00")); err != nil {
		return "", 0, err
	}
	if file != nil && command == "INSTREAM" {
		buf := make([]byte, 64*1024+4)
		for {
			n, e := file.Read(buf[4:])
			if e != nil && e != io.EOF {
				return "", 0, e
			}
			binary.BigEndian.PutUint32(buf, uint32(n))
			if _, err = c.Write(buf[:4+n]); err != nil {
				return "", 0, err
			}
			if n == 0 {
				break
			}
		}
	} else if file != nil {
		if _, _, err = c.WriteMsgUnix([]byte{0}, syscall.UnixRights(int(file.Fd())), nil); err != nil {
			return "", 0, err
		}
	}
	resp, err := bufio.NewReaderSize(c, 8192).ReadSlice(0)
	if err != nil {
		return "", 0, err
	}
	return string(resp[:len(resp)-1]), cred.Uid, nil
}

func (d Daemon) scanFile(ctx context.Context, f *os.File) (string, error) {
	return d.scanOpened(ctx, f, "FILDES")
}

func (d Daemon) ScanStream(ctx context.Context, f *os.File) (string, error) {
	return d.scanOpened(ctx, f, "INSTREAM")
}
func (d Daemon) scanOpened(ctx context.Context, f *os.File, command string) (string, error) {
	before, err := f.Stat()
	if err != nil {
		return "", err
	}
	reply, _, err := exchange(ctx, d.Socket, command, f)
	if err != nil {
		return "", err
	}
	_, result, ok := strings.Cut(reply, ": ")
	if !ok {
		return "", fmt.Errorf("clamd: %s", reply)
	}
	if result == "OK" || result == "Empty file" {
		after, err := f.Stat()
		if err != nil || before.Size() != after.Size() || before.Sys().(*syscall.Stat_t).Ctim != after.Sys().(*syscall.Stat_t).Ctim {
			return "", errors.New("扫描期间文件发生变化 / File changed during scan")
		}
		if result == "Empty file" && after.Size() != 0 {
			return "", errors.New("服务将非空文件报告为空 / Unexpected empty file response from clamd")
		}
		// Without AlertExceedsMax, clamd can reply OK for skipped files.
		// Treat a known coverage gap conservatively, while preserving real
		// hits even if the running daemon has different limits on disk.
		if after.Size() > 2<<30 || d.Limits.FileBytes > 0 && after.Size() > d.Limits.FileBytes {
			return "Heuristics.Limits.Exceeded.MaxFileSize", nil
		}
		if d.Limits.ScanBytes > 0 && after.Size() > d.Limits.ScanBytes {
			return "Heuristics.Limits.Exceeded.MaxScanSize", nil
		}
		return "", nil
	}
	if sig, hit := strings.CutSuffix(result, " FOUND"); hit && sig != "" {
		return sig, nil
	}
	return "", fmt.Errorf("clamd: %s", result)
}

func openRegular(path string, st os.FileInfo) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	current, err := f.Stat()
	if err != nil || !current.Mode().IsRegular() || !os.SameFile(current, st) {
		f.Close()
		return nil, errors.New("文件已变化 / File changed")
	}
	return f, nil
}

func (s Engine) scanDaemon(ctx context.Context, j Progress, r ScanOptions) error {
	d := s.Services(ctx)
	standalone := func() error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		j.UseStandalone()
		r.Daemon = false
		return s.Scan(ctx, j, r)
	}
	if d.Socket == "" {
		return standalone()
	}
	j.Line(strings.TrimSpace(d.Socket + " " + d.Version))
	checked, hits, failed, limited := 0, 0, 0, 0
	failure := func(err error) { failed++; j.Line(err.Error()); j.Counts(checked, hits, failed) }
	connectionFailed := false
	err := s.walk(ctx, r, failure, func(path string, info os.FileInfo) error {
		f, err := openRegular(path, info)
		if err != nil {
			failure(err)
			return nil
		}
		defer f.Close()
		if err := r.Control.Wait(ctx); err != nil {
			return err
		}
		sig, err := d.scanFile(ctx, f)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			connectionFailed = true
			failure(fmt.Errorf("%s: %w", path, err))
			return err
		}
		if IsLimit(sig) {
			limited++
			j.ScanIssue(path, sig)
			return nil
		}
		checked++
		if sig != "" {
			hits++
			j.Detection(path, sig)
			j.Line(path + ": " + sig + " FOUND")
		}
		j.Counts(checked, hits, failed)
		j.Current(path)
		return nil
	})
	if connectionFailed && hits == 0 && limited == 0 {
		return standalone()
	}
	if err != nil {
		return err
	}
	if checked+limited == 0 || failed != 0 {
		return errors.New("未扫描到文件或存在不可读文件 / Empty or incomplete scan")
	}
	return nil
}
