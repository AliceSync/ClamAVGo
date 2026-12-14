package clamav

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"clamav-gui/internal/system"
)

type WatchHit struct {
	Policy                   Protection
	Path, Signature, Trigger string
	Info                     os.FileInfo
	Check                    func(*os.File) (string, error)
}

// Each directory has a separate watch descriptor. A single event loop
// serializes scans and uses a full path, including for moved-in subtrees.
func (s Engine) Watch(ctx context.Context, j Progress, p Protection, useDaemon bool, onHit func(WatchHit)) error {
	p, err := s.ProtectionPaths(p, false)
	if err != nil {
		return err
	}
	var d Daemon
	if useDaemon {
		d = s.Services(ctx)
		if d.Socket == "" {
			j.UseStandalone()
		}
	}
	if d.Socket == "" {
		if _, err := s.ScanCommand(ctx, ScanOptions{Target: "-"}); err != nil {
			return err
		}
	}
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)

	mask := uint32(syscall.IN_CLOSE_WRITE | syscall.IN_MOVED_TO | syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF | syscall.IN_ONLYDIR | syscall.IN_DONT_FOLLOW)
	if p.Recursive {
		mask |= syscall.IN_CREATE | syscall.IN_MOVED_FROM
	}
	dirs := map[int]string{}
	roots := map[string]bool{}
	checked, hits, failed := 0, 0, 0
	issue := func(item string, e error) {
		failed++
		j.ScanIssue(item, e.Error())
		j.Line(fmt.Sprintf("%s · %v", item, e))
		j.Counts(checked, hits, failed)
	}
	inspect := func(item, trigger string) {
		if ctx.Err() != nil || !p.Covers(item) {
			return
		}
		st, e := os.Lstat(item)
		if os.IsNotExist(e) || e == nil && !st.Mode().IsRegular() {
			return
		}
		if e != nil {
			issue(item, e)
			return
		}
		j.Current(item)
		if st.Size() > int64(p.MaxMiB)<<20 {
			j.ScanIssue(item, "Heuristics.Limits.Exceeded.MaxFileSize")
			return
		}
		sig, e := s.checkWrite(ctx, d, item, st)
		if e != nil && d.Socket != "" && ctx.Err() == nil {
			d = Daemon{}
			j.UseStandalone()
			sig, e = s.checkWrite(ctx, d, item, st)
		}
		if ctx.Err() != nil {
			return
		}
		if e != nil {
			issue(item, e)
			return
		}
		if IsLimit(sig) {
			j.ScanIssue(item, sig)
			return
		}
		checked++
		if sig != "" && Classify(sig) != Malware {
			j.ScanIssue(item, sig)
			j.Line(item + ": " + sig)
			onHit(WatchHit{p, item, sig, trigger, st, nil})
		} else if sig != "" {
			hits++
			j.Detection(item, sig)
			j.Line(item + ": " + sig + " FOUND")
			onHit(WatchHit{p, item, sig, trigger, st, func(f *os.File) (string, error) { return s.checkOpened(ctx, d, f) }})
		}
		j.Counts(checked, hits, failed)
	}
	add := func(root string, newTree bool) error {
		return filepath.WalkDir(root, func(path string, entry fs.DirEntry, e error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if e != nil {
				return e
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if !entry.IsDir() {
				if newTree {
					inspect(path, "new-tree")
				}
				return nil
			}
			if p.Excluded(path) {
				return fs.SkipDir
			}
			wd, err := syscall.InotifyAddWatch(fd, path, mask)
			if err != nil {
				return err
			}
			dirs[wd] = path
			if !p.Recursive {
				return fs.SkipDir
			}
			return nil
		})
	}
	for _, root := range p.Include {
		roots[root] = true
		if err := add(root, false); err != nil {
			return err
		}
		j.Line("inotify · " + root)
	}
	j.Estimate(0, true, false)
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	buf := make([]byte, 64<<10)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
		n, e := syscall.Read(fd, buf)
		if errors.Is(e, syscall.EAGAIN) || errors.Is(e, syscall.EINTR) {
			continue
		}
		if e != nil {
			return e
		}
		seen := map[string]bool{}
		for pos := 0; pos+16 <= n; {
			wd := int(int32(binary.NativeEndian.Uint32(buf[pos:])))
			event := binary.NativeEndian.Uint32(buf[pos+4:])
			length := int(binary.NativeEndian.Uint32(buf[pos+12:]))
			pos += 16
			if event&syscall.IN_Q_OVERFLOW != 0 || length > n-pos {
				return errors.New("事件积压，监控已中断，请重新扫描 / Monitor overflow, rescan required")
			}
			name := strings.TrimRight(string(buf[pos:pos+length]), "\x00")
			pos += length
			path, ok := dirs[wd]
			if !ok {
				continue
			}
			if event&(syscall.IN_IGNORED|syscall.IN_MOVE_SELF|syscall.IN_DELETE_SELF|syscall.IN_UNMOUNT) != 0 {
				if roots[path] {
					return errors.New("监控目录已移动或删除 / Watched folder changed")
				}
				delete(dirs, wd)
				continue
			}
			if name == "" {
				continue
			}
			item := filepath.Join(path, name)
			if event&syscall.IN_ISDIR != 0 {
				if !p.Recursive || p.Excluded(item) {
					continue
				}
				if event&syscall.IN_MOVED_FROM != 0 {
					for id, sub := range dirs {
						if inside(sub, item) {
							delete(dirs, id)
							_, _ = syscall.InotifyRmWatch(fd, uint32(id))
						}
					}
				} else if event&(syscall.IN_CREATE|syscall.IN_MOVED_TO) != 0 {
					if err := add(item, true); err != nil && !os.IsNotExist(err) {
						issue(item, err)
					}
				}
				continue
			}
			if event&(syscall.IN_CLOSE_WRITE|syscall.IN_MOVED_TO) == 0 || seen[item] {
				continue
			}
			seen[item] = true
			trigger := "write"
			if event&syscall.IN_MOVED_TO != 0 {
				trigger = "move"
			}
			inspect(item, trigger)
		}
	}
}

func (s Engine) checkWrite(ctx context.Context, d Daemon, path string, st os.FileInfo) (string, error) {
	f, err := openRegular(path, st)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return s.checkOpened(ctx, d, f)
}
func (s Engine) checkOpened(ctx context.Context, d Daemon, f *os.File) (string, error) {
	if d.Socket != "" {
		return d.scanFile(ctx, f)
	}
	cmd, err := s.ScanCommand(ctx, ScanOptions{Target: "-"})
	if err != nil {
		return "", err
	}
	cmd.Stdin = f
	sig, diagnostic := "", ""
	clean := false
	code, err := system.Stream(ctx, cmd, func(line string) {
		if strings.HasPrefix(line, "ERROR:") || strings.HasSuffix(line, " ERROR") {
			diagnostic = fmt.Sprintf("%.1024s", line)
		}
		if line == "stdin: OK" || line == "stdin: Empty file" {
			clean = true
		}
		if strings.HasPrefix(line, "stdin: ") && strings.HasSuffix(line, " FOUND") {
			sig = strings.TrimSuffix(strings.TrimPrefix(line, "stdin: "), " FOUND")
		}
	})
	if err != nil {
		return "", err
	}
	if code == 1 && sig != "" || IsLimit(sig) {
		return sig, nil
	}
	if code == 0 && clean {
		return "", nil
	}
	if diagnostic != "" {
		return "", fmt.Errorf("clamscan exit %d · %s", code, diagnostic)
	}
	return "", fmt.Errorf("clamscan exit %d, no conclusive result", code)
}
