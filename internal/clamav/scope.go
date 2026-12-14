package clamav

import (
	"bufio"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"clamav-gui/internal/xdg"
)

type Scope string

const (
	Custom Scope = ""
	Quick  Scope = "quick"
	Full   Scope = "full"
)

func quickTargets(home string) ([]string, error) {
	downloads, err := xdg.Downloads(home)
	if err != nil {
		return nil, err
	}
	desktop, err := xdg.Desktop(home)
	if err != nil {
		return nil, err
	}
	config := xdg.Config(home)
	candidates := []string{downloads, desktop, filepath.Join(home, ".local/bin"), filepath.Join(config, "autostart"), filepath.Join(config, "systemd/user"), filepath.Join(xdg.Data(home), "applications"), "/etc/xdg/autostart", "/etc/cron.d", "/etc/systemd/system"}
	var roots []string
	for _, dir := range candidates {
		if dir == "" || dir == "/" || dir == home || !filepath.IsAbs(dir) {
			continue
		}
		st, err := os.Lstat(dir)
		if (err == nil && st.IsDir() || os.IsPermission(err)) && !slices.Contains(roots, dir) {
			roots = append(roots, dir)
		}
	}
	return roots, nil
}

// Keep --cross-fs=no for each root. Explicitly add local volumes so that a
// separate /home is scanned without traversing network or virtual mounts.
func (s Engine) fullTargets() ([]string, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return localMounts(f, s.exclusions())
}

func localMounts(r io.Reader, excluded []string) ([]string, error) {
	lines := bufio.NewScanner(r)
	lines.Buffer(nil, 1<<20)
	roots := []string{"/"}
	type mount struct{ path, device, base string }
	var volumes []mount
	rootDev := ""
	decode := strings.NewReplacer("\\040", " ", "\\011", "\t", "\\012", "\n", "\\134", "\\")

	for lines.Scan() {
		left, right, ok := strings.Cut(lines.Text(), " - ")
		fields, info := strings.Fields(left), strings.Fields(right)
		if !ok || len(fields) < 6 || len(info) < 3 {
			return nil, errors.New("invalid mountinfo")
		}
		path := filepath.Clean(decode.Replace(fields[4]))
		if path != "/" {
			switch info[0] {
			case "tmpfs":
				if path != "/tmp" && path != "/var/tmp" {
					continue
				}
			case "ext2", "ext3", "ext4", "btrfs", "xfs", "f2fs", "zfs", "bcachefs", "vfat", "exfat", "ntfs", "ntfs3", "jfs", "reiserfs", "hfsplus", "udf", "iso9660":
			default:
				continue
			}
		}
		if !filepath.IsAbs(path) || strings.ContainsAny(path, "\n\r") || slices.ContainsFunc(excluded, func(dir string) bool { return dir != "" && (dir == path || strings.HasPrefix(path, dir+"/")) }) {
			continue
		}
		if path == "/" {
			rootDev = fields[2]
			continue
		}
		volumes = append(volumes, mount{path, fields[2], decode.Replace(fields[3])})
	}
	if err := lines.Err(); err != nil {
		return nil, err
	}
	if rootDev == "" {
		return nil, errors.New("无法确定根挂载点 / Missing root mount")
	}
	// A bind of one subdirectory must not hide the complete mount, even
	// when its line occurs first. Prefer the root of the file system.
	slices.SortStableFunc(volumes, func(a, b mount) int { return len(a.base) - len(b.base) })
	seen := map[string]bool{rootDev: true}
	for _, v := range volumes {
		if !seen[v.device] && !slices.Contains(roots, v.path) {
			roots = append(roots, v.path)
			seen[v.device] = true
		}
	}
	return roots, nil
}
