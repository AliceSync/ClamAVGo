package integrity

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"clamav-gui/internal/system"
)

var (
	debName    = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*(:[a-z0-9][a-z0-9-]*)?$`)
	debVersion = regexp.MustCompile(`^[0-9][0-9a-zA-Z.+:~-]*$`)
)

type installed struct{ name, version, arch string }

func (s Checker) packageInfo(ctx context.Context, target string) (installed, error) {
	text, err := system.Output(ctx, system.Command(ctx, s.Tools.Find("dpkg-query"), "-W", "-f=${db:Status-Status} ${binary:Package} ${Version} ${Architecture}", target))
	f := strings.Fields(text)
	if err != nil || len(f) != 4 || f[0] != "installed" || !debName.MatchString(f[1]) || !debVersion.MatchString(f[2]) || !debName.MatchString(f[3]) ||
		(f[1] != target && strings.Split(f[1], ":")[0] != strings.Split(target, ":")[0]) {
		return installed{}, fmt.Errorf("无法确认已安装版本 / Cannot determine installed version: %s", target)
	}
	return installed{f[1], f[2], f[3]}, nil
}

const ListDirectory = "/var/lib/dpkg/info"

func ListPackage(path string) (string, bool) {
	if filepath.Dir(path) != ListDirectory || !strings.HasSuffix(path, ".list") {
		return "", false
	}
	name := strings.TrimSuffix(filepath.Base(path), ".list")
	return name, debName.MatchString(name)
}

type ComparisonProgress interface {
	Line(string)
	Counts(int, int, int)
}

type OnlineProgress interface {
	ComparisonProgress
	RepositoryLine(string)
}

func (s Checker) Online(ctx context.Context, j OnlineProgress, target string, proxy *url.URL) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	target = strings.TrimSpace(target)
	if name, ok := ListPackage(target); ok {
		target = name
	}
	if !debName.MatchString(target) {
		return errors.New("请输入 Debian 包名，如 bash / Enter a Debian package name")
	}
	for _, bin := range []string{"dpkg-query", "dpkg-deb", "apt-get", "apt-cache"} {
		if s.Tools.Find(bin) == "" {
			return fmt.Errorf("缺少命令 / Missing tool: %s", bin)
		}
	}
	pkg, err := s.packageInfo(ctx, target)
	if err != nil {
		return err
	}
	if err := system.CheckSources("/etc/apt"); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(s.Dir, ".apt-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, d := range []string{"empty", "lists/partial", "cache/archives/partial"} {
		if err = os.MkdirAll(filepath.Join(tmp, d), 0700); err != nil {
			return err
		}
	}
	// APT_CONFIG is read before apt.conf.d. Keep update hooks, cache and
	// existing local lists out of this independent, read-only comparison.
	config := filepath.Join(tmp, "apt.conf")
	if err = os.WriteFile(config, []byte("Dir::Etc::Parts \"/proc/self/cwd/empty/\";\nDir::Etc::main \"/dev/null\";\n"), 0600); err != nil {
		return err
	}
	options := append(system.APTOptions(proxy), "-o", "Dir::State::lists="+tmp+"/lists", "-o", "Dir::Cache="+tmp+"/cache", "-o", "Acquire::Languages=none", "-o", "APT::Update::Error-Mode=any", "-o", "Acquire::Retries=1")
	apt := func(bin string, args ...string) *exec.Cmd {
		c := system.Command(ctx, s.Tools.Find(bin), append(slices.Clone(options), args...)...)
		c.Dir = tmp
		c.Env = append(c.Env, "APT_CONFIG="+config)
		return c
	}
	j.Line("刷新独立的签名索引 / Fetching signed indexes…")
	if err = system.Checked(ctx, apt("apt-get", "update"), j.RepositoryLine); err != nil {
		return err
	}
	spec := pkg.name + "=" + pkg.version
	j.Line(spec + "  (" + pkg.arch + ")")
	meta, err := system.Output(ctx, apt("apt-cache", "show", spec))
	if err != nil {
		return errors.New("仓库中没有相同版本 / Exact version unavailable")
	}
	if err = system.Checked(ctx, apt("apt-get", "download", spec), j.RepositoryLine); err != nil {
		return err
	}
	entries, err := os.ReadDir(tmp)
	if err != nil {
		return err
	}
	var path string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".deb") && e.Type().IsRegular() {
			if path != "" {
				return errors.New("ambiguous download")
			}
			path = filepath.Join(tmp, e.Name())
		}
	}
	if path == "" {
		return errors.New("缺少安装包 / No .deb downloaded")
	}
	hash, err := system.FileHash(path)
	if err != nil {
		return err
	}
	if !matchesPackage(meta, pkg, hash) {
		return errors.New("仓库 SHA-256 或架构不匹配 / Repository digest or architecture mismatch")
	}
	j.Line("SHA-256 OK · " + hash)
	names, err := s.archiveNames(ctx, path)
	if err != nil {
		return err
	}
	now, err := s.packageInfo(ctx, target)
	if err != nil || now != pkg {
		return errors.New("本地版本已改变，请重试 / Local package changed")
	}
	list := filepath.Join(ListDirectory, pkg.name+".list")
	j.Line(list)
	info, err := os.Lstat(list)
	if errors.Is(err, os.ErrNotExist) {
		j.Line("缺少清单 / Missing .list")
		j.Counts(len(names), 1, 0)
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > 64<<20 {
		return errors.New("invalid .list file")
	}
	f, err := os.Open(list)
	if err != nil {
		return err
	}
	defer f.Close()
	return compareList(ctx, j, names, f)
}

func matchesPackage(meta string, pkg installed, sum string) bool {
	for record := range strings.SplitSeq(meta, "\n\n") {
		fields := map[string]string{}
		for line := range strings.SplitSeq(record, "\n") {
			key, value, ok := strings.Cut(line, ": ")
			if ok {
				fields[key] = value
			}
		}
		if fields["Package"] == strings.Split(pkg.name, ":")[0] && fields["Version"] == pkg.version && fields["Architecture"] == pkg.arch && fields["SHA256"] == sum {
			return true
		}
	}
	return false
}

func (s Checker) archiveNames(ctx context.Context, path string) (map[string]bool, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := system.Command(ctx, s.Tools.Find("dpkg-deb"), "--fsys-tarfile", path)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	names, err := tarNames(pipe)
	// Consume padding before Wait. Never unpack files or execute package scripts.
	if err == nil {
		_, err = io.Copy(io.Discard, pipe)
	}
	if err != nil {
		cancel()
	}
	if e := cmd.Wait(); err == nil {
		err = e
	}
	return names, err
}

func tarNames(src io.Reader) (map[string]bool, error) {
	names := map[string]bool{}
	tr := tar.NewReader(src)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		name := strings.TrimSuffix(h.Name, "/")
		if name != "." {
			name = strings.TrimPrefix(name, "./")
			if !filepath.IsLocal(name) || filepath.Clean(name) != name || strings.ContainsAny(name, "\r\n") {
				return nil, errors.New("invalid archive path")
			}
		}
		if len(names) >= 1000000 {
			return nil, errors.New("too many files")
		}
		names["/"+name] = true
	}
	if len(names) == 0 {
		return nil, errors.New("empty package")
	}
	return names, nil
}

func compareList(ctx context.Context, j ComparisonProgress, names map[string]bool, in io.Reader) error {
	total, n := len(names), 0
	scan := bufio.NewScanner(in)
	// Keep CR and whitespace so edits cannot disappear during normalization.
	scan.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			return i + 1, data[:i], nil
		}
		if atEOF && len(data) > 0 {
			return len(data), data, nil
		}
		return 0, nil, nil
	})
	for scan.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := scan.Text()
		if !names[line] {
			j.Line(fmt.Sprintf("+ %q", line))
			n++
		} else {
			delete(names, line)
		}
	}
	if err := scan.Err(); err != nil {
		return err
	}
	for name := range names {
		j.Line(fmt.Sprintf("- %q", name))
		n++
	}
	j.Counts(total, n, 0)
	if n > 0 {
		j.Line("+ 本地多出或重复 / extra or duplicate   − 本地缺失 / missing")
	}
	return nil
}
