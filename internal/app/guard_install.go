package app

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	_ "embed"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"

	"clamav-gui/internal/clamav"
	"clamav-gui/internal/system"
)

// A build overlay replaces only this placeholder. Never embed other files
// left in the checkout or a payload produced by a concurrent build.
//
//go:embed payload/guard
var bundledGuard []byte

func isGuardBinary(info *buildinfo.BuildInfo) bool {
	if info.Path != "clamav-gui/cmd/clamav-guard" {
		return false
	}
	var osName, arch string
	for _, setting := range info.Settings {
		switch setting.Key {
		case "GOOS":
			osName = setting.Value
		case "GOARCH":
			arch = setting.Value
		}
	}
	return osName == "linux" && arch == runtime.GOARCH
}

func guardPayload() ([]byte, error) {
	if !bytes.HasPrefix(bundledGuard, []byte{0x1f, 0x8b}) {
		return nil, errors.New("当前构建未包含系统组件，请使用发行包 / Use a packaged build with the guard component")
	}
	zr, err := gzip.NewReader(bytes.NewReader(bundledGuard))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	raw, err := io.ReadAll(io.LimitReader(zr, 32<<20))
	if err != nil || len(raw) >= 32<<20 || !bytes.HasPrefix(raw, []byte("\x7fELF")) {
		return nil, errors.New("invalid bundled guard")
	}
	info, err := buildinfo.Read(bytes.NewReader(raw))
	if err != nil || !isGuardBinary(info) {
		return nil, errors.New("invalid guard package or architecture")
	}
	return raw, nil
}

var embeddedDigest = sync.OnceValues(func() ([32]byte, error) {
	data, err := guardPayload()
	return sha256.Sum256(data), err
})

func verifyGuard() error {
	want, err := embeddedDigest()
	if err != nil {
		return err
	}
	if !clamav.GuardInstalled() {
		return errors.New("请先安装系统自动隔离服务 / Install the quarantine component first")
	}
	f, err := os.Open(clamav.GuardPath)
	if err != nil {
		return err
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(f, 32<<20)); err != nil {
		return err
	}
	if !bytes.Equal(hash.Sum(nil), want[:]) {
		return errors.New("系统组件与当前版本不匹配，请在设置中更新 / Update the quarantine component in Settings")
	}
	return nil
}

func (s *Service) changeGuard(ctx context.Context, j *Job, install bool) error {
	daemon := s.engine().Services(ctx)
	if daemon.OnAccess || daemon.AccessUnknown {
		return errors.New("确认系统防护已关闭后再操作 / Confirm system protection is off first")
	}
	auth := s.systemDirs.Find("pkexec")
	if auth == "" {
		return errors.New("pkexec unavailable")
	}
	for dir := filepath.Dir(clamav.GuardPath); ; dir = filepath.Dir(dir) {
		st, e := os.Lstat(dir)
		if e != nil && os.IsNotExist(e) && dir == filepath.Dir(clamav.GuardPath) {
			continue
		}
		if e != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return errors.New("unsafe system installation directory")
		}
		if dir == "/" {
			break
		}
	}
	const path = clamav.GuardPath
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		if err != nil || !clamav.GuardInstalled() {
			return errors.New("unsafe existing guard path")
		}
		// Root ownership alone does not mean we installed this executable.
		info, err := buildinfo.ReadFile(path)
		if err != nil || !isGuardBinary(info) {
			return errors.New("拒绝覆盖或移除无法识别的系统文件 / Unrecognized file at " + path)
		}
	}
	var data []byte
	var err error
	tool := "unlink"
	args := []string{path}
	if install {
		data, err = guardPayload()
		if err != nil {
			return err
		}
		tool = "install"
		args = []string{"-D", "-m", "0755", "-o", "0", "-g", "0", "--", "/dev/stdin", path}
	} else if !clamav.GuardInstalled() {
		return errors.New("guard not installed")
	}
	bin := s.systemDirs.Find(tool)
	if bin == "" {
		return errors.New("missing system " + tool)
	}
	cmd := system.Command(ctx, auth, append([]string{"--disable-internal-agent", bin}, args...)...)
	cmd.Dir = "/"
	if install {
		cmd.Stdin = bytes.NewReader(data)
	}
	code, err := system.Stream(ctx, cmd, j.Line)
	if err != nil {
		return err
	}
	if err = system.AuthorizationError(code); err != nil {
		return err
	}
	if code != 0 || clamav.GuardInstalled() != install {
		return errors.New("系统组件操作未完成 / System component operation incomplete")
	}
	if install {
		if err := verifyGuard(); err != nil {
			return err
		}
	}
	j.Line(path)
	return nil
}
