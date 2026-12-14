package installer

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func RuntimeDir(dir string) string {
	return filepath.Join(dir, "clamav-"+Release+"-"+runtime.GOARCH)
}

func (s Installer) Portable(ctx context.Context, proxy *url.URL) error {
	r, ok := releases[runtime.GOARCH]
	if !ok {
		return errors.New("unsupported architecture")
	}
	if strings.ContainsAny(s.Dir, ":;$") {
		return errors.New("unsupported library directory")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if proxy != nil {
		transport.Proxy = http.ProxyURL(proxy)
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 4 || req.URL.Scheme != "https" || req.URL.Host != "release-assets.githubusercontent.com" {
			return errors.New("unexpected release redirect")
		}
		return nil
	}}
	name := "clamav-" + Release
	remote := "https://github.com/Cisco-Talos/clamav/releases/download/" + name + "/" + name + ".linux." + r.arch + ".deb"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, remote, nil)
	if err != nil {
		return err
	}
	s.Log(remote)
	resp, err := client.Do(req)
	if err != nil {
		var problem *url.Error
		if errors.As(err, &problem) {
			return problem.Err
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}
	return s.FromArchive(ctx, resp.Body)
}

func (s Installer) FromArchive(ctx context.Context, body io.Reader) error {
	r, ok := releases[runtime.GOARCH]
	if !ok {
		return errors.New("unsupported architecture")
	}
	return s.unpack(ctx, body, r)
}

type downloadProgress struct {
	line       func(string)
	downloaded int
}

func (p *downloadProgress) Write(b []byte) (int, error) {
	old := p.downloaded
	p.downloaded += len(b)
	if p.downloaded>>23 != old>>23 {
		p.line(fmt.Sprintf("已下载 / Downloaded  %d MiB", p.downloaded>>20))
	}
	return len(b), nil
}

const maxPackage = 128 << 20

func (s Installer) unpack(ctx context.Context, body io.Reader, r release) error {
	tmp, err := os.MkdirTemp(s.Dir, ".install-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	f, err := os.CreateTemp(tmp, "download-*.deb")
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(h, f, &downloadProgress{line: s.Log}), io.LimitReader(body, maxPackage+1))
	if err != nil {
		return err
	}
	if n > maxPackage || fmt.Sprintf("%x", h.Sum(nil)) != r.sha {
		return errors.New("安装包 SHA-256 不匹配 / Package checksum mismatch")
	}
	s.Log("SHA-256 OK · " + r.sha)
	if _, err = f.Seek(0, 0); err != nil {
		return err
	}
	stage := filepath.Join(tmp, "runtime")
	if err = extractRuntime(ctx, f, stage, r.manifest()); err != nil {
		return err
	}
	if !ValidRuntime(stage) {
		return errors.New("便携组件校验失败 / Runtime verification failed")
	}
	for _, bin := range []string{"clamscan", "freshclam"} {
		version, err := s.Version(ctx, filepath.Join(stage, "bin", bin))
		if err != nil {
			return fmt.Errorf("%s 无法运行，请检查 glibc 与执行权限 / Check glibc and executable permissions: %w", bin, err)
		}
		if version != "ClamAV "+Release {
			return fmt.Errorf("%s 版本不匹配 / Unexpected version %q", bin, version)
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	dest := RuntimeDir(s.Dir)
	old := tmp + "-previous"
	moved := false
	if _, e := os.Lstat(dest); e == nil {
		if err = os.Rename(dest, old); err != nil {
			return err
		}
		moved = true
	}
	if err = os.Rename(stage, dest); err != nil {
		if moved {
			if undo := os.Rename(old, dest); undo != nil {
				return fmt.Errorf("%w (rollback: %v)", err, undo)
			}
		}
		return err
	}
	if moved {
		s.Log("已保留旧目录 / Previous files kept at " + old)
	}
	s.Log(dest)
	return nil
}
