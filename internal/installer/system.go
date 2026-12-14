package installer

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	"clamav-gui/internal/system"
)

func installArgs(manager string, proxy *url.URL) []string {
	if manager == "apt-get" {
		return append(system.APTOptions(proxy), "--no-remove", "--no-install-recommends", "-y", "install", "clamav", "clamav-freshclam")
	}
	args := []string{"--refresh", "--setopt=*.gpgcheck=1", "--setopt=*.sslverify=1"}
	if proxy != nil {
		args = append(args, "--setopt=proxy="+proxy.String(), "--setopt=*.proxy="+proxy.String())
	}
	return append(args, "-y", "install", "clamav", "clamav-freshclam")
}

type Installer struct {
	WithDaemon bool
	Dir        string
	Tools      system.Tools
	Version    func(context.Context, string) (string, error)
	Log        func(string)
}

func (s Installer) System(ctx context.Context, manager string, proxy *url.URL) error {
	switch manager {
	case "apt-get":
		if err := system.CheckSources("/etc/apt"); err != nil {
			return err
		}
		s.Log("apt-get update")
		args := append(system.APTOptions(proxy), "-o", "APT::Update::Error-Mode=any", "update")
		if err := s.Tools.Authorize(ctx, manager, args, s.Log); err != nil {
			return err
		}
	case "dnf", "dnf5":
	default:
		return errors.New("请选择可用的安装方式 / Choose a supported installation method")
	}
	args := installArgs(manager, proxy)
	if s.WithDaemon {
		args = append(args, DaemonPackage(manager))
	}
	s.Log(manager + " install clamav clamav-freshclam")
	if s.WithDaemon {
		s.Log(DaemonPackage(manager))
	}
	if err := s.Tools.Authorize(ctx, manager, args, s.Log); err != nil {
		return err
	}
	if s.WithDaemon && s.Tools.Find("clamd") == "" {
		return errors.New("包管理器已完成安装，但未找到 clamd / Packages installed, clamd not found")
	}
	for _, name := range []string{"clamscan", "freshclam"} {
		path := s.Tools.Find(name)
		if path == "" {
			return fmt.Errorf("包管理器已完成安装，但未找到 %s / Packages installed, executable missing", name)
		}
		version, err := s.Version(ctx, path)
		if err != nil {
			return fmt.Errorf("包管理器已完成安装，但无法读取 %s 的版本 / Packages installed, version probe failed: %w", name, err)
		}
		s.Log(path + " · " + version)
	}
	return nil
}

func DaemonPackage(manager string) string {
	if manager == "apt-get" {
		return "clamav-daemon"
	}
	return "clamd"
}
