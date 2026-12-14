package system

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
)

var ErrDismissed = errors.New("已取消授权 / Authorization dismissed")

// Only packaged system tools may cross the polkit boundary. Build all options
// at the call site. Never elevate this GUI or an executable from a user install.
func (dirs Tools) AuthorizedCommand(ctx context.Context, name string, args ...string) (*exec.Cmd, error) {
	switch name {
	case "apt-get", "dnf", "dnf5", "dpkg", "rpm", "clamscan", "freshclam", "systemctl", "systemd-run":
	default:
		return nil, errors.New("unsupported privileged operation")
	}
	auth, bin := dirs.Find("pkexec"), dirs.Find(name)
	if auth == "" {
		return nil, errors.New("未找到 pkexec，无法申请管理员权限 / pkexec is unavailable")
	}
	if bin == "" {
		return nil, fmt.Errorf("找不到命令 / Tool not found: %s", name)
	}
	cmd := Command(ctx, auth, append([]string{"--disable-internal-agent", bin}, args...)...)
	cmd.Dir = "/"
	return cmd, nil
}

func AuthorizationError(code int) error {
	switch code {
	case 126:
		return ErrDismissed
	case 127:
		return errors.New("未获管理员授权，请检查桌面的 polkit 认证服务 / Authorization denied or no desktop polkit agent")
	}
	return nil
}

func (dirs Tools) Authorize(ctx context.Context, name string, args []string, emit func(string)) error {
	cmd, err := dirs.AuthorizedCommand(ctx, name, args...)
	if err != nil {
		return err
	}
	code, err := Stream(ctx, cmd, emit)
	if err != nil {
		return err
	}
	if err := AuthorizationError(code); err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("%s exit %d", name, code)
	}
	return nil
}
