package clamav

import (
	"context"
	"errors"
	"strings"
	"time"

	"clamav-gui/internal/system"
)

type protectionStatus struct {
	state, invocation string
	legacy, guard     bool
}

// Read state and process identity from the same systemd snapshot. A collected
// transient unit has ActiveState=inactive and no longer has an invocation.
func (s Engine) protectionStatus(ctx context.Context) (protectionStatus, error) {
	var p protectionStatus
	ctl := s.Tools.Find("systemctl")
	if ctl == "" {
		return p, errors.New("未找到 systemctl / systemctl is unavailable")
	}
	sub, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := system.Output(sub, system.Command(sub, ctl, "--system", "show", "--property=ActiveState,InvocationID,ExecStart", ProtectionUnit))
	if err == nil {
		for line := range strings.Lines(out) {
			key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
			switch key {
			case "ActiveState":
				p.state = value
			case "InvocationID":
				if len(value) == 32 && strings.Trim(value, "0123456789abcdef") == "" {
					p.invocation = value
				}
			case "ExecStart":
				p.legacy = strings.Contains(value, " --fdpass ")
				p.guard = strings.Contains(value, GuardPath+" serve")
			}
		}
	}
	if p.state == "" {
		return p, errors.New("无法确认防护状态，请刷新后重试。 / Cannot verify protection status. Refresh and try again.")
	}
	return p, nil
}

func (s Engine) StopOnAccess(ctx context.Context, line func(string)) error {
	line("systemctl stop " + ProtectionUnit)
	if err := s.Tools.Authorize(ctx, "systemctl", []string{"--system", "stop", ProtectionUnit}, line); err != nil {
		return err
	}
	p, err := s.protectionStatus(ctx)
	if err != nil {
		return err
	}
	line("ActiveState=" + p.state)
	if p.state != "inactive" {
		return errors.New("尚未确认防护已关闭，请刷新状态并查看系统日志。 / Stop not confirmed. Refresh status and review system logs.")
	}
	return nil
}
