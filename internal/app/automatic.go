package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"clamav-gui/internal/clamav"
	"clamav-gui/internal/quarantine"
	"clamav-gui/internal/system"
)

// The helper resolves IDs in its own protected store. User-provided
// file paths and desktop metadata never cross the elevation boundary.
func (s *Service) guard(ctx context.Context, op, id string) ([]quarantine.Record, error) {
	auth := s.systemDirs.Find("pkexec")
	if err := verifyGuard(); err != nil {
		return nil, err
	}
	if auth == "" {
		return nil, errors.New("缺少系统隔离服务或授权工具 / Install the quarantine service and pkexec")
	}
	args := []string{"--disable-internal-agent", clamav.GuardPath, op}
	switch op {
	case "list":
	case "restore", "delete":
		if !quarantine.ValidID(id) {
			return nil, errors.New("invalid quarantine ID")
		}
		args = append(args, id)
	default:
		return nil, errors.New("invalid quarantine operation")
	}
	cmd := system.Command(ctx, auth, args...)
	cmd.Dir = "/"
	var records []quarantine.Record
	var diagnostic string
	code, err := system.Stream(ctx, cmd, func(line string) {
		var r quarantine.Record
		if json.Unmarshal([]byte(line), &r) == nil && quarantine.ValidID(r.ID) && (id == "" || r.ID == id) {
			records = append(records, r)
		} else if !strings.HasPrefix(line, "pkexec") {
			diagnostic = line
		}
	})
	if err != nil {
		return nil, err
	}
	if err = system.AuthorizationError(code); err != nil {
		return nil, err
	}
	if code != 0 || id != "" && len(records) != 1 || diagnostic != "" {
		return nil, fmt.Errorf("系统隔离操作未确认 / System quarantine not confirmed · %.450s", diagnostic)
	}
	return records, nil
}

func (s *Service) AutoRecords(ctx context.Context, system bool) ([]quarantine.Record, error) {
	if system {
		return s.guard(ctx, "list", "")
	}
	return (quarantine.Store{Dir: s.Vault}).List()
}

func (s *Service) automaticAction(ctx context.Context, j *Job, req Request) error {
	var r quarantine.Record
	if req.Privileged {
		rows, err := s.guard(ctx, string(req.Kind), req.Target)
		if err != nil {
			return err
		}
		r = rows[0]
	} else {
		item, err := (quarantine.Store{Dir: s.Vault}).Action(req.Target, req.Kind == Restore)
		if err != nil {
			return err
		}
		r = item
	}
	j.Line(r.Original + " · " + r.Signature + " · SHA256 " + r.SHA256)
	return nil
}
