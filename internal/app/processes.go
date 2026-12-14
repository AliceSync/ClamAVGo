package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"clamav-gui/internal/clamav"
	"clamav-gui/internal/processcheck"
	"clamav-gui/internal/system"
)

func (j *Job) inspectionProgress(result processcheck.Result) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.report.Inspection = &result
	j.report.Checked = result.Processes
	j.report.Findings = result.Hits
	j.report.Unverified = result.Processes - result.Maps + result.Incomplete + result.Skipped
}

func (s *Service) inspectProcesses(parent context.Context, j *Job, r Request) error {
	if !r.Inspection.Valid() {
		return errors.New("invalid process inspection mode")
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Minute)
	defer cancel()
	j.inspectionProgress(processcheck.Result{Options: r.Inspection})
	if r.Privileged {
		return s.systemProcesses(ctx, j, r.Inspection)
	}
	var scan clamav.ImageScanner
	var err error
	if r.Inspection.Mode != processcheck.Maps {
		scan, err = s.engine().ImageScanner(ctx, false, r.Inspection.MaxMiB)
		if err != nil {
			return err
		}
	}
	result, err := processcheck.Inspect(ctx, r.Inspection, scan, j.inspectionProgress)
	j.inspectionProgress(result)
	return err
}

// The privileged command accepts only validated scan options. Process IDs,
// paths, library names and scanner arguments never come from the desktop.
func (s *Service) systemProcesses(ctx context.Context, j *Job, opt processcheck.Options) error {
	if err := verifyGuard(); err != nil {
		return err
	}
	auth := s.systemDirs.Find("pkexec")
	if auth == "" {
		return errors.New("pkexec unavailable")
	}
	cmd := system.Command(ctx, auth, "--disable-internal-agent", clamav.GuardPath, "inspect", string(opt.Mode), strconv.FormatBool(opt.Anonymous), strconv.FormatBool(opt.IncludeNormal), strconv.Itoa(opt.MaxMiB))
	cmd.Dir = "/"
	// After authorization the helper may run as a different uid. Closing
	// this pipe also cancels it, without a second privileged signal command.
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close()
	defer w.Close()
	stop := context.AfterFunc(ctx, func() { _ = w.Close() })
	defer stop()
	cmd.Stdin = r
	var diagnostic string
	var final bool
	code, err := system.Stream(ctx, cmd, func(line string) {
		var msg processcheck.Message
		if json.Unmarshal([]byte(line), &msg) == nil && msg.Result.Options == opt {
			j.inspectionProgress(msg.Result)
			final = msg.Done
		} else if !strings.HasPrefix(line, "pkexec") {
			diagnostic = fmt.Sprintf("%.320s", line)
		}
	})
	if err != nil {
		return err
	}
	if err = system.AuthorizationError(code); err != nil {
		return err
	}
	if code != 0 || !final {
		return fmt.Errorf("系统进程检查未完成 / Process inspection incomplete · %s", diagnostic)
	}
	return nil
}
