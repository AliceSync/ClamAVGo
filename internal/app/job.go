package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"clamav-gui/internal/clamav"
	"clamav-gui/internal/integrity"
	"clamav-gui/internal/processcheck"
	"clamav-gui/internal/system"
)

type Kind string

const (
	Processes         Kind = "process-inspection"
	InstallGuard      Kind = "install-guard"
	RemoveGuard       Kind = "remove-guard"
	Scan              Kind = "scan"
	ServiceStart      Kind = "service-start"
	ServiceStop       Kind = "service-stop"
	Protect           Kind = "protect"
	Unprotect         Kind = "unprotect"
	RestartProtection Kind = "restart-protection" // Read older activity records only.
	Watch             Kind = "watch"
	ProtectionEvent   Kind = "protection-event"
	Update            Kind = "update"
	Install           Kind = "install"
	Portable          Kind = "portable"
	RemovePortable    Kind = "remove-portable"
	Verify            Kind = "verify"
	Online            Kind = "online"
	Isolate           Kind = "isolate"
	Restore           Kind = "restore"
	Delete            Kind = "delete"
)

type Request struct {
	Inspection                     processcheck.Options
	Automatic                      bool
	Protection                     clamav.Protection
	LargeFile                      bool
	AllowPause                     bool
	Kind                           Kind
	Target, Proxy                  string
	Recursive                      bool
	Scope                          clamav.Scope
	Policy                         *clamav.Policy
	Database                       string
	Privileged                     bool
	Daemon, WithDaemon, Prevention bool
}

type Threat struct{ Path, Signature string }
type ScanIssue struct{ Path, Reason string }
type ScanProgress struct {
	Total               int
	Enumerated, Partial bool
	Current             string
	First               time.Time
}
type Report struct {
	Inspection                *processcheck.Result `json:",omitempty"`
	Source                    *Source              `json:",omitempty"`
	ReviewedAt                time.Time            `json:",omitzero"`
	EventID                   string               `json:",omitempty"`
	Disposition               string               `json:",omitempty"`
	ScanState                 system.ScanState     `json:"-"`
	PausedFor                 time.Duration        `json:",omitempty"`
	Event                     EventType            `json:",omitempty"`
	Invocation                string               `json:",omitempty"`
	Reviewed                  bool                 `json:",omitempty"`
	Scope                     clamav.Scope         `json:",omitempty"`
	Progress                  ScanProgress
	UpdateProgress            UpdateProgress `json:",omitzero"`
	Policy                    *clamav.Policy `json:",omitempty"`
	LargeFile                 bool           `json:",omitempty"`
	Daemon, Deferred          bool
	Kind                      Kind
	Target                    string
	Started, Ended            time.Time
	Checked, Findings, Errors int
	Canceled                  bool
	Failure                   string
	Lines                     []string
	Threats                   []Threat
	Issues                    []ScanIssue       `json:",omitempty"`
	SkippedLinks              int               `json:",omitempty"`
	Checks                    []integrity.Entry `json:",omitempty"`
	Unverified                int               `json:",omitempty"`
	Privileged                bool              `json:",omitempty"`
}

// The worker publishes snapshots. Closing Done also publishes persistence errors.
type Job struct {
	events chan Report
	scan   *system.ScanControl
	mu     sync.Mutex
	report Report
	cancel context.CancelFunc
	done   chan struct{}
}

func (j *Job) Events() <-chan Report { return j.events }
func (j *Job) Done() <-chan struct{} { return j.done }
func (j *Job) Cancel() {
	if j.scan != nil {
		j.scan.Request(system.Stop)
		return
	}
	if j.cancel != nil {
		j.cancel()
	}
}

func (j *Job) CanCancel() bool { return j.cancel != nil || j.scan != nil }
func (j *Job) Pause()          { j.scan.Request(system.Pause) }
func (j *Job) Resume()         { j.scan.Request(system.Resume) }
func (j *Job) Snapshot() Report {
	j.mu.Lock()
	defer j.mu.Unlock()
	r := j.report
	if j.scan != nil && r.Ended.IsZero() {
		r.ScanState = j.scan.State()
		r.PausedFor = r.ScanState.PausedFor
	}
	r.Lines = slices.Clone(r.Lines)
	r.Threats = slices.Clone(r.Threats)
	if r.Policy != nil {
		policy := *r.Policy
		r.Policy = &policy
	}
	r.Issues = slices.Clone(r.Issues)
	r.Checks = slices.Clone(r.Checks)
	return r
}

func (j *Job) Line(msg string) {
	msg = strings.TrimRight(msg, "\r\n")
	if msg == "" {
		return
	}
	if len(msg) > 2048 {
		msg = msg[:2048] + "…"
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.report.Kind == Update {
		msg = j.report.UpdateProgress.observe(msg)
		if msg == "" {
			return
		}
	}
	l := j.report.Lines
	if len(l) >= 150 {
		l = l[1:]
	}
	j.report.Lines = append(l, strings.ToValidUTF8(msg, "�"))
}

func (j *Job) Counts(checked, findings, errs int) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if checked > 0 && j.report.Progress.First.IsZero() {
		j.report.Progress.First = time.Now().Add(-j.scan.State().PausedFor)
	}
	j.report.Checked = checked
	j.report.Findings = findings
	j.report.Errors = errs
}

func (kind Kind) ProtectionControl() bool {
	return kind == Unprotect || kind == Protect
}

func (kind Kind) CanRunWithProtectionControl() bool {
	return kind == Scan || kind == Verify || kind == Online
}

// A manual scan need not prevent a user from managing protection. Package
// changes, service setup and updates must stay serialized with those actions.
func (s *Service) reserve(kind Kind) func() {
	if kind.ProtectionControl() {
		if !s.protection.TryLock() {
			return nil
		}
		return s.protection.Unlock
	}
	if !s.busy.TryLock() {
		return nil
	}
	if kind.CanRunWithProtectionControl() {
		return s.busy.Unlock
	}
	if !s.protection.TryLock() {
		s.busy.Unlock()
		return nil
	}
	return func() { s.protection.Unlock(); s.busy.Unlock() }
}

func (s *Service) Start(req Request) (*Job, error) {
	release := s.reserve(req.Kind)
	if release == nil {
		return nil, errors.New("任务正在运行 / Task in progress")
	}
	ctx, cancel := context.WithCancel(context.Background())
	req.Protection = req.Protection.Clone()
	if req.Policy != nil {
		policy := *req.Policy
		req.Policy = &policy
	}
	j := &Job{report: Report{Source: desktopSource("request"), LargeFile: req.LargeFile, Scope: req.Scope, Kind: req.Kind, Target: req.Target, Privileged: req.Privileged, Daemon: req.Daemon, Started: time.Now()}, done: make(chan struct{})}
	if req.Kind == Scan {
		j.report.Policy = req.Policy
		j.scan = system.NewScanControl(ctx, cancel, s.systemDirs, req.Privileged)
	}
	// Avoid killing a package transaction or interrupting a file move.
	switch req.Kind {
	case Processes:
		j.cancel = cancel
	case Update, Verify, Online, Portable:
		if !req.Privileged {
			j.cancel = cancel
		}
	}
	go func() {
		defer close(j.done)
		defer release()
		defer cancel()
		err := s.run(ctx, j, req)
		if errors.Is(err, system.ErrDismissed) {
			j.Line(err.Error())
		}
		j.mu.Lock()
		if j.scan != nil {
			j.report.PausedFor = j.scan.Finish()
		}
		j.report.Ended = time.Now()
		if errors.Is(err, system.ErrDismissed) || errors.Is(err, context.Canceled) || err != nil && errors.Is(ctx.Err(), context.Canceled) {
			j.report.Canceled = true
		} else if err != nil {
			j.report.Failure = err.Error()
		}
		j.mu.Unlock()
		if err := s.record(j.Snapshot()); err != nil {
			j.Line("操作记录写入失败 / Activity log write failed: " + err.Error())
		}
	}()
	return j, nil
}

// Keep repository credentials out of task logs.
func (j *Job) RepositoryLine(line string) {
	if !strings.Contains(line, "://") {
		j.Line(line)
	}
}

func (j *Job) UseStandalone() {
	j.mu.Lock()
	j.report.Daemon = false
	j.mu.Unlock()
	j.Line("本机扫描服务不可用，已切换到独立引擎。 / Local service unavailable. Using clamscan.")
}

func (j *Job) ScanIssue(path, reason string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if clamav.IsLimit(reason) {
		j.report.Unverified++
	}
	if len(j.report.Issues) < 100 {
		j.report.Issues = append(j.report.Issues, ScanIssue{path, fmt.Sprintf("%.1024s", reason)})
	}
}

func (j *Job) SkippedLinks(n int) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.report.SkippedLinks = n
}

func (j *Job) Detection(path, signature string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.report.Threats) < 200 {
		j.report.Threats = append(j.report.Threats, Threat{path, signature})
	}
}

func (j *Job) Check(entry integrity.Entry) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if entry.Unverified() {
		j.report.Unverified++
	} else {
		j.report.Findings++
	}
	if len(j.report.Checks) < 200 {
		j.report.Checks = append(j.report.Checks, entry)
	}
}

func (j *Job) Diagnostic() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.report.Errors++
}

func (j *Job) Estimate(total int, ready, partial bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	p := &j.report.Progress
	p.Total, p.Enumerated, p.Partial = total, ready, partial
}

func (j *Job) Current(path string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.report.Progress.Current = path
}

func (r Report) Estimate(now time.Time) (float64, time.Duration) {
	p := r.Progress
	now = now.Add(-r.PausedFor)
	if !r.Ended.IsZero() && r.Failure == "" && !r.Canceled {
		return 1, 0
	}
	if !p.Enumerated || p.Total <= 0 || p.Partial {
		return 0, 0
	}
	fraction := min(float64(r.Checked)/float64(p.Total), 0.99)
	if r.Checked < 2 || r.Checked >= p.Total || p.First.IsZero() || !now.After(p.First) {
		return fraction, 0
	}
	rate := now.Sub(p.First).Seconds() / float64(r.Checked-1)
	seconds := min(rate*float64(p.Total-r.Checked), float64(365*24*3600))
	return fraction, max(time.Second, time.Duration(seconds*float64(time.Second)).Round(time.Second))
}
