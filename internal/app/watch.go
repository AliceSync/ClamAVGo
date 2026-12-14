package app

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"time"

	"clamav-gui/internal/clamav"
	"clamav-gui/internal/quarantine"
)

// One inotify monitor may run beside a foreground task. The engine stays
// unprivileged and stops with the GUI.
func (s *Service) StartWatch(path string, daemon bool) (*Job, error) {
	p := clamav.DefaultProtection(false)
	p.Include = []string{path}
	return s.StartMonitor(p, daemon)
}

func (s *Service) StartMonitor(p clamav.Protection, daemon bool) (*Job, error) {
	p = p.Clone()
	path := strings.Join(p.Include, "\n")
	s.monitorMu.Lock()
	defer s.monitorMu.Unlock()
	if s.monitor != nil {
		return nil, errors.New("监控已启动 / Already watching")
	}
	ctx, cancel := context.WithCancel(context.Background())
	j := &Job{events: make(chan Report, 64), cancel: cancel, done: make(chan struct{}), report: Report{Source: desktopSource("monitor"), Kind: Watch, Daemon: daemon, Target: path, Started: time.Now()}}
	s.monitor = j
	go func() {
		defer close(j.done)
		defer cancel()
		err := s.engine().Watch(ctx, j, p, daemon, func(hit clamav.WatchHit) {
			active, item, sig, check := hit.Policy, hit.Path, hit.Signature, hit.Check
			source := desktopSource("inotify")
			source.Trigger = hit.Trigger
			source.FileUID = fmt.Sprint(hit.Info.Sys().(*syscall.Stat_t).Uid)
			source.Size = hit.Info.Size()
			source.Policy = protectionPolicy(false, active.Auto)
			r := Report{Source: source, Kind: Watch, EventID: rand.Text(), Target: item, Started: time.Now(), Threats: []Threat{{Path: item, Signature: sig}}, Findings: 1, Checked: 1, Daemon: j.Snapshot().Daemon}
			if event := findingNotice(sig); event != "" {
				r.Kind, r.Event, r.Findings, r.Threats = ProtectionEvent, event, 0, nil
				r.Lines = []string{item + ": " + sig}
			} else if active.Auto {
				rec, e := (quarantine.Store{Dir: s.Vault}).Capture(ctx, active, item, sig, check)
				source.VaultID = rec.ID
				if e == nil {
					r.Disposition = "已自动隔离 / Quarantined · " + rec.ID
				} else {
					r.Disposition = "自动隔离未完成 / Quarantine incomplete · " + e.Error()
					r.Errors = 1
				}
			}
			r.Ended = time.Now()
			if e := s.record(r); e != nil {
				j.Line(e.Error())
			}
			select {
			case j.events <- r:
			default:
				j.Line("查看操作记录 / See activity log")
			}
		})
		j.mu.Lock()
		j.report.Ended = time.Now()
		if err != nil && ctx.Err() == nil {
			j.report.Failure = err.Error()
		}
		j.mu.Unlock()
		if err := s.record(j.Snapshot()); err != nil {
			j.Line(err.Error())
		}
		s.monitorMu.Lock()
		s.monitor = nil
		s.monitorMu.Unlock()
	}()
	return j, nil
}

func (s *Service) stopWatch() {
	s.monitorMu.Lock()
	j := s.monitor
	s.monitorMu.Unlock()
	if j != nil {
		j.Cancel()
		<-j.Done()
	}
}
