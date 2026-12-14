package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"clamav-gui/internal/clamav"
	"clamav-gui/internal/integrity"
)

func (s *Service) History() ([]Report, error) {
	var records []Report
	err := readJSON(filepath.Join(s.Dir, "history.json"), &records, 32<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	for i := range records {
		restoreChecks(&records[i])
		restoreScan(&records[i])
	}
	return records, nil
}

// Old releases retained the first detections but only the tail of stdout.
// Never clear an exit failure unless the complete retained set, summary and
// total errors all match ClamAV's paired limit/ERROR output.
func restoreScan(r *Report) {
	if r.Kind != Scan || len(r.Issues) != 0 || len(r.Threats) == 0 {
		return
	}
	all := len(r.Threats) == r.Findings
	var hits []Threat
	for _, th := range r.Threats {
		if clamav.IsLimit(th.Signature) {
			r.Issues = append(r.Issues, ScanIssue{th.Path, th.Signature})
			r.Unverified++
			r.Findings = max(0, r.Findings-1)
		} else {
			hits = append(hits, th)
		}
	}
	r.Threats = hits
	if all && r.Unverified > 0 && r.Findings == 0 && r.Failure == "扫描失败 / clamscan exit 2" &&
		r.Errors == r.Unverified && slices.Contains(r.Lines, "Infected files: 0") && slices.Contains(r.Lines, fmt.Sprintf("Total errors: %d", r.Errors)) {
		r.Errors, r.Failure = 0, ""
		r.Lines = slices.DeleteFunc(r.Lines, func(line string) bool { return strings.HasSuffix(line, ": Symbolic link") })
	}
}

// Older desktop reports counted every emitted path as a difference.
// Reclassify only complete reports, without examining today's filesystem.
func restoreChecks(r *Report) {
	if r.Kind != Verify || r.Findings == 0 || len(r.Checks) > 0 || r.Unverified != 0 {
		return
	}
	var checks []integrity.Entry
	unverified := 0
	for _, line := range r.Lines {
		if entry, ok := integrity.Parse(line); ok {
			checks = append(checks, entry)
			if entry.Unverified() {
				unverified++
			}
		}
	}
	if len(checks) == r.Findings {
		r.Checks = checks
		r.Findings -= unverified
		r.Unverified = unverified
	}
}

func (s *Service) record(r Report) error {
	s.historyMu.Lock()
	defer s.historyMu.Unlock()
	history, err := s.History()
	if err != nil {
		return err
	}
	if r.Inspection != nil {
		copy := *r.Inspection
		cfg, _ := s.LoadSettings()
		limit := 0
		if cfg.KeepProcessDetails {
			limit = 50
		}
		n := min(limit, len(copy.Rows))
		copy.Omitted += len(copy.Rows) - n
		copy.Rows = copy.Rows[:n]
		r.Inspection = &copy
	}
	if len(r.Lines) > 50 {
		r.Lines = r.Lines[len(r.Lines)-50:]
	}
	if len(r.Issues) > 50 {
		r.Issues = r.Issues[:50]
	}
	if len(r.Checks) > 50 {
		r.Checks = r.Checks[:50]
	}
	if len(r.Threats) > 20 {
		r.Threats = r.Threats[:20]
	}
	return s.saveHistory(append([]Report{r}, history...), s.activityOptions().HistoryLimit)
}

// Bound the encoded size as well as the number of entries. A few long
// diagnostics must never prevent the history from being read on next launch.
func (s *Service) saveHistory(history []Report, limit int) error {
	history = history[:min(limit, len(history))]
	const maxBytes = 30 << 20
	total := 0
	for i := range history {
		b, err := json.Marshal(history[i])
		if err != nil {
			return err
		}
		total += len(b) + 1
		if total > maxBytes {
			if i == 0 {
				return errors.New("操作记录过大 / Activity entry too large")
			}
			history = history[:i]
			break
		}
	}
	return saveJSON(filepath.Join(s.Dir, "history.json"), history)
}
func (s *Service) ClearHistory() error {
	release := s.reserve("")
	if release == nil {
		return errors.New("busy")
	}
	defer release()
	s.historyMu.Lock()
	defer s.historyMu.Unlock()
	if err := saveJSON(filepath.Join(s.Dir, "access-position.json"), accessPosition{ClearedAt: time.Now()}); err != nil {
		return err
	}
	return saveJSON(filepath.Join(s.Dir, "history.json"), []Report{})
}

func (s *Service) accessPosition() accessPosition {
	var pos accessPosition
	_ = readJSON(filepath.Join(s.Dir, "access-position.json"), &pos, 4096)
	return pos
}

func (r Report) Reviewable() bool {
	return r.Kind == ProtectionEvent || r.Kind == Watch && r.Findings > 0 && !r.Ended.IsZero() && (r.Privileged || r.EventID != "")
}

func (r Report) SameEvent(other Report) bool {
	if r.EventID != "" || other.EventID != "" {
		return r.EventID != "" && r.EventID == other.EventID
	}
	return r.Kind == other.Kind && r.Event == other.Event && r.Invocation == other.Invocation && r.Started.Equal(other.Started) && r.Target == other.Target && slices.Equal(r.Threats, other.Threats)
}

// Keep backfilled events in their original time order, also when a foreground
// task finishes while the journal is being replayed.
func WithAccessReport(history []Report, r Report, limits ...int) []Report {
	if r.Kind == Watch {
		// An inventory refresh can finish between persistence and delivery.
		for _, old := range history {
			if r.SameEvent(old) {
				return history
			}
		}
	}
	if r.Kind == ProtectionEvent {
		history = slices.DeleteFunc(history, func(old Report) bool {
			return r.SameEvent(old)
		})
	}
	i := slices.IndexFunc(history, func(old Report) bool { return !old.Ended.After(r.Ended) })
	if i < 0 {
		i = len(history)
	}
	history = slices.Insert(history, i, r)
	limit := 50
	if len(limits) > 0 && limits[0] >= 50 && limits[0] <= 500 {
		limit = limits[0]
	}
	return history[:min(limit, len(history))]
}

func (s *Service) recordAccess(batch []Report, invocation, cursor string) ([]Report, error) {
	s.historyMu.Lock()
	defer s.historyMu.Unlock()
	pos := s.accessPosition()
	history, err := s.History()
	if err != nil {
		return batch, err
	}
	options := s.activityOptions()
	// Only associate a policy if systemd confirms the same invocation.
	policy := ""
	if invocation != "" {
		for _, prior := range history {
			if prior.Invocation == invocation && prior.Source != nil && prior.Source.Policy != "" && (prior.Kind == Protect || prior.Source.Kind == "journal") && prior.Failure == "" && !prior.Canceled {
				policy = prior.Source.Policy
				break
			}
		}
	}
	var updated []Report
	for _, r := range batch {
		if !r.Started.After(pos.ClearedAt) {
			continue
		}
		if r.Kind == ProtectionEvent && r.EventID == "" && invocation != "" {
			for _, old := range history {
				if old.EventID == "" && old.Target == r.Target && old.Event == r.Event && old.Invocation == invocation && !old.Ended.After(r.Started) && r.Started.Sub(old.Ended) < 5*time.Minute {
					mergeDiagnostic(&old, r)
					r = old
					break
				}
			}
		}
		if r.EventID != "" && slices.ContainsFunc(history, r.SameEvent) {
			continue
		}
		if r.Source != nil && policy != "" && r.Invocation == invocation {
			source := *r.Source
			source.Policy = policy
			r.Source = &source
		}
		history = WithAccessReport(history, r, options.HistoryLimit)
		updated = append(updated, r)
	}
	if len(updated) > 0 {
		if err := s.saveHistory(history, options.HistoryLimit); err != nil {
			return updated, err
		}
	}
	if cursor != "" && invocation != "" {
		pos.Invocation, pos.Cursor = invocation, cursor
		err = saveJSON(filepath.Join(s.Dir, "access-position.json"), pos)
	}
	return updated, err
}

func (s *Service) ReviewEvent(r Report) error {
	s.historyMu.Lock()
	defer s.historyMu.Unlock()
	history, err := s.History()
	if err != nil {
		return err
	}
	for i, old := range history {
		if old.Reviewable() && old.SameEvent(r) && old.Ended.Equal(r.Ended) && old.Errors == r.Errors {
			history[i].Reviewed = true
			history[i].ReviewedAt = time.Now()
			return s.saveHistory(history, s.activityOptions().HistoryLimit)
		}
	}
	return errors.New("记录已更新，请重新打开 / Reopen the updated event")
}
