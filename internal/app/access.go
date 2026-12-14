package app

import (
	"context"
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"clamav-gui/internal/clamav"
	"clamav-gui/internal/quarantine"
	"clamav-gui/internal/system"
)

type EventType string

const (
	DirectoryWatch       EventType = "directory-watch"
	FileCheck            EventType = "file-check"
	EngineConnection     EventType = "engine-connection"
	ProtectionDiagnostic EventType = "diagnostic"
	EncryptedNotice      EventType = "encrypted"
	RiskNotice           EventType = "riskware"
	AdvisoryNotice       EventType = "advisory"
	CoverageNotice       EventType = "coverage"
	QuarantineNotice     EventType = "quarantine"
)

const failedScan = "ClamMisc: Unexpected issue; Daemon failed to scan: "

func accessEvent(line string) (EventType, string) {
	switch {
	case strings.HasPrefix(line, "ERROR: ClamInotif:") || strings.HasPrefix(line, "WARNING: ClamInotif:"):
		if _, path, ok := strings.Cut(line, "adding watch for "); ok && filepath.IsAbs(path) {
			return DirectoryWatch, path
		}
	case strings.HasPrefix(line, failedScan):
		return FileCheck, strings.TrimPrefix(line, failedScan)
	case strings.HasSuffix(line, " ERROR"):
		path := line
		if !filepath.IsAbs(path) {
			_, path, _ = strings.Cut(line, " -> ")
		}
		if i := strings.LastIndex(path, ": "); i > 0 && filepath.IsAbs(path) {
			return FileCheck, path[:i]
		}
	}
	if strings.HasPrefix(line, "ERROR:") || strings.HasPrefix(line, "WARNING:") || strings.HasSuffix(line, " ERROR") {
		lower := strings.ToLower(line)
		if strings.Contains(lower, "connect") && (strings.Contains(lower, "clamd") || strings.Contains(lower, "socket") || strings.Contains(lower, "daemon")) {
			return EngineConnection, ""
		}
		return ProtectionDiagnostic, ""
	}
	return "", ""
}

func accessReport(e LogEntry, invocation string) Report {
	source := Source{Kind: "journal", Unit: clamav.ProtectionUnit}
	if e.Source != nil {
		source = *e.Source
	}
	r := Report{Source: &source, Privileged: true, Started: e.Time, Ended: e.Time, Invocation: invocation}
	if e.cursor != "" {
		r.EventID = fmt.Sprintf("%x", sha256.Sum256([]byte(e.cursor)))
	}
	r.Event, r.Target = accessEvent(e.Message)
	if strings.HasPrefix(e.Message, "GUARD ") {
		r.Event = QuarantineNotice
		parts := strings.SplitN(e.Message, " ", 4)
		if len(parts) == 4 && quarantine.ValidID(parts[2]) {
			source.VaultID = parts[2]
			if quoted, err := strconv.QuotedPrefix(parts[3]); err == nil {
				if path, err := strconv.Unquote(quoted); err == nil && filepath.IsAbs(path) && !strings.ContainsAny(path, "\n\r\x00") {
					r.Target = path
				}
			}
		}
		if strings.HasPrefix(e.Message, "GUARD held ") {
			r.Disposition = "held"
			r.Reviewed = true
		} else {
			r.Disposition = "failed"
		}
	}
	if path, sig, ok := clamav.DetectionLine(e.Message); r.Event == "" && (ok || clamav.IsLimit(sig)) {
		r.Target = path
		r.Event = findingNotice(sig)
		if r.Event == "" {
			r.Kind, r.Findings, r.Checked = Watch, 1, 1
			r.Threats = []Threat{{Path: path, Signature: sig}}
			r.Lines = []string{e.Message}
			return r
		}
	}
	if r.Event == "" && !e.Warning {
		return Report{}
	}
	if r.Event == "" {
		r.Event = ProtectionDiagnostic
	}
	r.Kind = ProtectionEvent
	if r.Event == DirectoryWatch || r.Event == FileCheck || r.Event == EngineConnection || r.Event == ProtectionDiagnostic || r.Disposition == "failed" {
		r.Errors = 1
	}
	r.Lines = []string{e.Time.Local().Format("2006-01-02 15:04:05.000") + "  " + e.Message}
	return r
}

// Batches bound disk writes even when a directory is busy. Preserve each
// sampled line, including the second message clamonacc emits for a failed scan.
func groupAccess(batch []Report, r Report, paired bool) []Report {
	if r.Kind == ProtectionEvent {
		for i := len(batch) - 1; i >= 0; i-- {
			prev := &batch[i]
			if prev.Event == r.Event && prev.Target == r.Target && (paired || r.EventID == "" && prev.EventID == "") && !r.Ended.Before(prev.Ended) && r.Ended.Sub(prev.Ended) < 5*time.Minute {
				if paired && r.Target == prev.Target {
					r.Errors = 0
				}
				mergeDiagnostic(prev, r)
				return batch
			}
		}
	}
	return append(batch, r)
}

func mergeDiagnostic(prev *Report, r Report) {
	prev.Ended, prev.Target, prev.Reviewed = r.Ended, r.Target, false
	prev.Errors += r.Errors
	prev.Lines = append(prev.Lines, r.Lines...)
	if n := len(prev.Lines); n > 20 {
		prev.Lines = prev.Lines[n-20:]
	}
}

type accessPosition struct {
	Invocation, Cursor string
	ClearedAt          time.Time
}

// Only follow the app's own on-access process. A new desktop session can
// recover recent events, but only when systemd identified the running unit.
func (s *Service) AccessAlerts(ctx context.Context, since time.Time, invocation string, guard ...bool) <-chan Report {
	out := make(chan Report, 16)
	go func() {
		defer close(out)
		bin := s.systemDirs.Find("journalctl")
		if bin == "" {
			return
		}
		args := append(journalArgs(), "--follow", "--lines=200")
		if len(invocation) == 32 && strings.Trim(invocation, "0123456789abcdef") == "" {
			pos := s.accessPosition()
			args = append(args, "_SYSTEMD_INVOCATION_ID="+invocation)
			if pos.Invocation == invocation && pos.Cursor != "" {
				args = append(args, "--after-cursor="+pos.Cursor)
			}
		} else {
			invocation = ""
			args = append(args, fmt.Sprintf("--since=@%d.%06d", since.Unix(), since.Nanosecond()/1000))
		}
		args = append(args, "_SYSTEMD_UNIT="+clamav.ProtectionUnit)
		if len(guard) == 0 || !guard[0] {
			args = append(args, "_COMM=clamonacc")
		}
		entries := make(chan LogEntry, 64)
		go func() {
			defer close(entries)
			_, _ = system.Stream(ctx, system.Command(ctx, bin, args...), func(line string) {
				entry, ok := parseEntry(line)
				if !ok && !journalDenied(line) {
					return
				}
				select {
				case entries <- entry:
				case <-ctx.Done():
				}
			})
		}()
		var batch []Report
		var cursor, previous string
		var timer <-chan time.Time
		flush := func() {
			if len(batch) == 0 {
				return
			}
			saved, err := s.recordAccess(batch, invocation, cursor)
			batch, timer = nil, nil
			for _, r := range saved {
				if err != nil {
					r.Failure = err.Error()
				}
				select {
				case out <- r:
				case <-ctx.Done():
					return
				}
			}
		}
		for {
			select {
			case <-timer:
				flush()
			case entry, ok := <-entries:
				if !ok {
					flush()
					return
				}
				if entry.Time.IsZero() {
					select {
					case out <- Report{Failure: "journal"}:
					case <-ctx.Done():
					}
					continue
				}
				r := accessReport(entry, invocation)
				paired := strings.HasPrefix(entry.Message, failedScan) && strings.HasSuffix(previous, " ERROR")
				previous = entry.Message
				if r.Kind == "" {
					continue
				}
				cursor = entry.cursor
				batch = groupAccess(batch, r, paired)
				if timer == nil {
					timer = time.After(650 * time.Millisecond)
				}
				if len(batch) >= 64 {
					flush()
				}
			}
		}
	}()
	return out
}

func findingNotice(signature string) EventType {
	switch clamav.Classify(signature) {
	case clamav.Encrypted:
		return EncryptedNotice
	case clamav.Riskware:
		return RiskNotice
	case clamav.ScanLimit:
		return CoverageNotice
	case clamav.Advisory:
		return AdvisoryNotice
	default:
		return ""
	}
}
