package app

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"clamav-gui/internal/clamav"
	"clamav-gui/internal/system"
)

type LogSource int

const (
	ProtectionLog LogSource = iota
	ScannerLog
	UpdateLog
)

type LogEntry struct {
	Source                    *Source
	Time                      time.Time
	Message, Invocation, Unit string
	Warning                   bool
	cursor                    string
}

type ServiceLog struct {
	Limit   int
	Units   []string
	Entries []LogEntry
	Problem string
}

func (l ServiceLog) Window() int {
	if l.Limit == 0 {
		return 100
	}
	return l.Limit
}
func (l ServiceLog) Command() string {
	if len(l.Units) == 0 {
		return ""
	}
	return fmt.Sprintf("journalctl --system -b -n %d --no-pager -u ", l.Window()) + strings.Join(l.Units, " -u ")
}

func journalArgs() []string {
	return []string{"--system", "--no-pager", "--boot=0", "--output=json", "--output-fields=MESSAGE,PRIORITY,_SYSTEMD_INVOCATION_ID,_SYSTEMD_UNIT,UNIT,_PID,_UID,_COMM,_EXE", "--all"}
}

// MESSAGE may be a byte array (e.g. a filename containing control bytes).
// Keep an entire journal entry together and never parse stderr as an alert.
func parseEntry(line string) (LogEntry, bool) {
	var row struct {
		Comm        string          `json:"_COMM"`
		Exe         string          `json:"_EXE"`
		PID         string          `json:"_PID"`
		UID         string          `json:"_UID"`
		Invocation  string          `json:"_SYSTEMD_INVOCATION_ID"`
		Unit        string          `json:"_SYSTEMD_UNIT"`
		RelatedUnit string          `json:"UNIT"`
		Message     json.RawMessage `json:"MESSAGE"`
		Timestamp   string          `json:"__REALTIME_TIMESTAMP"`
		Priority    string          `json:"PRIORITY"`
		Cursor      string          `json:"__CURSOR"`
	}
	if json.Unmarshal([]byte(line), &row) != nil {
		return LogEntry{}, false
	}
	micros, err := strconv.ParseInt(row.Timestamp, 10, 64)
	if err != nil || micros <= 0 {
		return LogEntry{}, false
	}
	var message string
	if len(row.Message) > 0 && row.Message[0] == '[' {
		var b []byte
		if json.Unmarshal(row.Message, &b) != nil {
			return LogEntry{}, false
		}
		message = string(b)
	} else if json.Unmarshal(row.Message, &message) != nil || message == "" {
		return LogEntry{}, false
	}
	message = strings.TrimSpace(strings.ToValidUTF8(message, "�"))
	if len(message) > 8192 {
		message = strings.ToValidUTF8(message[:8192], "�") + "…"
	}
	message = strings.Map(func(r rune) rune {
		if r < ' ' || r == 127 || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return '�'
		}
		return r
	}, message)
	if row.Unit == "" || row.Unit == "init.scope" {
		row.Unit = row.RelatedUnit
	}
	level, e := strconv.Atoi(row.Priority)
	return LogEntry{Source: journalSource(row.Comm, row.Exe, row.PID, row.UID, row.Unit), Time: time.UnixMicro(micros), Message: message, cursor: row.Cursor, Invocation: row.Invocation, Unit: row.Unit,
		Warning: e == nil && level <= 4 || strings.HasPrefix(message, "WARNING:") || strings.HasPrefix(message, "ERROR:") ||
			strings.HasSuffix(message, " ERROR") || strings.HasSuffix(message, " FOUND") || strings.HasPrefix(message, failedScan)}, true
}

func journalDenied(line string) bool {
	return strings.Contains(line, "No journal files were opened") || strings.HasPrefix(line, "Hint: You are currently not seeing messages") || strings.Contains(line, "Permission denied")
}

// SystemLog runs as the desktop user, with fixed unit names and a bounded
// window. Never copy the system journal into the user's permanent history.
func (s *Service) SystemLog(ctx context.Context, source LogSource) ServiceLog {
	var log ServiceLog
	switch source {
	case ProtectionLog:
		log.Units = []string{clamav.ProtectionUnit}
	case ScannerLog:
		log.Units = []string{"clamav-daemon.service", "clamd@scan.service"}
	case UpdateLog:
		log.Units = []string{"clamav-freshclam.service", "clamav-desktop-update.service"}
	default:
		return ServiceLog{Problem: "source"}
	}
	bin := s.systemDirs.Find("journalctl")
	if bin == "" {
		log.Problem = "missing"
		return log
	}
	sub, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	log.Limit = s.activityOptions().JournalLimit
	args := append(journalArgs(), fmt.Sprintf("--lines=%d", log.Limit))
	for _, unit := range log.Units {
		args = append(args, "-u", unit)
	}
	code, err := system.Stream(sub, system.Command(sub, bin, args...), func(line string) {
		if entry, ok := parseEntry(line); ok {
			if len(log.Entries) < log.Limit {
				log.Entries = append(log.Entries, entry)
			}
		} else if journalDenied(line) {
			log.Problem = "denied"
		} else if line != "-- No entries --" && log.Problem == "" {
			log.Problem = fmt.Sprintf("%.300s", line)
		}
	})
	if sub.Err() != nil {
		log.Problem = "timeout"
	} else if log.Problem == "" {
		if err != nil {
			log.Problem = err.Error()
		} else if code != 0 {
			log.Problem = fmt.Sprintf("journalctl exit %d", code)
		}
	}
	slices.Reverse(log.Entries)
	return log
}
