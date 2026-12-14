package app

import (
	"os"
	"strconv"
	"strings"
	"unicode"
)

// Reporter identifies the process that emitted a record. None of these
// fields identify the process that opened or wrote the file.
type Source struct {
	Kind     string
	Reporter string `json:",omitempty"`
	PID      string `json:",omitempty"`
	UID      string `json:",omitempty"`
	Unit     string `json:",omitempty"`
	VaultID  string `json:",omitempty"`
	FileUID  string `json:",omitempty"`
	Size     int64  `json:",omitempty"`
	Policy   string `json:",omitempty"`
	Trigger  string `json:",omitempty"`
}

func desktopSource(kind string) *Source {
	return &Source{Kind: kind, Reporter: "clamav-gui", UID: strconv.Itoa(os.Getuid()), PID: strconv.Itoa(os.Getpid())}
}
func protectionPolicy(block, auto bool) string {
	switch {
	case block && auto:
		return "block-auto"
	case auto:
		return "auto"
	case block:
		return "block"
	}
	return "notify"
}

func journalSource(comm, exe, pid, uid, unit string) *Source {
	numeric := func(v string) string {
		n, e := strconv.ParseUint(v, 10, 32)
		if e != nil {
			return ""
		}
		return strconv.FormatUint(n, 10)
	}
	name := exe
	if name == "" {
		name = comm
	}
	clean := func(s string) string {
		if len(s) > 512 {
			s = s[:512]
		}
		return strings.Map(func(r rune) rune {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				return '�'
			}
			return r
		}, s)
	}
	return &Source{Kind: "journal", Reporter: clean(name), PID: numeric(pid), UID: numeric(uid), Unit: clean(unit)}
}
