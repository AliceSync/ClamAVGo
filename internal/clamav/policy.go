package clamav

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"clamav-gui/internal/system"
)

// Zero numeric values select defaults. Never forward zero, which disables
// several of ClamAV's resource limits. Configuration never supplies flag names.
type Policy struct {
	Archives, Mail, Office, PDF                          bool
	HTML, PE, ELF, XML                                   bool
	OneNote, SWF, HWP3, Images                           bool
	FuzzyImages, Normalize, PUA, AllMatches              bool
	Bytecode, HeuristicFirst, Phishing, PhishingURLs     bool
	NoCache, Encrypted, EncryptedArchives, EncryptedDocs bool
	Macros, Broken, BrokenMedia, PhishingSSL             bool
	PhishingCloak, Partitions, Structured, CreditOnly    bool
	MaxFileMiB, MaxScanMiB, MaxFiles                     int
	MaxRecursion, MaxDirDepth, MaxSeconds                int
	BytecodeMS, MaxEmbeddedPE, HTMLNormalize             int
	HTMLNoTags, ScriptNormalize, ZipRecognition          int
	MaxPartitions, MaxIcons, MaxHWPDepth                 int
	PCRELimit, PCREDepth, PCREFile                       int
	MinCards, MinSSNs, SSNFormat                         int
}

func DefaultPolicy() Policy {
	var p Policy
	for _, option := range p.Switches() {
		*option.Value = option.Default
	}
	return p
}

type Switch struct {
	Name    string
	Value   *bool
	Default bool
}
type Limit struct {
	Name  string
	Value *int
	Max   int
	Unit  string
}

func (p *Policy) Switches() []Switch {
	return []Switch{
		{"scan-archive", &p.Archives, true},
		{"scan-mail", &p.Mail, true},
		{"scan-ole2", &p.Office, true},
		{"scan-pdf", &p.PDF, true},
		{"scan-html", &p.HTML, true},
		{"scan-pe", &p.PE, true},
		{"scan-elf", &p.ELF, true},
		{"scan-xmldocs", &p.XML, true},
		{"scan-onenote", &p.OneNote, true},
		{"scan-swf", &p.SWF, true},
		{"scan-hwp3", &p.HWP3, true},
		{"scan-image", &p.Images, true},
		{"scan-image-fuzzy-hash", &p.FuzzyImages, true},
		{"normalize", &p.Normalize, true},
		{"detect-pua", &p.PUA, false},
		{"allmatch", &p.AllMatches, false},
		{"bytecode", &p.Bytecode, true},
		{"heuristic-scan-precedence", &p.HeuristicFirst, false},
		{"phishing-sigs", &p.Phishing, true},
		{"phishing-scan-urls", &p.PhishingURLs, true},
		{"disable-cache", &p.NoCache, false},
		{"alert-encrypted", &p.Encrypted, false},
		{"alert-encrypted-archive", &p.EncryptedArchives, false},
		{"alert-encrypted-doc", &p.EncryptedDocs, false},
		{"alert-macros", &p.Macros, false},
		{"alert-broken", &p.Broken, false},
		{"alert-broken-media", &p.BrokenMedia, false},
		{"alert-phishing-ssl", &p.PhishingSSL, false},
		{"alert-phishing-cloak", &p.PhishingCloak, false},
		{"alert-partition-intersection", &p.Partitions, false},
		{"detect-structured", &p.Structured, false},
		{"structured-cc-mode", &p.CreditOnly, false},
	}
}

func (p *Policy) Limits() []Limit {
	return []Limit{
		{"max-filesize", &p.MaxFileMiB, 2047, "M"},
		{"max-scansize", &p.MaxScanMiB, 4095, "M"},
		{"max-files", &p.MaxFiles, 1000000, ""},
		{"max-recursion", &p.MaxRecursion, 100, ""},
		{"max-dir-recursion", &p.MaxDirDepth, 256, ""},
		{"max-scantime", &p.MaxSeconds, 3600, "s"},
		{"bytecode-timeout", &p.BytecodeMS, 600000, "ms"},
		{"max-embeddedpe", &p.MaxEmbeddedPE, 2047, "M"},
		{"max-htmlnormalize", &p.HTMLNormalize, 2047, "M"},
		{"max-htmlnotags", &p.HTMLNoTags, 2047, "M"},
		{"max-scriptnormalize", &p.ScriptNormalize, 2047, "M"},
		{"max-ziptypercg", &p.ZipRecognition, 2047, "M"},
		{"max-partitions", &p.MaxPartitions, 10000, ""},
		{"max-iconspe", &p.MaxIcons, 10000, ""},
		{"max-rechwp3", &p.MaxHWPDepth, 100, ""},
		{"pcre-match-limit", &p.PCRELimit, 10000000, ""},
		{"pcre-recmatch-limit", &p.PCREDepth, 100000, ""},
		{"pcre-max-filesize", &p.PCREFile, 2047, "M"},
		{"structured-cc-count", &p.MinCards, 100000, ""},
		{"structured-ssn-count", &p.MinSSNs, 100000, ""},
		{"structured-ssn-format", &p.SSNFormat, 2, ""},
	}
}

func (p Policy) Validate() error {
	for _, lim := range p.Limits() {
		if *lim.Value < 0 || *lim.Value > lim.Max {
			return fmt.Errorf("参数超出范围 / Out of range: --%s (0–%d)", lim.Name, lim.Max)
		}
	}
	return nil
}

func (p Policy) DirectoryDepth() int {
	if p.MaxDirDepth == 0 {
		return maxDirDepth
	}
	return p.MaxDirDepth
}

func (p Policy) ScanSize() int {
	if p.MaxFileMiB > 0 && p.MaxScanMiB == 0 {
		return min(4095, max(400, p.MaxFileMiB*3))
	}
	return p.MaxScanMiB
}

func (p Policy) flags() []string {
	var args []string
	for _, sw := range p.Switches() {
		// Explicit core switches preserve the existing policy. Optional
		// defaults stay implicit for releases predating a format.
		switch sw.Name {
		case "scan-archive", "scan-mail", "scan-ole2", "scan-pdf", "scan-html", "scan-pe", "scan-elf":
		default:
			if *sw.Value == sw.Default {
				continue
			}
		}
		if sw.Name == "disable-cache" {
			args = append(args, "--disable-cache")
			continue
		}
		if sw.Name == "structured-cc-mode" && !p.Structured {
			continue
		}
		val := "no"
		if *sw.Value {
			val = "yes"
		}
		args = append(args, "--"+sw.Name+"="+val)
	}
	p.MaxScanMiB = p.ScanSize()
	for _, lim := range p.Limits() {
		if *lim.Value == 0 || lim.Name == "max-dir-recursion" || strings.HasPrefix(lim.Name, "structured-") && !p.Structured {
			continue
		}
		val := *lim.Value
		if lim.Unit == "s" {
			val *= 1000
		}
		arg := "--" + lim.Name + "=" + strconv.Itoa(val)
		if lim.Unit == "M" {
			arg += "M"
		}
		args = append(args, arg)
	}
	return args
}

type Capabilities map[string]bool

func (s Engine) Options(ctx context.Context, path string) Capabilities {
	if path == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	caps := Capabilities{}
	cmd := s.engineCommand(ctx, path, "--help")
	code, err := system.Stream(ctx, cmd, func(line string) {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "--") {
			return
		}
		name := strings.TrimPrefix(line, "--")
		if i := strings.IndexAny(name, "[= \t"); i >= 0 {
			name = name[:i]
		}
		caps[name] = true
	})
	if err != nil || code != 0 || len(caps) < 5 {
		return nil
	}
	return caps
}

func (p Policy) Unsupported(caps Capabilities) string {
	if len(caps) == 0 {
		return ""
	}
	for _, flag := range p.flags() {
		name, _, _ := strings.Cut(strings.TrimPrefix(flag, "--"), "=")
		if !caps[name] {
			return "--" + name
		}
	}
	return ""
}
