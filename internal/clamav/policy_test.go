package clamav

import (
	"slices"
	"strings"
	"testing"
)

func TestBoundedPolicy(t *testing.T) {
	p := DefaultPolicy()
	seen := map[string]bool{}
	for _, opt := range p.Switches() {
		if seen[opt.Name] || *opt.Value != opt.Default {
			t.Fatal(opt.Name)
		}
		seen[opt.Name] = true
		*opt.Value = !opt.Default
	}
	for _, lim := range p.Limits() {
		if seen[lim.Name] || lim.Max < 1 || *lim.Value != 0 {
			t.Fatal(lim.Name)
		}
		seen[lim.Name] = true
		*lim.Value = lim.Max + 1
		if p.Validate() == nil {
			t.Fatal(lim.Name)
		}
		*lim.Value = -1
		if p.Validate() == nil {
			t.Fatal(lim.Name)
		}
		*lim.Value = 1
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	flags := p.flags()
	for _, flag := range []string{"--max-filesize=1M", "--max-scansize=1M", "--max-scantime=1000", "--bytecode-timeout=1", "--scan-onenote=no", "--scan-image=no", "--structured-ssn-count=1", "--disable-cache", "--alert-macros=yes", "--detect-structured=yes", "--allmatch=yes"} {
		if !slices.Contains(flags, flag) {
			t.Fatal(flag, flags)
		}
	}
	for _, flag := range flags {
		if strings.HasSuffix(flag, "=0") || strings.Contains(flag, "unsigned") {
			t.Fatal(flag)
		}
	}
	p = DefaultPolicy()
	p.MaxFileMiB = 512
	if p.ScanSize() != 1536 || p.DirectoryDepth() != 256 {
		t.Fatal(p)
	}
	p.MaxScanMiB = 128
	if p.ScanSize() != 128 {
		t.Fatal(p)
	}
	caps := Capabilities{}
	for _, opt := range p.Switches() {
		caps[opt.Name] = true
	}
	for _, lim := range p.Limits() {
		caps[lim.Name] = true
	}
	delete(caps, "scan-onenote")
	if p.Unsupported(caps) != "" {
		t.Fatal(p.Unsupported(caps))
	}
	p.OneNote = false
	if p.Unsupported(caps) != "--scan-onenote" {
		t.Fatal(p.Unsupported(caps))
	}
}
