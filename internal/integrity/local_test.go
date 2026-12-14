package integrity

import "testing"

func TestVerificationFormat(t *testing.T) {
	for _, test := range []struct {
		input, path        string
		config, unverified bool
	}{
		{"??5?????? c /etc/bash.bashrc", "/etc/bash.bashrc", true, false},
		{"?????????   /boot/vmlinuz-7.0.0-43-generic", "/boot/vmlinuz-7.0.0-43-generic", false, true},
		{"?M.??????   /usr/bin/portmaster", "/usr/bin/portmaster", false, false},
		{"??5??????   /var/lib/portmaster/intel/base.ds", "/var/lib/portmaster/intel/base.ds", false, false},
		{"S.5....T.  c /etc/conf with spaces", "/etc/conf with spaces", true, false},
		{"missing   d /usr/share/doc/test", "/usr/share/doc/test", false, false},
		{"missing   c /etc/secret (Permission denied)", "/etc/secret", true, true},
		{"..?......    /private", "/private", false, true},
	} {
		entry, ok := Parse(test.input)
		if !ok || entry.Config != test.config || entry.Path != test.path || entry.Unverified() != test.unverified {
			t.Fatal(test.input, entry)
		}
	}
	for _, line := range []string{"dpkg: problem", "warning: /package", "??5?????? c relative", "", "not installed"} {
		if _, ok := Parse(line); ok {
			t.Fatal(line)
		}
	}
}
