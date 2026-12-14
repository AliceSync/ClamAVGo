package clamav

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

func TestProtectionModes(t *testing.T) {
	p := DefaultProtection(true)
	p.Include = []string{"/home/test/One folder", "/srv/share"}
	p.Exclude = []string{"/home/test/One folder/Ignore"}
	p.Extra, p.DenyOnError, p.Auto = true, true, true
	p.Threads, p.Retries, p.TimeoutMS, p.MaxMiB = 4, 2, 4000, 20
	cfg, err := p.Config("/run/clamav/clamd.ctl", 101, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"OnAccessPrevention yes", "OnAccessIncludePath /srv/share", "OnAccessExcludePath /home/test/One folder/Ignore", "OnAccessExtraScanning yes", "OnAccessMaxFileSize 20M", "StreamMaxLength 20M", "OnAccessCurlTimeout 4000", "OnAccessMaxThreads 4", "OnAccessRetryAttempts 2", "OnAccessDenyOnError yes"} {
		if !strings.Contains(cfg, v+"\n") {
			t.Fatal(v, cfg)
		}
	}
	if p.Covers("/srv/share2/evil") || p.Covers("/home/test/One folder/Ignore/sub/test") || !p.Covers("/srv/share/sub/test") {
		t.Fatal(p)
	}
	if _, err = p.Config("/run/clamav/clamd.ctl", 101, false); err == nil {
		t.Fatal("quarantine without blocking")
	}
	p.Recursive = false
	if p.Validate() == nil {
		t.Fatal("invalid non-recursive configuration")
	}
	p.Recursive = true
	p.Exclude = []string{"/home/test\nVirusEvent example"}
	if _, err = p.Config("/run/clamd", 123, true); err == nil {
		t.Fatal("configuration injection")
	}
}
func TestClassify(t *testing.T) {
	for sig, want := range map[string]FindingClass{"Heuristics.Encrypted.Zip": Encrypted, "PUA.Test": Riskware, "Heuristics.Limits.Exceeded.MaxFileSize": ScanLimit, "Heuristics.OLE2.ContainsMacros": Advisory, "Heuristics.Structured.CreditCardNumber": Advisory, "Eicar-Test-Signature": Malware} {
		if Classify(sig) != want {
			t.Fatal(sig)
		}
	}
}

func TestDaemonLimits(t *testing.T) {
	path, limits := daemonProfile("LocalSocket /var/run/clamav/clamd.ctl\n#MaxThreads 7\nMaxThreads 12\nMaxFileSize 25M\nStreamMaxLength 25600k\nMaxScanSize 100M\n")
	if path != "/var/run/clamav/clamd.ctl" || limits.Threads != 12 || limits.StreamBytes != 25<<20 || limits.FileBytes != 25<<20 || limits.ScanBytes != 100<<20 {
		t.Fatal(path, limits)
	}
	if configuredSize("-4M") != 0 || configuredSize("not-set") != 0 {
		t.Fatal("invalid size")
	}
}

func TestSystemdProtectionArguments(t *testing.T) {
	p := DefaultProtection(true)
	p.Include = []string{"/home/test/下载 目录", "/srv/second"}
	p.Exclude = []string{"/home/test/下载 目录/private"}
	p.Extra = true
	conf, err := p.Config("/run/clamav/clamd.ctl", 101, true)
	if err != nil {
		t.Fatal(err)
	}
	const bin = "/usr/sbin/clamonacc"
	for _, auto := range []bool{false, true} {
		a := protectionUnitArgs(bin, conf, auto)
		if !slices.Contains(a, credential("clamd.conf", conf)) || !slices.Contains(a, "--unit="+ProtectionUnit) {
			t.Fatal(a)
		}
		if auto {
			if !slices.Equal(a[len(a)-2:], []string{GuardPath, "serve"}) || slices.Contains(a, bin) {
				t.Fatal(a)
			}
		} else if !slices.Equal(a[len(a)-4:], []string{bin, "--foreground", "--stream", "--config-file=${CREDENTIALS_DIRECTORY}/clamd.conf"}) {
			t.Fatal(a)
		}
	}
	if os.Getenv("CLAM_TEST_CREDENTIAL") == "yes" {
		// Round-trip the credential through a disposable user manager unit.
		// The test has no privileges and does not actually launch ClamOnAcc.
		out, err := exec.CommandContext(t.Context(), "/usr/bin/systemd-run", "--user", "--wait", "--pipe", "--quiet", "--collect", "--service-type=exec", credential("clamd.conf", conf), "/usr/bin/cat", "${CREDENTIALS_DIRECTORY}/clamd.conf").CombinedOutput()
		if err != nil || string(out) != conf {
			t.Fatal(err, string(out))
		}
	}
}
