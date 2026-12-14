package app

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// All tools here are unprivileged test doubles in a temporary directory.
func TestSystemInstallation(t *testing.T) {
	for _, manager := range []string{"apt-get", "dnf", "dnf5"} {
		t.Run(manager, func(t *testing.T) {
			s := testService(t)
			bin := fake(t, s, manager, `echo unexpected > "$TRACE"
exit 99`)
			trace := filepath.Join(s.Home, "trace")
			t.Setenv("TRACE", trace)
			req := Request{Kind: Install, Target: manager, Proxy: "http://127.0.0.1:8090"}
			if err := s.run(t.Context(), &Job{}, req); err == nil || !strings.Contains(err.Error(), "pkexec") {
				t.Fatal(err)
			}
			if _, err := os.Stat(trace); !os.IsNotExist(err) {
				t.Fatal("manager invoked directly")
			}
			fake(t, s, "pkexec", `echo "$*" >> "$TRACE"
exit 0`)
			for _, tool := range []string{"clamscan", "freshclam"} {
				fake(t, s, tool, "echo 'ClamAV 1.5.5'")
			}
			if err := saveJSON(filepath.Join(s.Dir, "engine.json"), enginePreference{UserOnly: true}); err != nil {
				t.Fatal(err)
			}
			runTest(t, s, req)
			if s.engine().UserOnly {
				t.Fatal("did not switch to the system engine")
			}
			data, err := os.ReadFile(trace)
			if err != nil {
				t.Fatal(err)
			}
			calls := strings.Split(strings.TrimSpace(string(data)), "\n")
			for _, call := range calls {
				if !strings.HasPrefix(call, "--disable-internal-agent "+bin+" ") || !strings.Contains(call, req.Proxy) {
					t.Fatal(call)
				}
			}
			if manager == "apt-get" {
				if len(calls) != 2 || !strings.HasSuffix(calls[0], " update") {
					t.Fatal(calls)
				}
			} else if len(calls) != 1 || !strings.Contains(calls[0], "--refresh") {
				t.Fatal(calls)
			}
			if !strings.HasSuffix(calls[len(calls)-1], " install clamav clamav-freshclam") {
				t.Fatal(calls)
			}
		})
	}
}

func TestAuthorizationOutcomes(t *testing.T) {
	s := testService(t)
	fake(t, s, "dnf", "exit 1")
	fake(t, s, "dpkg", `echo "?????????   /boot/kernel"`)
	for _, test := range []struct {
		code     int
		canceled bool
		reason   string
	}{{126, true, ""}, {127, false, "polkit"}, {100, false, "exit 100"}} {
		fake(t, s, "pkexec", fmt.Sprintf("exit %d", test.code))
		j, err := s.Start(Request{Kind: Install, Target: "dnf"})
		if err != nil {
			t.Fatal(err)
		}
		if j.CanCancel() {
			t.Fatal("system transaction cancelable")
		}
		<-j.Done()
		r := j.Snapshot()
		if r.Canceled != test.canceled || !strings.Contains(r.Failure, test.reason) || r.Canceled && r.Failure != "" {
			t.Fatal(r)
		}
	}
	fake(t, s, "pkexec", `[ "$1" = "--disable-internal-agent" ]
[ "$2" = "$DPKG" ]
[ "$3" = "--verify" ]
[ "$4" = "--verify-format=rpm" ]
[ "$5" = bash ]
[ "$#" = 5 ]
echo '??5?????? c /etc/bash.bashrc'`)
	t.Setenv("DPKG", filepath.Join(s.Home, "dpkg"))
	first := runTest(t, s, Request{Kind: Verify, Target: "bash"})
	if first.Findings != 0 || first.Unverified != 1 {
		t.Fatal(first)
	}
	second := runTest(t, s, Request{Kind: Verify, Target: "bash", Privileged: true})
	if !second.Privileged || second.Findings != 1 || second.Unverified != 0 {
		t.Fatal(second)
	}
	history, err := s.History()
	if err != nil || len(history) < 2 || !history[0].Privileged || len(history[1].Checks) != 1 || history[1].Unverified != 1 {
		t.Fatal(err, history)
	}
	for _, req := range []Request{{Kind: Install, Target: "dpkg"}, {Kind: Install, Target: ""}, {Kind: Install, Target: "/bin/sh"}, {Kind: Verify, Target: "--root", Privileged: true}} {
		if err := s.run(t.Context(), &Job{}, req); err == nil {
			t.Fatal(req)
		}
	}
}

// Reproduce the distribution profile that allows FreshClam to read a
// temporary configuration but rejects configuration files under HOME.
func TestPostInstallProbeDoesNotDependOnHome(t *testing.T) {
	s := testService(t)
	fake(t, s, "pkexec", "exit 0")
	fake(t, s, "dnf", "exit 99")
	fake(t, s, "clamscan", "echo 'ClamAV 1.5.5/28210/Sun Dec 13 2026'")
	updater := fake(t, s, "freshclam", `if [ "$*" != "--version --config-file=/dev/null" ]; then
 echo 'ERROR: cannot read config' >&2
 exit 2
fi
echo "ClamAV 1.5.5"`)
	runTest(t, s, Request{Kind: Install, Target: "dnf"})
	if got := s.Inspect(); got.Updater != updater || got.Version != "ClamAV 1.5.5" {
		t.Fatal(got)
	}
	fake(t, s, "freshclam", "echo 'ERROR: cannot read config' >&2\nexit 2")
	err := s.run(t.Context(), &Job{}, Request{Kind: Install, Target: "dnf"})
	if err == nil || !strings.Contains(err.Error(), "cannot read config") || !strings.Contains(err.Error(), "exit 2") {
		t.Fatal(err)
	}
}

func TestConfinedPersonalUpdate(t *testing.T) {
	s := testService(t)
	t.Setenv("LIVE", s.DB)
	t.Setenv("TMPDIR", s.Home)
	put(t, filepath.Join(s.DB, "daily.cvd"), "old")
	put(t, filepath.Join(s.DB, "main.cvd"), "main")
	put(t, filepath.Join(s.DB, "custom.hsb"), "keep")
	fake(t, s, "freshclam", `if [ "$1" = --version ]; then echo 'ClamAV 1.5.5'; exit 0; fi
cfg=${2#--config-file=}
dir=${3#--datadir=}
[ "$dir" != "$LIVE" ] && [ "$dir" = "$(dirname "$cfg")" ] || exit 2
case "$dir" in /tmp/clamav-desktop-*|/var/tmp/clamav-desktop-*) ;; *) exit 3 ;; esac
[ "$(stat -c %a "$dir")" = 700 ]
[ "$(stat -c %a "$cfg")" = 600 ]
[ "$(cat "$dir/daily.cvd")" = old ]
[ ! -e "$dir/custom.hsb" ]
grep -q 'HTTPProxyPort 8090' "$cfg"
mv "$dir/daily.cvd" "$dir/daily.cld"
printf updated > "$dir/daily.cld"
printf cooldown > "$dir/freshclam.dat"
printf unexpected > "$dir/rogue.cvd"
printf signed > "$dir/bytecode-339.cvd.sign"
printf unexpected > "$dir/extra-123.cvd.sign"
if [ "$RESULT" = network ]; then exit 52; fi`)
	fake(t, s, "clamscan", `if [ "$1" = --version ]; then echo 'ClamAV 1.5.5'; exit 0; fi
[ "$2" != "--database=$LIVE" ]
[ "$3" = --official-db-only=yes ]
if [ "$RESULT" = invalid ]; then exit 2; fi`)
	req := Request{Kind: Update, Proxy: "http://127.0.0.1:8090"}
	check := func(name, want string) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(s.DB, name))
		if err != nil || string(data) != want {
			t.Fatal(name, err, string(data))
		}
	}
	for _, mode := range []string{"network", "invalid"} {
		t.Setenv("RESULT", mode)
		if err := s.run(t.Context(), &Job{}, req); err == nil {
			t.Fatal("unexpected success", mode)
		}
		check("daily.cvd", "old")
		check("freshclam.dat", "cooldown")
	}
	t.Setenv("RESULT", "success")
	runTest(t, s, req)
	check("daily.cld", "updated")
	check("bytecode-339.cvd.sign", "signed")
	check("main.cvd", "main")
	check("custom.hsb", "keep")
	for _, name := range []string{"daily.cvd", "rogue.cvd", "extra-123.cvd.sign"} {
		if _, err := os.Lstat(filepath.Join(s.DB, name)); !os.IsNotExist(err) {
			t.Fatal(name, err)
		}
	}
}
