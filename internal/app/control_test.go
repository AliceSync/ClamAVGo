package app

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProtectionActions(t *testing.T) {
	s := testService(t)
	trace := filepath.Join(s.Home, "trace")
	t.Setenv("TRACE", trace)
	fake(t, s, "systemctl", `case "$*" in
 "--system show --property=ActiveState,InvocationID,ExecStart clamav-desktop-onaccess.service") ;;
 *) exit 3 ;;
 esac
 echo "ActiveState=$STATE"
 echo 'MainPID=41'
 echo 'InvocationID=11111111111111111111111111111111'`)
	fake(t, s, "pkexec", `[ "$1" = "--disable-internal-agent" ]
 [ "$2" = "$(dirname "$0")/systemctl" ]
 [ "$#" -eq 5 ]
 echo "$3 $4 $5" >> "$TRACE"
 exit "$RESULT"`)
	t.Setenv("STATE", "active")
	t.Setenv("RESULT", "0")
	{
		kind := Unprotect
		if err := s.run(t.Context(), &Job{}, Request{Kind: kind}); err == nil {
			t.Fatal("missing authorization")
		}
		req := Request{Kind: kind, Target: "untrusted", Privileged: true}
		if err := s.run(t.Context(), &Job{}, req); err == nil {
			t.Fatal("claimed success with unchanged service", kind)
		}
		t.Setenv("RESULT", "126")
		j, err := s.Start(req)
		if err != nil {
			t.Fatal(err)
		}
		<-j.Done()
		if r := j.Snapshot(); !r.Canceled || r.Failure != "" {
			t.Fatal(r)
		}
		t.Setenv("RESULT", "0")
	}
	data, err := os.ReadFile(trace)
	if err != nil || string(data) != strings.Repeat("--system stop clamav-desktop-onaccess.service\n", 2) {
		t.Fatal(string(data), err)
	}
	fake(t, s, "systemctl", "exit 1")
	if err := s.run(t.Context(), &Job{}, Request{Kind: Unprotect, Privileged: true}); err == nil {
		t.Fatal("treated inaccessible service manager as stopped")
	}
}

func TestProtectionConcurrency(t *testing.T) {
	s := testService(t)
	scan := s.reserve(Scan)
	if scan == nil {
		t.Fatal("scan refused")
	}
	stop := s.reserve(Unprotect)
	if stop == nil {
		t.Fatal("cannot stop during a scan")
	}
	if s.reserve(Protect) != nil || s.reserve(Verify) != nil {
		t.Fatal("overlapping control or foreground tasks")
	}
	scan()
	if s.reserve(Install) != nil || s.ClearHistory() == nil {
		t.Fatal("management operations not serialized")
	}
	stop()
	update := s.reserve(Update)
	if update == nil || s.reserve(Unprotect) != nil {
		t.Fatal("overlapping update")
	}
	update()
}

// This opt-in test only controls a short-lived sleep process owned by the
// test user. Exact command matching prevents touching any system service.
func TestTransientProtectionControl(t *testing.T) {
	if os.Getenv("CLAM_TEST_TRANSIENT") != "yes" {
		t.Skip("requires a user systemd session")
	}
	s := testService(t)
	unit := fmt.Sprintf("clamav-ui-test-%d-%d.service", os.Getpid(), time.Now().UnixNano())
	t.Setenv("TEST_UNIT", unit)
	fake(t, s, "systemctl", `case "$*" in
 "--system show --property=ActiveState,InvocationID,ExecStart clamav-desktop-onaccess.service")
   exec /usr/bin/systemctl --user show "$3" "$TEST_UNIT" ;;
 "--system stop clamav-desktop-onaccess.service")
   exec /usr/bin/systemctl --user "$2" "$TEST_UNIT" ;;
 *) exit 3 ;;
 esac`)
	fake(t, s, "pkexec", `[ "$1" = "--disable-internal-agent" ];shift;exec "$@"`)
	cmd := exec.CommandContext(t.Context(), "/usr/bin/systemd-run", "--user", "--collect", "--unit="+unit, "--service-type=exec", "--property=SetCredential=sample:dummy", "/usr/bin/sleep", "45")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	defer func() { _ = exec.Command("/usr/bin/systemctl", "--user", "stop", unit).Run() }()
	runTest(t, s, Request{Kind: Unprotect, Privileged: true})
	if history, err := s.History(); err != nil || len(history) != 1 || history[0].Kind != Unprotect {
		t.Fatal(history, err)
	}
}
