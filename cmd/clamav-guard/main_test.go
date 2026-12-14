package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"clamav-gui/internal/clamav"
	"clamav-gui/internal/quarantine"
)

func TestStrictCredential(t *testing.T) {
	p := clamav.DefaultProtection(true)
	p.Include = []string{"/home/test/Downloads", "/srv/share"}
	p.Exclude = []string{"/home/test/Downloads/private"}
	p.Auto, p.Extra, p.DenyOnError = true, true, true
	p.Retries, p.Threads, p.TimeoutMS, p.MaxMiB = 2, 4, 7000, 10
	text, err := p.Config("/run/clamav/clamd.ctl", 101, true)
	if err != nil {
		t.Fatal(err)
	}
	q, daemon, err := config(text)
	if err != nil || daemon.Socket != "/run/clamav/clamd.ctl" || !q.Auto || !q.Extra || q.Threads != 4 || q.MaxMiB != 10 || q.Retries != 2 {
		t.Fatal(q, err)
	}
	for _, bad := range []string{text + "VirusEvent bad\n", strings.ReplaceAll(text, "OnAccessPrevention yes", "OnAccessPrevention no"), strings.ReplaceAll(text, "/srv/share", "/etc"), text + "TCPSocket 1234\n"} {
		if _, _, err := config(bad); err == nil {
			t.Fatal("unexpected config accepted")
		}
	}
	if os.Getenv("CLAM_TEST_CONFIG") == "yes" {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "clamd.conf"), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("/usr/bin/clamconf", "-c", root, "-n").CombinedOutput()
		for _, v := range []string{"OnAccessPrevention = \"yes\"", "OnAccessExtraScanning = \"yes\"", "OnAccessMaxThreads = \"4\""} {
			if err != nil || !strings.Contains(string(out), v) {
				t.Fatal(err, string(out))
			}
		}
	}
}
func TestLiveGuard(t *testing.T) {
	sock := os.Getenv("CLAM_TEST_DAEMON")
	if sock == "" {
		t.Skip("private clamd socket required")
	}
	d := clamav.Daemon{Socket: sock}
	p := clamav.DefaultProtection(true)
	root := t.TempDir()
	p.Include = []string{root}
	p.Auto = true
	store := quarantine.Store{Dir: filepath.Join(t.TempDir(), "vault")}
	name := filepath.Join(root, "example.txt")
	if err := os.WriteFile(name, []byte("Harmless sample for ClamAV Desktop.\n"), 0600); err != nil {
		t.Fatal(err)
	}
	respond(t.Context(), store, p, d, name+": Heuristics.Encrypted.Zip FOUND")
	respond(t.Context(), store, p, d, name+": Heuristics.Limits.Exceeded.MaxFileSize FOUND")
	respond(t.Context(), store, p, d, name+": MadeUp.Signature FOUND")
	if _, err := os.Stat(name); err != nil {
		t.Fatal("spurious quarantine", err)
	}
	child := exec.Command("/usr/bin/printf", "%s: %s FOUND\\n", name, "Desktop.Test.UNOFFICIAL")
	if err := supervise(store, p, d, child); err != nil {
		t.Fatal(err)
	}
	records, err := store.List()
	if err != nil || len(records) != 2 || records[0].State != quarantine.Held || records[1].State != quarantine.Failed {
		t.Fatal(records, err)
	}
	if _, err = os.Lstat(name); !os.IsNotExist(err) {
		t.Fatal("original still present")
	}
	if _, err = store.Action(records[0].ID, true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(name)
	if err != nil || string(data) != "Harmless sample for ClamAV Desktop.\n" {
		t.Fatal(err)
	}
}

func TestInspectRejectsCustomArguments(t *testing.T) {
	for _, args := range [][]string{{"/proc/1", "true", "true", "256"}, {"images", "--help", "true", "256"}, {"volatile", "true", "true", "0"}, {"images", "true", "false", "1025"}, {"maps", "false", "/bin/example", "5"}} {
		if e := inspect(args[0], args[1], args[2], args[3]); e == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}
