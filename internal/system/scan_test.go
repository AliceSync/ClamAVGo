package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestScanGate(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	scan := NewScanControl(ctx, cancel, nil, false)
	scan.Request(Pause)
	scan.Request(Pause)
	blocked := make(chan error, 1)
	go func() { blocked <- scan.Wait(ctx) }()
	select {
	case <-blocked:
		t.Fatal("submitted a file while paused")
	case <-time.After(35 * time.Millisecond):
	}
	scan.Request(Resume)
	select {
	case err := <-blocked:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("did not resume")
	}
	scan.Request(Pause)
	scan.Request(Stop)
	if !errors.Is(scan.Wait(ctx), context.Canceled) {
		t.Fatal("cancel did not wake walker")
	}
	if scan.Finish() < 30*time.Millisecond || scan.State().Paused {
		t.Fatal(scan.State())
	}
}

func TestAdminScanSignals(t *testing.T) {
	dir := t.TempDir()
	tools := Tools{dir}
	// The stub records argv. No real pkexec or pkill is launched.
	log := filepath.Join(dir, "args")
	t.Setenv("SCAN_LOG", log)
	for name, script := range map[string]string{"pkexec": "echo \"$@\" > \"$SCAN_LOG\"\nexit \"$SCAN_RESULT\"", "pkill": "exit 1"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	ctx := t.Context()
	p := &os.Process{Pid: 12345}
	t.Setenv("SCAN_RESULT", "0")
	for signal, name := range map[syscall.Signal]string{syscall.SIGSTOP: "STOP", syscall.SIGCONT: "CONT", syscall.SIGKILL: "KILL"} {
		if err := tools.signalAdminScanner(ctx, p, signal); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(log)
		want := fmt.Sprintf("--disable-internal-agent %s/pkill --signal %s --parent %d --pgroup 12345 --euid 0 --exact clamscan\n", dir, name, os.Getpid())
		if err != nil || string(got) != want {
			t.Fatalf("unexpected selection %q: %v", got, err)
		}
	}
	if _, err := tools.AuthorizedCommand(ctx, "pkill", "clamscan"); err == nil {
		t.Fatal("unrestricted privileged pkill")
	}
	if tools.signalAdminScanner(ctx, p, syscall.SIGINT) == nil || tools.signalAdminScanner(ctx, nil, syscall.SIGCONT) == nil {
		t.Fatal("invalid selector accepted")
	}
	t.Setenv("SCAN_RESULT", "126")
	if err := tools.signalAdminScanner(ctx, p, syscall.SIGKILL); !errors.Is(err, ErrDismissed) {
		t.Fatal(err)
	}
	t.Setenv("SCAN_RESULT", "1")
	if tools.signalAdminScanner(ctx, p, syscall.SIGSTOP) == nil {
		t.Fatal("no match reported as paused")
	}
}
