package app

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestScanControl(t *testing.T) {
	for _, admin := range []bool{false, true} {
		name := "standard"
		if admin {
			name = "simulated_admin"
		}
		t.Run(name, func(t *testing.T) {
			s := testService(t)
			fake(t, s, "pkexec", `[ "$1" = "--disable-internal-agent" ]
shift
exec "$@"`)
			fake(t, s, "clamscan", `if [ "$1" = --version ]; then echo 'ClamAV 1.5.5'; exit 0; fi
echo '/tmp/test: Test.Signature FOUND'
i=0
while [ "$i" -lt 200 ]; do
  echo "/tmp/$i: OK"
  sleep 0.04
  i=$((i+1))
done`)
			s.dbDirs = []string{t.TempDir()}
			for _, db := range []string{"daily.cld", "main.cvd"} {
				put(t, filepath.Join(s.dbDirs[0], db), "sample")
			}
			target := filepath.Join(t.TempDir(), "test")
			put(t, target, "example")
			j, err := s.Start(Request{Kind: Scan, Target: target, Privileged: admin})
			if err != nil {
				t.Fatal(err)
			}
			defer j.Cancel()
			wait := func(ready func(Report) bool) Report {
				t.Helper()
				deadline := time.Now().Add(4 * time.Second)
				for time.Now().Before(deadline) {
					r := j.Snapshot()
					if ready(r) {
						return r
					}
					if !r.Ended.IsZero() || r.ScanState.Problem != "" {
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
				t.Fatal(j.Snapshot())
				return Report{}
			}
			wait(func(r Report) bool { return r.Checked >= 2 })
			if !j.CanCancel() {
				t.Fatal("stop disabled")
			}
			j.Pause()
			paused := func(r Report) bool { return r.ScanState.Paused }
			wait(paused)
			time.Sleep(65 * time.Millisecond)
			count := j.Snapshot().Checked
			time.Sleep(155 * time.Millisecond)
			if r := j.Snapshot(); r.Checked != count || !r.ScanState.Paused {
				t.Fatal("child still running", r)
			}
			j.Resume()
			wait(func(r Report) bool { return !paused(r) && r.Checked > count })
			j.Pause()
			wait(paused)
			j.Cancel()
			select {
			case <-j.Done():
			case <-time.After(3 * time.Second):
				t.Fatal("stopped scan did not exit")
			}
			r := j.Snapshot()
			if !r.Canceled || r.Failure != "" || r.PausedFor < 150*time.Millisecond || r.Findings != 1 || r.ScanState.Paused {
				t.Fatal(r)
			}
			h, err := s.History()
			if err != nil || len(h) != 1 || !h[0].Canceled || h[0].PausedFor != r.PausedFor || h[0].Findings != 1 {
				t.Fatal(h, err)
			}
		})
	}
}

func TestEstimateIgnoresPause(t *testing.T) {
	now := time.Now()
	r := Report{Checked: 11, Progress: ScanProgress{First: now.Add(-10 * time.Second), Total: 31, Enumerated: true}}
	r.PausedFor = time.Minute
	if _, eta := r.Estimate(now.Add(time.Minute)); eta != 20*time.Second {
		t.Fatal(eta)
	}
}

// Exercise a running local daemon without changing services or signatures.
func TestLiveDaemonScanControl(t *testing.T) {
	if os.Getenv("CLAM_TEST_SCAN_DAEMON") != "yes" {
		t.Skip("requires a running local clamd")
	}
	s := testService(t)
	engine := s.engine()
	service := engine.Services(t.Context())
	if service.Socket == "" {
		t.Fatal("no local clamd")
	}
	dir := t.TempDir()
	for i := range 256 {
		put(t, filepath.Join(dir, fmt.Sprintf("sample-%03d.txt", i)), fmt.Sprintf("Benign desktop test sample %d.", i))
	}
	j, err := s.Start(Request{Kind: Scan, Target: dir, Recursive: true, Daemon: true})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Cancel()
	awaitFiles := func(n int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			r := j.Snapshot()
			if !r.Ended.IsZero() || !r.Daemon {
				t.Fatal(r)
			}
			if r.Checked >= n {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal(j.Snapshot())
	}
	awaitFiles(1)
	j.Pause()
	time.Sleep(30 * time.Millisecond)
	r := j.Snapshot()
	if !r.ScanState.Paused || !r.Daemon {
		t.Fatal(r)
	}
	if engine.Services(t.Context()).Socket != service.Socket {
		t.Fatal("shared service stopped responding")
	}
	time.Sleep(100 * time.Millisecond)
	if j.Snapshot().Checked != r.Checked {
		t.Fatal("files still being submitted")
	}
	j.Resume()
	awaitFiles(r.Checked + 1)
	j.Pause()
	j.Cancel()
	select {
	case <-j.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("stop did not release scan")
	}
	if got := j.Snapshot(); !got.Canceled || !got.Daemon || got.Checked <= r.Checked || got.Failure != "" {
		t.Fatal(got)
	}
	if engine.Services(t.Context()).Socket != service.Socket {
		t.Fatal("shared service stopped responding")
	}
}
