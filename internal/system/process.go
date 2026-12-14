package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

type Tools []string

// Never resolve privileged commands or verification tools through PATH.
func (dirs Tools) Find(name string) string {
	for _, d := range dirs {
		p := filepath.Join(d, name)
		if f, e := os.Stat(p); e == nil && f.Mode().IsRegular() && f.Mode().Perm()&0111 != 0 {
			return p
		}
	}
	return ""
}

// os/exec serializes writes to the shared stdout/stderr writer and drains
// both streams before Wait returns. Bound unterminated lines as well.
type lineWriter struct {
	pending []byte
	emit    func(string)
}

func (w *lineWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexAny(p, "\r\n")
		if i < 0 {
			i = len(p)
		}
		if len(w.pending)+i > 1<<20 {
			return n - len(p), errors.New("oversized process output line")
		}
		w.pending = append(w.pending, p[:i]...)
		if i == len(p) {
			break
		}
		w.flush()
		p = p[i+1:]
	}
	return n, nil
}

func (w *lineWriter) flush() {
	if len(w.pending) > 0 {
		w.emit(string(w.pending))
		w.pending = w.pending[:0]
	}
}

func Command(ctx context.Context, path string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path, args...)
	// Strip overrides that could redirect a package check to another
	// database or load injected libraries in child processes.
	cmd.Env = slices.DeleteFunc(os.Environ(), func(v string) bool {
		key, _, _ := strings.Cut(v, "=")
		switch key {
		case "APT_CONFIG", "DPKG_ROOT", "DPKG_ADMINDIR", "RPM_CONFIGDIR", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "CVD_CERTS_DIR":
			return true
		}
		return false
	})
	cmd.Env = append(cmd.Env, "LC_ALL=C", "LANG=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = 2 * time.Second
	return cmd
}

func Stream(ctx context.Context, cmd *exec.Cmd, emit func(string)) (int, error) {
	w := &lineWriter{emit: emit}
	cmd.Stdout = w
	cmd.Stderr = w
	err := cmd.Run()
	w.flush()
	return streamResult(ctx, err)
}

func streamResult(ctx context.Context, err error) (int, error) {
	if ctx.Err() != nil {
		return -1, ctx.Err()
	}
	if err == nil {
		return 0, nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() >= 0 {
		return exit.ExitCode(), nil
	}
	return -1, err
}

func Checked(ctx context.Context, cmd *exec.Cmd, emit func(string)) error {
	code, err := Stream(ctx, cmd, emit)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("%s exit %d", filepath.Base(cmd.Path), code)
	}
	return nil
}

type limitedOutput struct{ b bytes.Buffer }

func (w *limitedOutput) Write(p []byte) (int, error) {
	if w.b.Len()+len(p) > 1<<20 {
		return 0, errors.New("command output too large")
	}
	return w.b.Write(p)
}

func Output(ctx context.Context, cmd *exec.Cmd) (string, error) {
	var out limitedOutput
	cmd.Stdout = &out
	err := cmd.Run()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	return strings.TrimSpace(out.b.String()), err
}
