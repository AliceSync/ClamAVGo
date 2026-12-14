package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type ScanAction string

const (
	Pause  ScanAction = "pause"
	Resume ScanAction = "resume"
	Stop   ScanAction = "stop"
)

type ScanState struct {
	Paused    bool
	Pending   ScanAction
	Problem   string
	PausedFor time.Duration
}

// One controller belongs to one manual scan. The directory walker and clamd
// share the gate. A standalone child is additionally suspended by the OS.
type ScanControl struct {
	mu        sync.Mutex
	ctx       context.Context
	cancel    context.CancelFunc
	tools     Tools
	admin     bool
	proc      *os.Process
	wake      chan struct{}
	since     time.Time
	state     ScanState
	pending   chan struct{}
	endPrompt context.CancelFunc
	finished  bool
}

func NewScanControl(ctx context.Context, cancel context.CancelFunc, tools Tools, admin bool) *ScanControl {
	return &ScanControl{ctx: ctx, cancel: cancel, tools: tools, admin: admin}
}

func (c *ScanControl) State() ScanState {
	if c == nil {
		return ScanState{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.state
	if st.Paused {
		st.PausedFor += time.Since(c.since)
	}
	return st
}

func (c *ScanControl) Wait(ctx context.Context) error {
	if c == nil {
		return ctx.Err()
	}
	for {
		c.mu.Lock()
		wake := c.wake
		c.mu.Unlock()
		if wake == nil {
			return ctx.Err()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-wake:
		}
	}
}

func (c *ScanControl) Request(action ScanAction) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.finished || c.ctx.Err() != nil || c.pending != nil || action == Pause && c.state.Paused || action == Resume && !c.state.Paused {
		return
	}
	if action != Pause && action != Resume && action != Stop {
		return
	}
	c.state.Problem = ""
	if c.proc == nil || action == Stop && !c.admin {
		c.apply(action)
		return
	}
	// An authorization dialog can take arbitrarily long. Do not block the
	// desktop thread, and never report success after a dismissed prompt.
	p := c.proc
	ctx, cancel := context.WithTimeout(c.ctx, 90*time.Second)
	c.endPrompt = cancel
	c.pending = make(chan struct{})
	c.state.Pending = action
	go func() {
		defer cancel()
		err := c.signal(ctx, p, action)
		c.mu.Lock()
		defer c.mu.Unlock()
		c.state.Pending = ""
		c.endPrompt = nil
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			c.state.Problem = "授权超时，请重试。 / Authorization timed out. Try again."
		case err != nil:
			c.state.Problem = err.Error()
		case c.proc == p || action == Stop:
			c.apply(action)
		}
		close(c.pending)
		c.pending = nil
	}()
}

func (c *ScanControl) apply(action ScanAction) {
	if action == Stop {
		c.state.Pending = Stop
		c.cancel()
		return
	}
	if action == Pause {
		c.since = time.Now()
		c.state.Paused = true
		c.wake = make(chan struct{})
	} else {
		c.resumeClock()
	}
}

func (c *ScanControl) resumeClock() {
	if c.wake != nil {
		c.state.PausedFor += time.Since(c.since)
		c.state.Paused = false
		close(c.wake)
		c.wake = nil
	}
}

func (c *ScanControl) Finish() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.finished = true
	c.resumeClock()
	return c.state.PausedFor
}

func (c *ScanControl) signal(ctx context.Context, p *os.Process, action ScanAction) error {
	sig := syscall.SIGSTOP
	if action == Resume {
		sig = syscall.SIGCONT
	}
	if action == Stop {
		sig = syscall.SIGKILL
	}
	if c.admin && action == Pause {
		name, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", p.Pid))
		if strings.TrimSpace(string(name)) == "pkexec" {
			return errors.New("请先完成扫描授权，再暂停。 / Complete scan authorization before pausing.")
		}
	}
	err := p.Signal(sig)
	if !errors.Is(err, syscall.EPERM) || !c.admin {
		return err
	}
	return c.tools.signalAdminScanner(ctx, p, sig)
}

// pkexec replaces itself with the scanner. Command creates a new process
// group for each task. Restrict the privileged selector to that group,
// this desktop as parent, root as owner and the exact scanner name.
func (tools Tools) signalAdminScanner(ctx context.Context, p *os.Process, sig syscall.Signal) error {
	if p == nil || p.Pid <= 1 {
		return errors.New("invalid scanner process")
	}
	var name string
	switch sig {
	case syscall.SIGSTOP:
		name = "STOP"
	case syscall.SIGCONT:
		name = "CONT"
	case syscall.SIGKILL:
		name = "KILL"
	default:
		return errors.New("invalid scan action")
	}
	auth, bin := tools.Find("pkexec"), tools.Find("pkill")
	if auth == "" || bin == "" {
		return errors.New("管理系统扫描需要 pkexec 和 pkill。 / Managing a system scan requires pkexec and pkill.")
	}
	cmd := Command(ctx, auth, "--disable-internal-agent", bin, "--signal", name, "--parent", strconv.Itoa(os.Getpid()), "--pgroup", strconv.Itoa(p.Pid), "--euid", "0", "--exact", "clamscan")
	cmd.Dir = "/"
	code, err := Stream(ctx, cmd, func(string) {})
	if err != nil {
		return err
	}
	if err := AuthorizationError(code); err != nil {
		return err
	}
	if code != 0 {
		return errors.New("未能控制本次扫描，请检查进程状态和授权。 / Could not control this scan. Check the process and authorization.")
	}
	return nil
}

func (c *ScanControl) Stream(ctx context.Context, cmd *exec.Cmd, emit func(string)) (int, error) {
	if c == nil {
		return Stream(ctx, cmd, emit)
	}
	w := &lineWriter{emit: emit}
	cmd.Stdout, cmd.Stderr = w, w
	for {
		if err := c.Wait(ctx); err != nil {
			return -1, err
		}
		c.mu.Lock()
		if c.wake == nil {
			break
		}
		c.mu.Unlock()
	}
	err := cmd.Start()
	c.proc = cmd.Process
	c.mu.Unlock()
	if err != nil {
		return -1, err
	}
	err = cmd.Wait()
	w.flush()
	c.mu.Lock()
	c.proc = nil
	pending := c.pending
	// A scan can finish while the authorization dialog is still open.
	// Allow a successful KILL to be acknowledged by the helper first.
	if c.endPrompt != nil && (c.state.Pending != Stop || cmd.ProcessState.Exited()) {
		c.endPrompt()
	}
	c.mu.Unlock()
	if pending != nil {
		<-pending
	}
	return streamResult(ctx, err)
}
