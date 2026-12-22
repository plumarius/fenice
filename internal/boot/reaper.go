//go:build linux

package boot

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

// A Reaper collects every child of PID 1 and gives each exit status to the
// code that started the child.
//
// PID 1 must collect every process that exits, also the orphans it inherits,
// so it calls wait4 for any child. That takes the exit status that
// exec.Cmd.Wait would need: Wait then fails with ECHILD, also in Go's pidfd
// version. So a child of PID 1 is started with Reaper.Start, and its status
// arrives on the channel Start returns.
type Reaper struct {
	mu      sync.Mutex
	waiting map[int]waiter
}

type waiter struct {
	proc *os.Process
	done chan syscall.WaitStatus
}

// NewReaper makes a Reaper with no children.
func NewReaper() *Reaper {
	return &Reaper{waiting: map[int]waiter{}}
}

// Start starts cmd. The channel gets the child's exit status once. Do not
// call cmd.Wait. So cmd's Stdin, Stdout and Stderr must each be nil or an
// *os.File, and cmd must have no context: other values need cmd.Wait to
// finish copying or watching.
func (r *Reaper) Start(cmd *exec.Cmd) (<-chan syscall.WaitStatus, error) {
	// The lock covers Start, so the child is in the map before Reap can
	// collect it.
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	w := waiter{proc: cmd.Process, done: make(chan syscall.WaitStatus, 1)}
	r.waiting[cmd.Process.Pid] = w
	return w.done, nil
}

// Run starts cmd with Start, waits for its end, and gives the end with
// what the child wrote to its stdout. After timeout it kills the child and
// waits for its status again. cmd.Stdout must be nil. Another goroutine
// must be reaping, such as ReapForever, or Run never returns.
func (r *Reaper) Run(cmd *exec.Cmd, timeout time.Duration) (ChildEnd, error) {
	out, w, err := os.Pipe()
	if err != nil {
		return ChildEnd{}, err
	}
	defer func() { _ = out.Close() }()
	cmd.Stdout = w
	done, err := r.Start(cmd)
	_ = w.Close() // the child has its own copy
	if err != nil {
		return ChildEnd{}, err
	}
	var end ChildEnd
	select {
	case end.Status = <-done:
	case <-time.After(timeout):
		// Through the pidfd that Start opened, so no other process with a
		// reused pid can get the signal.
		_ = cmd.Process.Kill()
		end.Status = <-done // SIGKILL cannot be caught
		end.TimedOut = true
	}
	if end.Out, err = readNow(out, maxChildOut); err != nil {
		return end, fmt.Errorf("read the child's output: %w", err)
	}
	return end, nil
}

// readNow returns what is in the pipe now, at most limit bytes, and never
// waits. After a child's death that is all it wrote. A read to the end would
// wait while a child of the child still holds the pipe, and a deadline for
// it loses the output when the machine stalls past the deadline (#529).
func readNow(pipe *os.File, limit int) ([]byte, error) {
	conn, err := pipe.SyscallConn()
	if err != nil {
		return nil, err
	}
	buf := make([]byte, limit)
	n := 0
	var readErr error
	// The function returns true, so Read calls it once and does not wait.
	err = conn.Read(func(fd uintptr) bool {
		for n < limit {
			m, err := syscall.Read(int(fd), buf[n:])
			switch {
			case errors.Is(err, syscall.EINTR):
				continue
			case errors.Is(err, syscall.EAGAIN): // empty, but still held open
				return true
			case err != nil:
				readErr = err
				return true
			case m == 0: // the end
				return true
			}
			n += m
		}
		return true
	})
	return buf[:n], errors.Join(err, readErr)
}

// Reap collects every child that has exited. A child from Start gets its
// status on its channel; any other child, such as an orphan, is dropped.
// It says whether a child is still running: since every orphan becomes a
// child of PID 1, in PID 1 false means that no other process is left.
func (r *Reaper) Reap() (running bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
		if pid <= 0 || err != nil { // 0: none has exited; ECHILD: no children
			return !errors.Is(err, syscall.ECHILD)
		}
		if w, ok := r.waiting[pid]; ok {
			delete(r.waiting, pid)
			w.done <- ws // buffer 1, one send per child: never blocks
			// Close the pidfd that os.StartProcess opened; nobody waits on it.
			_ = w.proc.Release()
		}
	}
}

// reapEvery is the safety net in case a SIGCHLD is lost.
const reapEvery = 5 * time.Second

// Signals receives every signal that reaches PID 1. Make it first, so that no
// signal can stop the boot: a Go program stops on SIGTERM, SIGINT, SIGQUIT,
// SIGABRT and others, and when PID 1 exits, the kernel panics. The signals
// are caught, not ignored, because an ignored signal stays ignored in every
// program that PID 1 starts later.
//
// SIGCHLD has its own channel. The Go runtime sends SIGURG to itself to
// preempt goroutines, and signal.Notify drops a signal when a channel is
// full, so a shared channel could lose a SIGCHLD behind many SIGURG.
type Signals struct {
	chld, other chan os.Signal
}

// CatchSignals starts catching every signal.
func CatchSignals() *Signals {
	s := &Signals{chld: make(chan os.Signal, 1), other: make(chan os.Signal, 16)}
	signal.Notify(s.chld, syscall.SIGCHLD)
	signal.Notify(s.other)
	return s
}

// ReapForever never returns. It reaps on every SIGCHLD and every reapEvery,
// and hands every other signal to handleSignal: SIGTERM and the power
// button's signal power the Host off, and signal 39 restarts it.
func (s *Signals) ReapForever(r *Reaper, say func(string)) {
	tick := time.NewTicker(reapEvery)
	for {
		select {
		case <-s.chld:
			r.Reap()
		case <-tick.C:
			r.Reap()
		case sig := <-s.other:
			handleSignal(sig, s.shutdownSteps(r), s.other, say)
		}
	}
}

// shutdownSteps gives the real system calls of a shutdown.
func (s *Signals) shutdownSteps(r *Reaper) shutdownSteps {
	return shutdownSteps{
		// kill(-1) reaches every process but PID 1 and the kernel threads.
		kill: func(sig syscall.Signal) error { return syscall.Kill(-1, sig) },
		wait: func(limit time.Duration) { s.reapUntilNone(r, limit) },
		sync: syscall.Sync,
		// fenice-init mounts nothing on disk yet. FENICE-META is unmounted
		// here once it is mounted (#398).
		unmount: func() error { return nil },
		reboot: func(cmd shutdownCommand) error {
			if cmd == restart {
				return syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART)
			}
			return syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
		},
	}
}

// reapUntilNone reaps until no child is left or limit has passed. A short
// tick is the safety net in case a SIGCHLD is lost.
func (s *Signals) reapUntilNone(r *Reaper, limit time.Duration) {
	deadline := time.After(limit)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for r.Reap() {
		select {
		case <-s.chld:
		case <-tick.C:
		case <-deadline:
			return
		}
	}
}
