//go:build linux

package boot

import (
	"errors"
	"io"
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
// call cmd.Wait.
//
// cmd's Stdin, Stdout and Stderr must each be nil or an *os.File, and cmd
// must have no context: other values need cmd.Wait to finish copying or
// watching.
func (r *Reaper) Start(cmd *exec.Cmd) (<-chan syscall.WaitStatus, error) {
	for _, s := range []any{cmd.Stdin, cmd.Stdout, cmd.Stderr} {
		switch s.(type) {
		case nil, *os.File:
		case io.Reader, io.Writer:
			return nil, errors.New("reaper: Stdin, Stdout and Stderr must be nil or an *os.File")
		}
	}
	if cmd.Cancel != nil {
		return nil, errors.New("reaper: a command with a context needs cmd.Wait")
	}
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

// Reap collects every child that has exited. A child from Start gets its
// status on its channel; any other child, such as an orphan, is dropped.
func (r *Reaper) Reap() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if pid <= 0 || err != nil { // 0: none has exited; ECHILD: no children
			return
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
// and drops every other signal, such as the runtime's SIGURG. Later issues
// give SIGTERM and SIGINT a shutdown.
func (s *Signals) ReapForever(r *Reaper) {
	tick := time.NewTicker(reapEvery)
	r.Reap()
	for {
		select {
		case <-s.chld:
			r.Reap()
		case <-tick.C:
			r.Reap()
		case <-s.other: // dropped
		}
	}
}
