package boot

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"
)

// SIGTERM and the power button's signal power the Host off, and signal 39
// restarts it. SIGINT (Ctrl-Alt-Del) and the runtime's SIGURG start nothing.
func TestShutdownForEachSignal(t *testing.T) {
	for _, tc := range []struct {
		sig  os.Signal
		want shutdownCommand
		ok   bool
	}{
		{syscall.SIGTERM, powerOff, true},
		{syscall.Signal(38), powerOff, true},
		{syscall.Signal(39), restart, true},
		{syscall.SIGINT, 0, false},
		{syscall.SIGURG, 0, false},
	} {
		got, ok := shutdownFor(tc.sig)
		if got != tc.want || ok != tc.ok {
			t.Errorf("shutdownFor(%v) = %v, %v, want %v, %v", tc.sig, got, ok, tc.want, tc.ok)
		}
	}
}

// recorder gives fake shutdown steps that write each call to steps, and a
// say that writes each line to lines. The fake kill fails with ESRCH, as
// kill(-1) does when no other process is left: that is no error line.
type recorder struct {
	steps, lines []string
	rebootErr    error
	duringWait   func() // runs inside the wait, if set
}

func (rc *recorder) shutdownSteps() shutdownSteps {
	return shutdownSteps{
		kill: func(sig syscall.Signal) error {
			rc.steps = append(rc.steps, fmt.Sprintf("kill %d", int(sig)))
			return syscall.ESRCH
		},
		wait: func(d time.Duration) {
			rc.steps = append(rc.steps, "wait "+d.String())
			if rc.duringWait != nil {
				rc.duringWait()
			}
		},
		sync:    func() { rc.steps = append(rc.steps, "sync") },
		unmount: func() error { rc.steps = append(rc.steps, "unmount"); return nil },
		reboot: func(cmd shutdownCommand) error {
			rc.steps = append(rc.steps, cmd.String())
			return rc.rebootErr
		},
	}
}

func (rc *recorder) say(line string) { rc.lines = append(rc.lines, line) }

// The steps run in order for each command, SIGKILL comes only after the
// wait, and the line says what the shutdown does.
func TestShutdownRunsTheStepsInOrder(t *testing.T) {
	for _, tc := range []struct {
		sig      syscall.Signal
		cmd      shutdownCommand
		last     string
		wantLine string
	}{
		{syscall.Signal(38), powerOff, "power off", "shutdown: signal 38, power off"},
		{syscall.Signal(39), restart, "restart", "shutdown: signal 39, restart"},
	} {
		var rc recorder
		rc.shutdownSteps().shutdown(tc.sig, tc.cmd, rc.say)

		want := []string{"kill 15", "wait 10s", "kill 9", "sync", "unmount", tc.last}
		if !slices.Equal(rc.steps, want) {
			t.Errorf("signal %d: got steps %q, want %q", int(tc.sig), rc.steps, want)
		}
		if wantLines := []string{tc.wantLine}; !slices.Equal(rc.lines, wantLines) {
			t.Errorf("signal %d: got lines %q, want %q", int(tc.sig), rc.lines, wantLines)
		}
	}
}

// A failed restart gets its own error line, which names the command.
func TestShutdownSaysWhichCommandFailed(t *testing.T) {
	rc := recorder{rebootErr: errors.New("operation not permitted")}
	rc.shutdownSteps().shutdown(syscall.Signal(39), restart, rc.say)

	want := []string{"shutdown: signal 39, restart", "error: shutdown: restart: operation not permitted"}
	if !slices.Equal(rc.lines, want) {
		t.Errorf("got lines %q, want %q", rc.lines, want)
	}
}

// The first request wins. A power off that arrives during a restart, and a
// second restart, are dropped with a line and start no second shutdown,
// even when the restart fails.
func TestSignalsDuringAShutdownAreDropped(t *testing.T) {
	queued := make(chan os.Signal, 16)
	rc := recorder{rebootErr: errors.New("operation not permitted")}
	sent := false
	rc.duringWait = func() { // only in the first wait
		if !sent {
			sent = true
			queued <- syscall.Signal(38)
			queued <- syscall.Signal(39)
			queued <- syscall.SIGURG
		}
	}
	handleSignal(syscall.Signal(39), rc.shutdownSteps(), queued, rc.say)

	wantSteps := []string{"kill 15", "wait 10s", "kill 9", "sync", "unmount", "restart"}
	if !slices.Equal(rc.steps, wantSteps) {
		t.Errorf("got steps %q, want %q", rc.steps, wantSteps)
	}
	wantLines := []string{
		"shutdown: signal 39, restart",
		"error: shutdown: restart: operation not permitted",
		"shutdown: signal 38 ignored, already shutting down",
		"shutdown: signal 39 ignored, already shutting down",
	}
	if !slices.Equal(rc.lines, wantLines) {
		t.Errorf("got lines %q, want %q", rc.lines, wantLines)
	}
	if len(queued) != 0 {
		t.Errorf("%d signals left in the queue, want 0", len(queued))
	}
}

// After the last call fails, a new request starts a new shutdown: the
// other processes are gone, and another try can only help.
func TestARequestAfterAFailureTriesAgain(t *testing.T) {
	queued := make(chan os.Signal, 16)
	rc := recorder{rebootErr: errors.New("operation not permitted")}
	handleSignal(syscall.Signal(38), rc.shutdownSteps(), queued, rc.say)
	handleSignal(syscall.Signal(38), rc.shutdownSteps(), queued, rc.say)

	once := []string{"kill 15", "wait 10s", "kill 9", "sync", "unmount", "power off"}
	if want := slices.Concat(once, once); !slices.Equal(rc.steps, want) {
		t.Errorf("got steps %q, want %q", rc.steps, want)
	}
}

// SIGINT starts nothing and keeps its line; other signals are dropped
// without a line.
func TestHandleSignalLeavesOtherSignalsAlone(t *testing.T) {
	var rc recorder
	queued := make(chan os.Signal, 16)
	handleSignal(syscall.SIGINT, rc.shutdownSteps(), queued, rc.say)
	handleSignal(syscall.SIGURG, rc.shutdownSteps(), queued, rc.say)

	if len(rc.steps) != 0 {
		t.Errorf("got steps %q, want none", rc.steps)
	}
	if want := []string{"SIGINT (Ctrl-Alt-Del?) ignored"}; !slices.Equal(rc.lines, want) {
		t.Errorf("got lines %q, want %q", rc.lines, want)
	}
}
