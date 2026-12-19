package boot

import (
	"fmt"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"
)

// SIGTERM and the power button's signal shut the Host down. SIGINT
// (Ctrl-Alt-Del) and the runtime's SIGURG do not.
func TestStartsShutdownOnSIGTERMAndThePowerButton(t *testing.T) {
	for _, tc := range []struct {
		sig  os.Signal
		want bool
	}{
		{syscall.SIGTERM, true},
		{syscall.Signal(38), true},
		{syscall.SIGINT, false},
		{syscall.SIGURG, false},
	} {
		if got := startsShutdown(tc.sig); got != tc.want {
			t.Errorf("startsShutdown(%v) = %v, want %v", tc.sig, got, tc.want)
		}
	}
}

// The steps run in order, and SIGKILL comes only after the wait. The kill
// fakes fail with ESRCH, as kill(-1) does when no other process is left:
// that is no error line.
func TestShutdownRunsTheStepsInOrder(t *testing.T) {
	var steps, lines []string
	st := shutdownSteps{
		kill: func(sig syscall.Signal) error {
			steps = append(steps, fmt.Sprintf("kill %d", int(sig)))
			return syscall.ESRCH
		},
		wait:    func(d time.Duration) { steps = append(steps, "wait "+d.String()) },
		sync:    func() { steps = append(steps, "sync") },
		unmount: func() error { steps = append(steps, "unmount"); return nil },
		reboot:  func() error { steps = append(steps, "reboot"); return nil },
	}
	st.shutdown(syscall.Signal(38), func(line string) { lines = append(lines, line) })

	want := []string{"kill 15", "wait 10s", "kill 9", "sync", "unmount", "reboot"}
	if !slices.Equal(steps, want) {
		t.Errorf("got steps %q, want %q", steps, want)
	}
	if wantLines := []string{"shutdown: signal 38"}; !slices.Equal(lines, wantLines) {
		t.Errorf("got lines %q, want %q", lines, wantLines)
	}
}
