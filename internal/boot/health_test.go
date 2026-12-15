package boot

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func newTestHealth() (*Health, *[]string) {
	var lines []string
	h := NewHealth(func(line string) { lines = append(lines, line) }, "root", "uplink", "kvm")
	return h, &lines
}

// The line comes once every check has a result, and again only when it
// changes: make test and the milestone check read it.
func TestHealthPrintsWhenEveryCheckHasAResult(t *testing.T) {
	h, lines := newTestHealth()
	h.Set("root", "tmpfs", nil)
	h.Set("kvm", "no", nil)
	if len(*lines) != 0 {
		t.Fatalf("printed %q before the uplink had a result", *lines)
	}
	h.Set("uplink", "eth0", nil)
	h.Set("uplink", "eth0", nil) // the same result: no second line
	want := []string{"fenice: HEALTHY root=tmpfs uplink=eth0 kvm=no"}
	if !slices.Equal(*lines, want) {
		t.Errorf("lines = %q, want %q", *lines, want)
	}
}

// A failed check gives a line that names it, and no HEALTHY. The uplink
// can come up after its deadline; then HEALTHY follows.
func TestHealthNamesTheFailedCheck(t *testing.T) {
	h, lines := newTestHealth()
	h.Set("root", "tmpfs", nil)
	h.Set("kvm", "no", nil)
	h.FailIfPending("uplink", errors.New("no address after 30s"))
	h.FailIfPending("root", errors.New("too late")) // root has a result: no change
	h.Set("uplink", "eth0", nil)
	want := []string{
		"fenice: FAILED uplink: no address after 30s",
		"fenice: HEALTHY root=tmpfs uplink=eth0 kvm=no",
	}
	if !slices.Equal(*lines, want) {
		t.Errorf("lines = %q, want %q", *lines, want)
	}
}

// A panic in PID 1 would panic the kernel. Guard turns it into a failed
// check, and prints the stack.
func TestHealthGuardTurnsAPanicIntoAFailedCheck(t *testing.T) {
	h, lines := newTestHealth()
	h.Set("uplink", "eth0", nil)
	h.Set("kvm", "no", nil)
	h.Guard(func() { panic("boom") }, "root")
	if len(*lines) != 2 || !strings.Contains((*lines)[0], "root: panic: boom") ||
		!strings.Contains((*lines)[0], "goroutine") || (*lines)[1] != "fenice: FAILED root: panic: boom" {
		t.Errorf("lines = %q", *lines)
	}
}

// Supervise runs a step that panicked again, after a pause.
func TestHealthSuperviseRestartsAfterAPanic(t *testing.T) {
	h, lines := newTestHealth()
	h.Set("root", "tmpfs", nil)
	h.Set("kvm", "no", nil)
	runs := 0
	start := time.Now()
	h.Supervise("uplink", func() {
		if runs++; runs == 1 {
			panic("boom")
		}
		h.Set("uplink", "eth0", nil)
	})
	if runs != 2 || time.Since(start) < time.Second {
		t.Errorf("ran %d times in %v, want twice with a pause", runs, time.Since(start))
	}
	if got := (*lines)[len(*lines)-1]; got != "fenice: HEALTHY root=tmpfs uplink=eth0 kvm=no" {
		t.Errorf("last line = %q", got)
	}
}
