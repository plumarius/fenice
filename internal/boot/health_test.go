package boot

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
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
	h.Guard("root", func() { panic("boom") })
	if len(*lines) != 2 || !strings.Contains((*lines)[0], "root: panic: boom") ||
		!strings.Contains((*lines)[0], "goroutine") || (*lines)[1] != "fenice: FAILED root: panic: boom" {
		t.Errorf("lines = %q", *lines)
	}
}

// The health line prints only when no check is pending, so a panic fails
// every check that the function sets, also the one it had set already.
func TestHealthGuardChecksLeavesNoCheckPending(t *testing.T) {
	h, lines := newTestHealth()
	h.Set("kvm", "no", nil)
	panicked := h.GuardChecks([]string{"root", "uplink"}, func() {
		h.Set("root", "tmpfs", nil)
		panic("boom")
	})
	want := "fenice: FAILED root: panic: boom; uplink: panic: boom"
	if got := (*lines)[len(*lines)-1]; !panicked || got != want {
		t.Errorf("panicked = %v, last line = %q, want %q", panicked, got, want)
	}
}

// Guard records a failure with Set, which calls the OnChange function. When
// that function is what panics, Guard must not panic a second time.
func TestHealthOnChangePanicStaysInside(t *testing.T) {
	h, lines := newTestHealth()
	h.Set("root", "tmpfs", nil)
	h.Set("uplink", "eth0", nil)
	h.OnChange(func(HealthSnapshot) { panic("boom") })
	h.Guard("kvm", func() { h.Set("kvm", "no", nil) })
	all := strings.Join(*lines, "\n")
	if !strings.Contains(all, "health change: panic: boom") ||
		!strings.Contains(all, "fenice: HEALTHY root=tmpfs uplink=eth0 kvm=no") {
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

func TestHealthOnChangeOutsideLock(t *testing.T) {
	h, _ := newTestHealth()
	h.Set("root", "tmpfs", nil)

	var snaps []HealthSnapshot
	h.OnChange(func(s HealthSnapshot) {
		// h.mu must be free during the callback, so slow I/O there never
		// blocks a Set.
		if !h.mu.TryLock() {
			t.Error("h.mu is held during OnChange")
		} else {
			h.mu.Unlock()
		}
		snaps = append(snaps, s)
	})
	if len(snaps) != 1 || !snaps[0].Pending || snaps[0].Healthy {
		t.Fatalf("initial snapshot = %+v", snaps)
	}

	h.SetProofs(71, nil)
	h.Set("uplink", "eth0", nil)
	h.Set("kvm", "no", nil)

	last := snaps[len(snaps)-1]
	if !last.Healthy || last.Pending || last.Line != "fenice: HEALTHY root=tmpfs uplink=eth0 kvm=no" {
		t.Fatalf("final snapshot = %+v", last)
	}
	if last.Proofs == nil || last.Proofs.Total != 71 || len(last.Proofs.Failed) != 0 {
		t.Fatalf("proofs = %+v", last.Proofs)
	}
	b, err := json.Marshal(last)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	var roundtrip HealthSnapshot
	if err := json.Unmarshal(b, &roundtrip); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	if len(roundtrip.Checks) != 3 || roundtrip.Checks[1].Name != "uplink" || roundtrip.Checks[1].Value != "eth0" {
		t.Fatalf("roundtrip = %+v", roundtrip)
	}
}

func TestHealthConcurrentSetEndsOnLatestLine(t *testing.T) {
	for range 50 {
		var mu sync.Mutex
		var lines []string
		h := NewHealth(func(line string) {
			mu.Lock()
			lines = append(lines, line)
			mu.Unlock()
		}, "root", "hardening", "uplink")
		h.Set("root", "tmpfs", nil)

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			h.Set("hardening", "", errors.New("pending"))
			h.Set("hardening", "ok", nil)
		}()
		go func() {
			defer wg.Done()
			h.Set("uplink", "", errors.New("waiting"))
			h.Set("uplink", "eth0", nil)
		}()
		wg.Wait()

		want := "fenice: HEALTHY root=tmpfs hardening=ok uplink=eth0"
		if len(lines) == 0 || lines[len(lines)-1] != want {
			t.Fatalf("last line = %q, want %q (all=%q)", lines[len(lines)-1], want, lines)
		}
	}
}
