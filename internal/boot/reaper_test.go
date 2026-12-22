//go:build linux

package boot

import (
	"errors"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"
)

// reapAllTheTime reaps in a loop, like PID 1 on SIGCHLD, until the test ends.
func reapAllTheTime(t *testing.T, r *Reaper) {
	stop := make(chan struct{})
	var loop sync.WaitGroup
	loop.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				r.Reap()
			}
		}
	})
	t.Cleanup(func() { close(stop); loop.Wait() })
}

func TestReaperGivesEachStarterItsOwnStatus(t *testing.T) {
	r := NewReaper()
	reapAllTheTime(t, r)

	const n = 100
	var starters sync.WaitGroup
	for i := range n {
		starters.Go(func() {
			done, err := r.Start(exec.Command("sh", "-c", "exit "+strconv.Itoa(i)))
			if err != nil {
				t.Errorf("child %d: %v", i, err)
				return
			}
			select {
			case ws := <-done:
				if ws.ExitStatus() != i {
					t.Errorf("child %d: got exit status %d", i, ws.ExitStatus())
				}
			case <-time.After(10 * time.Second):
				t.Errorf("child %d: no status after 10 s", i)
			}
		})
	}
	starters.Wait()
}

func TestReaperCollectsAChildItDidNotStart(t *testing.T) {
	r := NewReaper()
	pid, err := syscall.ForkExec("/bin/true", []string{"true"}, &syscall.ProcAttr{})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		r.Reap()
		// When the child is gone, waiting for it gives ECHILD.
		_, err := syscall.Wait4(pid, nil, syscall.WNOHANG, nil)
		if errors.Is(err, syscall.ECHILD) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("child %d was not collected (last wait: %v)", pid, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The shutdown reaps until Reap says that no child is running.
func TestReaperSaysWhenNoChildIsLeft(t *testing.T) {
	r := NewReaper()
	done, err := r.Start(exec.Command("sh", "-c", "sleep 0.2"))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Reap() {
		t.Fatal("Reap says no child is running while sleep runs")
	}
	deadline := time.Now().Add(10 * time.Second)
	for r.Reap() {
		if time.Now().After(deadline) {
			t.Fatal("Reap still says a child is running after 10 s")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ws := <-done; ws.ExitStatus() != 0 {
		t.Errorf("got exit status %d, want 0", ws.ExitStatus())
	}
}

func TestReaperRunGivesTheEndAndTheOutput(t *testing.T) {
	r := NewReaper()
	reapAllTheTime(t, r)
	end, err := r.Run(exec.Command("sh", "-c", "echo armed; kill -SEGV $$"), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !end.Status.Signaled() || end.Status.Signal() != syscall.SIGSEGV || end.TimedOut {
		t.Errorf("got status %#x, timed out %v; want killed by SIGSEGV", uint32(end.Status), end.TimedOut)
	}
	if string(end.Out) != "armed\n" {
		t.Errorf("got output %q, want %q", end.Out, "armed\n")
	}
}

func TestReaperRunKillsAChildAfterTheTimeout(t *testing.T) {
	r := NewReaper()
	reapAllTheTime(t, r)
	start := time.Now()
	end, err := r.Run(exec.Command("sh", "-c", "echo started; exec sleep 60"), 200*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if !end.TimedOut || !end.Status.Signaled() || end.Status.Signal() != syscall.SIGKILL {
		t.Errorf("got status %#x, timed out %v; want killed by SIGKILL after the timeout", uint32(end.Status), end.TimedOut)
	}
	if string(end.Out) != "started\n" {
		t.Errorf("got output %q, want %q", end.Out, "started\n")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("Run took %v", d)
	}
}
