//go:build linux

package boot

import (
	"errors"
	"os"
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

// A child of the child can hold the pipe open after the child's death. Run
// gives the child's line and does not wait for the other process.
func TestReaperRunDoesNotWaitForAChildOfTheChild(t *testing.T) {
	r := NewReaper()
	reapAllTheTime(t, r)
	start := time.Now()
	end, err := r.Run(exec.Command("sh", "-c", "sleep 3 & echo ok"), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if string(end.Out) != "ok\n" || end.TimedOut {
		t.Errorf("got output %q, timed out %v; want %q in time", end.Out, end.TimedOut, "ok\n")
	}
	if d := time.Since(start); d > 900*time.Millisecond {
		t.Errorf("Run took %v, so it waited for the pipe", d)
	}
}

func TestReadNow(t *testing.T) {
	const limit = 8
	tests := []struct {
		name, data string
		closed     bool // the write end
		want       string
	}{
		{"data, still open", "ok\n", false, "ok\n"},
		{"data, closed", "ok\n", true, "ok\n"},
		{"empty, still open", "", false, ""},
		{"empty, closed", "", true, ""},
		{"more than the limit", "0123456789", false, "01234567"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = r.Close(); _ = w.Close() }()
			if _, err := w.WriteString(tt.data); err != nil {
				t.Fatal(err)
			}
			if tt.closed {
				_ = w.Close()
			}
			got, err := readNow(r, limit)
			if err != nil || string(got) != tt.want {
				t.Errorf("readNow = %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

// A failed read is an error, not a child that wrote nothing.
func TestReadNowReportsAnError(t *testing.T) {
	dir, err := os.Open(t.TempDir()) // read gives EISDIR
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	if got, err := readNow(dir, 8); !errors.Is(err, syscall.EISDIR) {
		t.Errorf("readNow of a folder = %q, %v; want EISDIR", got, err)
	}
}
