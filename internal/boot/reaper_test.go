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

func TestReaperGivesEachStarterItsOwnStatus(t *testing.T) {
	r := NewReaper()
	stop := make(chan struct{})
	var loop sync.WaitGroup
	loop.Go(func() { // reaps all the time, like PID 1 on SIGCHLD
		for {
			select {
			case <-stop:
				return
			default:
				r.Reap()
			}
		}
	})
	defer func() { close(stop); loop.Wait() }()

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

func TestReaperStartReportsAFailedStart(t *testing.T) {
	r := NewReaper()
	if _, err := r.Start(exec.Command("/no/such/program")); err == nil {
		t.Fatal("Start of a missing program gave no error")
	}
	if len(r.waiting) != 0 {
		t.Errorf("a failed start left %d entries in the map", len(r.waiting))
	}
}
