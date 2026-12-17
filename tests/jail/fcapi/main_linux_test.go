package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// running needs /proc, so this test runs on Linux only (CI and make
// check-linux). The kernel takes comm from the name the program was run
// by, so sleep run through a link named firecracker has the comm
// "firecracker".
func TestRunning(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep:", err)
	}
	fc := filepath.Join(t.TempDir(), "firecracker")
	if err := os.Symlink(sleep, fc); err != nil {
		t.Fatal(err)
	}

	p := exec.Command(fc, "60")
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	if !running(p.Process.Pid) {
		t.Errorf("running(%d) = false for a live process named firecracker", p.Process.Pid)
	}
	if err := p.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = p.Wait() // killed: the error is the signal
	if running(p.Process.Pid) {
		t.Errorf("running(%d) = true after the process was reaped", p.Process.Pid)
	}

	// A reused pid belongs to a process with another name.
	o := exec.Command(sleep, "60")
	if err := o.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = o.Process.Kill(); _ = o.Wait() }()
	if running(o.Process.Pid) {
		t.Errorf("running(%d) = true for a process named sleep", o.Process.Pid)
	}
}
