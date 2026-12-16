package hardening

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"github.com/plumarius/fenice/internal/boot"
)

// nilInt is never set: a read of it faults at address 0.
var nilInt *int

// Tries that exist only in the test binary, to test the child itself.
var testTries = map[string]try{
	"test: ok":   {asRoot, func() error { return nil }},
	"test: fail": {asRoot, func() error { return syscall.EPERM }},
	// A real fault. Go would turn it into a panic and exit status 2; the
	// child resets SIGSEGV first, so the kernel kills it.
	"test: fault":  {mustCrash, func() error { return syscall.Errno(*nilInt) }},
	"test: return": {mustCrash, func() error { return nil }},
	"test: nobody": {asNobody, func() error { return nil }},
}

// The test binary is its own proof child, like fenice-init.
func TestMain(m *testing.M) {
	for name, t := range testTries {
		run[name] = t
	}
	if IsChild(os.Getpid(), os.Args) {
		os.Exit(ChildMain(os.Args[2:]))
	}
	os.Exit(m.Run())
}

func TestProofChild(t *testing.T) {
	r := boot.NewReaper()
	reapAllTheTime(t, r)
	tests := []struct{ name, want string }{
		{"test: ok", ""},
		{"test: fail", "operation not permitted"},
		{"test: fault", ""},
		{"test: return", "the instruction returned"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := errText(runOne(tt.name, run, startChild(r))); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// The drop needs root: CI runs this test once more with sudo.
func TestProofChildDropsEveryPrivilege(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	r := boot.NewReaper()
	reapAllTheTime(t, r)
	if err := runOne("test: nobody", run, startChild(r)); err != nil {
		t.Errorf("the nobody child: %v", err)
	}
	// The same child started as root must refuse to run its try.
	end, err := r.Run(exec.Command("/proc/self/exe", ChildArg, "test: nobody"), childTimeout)
	if err != nil {
		t.Fatal(err)
	}
	if got := errText(judgeReport(end)); !strings.HasPrefix(got, "exit status 3: setup: Uid is 0 0 0 0") {
		t.Errorf("a nobody child that is root: got %q", got)
	}
}

// reapAllTheTime reaps in a loop, like PID 1 on SIGCHLD, until the test ends.
func reapAllTheTime(t *testing.T, r *boot.Reaper) {
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				r.Reap()
			}
		}
	}()
	t.Cleanup(func() { close(stop); <-done })
}
