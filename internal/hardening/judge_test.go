package hardening

import (
	"syscall"
	"testing"

	"github.com/plumarius/fenice/internal/boot"
)

// errText is how a judge's result reads; "" for nil.
func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestWantErrno(t *testing.T) {
	tests := []struct {
		name string
		got  error
		want string
	}{
		{"the expected error", syscall.ENOSYS, ""},
		// The dangerous call worked.
		{"success", nil, "got success"},
		// The call exists and something else refused it, so the option is
		// back: a judge must not accept any error.
		{"another error", syscall.EPERM, "got operation not permitted"},
		// finit_module(-1, "", 0) as root on a kernel with modules.
		{"the answer of a kernel with modules", syscall.EBADF, "got bad file descriptor"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := errText(wantErrno(tt.got, syscall.ENOSYS)); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// Wait statuses as the kernel gives them: a signal in the low 7 bits, an
// exit status in the next byte.
const (
	killedBySEGV = syscall.WaitStatus(11)
	killedByKILL = syscall.WaitStatus(9)
	exit0        = syscall.WaitStatus(0)
	exit2        = syscall.WaitStatus(2 << 8)
	exit3        = syscall.WaitStatus(3 << 8)
)

func TestJudgeReport(t *testing.T) {
	tests := []struct {
		name string
		end  boot.ChildEnd
		want string
	}{
		{"the try held", boot.ChildEnd{Status: exit0, Out: []byte("ok\n")}, ""},
		{"the try failed", boot.ChildEnd{Status: exit0, Out: []byte("fail: got success\n")}, "got success"},
		{"the setup failed", boot.ChildEnd{Status: exit3, Out: []byte("setup: CapEff is 000001ffffffffff, want 0\n")},
			"exit status 3: setup: CapEff is 000001ffffffffff, want 0"},
		{"a Go crash", boot.ChildEnd{Status: exit2}, "exit status 2"},
		{"no line", boot.ChildEnd{Status: exit0}, "exit status 0"},
		{"the timeout", boot.ChildEnd{Status: killedByKILL, TimedOut: true}, "no result after 10s"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := errText(judgeReport(tt.end)); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestJudgeCrash(t *testing.T) {
	tests := []struct {
		name string
		end  boot.ChildEnd
		want string
	}{
		{"the kernel killed the try", boot.ChildEnd{Status: killedBySEGV, Out: []byte("armed\n")}, ""},
		{"the instruction returned", boot.ChildEnd{Status: exit0, Out: []byte("armed\nsurvived\n")}, "the instruction returned"},
		// Without "armed", the child died of something before the try.
		{"a crash before the try", boot.ChildEnd{Status: killedBySEGV}, "the child crashed before the try"},
		// What Go does with a SIGSEGV it handles itself.
		{"a Go crash", boot.ChildEnd{Status: exit2, Out: []byte("armed\n")}, "exit status 2: armed"},
		{"the timeout", boot.ChildEnd{Status: killedByKILL, Out: []byte("armed\n"), TimedOut: true}, "no result after 10s"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := errText(judgeCrash(tt.end)); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}
