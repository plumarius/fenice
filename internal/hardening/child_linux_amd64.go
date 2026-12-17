package hardening

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"unsafe"

	"github.com/plumarius/fenice/internal/boot"
)

// prSetNoNewPrivs is PR_SET_NO_NEW_PRIVS; the syscall package lacks it.
const prSetNoNewPrivs = 38

// setupFailed is the exit status of a child that did not get to its try.
const setupFailed = 3

// ChildMain is the whole life of a proof child: args is the proof name. It
// prints one line on stdout and returns the exit status.
func ChildMain(args []string) int {
	if len(args) != 1 {
		return setupError("want one proof name, got %q", args)
	}
	switch args[0] {
	case ptraceTarget:
		return targetMain()
	case addressProbe:
		return probeMain()
	case seccompTarget:
		return seccompMain()
	}
	t, ok := run[args[0]]
	if !ok {
		t, ok = fixtureChecks[args[0]]
	}
	if !ok || t.where == inInit {
		return setupError("no child try %q", args[0])
	}
	if t.where == asNobody {
		// The flag is per thread, so on every thread. Without cgo this works.
		if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0); e != 0 {
			return setupError("no_new_privs: %v", e)
		}
		status, err := os.ReadFile("/proc/self/status")
		if err != nil {
			return setupError("%v", err)
		}
		if err := checkStatus(string(status)); err != nil {
			return setupError("%v", err)
		}
	}
	if t.where == mustCrash {
		// Go turns a SIGSEGV into a panic or a "fatal error: fault" with exit
		// status 2, the same as any other crash. With the default action,
		// the kernel kills the child, and PID 1 can tell the two apart.
		var dfl [4]uintptr // struct sigaction, all zero: SIG_DFL
		if _, _, e := syscall.RawSyscall6(syscall.SYS_RT_SIGACTION, uintptr(syscall.SIGSEGV),
			uintptr(unsafe.Pointer(&dfl)), 0, 8, 0, 0); e != 0 {
			return setupError("SIGSEGV: %v", e)
		}
		fmt.Println(lineArmed)
		_ = t.f()
		fmt.Println(lineSurvived)
		return 0
	}
	if err := t.f(); err != nil {
		fmt.Println(lineFail + err.Error())
	} else {
		fmt.Println(lineOK)
	}
	return 0
}

func setupError(format string, a ...any) int {
	fmt.Printf("setup: "+format+"\n", a...)
	return setupFailed
}

// startChild starts fenice-init again as a proof child, through the reaper
// of PID 1, and gives its end. The program is /proc/self/exe: it needs no
// path and no second program in the image, and in a test it is the test
// binary.
func startChild(r *boot.Reaper) starter {
	return func(name string, t try) (boot.ChildEnd, error) {
		cmd := exec.Command("/proc/self/exe", ChildArg, name)
		cmd.Args[0] = "fenice-proof"
		cmd.Env = []string{} // not the environment the kernel gave PID 1
		cmd.Dir = "/"
		cmd.Stderr = os.Stderr // a panic of the child shows on the console
		// No controlling terminal.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if t.where == asNobody {
			// Go calls setgroups(0), setgid and setuid between fork and exec,
			// so the child never runs as root. The kernel clears every
			// capability when all uids leave 0.
			cmd.SysProcAttr.Credential = &syscall.Credential{Uid: childUID, Gid: childUID}
		}
		return r.Run(cmd, childTimeout)
	}
}

// Run runs every proof of Proofs, also after a failed one, and gives one
// Failure per failed proof, in the order of the table. Another goroutine
// must be reaping, as in PID 1.
func Run(r *boot.Reaper) []*Failure {
	return runAll(Proofs, run, startChild(r))
}
