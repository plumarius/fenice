package hardening

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/plumarius/fenice/internal/boot"
)

// The seccomp try. Firecracker installs a seccomp filter on each of its
// threads; without SECCOMP_FILTER the kernel refuses to load one, and
// Firecracker does not start.

// seccompTarget, as the proof name, makes a proof child load a seccomp
// filter instead of running a try: see seccompMain.
const seccompTarget = "seccomp target"

// From include/uapi/linux/seccomp.h.
const (
	seccompModeFilter     = 2          // SECCOMP_MODE_FILTER
	seccompRetKillProcess = 0x80000000 // SECCOMP_RET_KILL_PROCESS
	seccompRetAllow       = 0x7fff0000 // SECCOMP_RET_ALLOW
)

// seccompMain loads a filter that kills the process on getppid and allows
// every other call, as Firecracker loads its own: no_new_privs first, then
// the filter. Then it calls getpid, the control, prints "armed", and calls
// getppid. With the filter in place the kernel kills the process with
// SIGSYS, which no handler can catch, so getppid never returns.
func seccompMain() int {
	// A filter belongs to the thread that loads it, so every call below
	// must run on this thread.
	runtime.LockOSThread()
	pid := syscall.Getpid()
	filter := []syscall.SockFilter{
		// The system call number, at offset 0 of struct seccomp_data.
		{Code: syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS, K: 0},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, Jt: 0, Jf: 1, K: syscall.SYS_GETPPID},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: seccompRetKillProcess},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: seccompRetAllow},
	}
	prog := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0); e != 0 {
		return setupError("no_new_privs: %v", e)
	}
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_SECCOMP, seccompModeFilter,
		uintptr(unsafe.Pointer(&prog))); e != 0 {
		return setupError("load the filter: %v", e)
	}
	if got, _, _ := syscall.RawSyscall(syscall.SYS_GETPID, 0, 0, 0); int(got) != pid {
		return setupError("getpid under the filter gave %d, want %d", got, pid)
	}
	fmt.Println(lineArmed)
	_, _, _ = syscall.RawSyscall(syscall.SYS_GETPPID, 0, 0, 0)
	fmt.Println(lineSurvived)
	return 0
}

// trySeccomp starts a seccomp target and wants the kernel to kill it with
// SIGSYS after "armed". A kernel without SECCOMP_FILTER refuses the filter
// with EINVAL, and the target exits with that error.
func trySeccomp() error {
	cmd := exec.Command("/proc/self/exe", ChildArg, seccompTarget)
	cmd.Args[0] = "fenice-proof"
	cmd.Env = []string{}
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return fmt.Errorf("control: %w", err)
	}
	return judgeCrash(boot.ChildEnd{Status: cmd.ProcessState.Sys().(syscall.WaitStatus), Out: out}, syscall.SIGSYS)
}
