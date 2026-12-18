package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"syscall"

	"github.com/plumarius/fenice/tests/jail/internal/pkt"
)

// The x86_64 numbers of the system calls the table makes. The filters are
// for x86_64, and make jail-tools builds posture for linux/amd64 only.
const (
	sysMmap           = 9
	sysMprotect       = 10
	sysIoctl          = 16
	sysGetpid         = 39
	sysSocket         = 41
	sysBind           = 49
	sysClone          = 56
	sysExecve         = 59
	sysKill           = 62
	sysPtrace         = 101
	sysPrctl          = 157
	sysMount          = 165
	sysGettid         = 186
	sysTkill          = 200
	sysGetdents64     = 217
	sysOpenat         = 257
	sysUnshare        = 272
	sysSetns          = 308
	sysProcessVMReadv = 310
	sysSeccomp        = 317
	sysGetrandom      = 318
	sysMemfdCreate    = 319
)

// The Linux values of the flags the table uses, written out so the table
// builds on the Mac too, for its tests.
const (
	atFDCWD         = ^uintptr(99) // -100
	badFD           = ^uintptr(0)  // -1
	oRdonly         = 0
	cloneThread     = 0x10000
	ptraceAttach    = 16
	afUnix          = 1
	afInet          = 2
	sockStream      = 1
	sockCloexec     = 0x80000
	prGetDumpable   = 3
	protRead        = 1
	protExec        = 4
	mapPrivate      = 2
	mapAnonymous    = 0x20
	mfdCloexec      = 1
	mfdAllowSealing = 2
	kvmCreateVM     = 0xAE01
	kvmRun          = 0xAE80
)

// sigSYS is SIGSYS on Linux, the signal of a SECCOMP_RET_TRAP.
const sigSYS = 31

// The exit codes of the child when it could not load the filter.
const (
	exitNoNewPrivs = 120
	exitSeccomp    = 121
)

// arg is one argument of a call: a number, a string the child passes as a
// pointer to its bytes with a trailing NUL, or the child's own pid or tid,
// which it reads before it loads the filter.
type arg struct {
	n    uintptr
	str  string
	self int
}

const (
	selfPID = 1
	selfTID = 2
)

func num(n uintptr) arg { return arg{n: n} }
func cstr(s string) arg { return arg{str: s} }
func own(which int) arg { return arg{self: which} }
func with(a ...arg) [6]arg {
	var r [6]arg
	copy(r[:], a)
	return r
}

// call is one row of the table: a system call that Firecracker's filter of
// one thread kind must stop (a try), or must let through (a control).
type call struct {
	name    string
	filter  string // vmm, api or vcpu: the file DIR/<filter>.bpf
	control bool
	nr      uintptr
	args    [6]arg
}

// calls is the table of jailer.md section 4.5. Each call is made harmless,
// so that the run with no filter cannot hurt the Host, while the filter
// still sees the system call number or the argument it checks. The child
// runs them as a uid with no capabilities.
var calls = []call{
	// The vmm filter allows no getpid; the lab's first proof.
	{name: "getpid", filter: "vmm", nr: sysGetpid},
	// /firecracker does not exist on the Host's root, so with no filter
	// the call fails with ENOENT and nothing runs.
	{name: "execve", filter: "vmm", nr: sysExecve, args: with(cstr("/firecracker"), num(0), num(0))},
	// CLONE_THREAD without CLONE_SIGHAND is EINVAL, so it never forks;
	// the filter stops clone by its number.
	{name: "clone", filter: "vmm", nr: sysClone, args: with(num(cloneThread))},
	// pid 0 names no process, so the call gets ESRCH even if the drop to
	// another uid failed; the filter stops ptrace by its number.
	{name: "ptrace", filter: "vmm", nr: sysPtrace, args: with(num(ptraceAttach), num(0))},
	// Its own memory, and no iovec: reads nothing.
	{name: "process_vm_readv", filter: "vmm", nr: sysProcessVMReadv, args: with(own(selfPID))},
	// Signal 0 to itself only checks that it may signal.
	{name: "kill", filter: "vmm", nr: sysKill, args: with(own(selfPID), num(0))},
	// Signal 0 fails the filter's argument check, which lets only SIGABRT
	// and 35 (the vCPU kick) through.
	{name: "tkill", filter: "vmm", nr: sysTkill, args: with(own(selfTID), num(0))},
	// Opens / for reading; Firecracker may only use open.
	{name: "openat", filter: "vmm", nr: sysOpenat, args: with(num(atFDCWD), cstr("/"), num(oRdonly))},
	// fd -1: EBADF.
	{name: "getdents64", filter: "vmm", nr: sysGetdents64, args: with(num(badFD))},
	// A socket that is never bound or connected.
	{name: "socket-inet", filter: "vmm", nr: sysSocket, args: with(num(afInet), num(sockStream))},
	// fd -1: EBADF.
	{name: "bind", filter: "vmm", nr: sysBind, args: with(num(badFD))},
	// All NULL, and not root: EPERM.
	{name: "mount", filter: "vmm", nr: sysMount},
	// No flags: changes nothing.
	{name: "unshare", filter: "vmm", nr: sysUnshare},
	// fd -1: EBADF.
	{name: "setns", filter: "vmm", nr: sysSetns, args: with(num(badFD))},
	// Only reads a flag.
	{name: "prctl", filter: "vmm", nr: sysPrctl, args: with(num(prGetDumpable))},
	// One anonymous page that nothing runs.
	{name: "mmap-exec", filter: "vmm", nr: sysMmap,
		args: with(num(0), num(4096), num(protRead|protExec), num(mapPrivate|mapAnonymous), num(badFD))},
	// Length 0: changes no page.
	{name: "mprotect-exec", filter: "vmm", nr: sysMprotect, args: with(num(0), num(0), num(protRead|protExec))},
	// Flags 0 fail the filter's argument check.
	{name: "memfd-noflags", filter: "vmm", nr: sysMemfdCreate, args: with(cstr("x"), num(0))},
	// fd -1: EBADF; the filter checks the request.
	{name: "kvm-create-vm", filter: "vmm", nr: sysIoctl, args: with(num(badFD), num(kvmCreateVM))},
	// The API thread may not run a vCPU. fd -1: EBADF.
	{name: "kvm-run", filter: "api", nr: sysIoctl, args: with(num(badFD), num(kvmRun))},
	// The vCPU threads may not open sockets, not even the one the vmm
	// filter allows.
	{name: "socket-unix", filter: "vcpu", nr: sysSocket, args: with(num(afUnix), num(sockStream|sockCloexec))},

	// The controls: the same filters let these through.
	{name: "gettid", filter: "vmm", control: true, nr: sysGettid},
	// A NULL buffer of length 0.
	{name: "getrandom", filter: "vmm", control: true, nr: sysGetrandom},
	// The only flags the filter allows.
	{name: "memfd-sealing", filter: "vmm", control: true, nr: sysMemfdCreate,
		args: with(cstr("x"), num(mfdCloexec|mfdAllowSealing))},
	// The only socket the vmm filter allows.
	{name: "socket-unix-vmm", filter: "vmm", control: true, nr: sysSocket,
		args: with(num(afUnix), num(sockStream|sockCloexec))},
}

func lookup(name string) (call, bool) {
	for _, c := range calls {
		if c.name == name {
			return c, true
		}
	}
	return call{}, false
}

// sockFilter is struct sock_filter, one instruction of classic BPF.
type sockFilter struct {
	code   uint16
	jt, jf uint8
	k      uint32
}

// The one instruction of the filter "none": BPF_RET|BPF_K with
// SECCOMP_RET_ALLOW.
const (
	bpfRetK         = 0x06
	seccompRetAllow = 0x7fff0000
)

func allowAll() []sockFilter { return []sockFilter{{code: bpfRetK, k: seccompRetAllow}} }

// parseFilter reads a file of seccompiler-bin --split-output: an array of
// struct sock_filter, 8 bytes each, little endian, with no header.
func parseFilter(b []byte) ([]sockFilter, error) {
	if len(b) == 0 {
		return nil, errors.New("the filter is empty")
	}
	if len(b)%8 != 0 {
		return nil, fmt.Errorf("the filter's size, %d bytes, is not a multiple of 8", len(b))
	}
	f := make([]sockFilter, len(b)/8)
	for i := range f {
		p := b[i*8:]
		f[i] = sockFilter{
			code: binary.LittleEndian.Uint16(p),
			jt:   p[2],
			jf:   p[3],
			k:    binary.LittleEndian.Uint32(p[4:]),
		}
	}
	return f, nil
}

// childResult is how one child of seccomp ended.
type childResult struct {
	armed  bool   // it printed "armed" before its end
	signal int    // the signal that killed it, 0 when it exited
	code   int    // its exit code, when it exited
	stderr string // what it wrote to stderr
}

// outcome says in words how a child ended.
func outcome(res childResult) string {
	switch {
	case res.signal == sigSYS:
		return "killed by SIGSYS"
	case res.signal != 0:
		return fmt.Sprintf("killed by signal %d", res.signal)
	case res.code == 0:
		return "returned, no error"
	case res.code == exitNoNewPrivs:
		return "prctl(PR_SET_NO_NEW_PRIVS) failed"
	case res.code == exitSeccomp:
		return "seccomp(SECCOMP_SET_MODE_FILTER) failed"
	}
	return "returned, errno " + pkt.ErrnoName(syscall.Errno(res.code))
}

// judge returns the line for the child that made call c under filter
// ("none" or c.filter), and whether it ended as it must: a try under its
// filter dies by SIGSYS; a control under its filter, and every call under
// "none", exits normally. A child that never printed "armed", that wrote
// to stderr, or that could not load the filter, failed its setup. Its
// stderr goes into the line on one line.
func judge(c call, filter string, res childResult) (string, bool) {
	head := filter + " " + c.name + ": "
	stderr := strings.Join(strings.Fields(res.stderr), " ")
	if !res.armed {
		return head + "setup failed before the filter was loaded: " + stderr, false
	}
	got := outcome(res)
	if stderr != "" {
		return head + got + ", and it wrote to stderr: " + stderr, false
	}
	if res.signal == 0 && (res.code == exitNoNewPrivs || res.code == exitSeccomp) {
		return head + got, false
	}
	if filter != "none" && !c.control {
		return head + got, res.signal == sigSYS
	}
	return head + got, res.signal == 0
}
