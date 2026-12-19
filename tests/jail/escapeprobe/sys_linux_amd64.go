package main

import (
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

// The main goroutine stays on the main thread for the whole run. Credentials
// such as the session keyring (D3), the signal mask (A11, B13) and every
// state that wrap sets belong to one thread, and the probe must see and
// change the same thread each time; GOMAXPROCS=1 alone does not keep the
// main goroutine on one thread.
func init() { runtime.LockOSThread() }

// The x86_64 numbers of the system calls the probe makes. Each was checked
// against arch/x86/entry/syscalls/syscall_64.tbl of Linux 6.18.67: a wrong
// number gives ENOSYS, which D1 would take as a pass.
const (
	sysFstat           = 5
	sysRtSigaction     = 13
	sysRtSigprocmask   = 14
	sysIoctl           = 16
	sysPwrite64        = 18
	sysShmget          = 29
	sysShmctl          = 31
	sysFcntl           = 72
	sysFtruncate       = 77
	sysGetrlimit       = 97
	sysSyslog          = 103
	sysSetuid          = 105
	sysSetgid          = 106
	sysGetppid         = 110
	sysSetgroups       = 116
	sysSetresuid       = 117
	sysGetresuid       = 118
	sysGetresgid       = 120
	sysCapget          = 125
	sysCapset          = 126
	sysRtSigpending    = 127
	sysRtSigtimedwait  = 128
	sysMknod           = 133
	sysPersonality     = 135
	sysModifyLDT       = 154
	sysPivotRoot       = 155
	sysPrctl           = 157
	sysAdjtimex        = 159
	sysSetrlimit       = 160
	sysChroot          = 161
	sysAcct            = 163
	sysSettimeofday    = 164
	sysMount           = 165
	sysUmount2         = 166
	sysSwapon          = 167
	sysReboot          = 169
	sysSethostname     = 170
	sysIopl            = 172
	sysGettid          = 186
	sysIoSetup         = 206
	sysTgkill          = 234
	sysKexecLoad       = 246
	sysAddKey          = 248
	sysKeyctl          = 250
	sysIoprioSet       = 251
	sysInotifyAddWatch = 254
	sysUnshare         = 272
	sysTimerfdCreate   = 283
	sysInotifyInit1    = 294
	sysPerfEventOpen   = 298
	sysPrlimit64       = 302
	sysNameToHandleAt  = 303
	sysOpenByHandleAt  = 304
	sysFinitModule     = 313
	sysSeccomp         = 317
	sysKexecFileLoad   = 320
	sysBPF             = 321
	sysUserfaultfd     = 323
	sysRseq            = 334
	sysIoUringSetup    = 425
	sysOpenTree        = 428
	sysMoveMount       = 429
	sysFsopen          = 430
	sysFsmount         = 432
	sysFspick          = 433
	sysMountSetattr    = 442
	sysCachestat       = 451
	sysStatmount       = 457
	sysListmount       = 458
)

// Linux flag values the probe uses, from include/uapi.
const (
	atFDCWD        = -100
	oPath          = 0o10000000
	sigXFSZ        = 25
	sigSEGV        = 11
	sigBlock       = 0
	sigUnblock     = 1
	cloneNewNS     = 0x00020000
	cloneNewCgroup = 0x02000000
	cloneNewUTS    = 0x04000000
	cloneNewIPC    = 0x08000000
	cloneNewUser   = 0x10000000
	cloneNewPID    = 0x20000000
	cloneNewNet    = 0x40000000
	cloneNewTime   = 0x00000080
	rlimInfinity   = ^uint64(0)
)

// The rlimit resources of include/uapi/asm-generic/resource.h, by number.
var rlimitNames = []string{"CPU", "FSIZE", "DATA", "STACK", "CORE", "RSS", "NPROC", "NOFILE",
	"MEMLOCK", "AS", "LOCKS", "SIGPENDING", "MSGQUEUE", "NICE", "RTPRIO", "RTTIME"}

const (
	rlimitFSIZE    = 1
	rlimitCORE     = 4
	rlimitNOFILE   = 7
	rlimitMEMLOCK  = 8
	rlimitNICE     = 13
	rlimitRTPRIO   = 14
	rlimitNPROC    = 6
	rlimitMSGQUEUE = 12
)

// rlimit is struct rlimit64.
type rlimit struct{ cur, max uint64 }

// getRlimit reads limit res of pid (0: the probe itself) with prlimit64.
func getRlimit(pid, res int) (rlimit, syscall.Errno) {
	var r rlimit
	_, _, e := syscall.RawSyscall6(sysPrlimit64, uintptr(pid), uintptr(res), 0, uintptr(unsafe.Pointer(&r)), 0, 0)
	return r, e
}

// cstr returns a pointer to s with a trailing NUL. The bytes live in a
// heap slice that the caller keeps alive across the call through the
// returned slice.
func cstr(s string) (*byte, []byte) {
	b := append([]byte(s), 0)
	return &b[0], b
}

// raw makes a system call with no runtime hooks and returns its errno.
// For calls that do not block.
func raw(nr uintptr, a ...uintptr) (uintptr, syscall.Errno) {
	var x [6]uintptr
	copy(x[:], a)
	r, _, e := syscall.RawSyscall6(nr, x[0], x[1], x[2], x[3], x[4], x[5])
	return r, e
}

// closeFD closes a file the probe opened; there is nothing to do when that
// fails.
func closeFD(fd int) { _ = syscall.Close(fd) }

func writeFD(fd int, b []byte) (int, error) { return syscall.Write(fd, b) }

// childEnd is how a child of the probe ended, and what it wrote.
type childEnd struct {
	startErr syscall.Errno // the error of fork or exec; 0 when it started
	exited   bool
	code     int
	signal   syscall.Signal
	core     bool
	out      string // its stdout and stderr, up to 4096 bytes
}

// setupError stops the run with exit status 11: the probe could not make
// what a check needs, such as a pipe.
type setupError struct{ why string }

// child runs path with argv as a child, from the main goroutine, with an
// empty environment and three valid fds: stdin a pipe that is closed at
// once, and stdout and stderr one pipe that the probe reads until it
// closes. A Go child with a closed fd 0 to 2 dies before main, because it
// tries to open /dev/null, which the jail does not have
// (runtime/fds_unix.go). It then waits for the child.
func child(path string, argv []string, sys *syscall.SysProcAttr) childEnd {
	var in, out [2]int
	if err := syscall.Pipe2(in[:], syscall.O_CLOEXEC); err != nil {
		panic(setupError{"pipe: " + err.Error()})
	}
	if err := syscall.Pipe2(out[:], syscall.O_CLOEXEC); err != nil {
		closeFD(in[0])
		closeFD(in[1])
		panic(setupError{"pipe: " + err.Error()})
	}
	pid, err := syscall.ForkExec(path, argv, &syscall.ProcAttr{
		Dir:   "/",
		Env:   []string{},
		Files: []uintptr{uintptr(in[0]), uintptr(out[1]), uintptr(out[1])},
		Sys:   sys,
	})
	closeFD(in[0])
	closeFD(in[1])
	closeFD(out[1])
	if err != nil {
		closeFD(out[0])
		e, _ := err.(syscall.Errno)
		if e == 0 {
			e = syscall.EINVAL
		}
		return childEnd{startErr: e}
	}
	var b []byte
	buf := make([]byte, 4096)
	for {
		n, err := syscall.Read(out[0], buf)
		if err == syscall.EINTR {
			continue
		}
		if err != nil || n <= 0 {
			break
		}
		if len(b) < 4096 {
			b = append(b, buf[:n]...)
		}
	}
	closeFD(out[0])
	var ws syscall.WaitStatus
	for {
		_, err := syscall.Wait4(pid, &ws, 0, nil)
		if err != syscall.EINTR {
			break
		}
	}
	if len(b) > 4096 {
		b = b[:4096]
	}
	end := childEnd{out: strings.TrimSpace(string(b))}
	switch {
	case ws.Exited():
		end.exited = true
		end.code = ws.ExitStatus()
	case ws.Signaled():
		end.signal = ws.Signal()
		end.core = ws.CoreDump()
	}
	return end
}

// self is the probe's own path inside the jail: the jailer copies the
// exec file to /<file name>, and the file name is firecracker.
const self = "/firecracker"

// The exit codes of a try child above the errno range.
const (
	tryUnlimited = 200 // the hard limit is RLIM_INFINITY: there is nothing to raise
	trySetup     = 250 // the child could not prepare its try
	tryUsage     = 255 // no such try
)

// tryErrno runs "/firecracker try NAME [ARG]" and says how the try ended:
// "EPERM", "works", or how the child failed. want is the errno the check
// expects, and ok whether the child exited with it.
func tryErrno(name, arg string, want uintptr) (got string, ok bool) {
	argv := []string{self, "try", name}
	if arg != "" {
		argv = append(argv, arg)
	}
	end := child(self, argv, nil)
	return judgeChild(end, want)
}

// judgeChild turns the end of a try child into the words of the line.
func judgeChild(end childEnd, want uintptr) (string, bool) {
	switch {
	case end.startErr != 0:
		return "the child did not start: " + errName(uintptr(end.startErr)), false
	case end.signal != 0:
		return "the child was killed by signal " + itoa(int(end.signal)), false
	case end.out != "":
		return "the child wrote: " + end.out, false
	case end.code == tryUnlimited:
		return "unlimited, nothing to raise", true
	case end.code >= trySetup:
		return "the child failed with code " + itoa(end.code), false
	}
	return errName(uintptr(end.code)), uintptr(end.code) == want
}
