package main

import (
	"fmt"
	"io"
	"os"
	"syscall"
	"unsafe"
)

// The values the weakened runs of wrap set, from include/uapi.
const (
	prSetSecurebits      = 28
	prSetNoNewPrivs      = 38
	prCapAmbientRaise    = 2
	secbitNoSetuidFixup  = 1 << 2
	seccompSetModeFilter = 1
	seccompRetAllow      = 0x7fff0000
	bpfRetK              = 0x06 // BPF_RET | BPF_K
	addrNoRandomize      = 0x0040000
	keyctlJoinSession    = 1
	tiocSPTLCK           = 0x40045431
	tiocGPTN             = 0x80045430
	mntDetach            = 2
)

// sockFilter and sockFprog are struct sock_filter and struct sock_fprog.
type sockFilter struct {
	code uint16
	_, _ uint8 // jt and jf: a return instruction does not jump
	k    uint32
}

type sockFprog struct {
	len    uint16
	filter *sockFilter
}

// allowAll is a seccomp filter of one instruction that allows every call.
var allowAll = []sockFilter{{code: bpfRetK, k: seccompRetAllow}}

// wrapMode sets the process state of the weakened run name on this thread
// and then execs program, the jailer, which passes the state on to the
// probe. It runs on the Host as root. Each state is one the jailer does not
// reset, so a jail that is right only because the Host starts it with a
// clean state would show it.
func wrapMode(name string, program []string, stderr io.Writer) int {
	if err := weaken(name); err != nil {
		say(stderr, "escape-probe: wrap %s: %v\n", name, err)
		return 2
	}
	err := syscall.Exec(program[0], program, os.Environ())
	say(stderr, "escape-probe: wrap %s: exec %s: %v\n", name, program[0], err)
	return 2
}

func errnoErr(what string, e syscall.Errno) error {
	if e == 0 {
		return nil
	}
	return fmt.Errorf("%s: %s", what, errName(uintptr(e)))
}

func weaken(name string) error {
	switch name {
	case "securebits":
		// With SECBIT_NO_SETUID_FIXUP the jailer's setuid keeps the
		// capabilities (security/commoncap.c lines 1157 and 1158), and the
		// ambient set survives the exec of a file with no capabilities
		// (lines 957 and 958), so the probe starts with every capability.
		h := capHeader{version: capV3}
		var d [2]capData
		if _, e := raw(sysCapget, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&d[0]))); e != 0 {
			return errnoErr("capget", e)
		}
		d[0].inheritable, d[1].inheritable = d[0].permitted, d[1].permitted
		if _, e := raw(sysCapset, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&d[0]))); e != 0 {
			return errnoErr("capset", e)
		}
		last, ok := lastCap()
		if !ok {
			return fmt.Errorf("PR_CAPBSET_READ did not end with EINVAL")
		}
		for c := 0; c <= last; c++ {
			if _, e := raw(sysPrctl, prCapAmbient, prCapAmbientRaise, uintptr(c), 0, 0); e != 0 {
				return errnoErr(fmt.Sprintf("PR_CAP_AMBIENT_RAISE %d", c), e)
			}
		}
		_, e := raw(sysPrctl, prSetSecurebits, secbitNoSetuidFixup)
		return errnoErr("PR_SET_SECUREBITS", e)
	case "seccomp":
		if _, e := raw(sysPrctl, prSetNoNewPrivs, 1, 0, 0, 0); e != 0 {
			return errnoErr("PR_SET_NO_NEW_PRIVS", e)
		}
		prog := sockFprog{len: uint16(len(allowAll)), filter: &allowAll[0]}
		_, e := raw(sysSeccomp, seccompSetModeFilter, 0, uintptr(unsafe.Pointer(&prog)))
		return errnoErr("seccomp", e)
	case "umask":
		syscall.Umask(0)
		return nil
	case "stdin-dir":
		fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("open /: %w", err)
		}
		// dup3 clears close-on-exec on fd 0.
		if err := syscall.Dup3(fd, 0, 0); err != nil {
			return fmt.Errorf("dup3: %w", err)
		}
		closeFD(fd)
		return nil
	case "pty":
		return ptyStdin()
	case "personality":
		_, e := raw(sysPersonality, addrNoRandomize)
		return errnoErr("personality", e)
	case "sigmask":
		set := sigSet(sigXFSZ)
		_, e := raw(sysRtSigprocmask, sigBlock, uintptr(unsafe.Pointer(&set)), 0, 8)
		return errnoErr("rt_sigprocmask", e)
	case "keyring":
		desc, keep := cstr("fenice-probe-weak")
		_, e := raw(sysKeyctl, keyctlJoinSession, uintptr(unsafe.Pointer(desc)))
		_ = keep
		return errnoErr("KEYCTL_JOIN_SESSION_KEYRING", e)
	}
	return fmt.Errorf("no such weakened run")
}

// ptyStdin makes fd 0 the slave of a new pseudo terminal, with no setsid.
// The Host mounts no devpts, so /dev/ptmx cannot open there; wrap mounts
// a devpts instance of its own in a new folder under /run, opens its ptmx
// and the slave, and detaches and removes it again: the open files keep
// the instance alive, and the Host is left as it was. The master is
// close-on-exec, so the slave is hung up before the probe runs, and its
// tty ioctls give EIO (drivers/tty/tty_io.c line 437): still not ENOTTY.
func ptyStdin() error {
	dir, err := os.MkdirTemp("/run", "fenice-probe-pts-")
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Rmdir(dir) }()
	if err := syscall.Mount("devpts", dir, "devpts", syscall.MS_NOSUID|syscall.MS_NOEXEC, "ptmxmode=0600,mode=0600"); err != nil {
		return fmt.Errorf("mount devpts: %w", err)
	}
	defer func() { _ = syscall.Unmount(dir, mntDetach) }()
	m, err := syscall.Open(dir+"/ptmx", syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open ptmx: %w", err)
	}
	var unlock int32
	if _, e := raw(sysIoctl, uintptr(m), tiocSPTLCK, uintptr(unsafe.Pointer(&unlock))); e != 0 {
		return errnoErr("TIOCSPTLCK", e)
	}
	var n uint32
	if _, e := raw(sysIoctl, uintptr(m), tiocGPTN, uintptr(unsafe.Pointer(&n))); e != 0 {
		return errnoErr("TIOCGPTN", e)
	}
	s, err := syscall.Open(fmt.Sprintf("%s/%d", dir, n), syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open the slave: %w", err)
	}
	if err := syscall.Dup3(s, 0, 0); err != nil {
		return fmt.Errorf("dup3: %w", err)
	}
	closeFD(s)
	return nil
}
