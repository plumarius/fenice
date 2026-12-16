package hardening

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"
)

// The tries of the hardening that limits processes that are not root, such
// as the jailed Firecracker. They run asNobody. A failed precondition
// starts with "control: ".

// ptraceTarget, as the proof name, makes a proof child the target of
// tryPtrace instead of a try: see targetMain.
const ptraceTarget = "ptrace target"

// targetMain prints whether this process can be dumped (1 is yes), then
// waits until its stdin closes.
func targetMain() int {
	dumpable, _, _ := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_GET_DUMPABLE, 0, 0)
	fmt.Println(dumpable)
	_, _ = io.Copy(io.Discard, os.Stdin)
	return 0
}

// tryPtrace attaches to a child of its own. kernel.yama.ptrace_scope=2
// lets only CAP_SYS_PTRACE attach, so the kernel refuses. Scope 1 allows
// an own child, so a child proves more than a sibling would. The kernel
// also refuses a target that cannot be dumped, before it asks Yama, so the
// target first says that it can be. Without Yama the attach works; then
// the target is killed.
func tryPtrace() error {
	cmd := exec.Command("/proc/self/exe", ChildArg, ptraceTarget)
	cmd.Env = []string{}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("control: %w", err)
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if strings.TrimSpace(line) != "1" {
		return fmt.Errorf("control: the target is not dumpable: %q %v", line, err)
	}
	return wantErrno(syscall.PtraceAttach(cmd.Process.Pid), syscall.EPERM)
}

// tryPerfKernel opens a perf event that also counts in the kernel: the
// software clock of this process. kernel.perf_event_paranoid 2 or higher
// refuses that without CAP_PERFMON. Mainline has no level 3; it acts like
// 2, the kernel default, so no try can tell 3 from 2.
func tryPerfKernel() error {
	attr := perfAttr(perfTypeSoftware)
	binary.LittleEndian.PutUint64(attr[40:], perfDisabled)
	return perfOpen(attr, syscall.EACCES)
}

// pageSize is the page size of x86-64.
const pageSize = 4096

// mapFixedNoreplace is MAP_FIXED_NOREPLACE: map at the address, or fail
// with EEXIST when something is there, but never replace it.
const mapFixedNoreplace = 0x100000

// mmapAt maps one page at addr, and unmaps it again.
func mmapAt(addr uintptr) error {
	got, _, e := syscall.RawSyscall6(syscall.SYS_MMAP, addr, pageSize, syscall.PROT_READ,
		syscall.MAP_PRIVATE|syscall.MAP_ANONYMOUS|mapFixedNoreplace, ^uintptr(0), 0)
	if e != 0 {
		return e
	}
	_, _, e = syscall.RawSyscall(syscall.SYS_MUNMAP, got, pageSize, 0)
	return errnoOf(e)
}

// tryMmapMinAddr maps a page at 0xF000, the last page below
// vm.mmap_min_addr=65536. Without CAP_SYS_RAWIO the kernel refuses an
// address below it (cap_mmap_addr). The control is the page at 0x10000,
// the first one allowed. At 4096, the default of Linux, 0xF000 works.
func tryMmapMinAddr() error {
	if err := mmapAt(0x10000); err != nil {
		return fmt.Errorf("control: mmap at 0x10000: %w", err)
	}
	return wantErrno(mmapAt(0xF000), syscall.EPERM)
}

// withTerminal runs f on a terminal: a new pseudo terminal, or, where no
// devpts is mounted, as on the Host, fd 2, which PID 1 gives each child:
// the console. The child has no controlling terminal, so neither try can
// type into it or change it, also when the hardening is gone.
func withTerminal(f func(fd int) error) error {
	fd, err := syscall.Open("/dev/ptmx", syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err == nil {
		return errors.Join(f(fd), syscall.Close(fd))
	}
	var termios [64]byte // more than struct termios
	if _, _, e := syscall.RawSyscall(syscall.SYS_IOCTL, 2, syscall.TCGETS,
		uintptr(unsafe.Pointer(&termios[0]))); e != 0 {
		return fmt.Errorf("control: no terminal: /dev/ptmx: %v, fd 2: %v", err, e)
	}
	return f(2)
}

// tryTIOCSTI types one byte into a terminal's input. With
// dev.tty.legacy_tiocsti=0 that needs CAP_SYS_ADMIN, and the kernel gives
// EIO. With the old behaviour it gives EPERM here instead, because the
// terminal is not the child's controlling terminal. Never run this as root:
// root may type.
func tryTIOCSTI() error {
	return withTerminal(func(fd int) error {
		var ch byte
		_, _, e := syscall.RawSyscall(syscall.SYS_IOCTL, uintptr(fd), syscall.TIOCSTI, uintptr(unsafe.Pointer(&ch)))
		return wantErrno(errnoOf(e), syscall.EIO)
	})
}

// nMasc is line discipline 8, N_MASC: a number with no driver, so a
// change to it can never work.
const nMasc = 8

// tryTIOCSETD sets a terminal's line discipline to one that is not loaded.
// With dev.tty.ldisc_autoload=0 the kernel refuses to load it without
// CAP_SYS_MODULE and gives EPERM. With autoload it tries and gives EINVAL,
// and the terminal keeps its line discipline.
func tryTIOCSETD() error {
	return withTerminal(func(fd int) error {
		disc := int32(nMasc)
		// Before the change, tty_ioctl waits for the output to drain and
		// gives EINTR if a signal is pending, such as the SIGURG with which
		// the Go runtime preempts a thread. Then the kernel did nothing yet.
		for {
			_, _, e := syscall.RawSyscall(syscall.SYS_IOCTL, uintptr(fd), syscall.TIOCSETD, uintptr(unsafe.Pointer(&disc)))
			if e != syscall.EINTR {
				return wantErrno(errnoOf(e), syscall.EPERM)
			}
		}
	})
}

// tryUserNamespace starts a child in a new user namespace. With USER_NS off
// clone gives EINVAL. clone, not unshare: Go programs have threads, and
// unshare(CLONE_NEWUSER) gives EINVAL in any process with threads. If the
// child starts, it is a proof child with no proof name, which stops at once.
func tryUserNamespace() error {
	cmd := exec.Command("/proc/self/exe", ChildArg)
	cmd.Env = []string{}
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER}
	err := cmd.Start()
	if err == nil {
		_ = cmd.Wait()
		return errors.New("got success")
	}
	return wantErrno(err, syscall.EINVAL)
}
