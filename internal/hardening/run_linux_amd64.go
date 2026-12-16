package hardening

import (
	"syscall"
	"unsafe"
)

// run holds the code of each proof in Proofs, by name, and where it runs.
// x86-64 only: some tries are system call numbers and assembly.
var run = map[string]try{
	"finit_module -> ENOSYS":      {inInit, tryFinitModule},
	"int 0x80 -> SIGSEGV":         {mustCrash, func() error { int80(); return nil }},
	"syslog as non-root -> EPERM": {asNobody, trySyslog},
}

// System call numbers that the syscall package lacks, from the kernel's
// arch/x86/entry/syscalls/syscall_64.tbl. A wrong number gives ENOSYS and
// would look like a pass; the stock kernel test catches that.
const sysFinitModule = 313

// errnoOf is nil for 0, so wantErrno sees a success as one.
func errnoOf(e syscall.Errno) error {
	if e == 0 {
		return nil
	}
	return e
}

// tryFinitModule loads a module from fd -1. With MODULES off the call does
// not exist. A kernel with modules answers EBADF to root, or EPERM to a user
// that is not root, and loads nothing.
func tryFinitModule() error {
	params := []byte{0}
	_, _, e := syscall.RawSyscall(sysFinitModule, ^uintptr(0), uintptr(unsafe.Pointer(&params[0])), 0)
	return wantErrno(errnoOf(e), syscall.ENOSYS)
}

// int80 makes a 32-bit system call with int $0x80 (getpid, number 20). With
// IA32_EMULATION off, the vector has no entry, the CPU raises a general
// protection fault, and the kernel sends SIGSEGV. In crash_linux_amd64.s.
func int80()

// sysSyslogReadAll is SYSLOG_ACTION_READ_ALL.
const sysSyslogReadAll = 3

// trySyslog reads the kernel log. With kernel.dmesg_restrict=1 that needs
// CAP_SYSLOG.
func trySyslog() error {
	_, err := syscall.Klogctl(sysSyslogReadAll, make([]byte, 64))
	return wantErrno(err, syscall.EPERM)
}
