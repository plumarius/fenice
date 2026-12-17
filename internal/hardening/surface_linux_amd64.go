package hardening

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// The tries of the attack surface that #29 removed: system calls that are
// gone, and a /proc/pid/mem write that keeps the page protections.

// System call numbers from arch/x86/entry/syscalls/syscall_64.tbl that the
// syscall package lacks.
const (
	sysRseq        = 334
	sysCachestat   = 451
	sysUserfaultfd = 323
)

// tryNoSyscall makes a system call with arguments that a kernel with it
// refuses early, such as a NULL pointer, and wants ENOSYS.
func tryNoSyscall(nr uintptr, args ...uintptr) func() error {
	return func() error {
		var a [3]uintptr
		copy(a[:], args)
		_, _, e := syscall.RawSyscall(nr, a[0], a[1], a[2])
		return wantErrno(errnoOf(e), syscall.ENOSYS)
	}
}

// tryProcMemForce writes one byte through /proc/self/mem, first to a page
// that may be written (the control), then to a read-only one. With
// PROC_MEM_ALWAYS_FORCE, the kernel's default, root and the process itself
// write past the protection; with PROC_MEM_NO_FORCE the write gives EIO.
func tryProcMemForce() error {
	rw, err := syscall.Mmap(-1, 0, 4096, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	ro, err := syscall.Mmap(-1, 0, 4096, syscall.PROT_READ, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	f, err := os.OpenFile("/proc/self/mem", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.WriteAt([]byte{1}, int64(uintptr(unsafe.Pointer(&rw[0])))); err != nil {
		return fmt.Errorf("control: write to a writable page: %w", err)
	}
	_, err = f.WriteAt([]byte{1}, int64(uintptr(unsafe.Pointer(&ro[0]))))
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	return wantErrno(err, syscall.EIO)
}

// tryMadviseMergeable offers one anonymous page to KSM. Without KSM the
// kernel does not know MADV_MERGEABLE and gives EINVAL. A kernel with KSM
// gives 0; its scanner is off by default, so nothing merges.
func tryMadviseMergeable() error {
	page, err := syscall.Mmap(-1, 0, 4096, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	return wantErrno(syscall.Madvise(page, syscall.MADV_MERGEABLE), syscall.EINVAL)
}
