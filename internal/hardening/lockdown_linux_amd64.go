package hardening

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

// The lockdown tries. Lockdown in confidentiality mode refuses each with
// EPERM, and the kernel prints a "Lockdown: exe: ... is restricted" line.
// They run as root, because without lockdown only root can do these
// things. iopl and the MSR device also give EPERM without CAP_SYS_RAWIO, so
// those two check the capability first.

// needRawio checks that this process has CAP_SYS_RAWIO.
func needRawio() error {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	return wantCap(string(status), capSysRawio, "CAP_SYS_RAWIO")
}

// tryIopl raises the I/O privilege level to 3, which gives a process every
// I/O port (LOCKDOWN_IOPORT). Without lockdown it works, in this child only.
// With X86_IOPL_IOPERM off (#29) the call does not exist and gives ENOSYS:
// then this proof needs a new try.
func tryIopl() error {
	if err := needRawio(); err != nil {
		return err
	}
	_, _, e := syscall.RawSyscall(syscall.SYS_IOPL, 3, 0, 0)
	return wantErrno(errnoOf(e), syscall.EPERM)
}

// tryMSRWrite writes 7 bytes to MSR 0 of CPU 0 (LOCKDOWN_MSR). msr_write
// checks lockdown first. Without lockdown it gives EINVAL, because an MSR
// write is a multiple of 8 bytes, so it never writes an MSR. A missing
// device is a failure: the try never ran.
func tryMSRWrite() error {
	if err := needRawio(); err != nil {
		return err
	}
	fd, err := syscall.Open("/dev/cpu/0/msr", syscall.O_WRONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	_, err = syscall.Pwrite(fd, make([]byte, 7), 0)
	return errors.Join(wantErrno(err, syscall.EPERM), syscall.Close(fd))
}

// tryPCIConfigWrite writes 0 bytes to the config space of the first PCI
// device in /proc/bus/pci (LOCKDOWN_PCI_ACCESS). proc_bus_pci_write checks
// lockdown before it looks at the size, so without lockdown it writes
// nothing and gives 0. The sysfs config file checks the size first, so it
// cannot be the try.
func tryPCIConfigWrite() error {
	devices, err := filepath.Glob("/proc/bus/pci/[0-9a-f]*/*")
	if err != nil {
		return err
	}
	if len(devices) == 0 {
		return errors.New("control: no PCI device in /proc/bus/pci")
	}
	fd, err := syscall.Open(devices[0], syscall.O_WRONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", devices[0], err)
	}
	_, err = syscall.Pwrite(fd, nil, 0)
	return errors.Join(wantErrno(err, syscall.EPERM), syscall.Close(fd))
}

// The parts of struct perf_event_attr that tryPerfRegsIntr sets, from
// include/uapi/linux/perf_event.h.
const (
	perfAttrSize      = 104 // PERF_ATTR_SIZE_VER4, the first with sample_regs_intr
	perfTypeSoftware  = 1
	perfSampleRegsInt = 1 << 18 // PERF_SAMPLE_REGS_INTR
	perfDisabled      = 1 << 0
	perfExcludeKernel = 1 << 5
	perfFlagCloexec   = 1 << 3 // PERF_FLAG_FD_CLOEXEC
)

// tryPerfRegsIntr opens a perf event that samples the registers at each
// interrupt, which can show kernel data (LOCKDOWN_PERF, refused only in
// confidentiality mode). The event is the software clock, disabled and
// excluding the kernel, so perf_allow_kernel does not refuse it first.
// Without lockdown it opens, and the try closes it unused.
func tryPerfRegsIntr() error {
	attr := make([]byte, perfAttrSize)
	le := binary.LittleEndian
	le.PutUint32(attr[0:], perfTypeSoftware) // type; config 0 is PERF_COUNT_SW_CPU_CLOCK
	le.PutUint32(attr[4:], perfAttrSize)     // size
	le.PutUint64(attr[16:], 1000000)         // sample_period
	le.PutUint64(attr[24:], perfSampleRegsInt)
	le.PutUint64(attr[40:], perfDisabled|perfExcludeKernel)
	le.PutUint64(attr[96:], 1) // sample_regs_intr: AX; perf_reg_validate refuses 0
	fd, _, e := syscall.RawSyscall6(syscall.SYS_PERF_EVENT_OPEN, uintptr(unsafe.Pointer(&attr[0])),
		0, ^uintptr(0), ^uintptr(0), perfFlagCloexec, 0)
	if e == 0 {
		return errors.Join(errors.New("got success"), syscall.Close(int(fd)))
	}
	return wantErrno(e, syscall.EPERM)
}

// tryTracefs mounts tracefs on a new folder and opens the trace file
// (LOCKDOWN_TRACEFS). tracing_check_open_get_tr checks lockdown first.
// FTRACE and KPROBES are on (#29), so lockdown is what keeps root from
// kprobes and the trace buffer. With FTRACE off the mount gives ENODEV:
// then this proof needs a new try.
func tryTracefs() error {
	return inTempDir(func(dir string) error {
		if err := syscall.Mount("nodev", dir, "tracefs", 0, ""); err != nil {
			return fmt.Errorf("mount: %w", err)
		}
		fd, err := syscall.Open(filepath.Join(dir, "trace"), syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
		if err == nil {
			err = errors.Join(errors.New("got success"), syscall.Close(fd))
		} else {
			err = wantErrno(err, syscall.EPERM)
		}
		return errors.Join(err, syscall.Unmount(dir, 0))
	})
}
