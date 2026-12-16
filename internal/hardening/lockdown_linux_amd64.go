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
// things. A failed precondition starts with "control: ", so that the stock
// kernel test sees a try that never got to its dangerous step.
//
// No try mounts tracefs: under lockdown the kernel never pins tracefs, and
// unmounting it frees its root inode as a tracefs inode, which it is not.
// That oopses the kernel in tracefs_destroy_inode (Linux 6.18). TRACING is
// off now, so tracefs and kprobe events are gone (files_linux_amd64.go), and
// no try here reaches LOCKDOWN_KPROBES.

// tryIopl raises the I/O privilege level to 3, which gives a process every
// I/O port (LOCKDOWN_IOPORT). Without lockdown it works, in this child only.
// iopl gives EPERM without CAP_SYS_RAWIO too, so the try checks it first.
// With X86_IOPL_IOPERM off (#29) the call does not exist and gives ENOSYS:
// then this proof needs a new try.
func tryIopl() error {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	if err := wantCap(string(status), capSysRawio); err != nil {
		return fmt.Errorf("control: %w", err)
	}
	_, _, e := syscall.RawSyscall(syscall.SYS_IOPL, 3, 0, 0)
	return wantErrno(errnoOf(e), syscall.EPERM)
}

// tryMSRWrite writes 7 bytes to MSR 0 of CPU 0 (LOCKDOWN_MSR). msr_write
// checks lockdown first. Without lockdown it gives EINVAL, because an MSR
// write is a multiple of 8 bytes, so it never writes an MSR.
func tryMSRWrite() error {
	fd, err := syscall.Open("/dev/cpu/0/msr", syscall.O_WRONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("control: open /dev/cpu/0/msr: %w", err)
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
		return fmt.Errorf("control: open %s: %w", devices[0], err)
	}
	_, err = syscall.Pwrite(fd, nil, 0)
	return errors.Join(wantErrno(err, syscall.EPERM), syscall.Close(fd))
}

// The parts of struct perf_event_attr that the perf tries set, from
// include/uapi/linux/perf_event.h.
const (
	perfAttrSize      = 104 // PERF_ATTR_SIZE_VER4, the first with sample_regs_intr
	perfTypeSoftware  = 1
	perfSampleRegsInt = 1 << 18 // PERF_SAMPLE_REGS_INTR
	perfDisabled      = 1 << 0
	perfExcludeKernel = 1 << 5
	perfFlagCloexec   = 1 << 3 // PERF_FLAG_FD_CLOEXEC
)

// perfOpen opens a perf event of this process on any CPU and wants the errno.
// An event that opens by mistake is closed unused.
func perfOpen(attr []byte, want syscall.Errno) error {
	fd, _, e := syscall.RawSyscall6(syscall.SYS_PERF_EVENT_OPEN, uintptr(unsafe.Pointer(&attr[0])),
		0, ^uintptr(0), ^uintptr(0), perfFlagCloexec, 0)
	if e == 0 {
		return errors.Join(errors.New("got success"), syscall.Close(int(fd)))
	}
	return wantErrno(e, want)
}

// perfAttr is a disabled perf_event_attr of the type.
func perfAttr(typ uint32) []byte {
	attr := make([]byte, perfAttrSize)
	binary.LittleEndian.PutUint32(attr[0:], typ)
	binary.LittleEndian.PutUint32(attr[4:], perfAttrSize)
	binary.LittleEndian.PutUint64(attr[40:], perfDisabled|perfExcludeKernel)
	return attr
}

// tryPerfRegsIntr opens a perf event that samples the registers at each
// interrupt, which can show kernel data (LOCKDOWN_PERF, refused only in
// confidentiality mode). The event is the software clock (config 0),
// excluding the kernel, so perf_allow_kernel does not refuse it first.
func tryPerfRegsIntr() error {
	attr := perfAttr(perfTypeSoftware)
	binary.LittleEndian.PutUint64(attr[16:], 1000000) // sample_period
	binary.LittleEndian.PutUint64(attr[24:], perfSampleRegsInt)
	binary.LittleEndian.PutUint64(attr[96:], 1) // sample_regs_intr: AX; perf_reg_validate refuses 0
	return perfOpen(attr, syscall.EPERM)
}

// hwParam is a module parameter marked as a hardware setting
// (module_param_hw): whether the built-in 8250 serial driver shares IRQs.
const hwParam = "/sys/module/8250/parameters/share_irqs"

// tryHWParam writes a hardware module parameter (LOCKDOWN_MODULE_PARAMETERS)
// with the value it has. param_check_unsafe checks lockdown before the
// write, so without lockdown it works and changes nothing.
func tryHWParam() error {
	value, err := os.ReadFile(hwParam)
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	return wantErrno(os.WriteFile(hwParam, value, 0), syscall.EPERM)
}
