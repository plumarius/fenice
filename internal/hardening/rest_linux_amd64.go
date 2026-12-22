package hardening

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"
)

// tryKallsyms reads the start of /proc/kallsyms as root, for
// judgeKallsyms. Root has CAP_SYSLOG, which shows the addresses at
// kernel.kptr_restrict 0 or 1; without it they are zero at 1 too, so the
// try checks it first.
func tryKallsyms() error {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	if err := wantCap(string(status), capSyslog); err != nil {
		return fmt.Errorf("control: %w", err)
	}
	f, err := os.Open("/proc/kallsyms")
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(f, 64<<10))
	_ = f.Close()
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	if i := strings.LastIndexByte(string(data), '\n'); i >= 0 {
		data = data[:i+1] // whole lines only
	}
	return judgeKallsyms(data)
}

// addressProbe, as the proof name, makes a proof child print its brk and
// the address of a new mapping instead of running a try: see probeMain.
const addressProbe = "address probe"

// probeMain prints "brk X mmap Y" for judgeASLR.
func probeMain() int {
	brk, _, _ := syscall.RawSyscall(syscall.SYS_BRK, 0, 0, 0)
	addr, _, e := syscall.RawSyscall6(syscall.SYS_MMAP, 0, pageSize, syscall.PROT_READ,
		syscall.MAP_PRIVATE|syscall.MAP_ANONYMOUS, ^uintptr(0), 0)
	if e != 0 {
		return setupError("mmap: %v", e)
	}
	fmt.Printf("brk %#x mmap %#x\n", brk, addr)
	return 0
}

// tryASLR starts three address probes and compares what they print. Each
// is a new process from an exec, so the kernel lays out its memory anew.
func tryASLR() error {
	var lines []string
	for range 3 {
		cmd := exec.Command("/proc/self/exe", ChildArg, addressProbe)
		cmd.Env = []string{}
		out, err := cmd.Output()
		if err != nil {
			return fmt.Errorf("control: probe: %w: %s", err, out)
		}
		lines = append(lines, strings.TrimSpace(string(out)))
	}
	return judgeASLR(lines)
}

// The first getsockopt of iptables and ip6tables: IPT_SO_GET_INFO and
// IP6T_SO_GET_INFO, on the levels SOL_IP and SOL_IPV6.
const (
	soGetInfo = 64
	solIPv6   = 41
)

// tryIptables asks a raw socket of the family for the info of a table, as
// iptables does first. The IP layer passes an option it does not know to
// netfilter (nf_getsockopt). Only the legacy iptables interface
// (IP_NF_IPTABLES_LEGACY, ip_tables.o) registers this option; without it
// netfilter gives ENOPROTOOPT. A kernel with it answers ENOENT for the
// table with no name. The raw socket needs root.
func tryIptables(family, level int) func() error {
	return func() error {
		fd, err := syscall.Socket(family, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.IPPROTO_RAW)
		if err != nil {
			return fmt.Errorf("control: %w", err)
		}
		defer func() { _ = syscall.Close(fd) }()
		var info [84]byte // struct ipt_getinfo; the name, all zero, is ""
		size := uint32(len(info))
		_, _, e := syscall.RawSyscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), uintptr(level), soGetInfo,
			uintptr(unsafe.Pointer(&info[0])), uintptr(unsafe.Pointer(&size)), 0)
		return wantErrno(errnoOf(e), syscall.ENOPROTOOPT)
	}
}

// trySpectreV1 reads what the kernel says about Spectre v1, for
// judgeSpectreV1. Every x86 CPU that Linux knows to speculate has it, also
// QEMU's default CPU. With CPU_MITIGATIONS off the kernel leaves out the
// swapgs barriers and says "Vulnerable".
func trySpectreV1() error {
	data, err := os.ReadFile("/sys/devices/system/cpu/vulnerabilities/spectre_v1")
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	return judgeSpectreV1(data)
}

// sysSyslogSizeBuffer is SYSLOG_ACTION_SIZE_BUFFER.
const sysSyslogSizeBuffer = 10

// tryMemAutoInit reads the kernel log, for judgeMemAutoInit. The kernel
// says once, early in the boot, whether it zeroes stack variables, and
// whether it clears memory when it hands it out and when it takes it back.
func tryMemAutoInit() error {
	log, err := readKernelLog()
	if err != nil {
		return err
	}
	return judgeMemAutoInit(log)
}

// tryIRQRemap reads the kernel log, for judgeIRQRemap. Without interrupt
// remapping a device can send any interrupt by writing to the MSI address.
func tryIRQRemap() error {
	log, err := readKernelLog()
	if err != nil {
		return err
	}
	return judgeIRQRemap(log)
}

// readKernelLog reads all of the kernel log that is still in the buffer.
func readKernelLog() ([]byte, error) {
	size, err := syscall.Klogctl(sysSyslogSizeBuffer, nil)
	if err != nil {
		return nil, fmt.Errorf("control: %w", err)
	}
	buf := make([]byte, size)
	n, err := syscall.Klogctl(sysSyslogReadAll, buf)
	if err != nil {
		return nil, fmt.Errorf("control: %w", err)
	}
	return buf[:n], nil
}

// tryIOMMUGroups reads the IOMMU group of each PCI device and the group's
// type, for judgeIOMMUGroups. A device without a group does DMA to any
// address; a group of type DMA-FQ flushes the IOMMU's cache late, and one
// of type identity does not translate at all.
func tryIOMMUGroups() error {
	devices, err := os.ReadDir("/sys/bus/pci/devices")
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	types := map[string]string{}
	for _, d := range devices {
		data, err := os.ReadFile("/sys/bus/pci/devices/" + d.Name() + "/iommu_group/type")
		switch {
		case errors.Is(err, fs.ErrNotExist):
			types[d.Name()] = ""
		case err != nil:
			return fmt.Errorf("control: %w", err)
		default:
			types[d.Name()] = strings.TrimSpace(string(data))
		}
	}
	return judgeIOMMUGroups(types)
}

// Core scheduling, from include/uapi/linux/prctl.h.
const (
	prSchedCore    = 62
	prSchedCoreGet = 0
)

// trySchedCore asks for the core scheduling cookie of this thread. The
// Shared pool needs core scheduling (ADR 0010). Without SCHED_CORE, prctl
// gives EINVAL. With it, a machine without SMT, such as QEMU's single CPU,
// gives ENODEV before anything else (sched_core_share_pid), which also
// shows that the code is there.
func trySchedCore() error {
	var cookie uint64
	_, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, prSchedCore, prSchedCoreGet, 0, 0,
		uintptr(unsafe.Pointer(&cookie)), 0)
	if e == 0 || e == syscall.ENODEV {
		return nil
	}
	return fmt.Errorf("got %w", e)
}
