package hardening

// The judges: pure functions that read what a try did. No build tag, so
// their tests run on the Mac.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/plumarius/fenice/internal/boot"
)

// childTimeout is how long a proof child may run. QEMU without KVM is slow.
const childTimeout = 10 * time.Second

// The lines a proof child prints on its stdout.
const (
	lineOK       = "ok"       // the try held
	lineFail     = "fail: "   // the try did not hold; the reason follows
	lineArmed    = "armed"    // a crash child is about to do its try
	lineSurvived = "survived" // the crash try returned
)

// wantErrno is nil only when got is exactly want. Any other error means the
// call exists and something else refused it, so the hardening is gone.
func wantErrno(got error, want syscall.Errno) error {
	switch {
	case got == nil:
		return errors.New("got success")
	case errors.Is(got, want):
		return nil
	default:
		return fmt.Errorf("got %v", got)
	}
}

// judgeReport reads the end of a child that ran a try and printed "ok" or
// "fail: " and the reason.
func judgeReport(end boot.ChildEnd) error {
	if end.TimedOut {
		return fmt.Errorf("no result after %v", childTimeout)
	}
	out := strings.TrimSpace(string(end.Out))
	if end.Status.Exited() && end.Status.ExitStatus() == 0 {
		if out == lineOK {
			return nil
		}
		if reason, ok := strings.CutPrefix(out, lineFail); ok {
			return errors.New(reason)
		}
	}
	return describe(end)
}

// judgeCrash reads the end of a child whose try the kernel must kill with
// sig: SIGSEGV for a mustCrash try, SIGSYS for a seccomp filter. The child
// prints "armed" just before the try, so a crash of its own before that
// never counts.
func judgeCrash(end boot.ChildEnd, sig syscall.Signal) error {
	if end.TimedOut {
		return fmt.Errorf("no result after %v", childTimeout)
	}
	lines := strings.Fields(string(end.Out))
	switch {
	case end.Status.Signaled() && end.Status.Signal() == sig:
		if len(lines) == 1 && lines[0] == lineArmed {
			return nil
		}
		return errors.New("the child crashed before the try")
	case len(lines) == 2 && lines[1] == lineSurvived:
		return errors.New("the instruction returned")
	}
	return describe(end)
}

// describe says how a child ended, with what it printed.
func describe(end boot.ChildEnd) error {
	how := fmt.Sprintf("exit status %d", end.Status.ExitStatus())
	if end.Status.Signaled() {
		how = "killed by " + end.Status.Signal().String()
	}
	if out := strings.TrimSpace(string(end.Out)); out != "" {
		return errors.New(how + ": " + out)
	}
	return errors.New(how)
}

// v1OnlyControllers are the cgroup controllers that exist only for cgroup
// v1. NET_CLS_CGROUP turns on net_cls.
var v1OnlyControllers = []string{"debug", "devices", "freezer", "net_cls", "net_prio"}

// v1FileControllers are the controllers that the jailer needs, which list
// in /proc/cgroups only with their cgroup v1 files: MEMCG_V1 and
// CPUSETS_V1.
var v1FileControllers = []string{"memory", "cpuset"}

// judgeCgroups reads /proc/cgroups and wants none of the controllers
// unwanted there. In Linux 6.18 it lists each controller that has cgroup v1
// files (cgroup1_subsys_absent). pids is the control: it has v1 files and
// the jailer needs it.
func judgeCgroups(data []byte, unwanted []string) error {
	listed := map[string]bool{}
	lines := bufio.NewScanner(bytes.NewReader(data))
	for lines.Scan() {
		name, _, _ := bytes.Cut(lines.Bytes(), []byte("\t"))
		listed[string(name)] = true
	}
	if !listed["pids"] {
		return errors.New("control: pids is not in /proc/cgroups")
	}
	var found []string
	for _, c := range unwanted {
		if listed[c] {
			found = append(found, c)
		}
	}
	if len(found) > 0 {
		return fmt.Errorf("got %v", found)
	}
	return nil
}

// judgeKallsyms reads the start of /proc/kallsyms, as root. With
// kernel.kptr_restrict=2 every address is zero, also for CAP_SYSLOG.
func judgeKallsyms(data []byte) error {
	lines := bufio.NewScanner(bytes.NewReader(data))
	n := 0
	for lines.Scan() {
		addr, _, _ := strings.Cut(lines.Text(), " ")
		if strings.Trim(addr, "0") != "" {
			return errors.New("got " + lines.Text())
		}
		n++
	}
	if n == 0 {
		return errors.New("control: no symbol in /proc/kallsyms")
	}
	return nil
}

// judgeASLR reads the lines of the address probes, "brk X mmap Y", one
// per process. kernel.randomize_va_space=2 moves brk too; at 1 only mmap
// and the stack move. brk moves within 1 GiB, so two processes get the same
// brk once in 2^18 boots; three processes all the same, never.
func judgeASLR(lines []string) error {
	brks := map[string]bool{}
	mmaps := map[string]bool{}
	var brk, mmap string
	for _, line := range lines {
		if _, err := fmt.Sscanf(line, "brk %s mmap %s", &brk, &mmap); err != nil {
			return fmt.Errorf("control: probe said %q", line)
		}
		brks[brk] = true
		mmaps[mmap] = true
	}
	switch {
	case len(brks) == 1:
		return errors.New("got the same brk in every process: " + brk)
	case len(mmaps) == 1:
		return errors.New("got the same mmap in every process: " + mmap)
	}
	return nil
}

// judgeFilesystems reads /proc/filesystems, which lists every file system
// type the kernel knows, one per line: "nodev", a tab, and the name, and
// wants fs not to be there. A type that is not built is not listed. proc is
// the control.
func judgeFilesystems(data []byte, fs string) error {
	listed := map[string]bool{}
	lines := bufio.NewScanner(bytes.NewReader(data))
	for lines.Scan() {
		_, name, _ := bytes.Cut(lines.Bytes(), []byte("\t"))
		listed[string(name)] = true
	}
	if !listed["proc"] {
		return errors.New("control: proc is not in /proc/filesystems")
	}
	if listed[fs] {
		return errors.New("got " + fs)
	}
	return nil
}

// lsmNames are the security modules by their LSM_ID_ number
// (include/uapi/linux/lsm.h).
var lsmNames = map[uint64]string{
	100: "capability", 101: "selinux", 102: "smack", 103: "tomoyo", 104: "apparmor",
	105: "yama", 106: "loadpin", 107: "safesetid", 108: "lockdown", 109: "bpf",
	110: "landlock", 111: "ima", 112: "evm", 113: "ipe",
}

// judgeLSMs wants the active security modules, as lsm_list_modules gives
// their ids, to be capability, lockdown and yama, and no other.
// Capability is always active, so it is the control.
func judgeLSMs(ids []uint64) error {
	active := map[string]bool{}
	var names []string
	for _, id := range ids {
		name, ok := lsmNames[id]
		if !ok {
			name = strconv.FormatUint(id, 10)
		}
		active[name] = true
		names = append(names, name)
	}
	if !active["capability"] {
		return errors.New("control: capability is not active")
	}
	if len(ids) != 3 || !active["lockdown"] || !active["yama"] {
		return errors.New("got " + strings.Join(names, " "))
	}
	return nil
}

// A capability is a bit of a capability set, and its name.
type capability struct {
	bit  uint
	name string
}

var capSyslog = capability{34, "CAP_SYSLOG"}

// wantCap is nil when the CapEff line of a /proc/self/status text has c. A
// try checks it first when the hardening refuses only processes without
// c, or gives the same error as a missing c: else the proof would hold for
// the wrong reason, such as in make check, which does not run as root.
func wantCap(status string, c capability) error {
	for line := range strings.Lines(status) {
		value, ok := strings.CutPrefix(line, "CapEff:")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		caps, err := strconv.ParseUint(value, 16, 64)
		if err != nil {
			return fmt.Errorf("need %s, CapEff is %q: %w", c.name, value, err)
		}
		if caps&(1<<c.bit) == 0 {
			return fmt.Errorf("need %s, CapEff is %s", c.name, value)
		}
		return nil
	}
	return fmt.Errorf("need %s, no CapEff line", c.name)
}

// struct kvm_cpuid_entry2 from arch/x86/include/uapi/asm/kvm.h: function,
// index, flags, eax, ebx, ecx, edx and 3 words of padding.
const (
	kvmCPUIDEntrySize = 40
	kvmCPUIDEntryECX  = 20     // the offset of ecx
	cpuidECXVMX       = 1 << 5 // leaf 1: Intel's VMX
	cpuidECXSVM       = 1 << 2 // leaf 0x80000001: AMD's SVM
)

// judgeNoNested reads the entries of KVM_GET_SUPPORTED_CPUID and wants
// neither VMX (leaf 1) nor SVM (leaf 0x80000001) in ECX: a guest with one
// of them could run VMs of its own. Leaf 1 must be there.
func judgeNoNested(entries []byte) error {
	sawLeaf1 := false
	for e := entries; len(e) >= kvmCPUIDEntrySize; e = e[kvmCPUIDEntrySize:] {
		ecx := binary.LittleEndian.Uint32(e[kvmCPUIDEntryECX:])
		switch binary.LittleEndian.Uint32(e) {
		case 1:
			sawLeaf1 = true
			if ecx&cpuidECXVMX != 0 {
				return errors.New("a guest can have VMX")
			}
		case 0x80000001:
			if ecx&cpuidECXSVM != 0 {
				return errors.New("a guest can have SVM")
			}
		}
	}
	if !sawLeaf1 {
		return errors.New("control: no CPUID leaf 1")
	}
	return nil
}

// judgeSpectreV1 reads /sys/devices/system/cpu/vulnerabilities/spectre_v1
// and wants the kernel's mitigation. "Not affected" proves nothing, so it
// fails too.
func judgeSpectreV1(data []byte) error {
	line := strings.TrimSpace(string(data))
	if !strings.HasPrefix(line, "Mitigation: ") {
		return errors.New("got " + line)
	}
	return nil
}

// judgeMemAutoInit reads the kernel log and wants "stack:all(zero), heap
// alloc:on, heap free:on" in its "mem auto-init: " line. The kernel writes
// the stack part from the config it was built with (report_meminit() in
// mm/mm_init.c, 6.18.67), and the heap parts from the state of this boot.
func judgeMemAutoInit(log []byte) error {
	const prefix = "mem auto-init: stack:"
	for line := range strings.Lines(string(log)) {
		_, after, ok := strings.Cut(line, prefix)
		if !ok {
			continue
		}
		got := "stack:" + strings.TrimSpace(after)
		if got != "stack:all(zero), heap alloc:on, heap free:on" {
			return errors.New("got " + got)
		}
		return nil
	}
	return errors.New("control: no \"" + prefix + "\" line in the kernel log")
}

// judgeIRQRemap reads the kernel log and wants the line with which the
// Intel IOMMU driver turns on interrupt remapping.
func judgeIRQRemap(log []byte) error {
	if !bytes.Contains(log, []byte("DMAR-IR: Enabled IRQ remapping in ")) {
		return errors.New(`no "DMAR-IR: Enabled IRQ remapping" line in the kernel log`)
	}
	return nil
}

// judgeIOMMUGroups reads the IOMMU group type of each PCI device, "" for a
// device in no group, and wants DMA for every one. No device at all means
// no IOMMU, such as when the firmware turns VT-d off.
func judgeIOMMUGroups(types map[string]string) error {
	if len(types) == 0 {
		return errors.New("control: no PCI device")
	}
	var bad []string
	for _, dev := range slices.Sorted(maps.Keys(types)) {
		switch t := types[dev]; t {
		case "DMA":
		case "":
			bad = append(bad, dev+" in no group")
		default:
			bad = append(bad, dev+" "+t)
		}
	}
	if bad != nil {
		return errors.New("got " + strings.Join(bad, ", "))
	}
	return nil
}

// judgeParam reads a file of /sys/module/*/parameters or /proc/sys and
// wants its value.
func judgeParam(data []byte, want string) error {
	if got := strings.TrimSpace(string(data)); got != want {
		return errors.New("got " + got)
	}
	return nil
}

// judgeSlabinfo reads /proc/slabinfo and wants a cache whose name starts
// with prefix. The kmalloc caches are always there.
func judgeSlabinfo(data []byte, prefix string) error {
	var kmalloc bool
	for line := range strings.Lines(string(data)) {
		name, _, _ := strings.Cut(line, " ")
		if strings.HasPrefix(name, prefix) {
			return nil
		}
		kmalloc = kmalloc || strings.HasPrefix(name, "kmalloc-")
	}
	if !kmalloc {
		return errors.New("control: no kmalloc- cache in /proc/slabinfo")
	}
	return errors.New("no " + prefix + " cache in /proc/slabinfo")
}
