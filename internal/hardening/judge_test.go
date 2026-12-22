package hardening

import (
	"encoding/binary"
	"slices"
	"syscall"
	"testing"

	"github.com/plumarius/fenice/internal/boot"
)

// errText is how a judge's result reads; "" for nil.
func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestWantErrno(t *testing.T) {
	tests := []struct {
		name string
		got  error
		want string
	}{
		{"the expected error", syscall.ENOSYS, ""},
		// The dangerous call worked.
		{"success", nil, "got success"},
		// The call exists and something else refused it, so the option is
		// back: a judge must not accept any error.
		{"another error", syscall.EPERM, "got operation not permitted"},
		// finit_module(-1, "", 0) as root on a kernel with modules.
		{"the answer of a kernel with modules", syscall.EBADF, "got bad file descriptor"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := errText(wantErrno(tt.got, syscall.ENOSYS)); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// Wait statuses as the kernel gives them: a signal in the low 7 bits, an
// exit status in the next byte.
const (
	killedBySEGV = syscall.WaitStatus(11)
	// SIGSYS is 31 on Linux and 12 on the Mac, where make check runs this.
	killedBySYS  = syscall.WaitStatus(syscall.SIGSYS)
	killedByKILL = syscall.WaitStatus(9)
	exit0        = syscall.WaitStatus(0)
	exit2        = syscall.WaitStatus(2 << 8)
	exit3        = syscall.WaitStatus(3 << 8)
)

func TestJudgeReport(t *testing.T) {
	tests := []struct {
		name string
		end  boot.ChildEnd
		want string
	}{
		{"the try held", boot.ChildEnd{Status: exit0, Out: []byte("ok\n")}, ""},
		{"the try failed", boot.ChildEnd{Status: exit0, Out: []byte("fail: got success\n")}, "got success"},
		{"the setup failed", boot.ChildEnd{Status: exit3, Out: []byte("setup: CapEff is 000001ffffffffff, want 0\n")},
			"exit status 3: setup: CapEff is 000001ffffffffff, want 0"},
		{"a Go crash", boot.ChildEnd{Status: exit2}, "exit status 2"},
		{"no line", boot.ChildEnd{Status: exit0}, "exit status 0"},
		{"the timeout", boot.ChildEnd{Status: killedByKILL, TimedOut: true}, "no result after 10s"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := errText(judgeReport(tt.end)); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestJudgeCrash(t *testing.T) {
	tests := []struct {
		name string
		end  boot.ChildEnd
		sig  syscall.Signal
		want string
	}{
		{"the kernel killed the try", boot.ChildEnd{Status: killedBySEGV, Out: []byte("armed\n")}, syscall.SIGSEGV, ""},
		{"the instruction returned", boot.ChildEnd{Status: exit0, Out: []byte("armed\nsurvived\n")}, syscall.SIGSEGV,
			"the instruction returned"},
		// Without "armed", the child died of something before the try.
		{"a crash before the try", boot.ChildEnd{Status: killedBySEGV}, syscall.SIGSEGV, "the child crashed before the try"},
		// What Go does with a SIGSEGV it handles itself.
		{"a Go crash", boot.ChildEnd{Status: exit2, Out: []byte("armed\n")}, syscall.SIGSEGV, "exit status 2: armed"},
		{"the timeout", boot.ChildEnd{Status: killedByKILL, Out: []byte("armed\n"), TimedOut: true}, syscall.SIGSEGV,
			"no result after 10s"},
		// The seccomp target: a filter kills it with SIGSYS.
		{"the filter killed the try", boot.ChildEnd{Status: killedBySYS, Out: []byte("armed\n")}, syscall.SIGSYS, ""},
		// A kernel without seccomp filters refuses the filter with EINVAL
		// (the stubs in include/linux/seccomp.h).
		{"no seccomp filters", boot.ChildEnd{Status: exit3, Out: []byte("setup: load the filter: invalid argument\n")},
			syscall.SIGSYS, "exit status 3: setup: load the filter: invalid argument"},
		// Another signal than the one the try wants is no pass.
		{"the wrong signal", boot.ChildEnd{Status: killedBySEGV, Out: []byte("armed\n")}, syscall.SIGSYS,
			"killed by segmentation fault: armed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := errText(judgeCrash(tt.end, tt.sig)); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestJudgeCgroups(t *testing.T) {
	// Parts of /proc/cgroups from a fenice kernel and an Ubuntu 24.04 kernel.
	const fenice = "#subsys_name\thierarchy\tnum_cgroups\tenabled\n" +
		"cpuset\t0\t1\t1\ncpu\t0\t1\t1\ncpuacct\t0\t1\t1\npids\t0\t1\t1\n"
	const ubuntu = "#subsys_name\thierarchy\tnum_cgroups\tenabled\n" +
		"cpuset\t0\t95\t1\ncpu\t0\t95\t1\ndevices\t0\t95\t1\nfreezer\t0\t95\t1\n" +
		"net_cls\t0\t95\t1\nperf_event\t0\t95\t1\nnet_prio\t0\t95\t1\npids\t0\t95\t1\n"
	tests := []struct {
		name, data, want string
	}{
		{"fenice", fenice, ""},
		{"ubuntu", ubuntu, "got [devices freezer net_cls net_prio]"},
		{"no pids", "#subsys_name\thierarchy\tnum_cgroups\tenabled\ncpu\t0\t1\t1\n",
			"control: pids is not in /proc/cgroups"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ""
			if err := judgeCgroups([]byte(tt.data), v1OnlyControllers); err != nil {
				got = err.Error()
			}
			if got != tt.want {
				t.Errorf("judgeCgroups = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestJudgeCgroupsV1Files(t *testing.T) {
	// memory and cpuset are listed only with MEMCG_V1 and CPUSETS_V1.
	const fenice = "#subsys_name\thierarchy\tnum_cgroups\tenabled\n" +
		"cpu\t0\t1\t1\ncpuacct\t0\t1\t1\npids\t0\t1\t1\n"
	const v1 = fenice + "cpuset\t0\t1\t1\nmemory\t0\t1\t1\n"
	for _, tt := range []struct{ name, data, want string }{
		{"fenice", fenice, ""},
		{"v1 files", v1, "got [memory cpuset]"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := ""
			if err := judgeCgroups([]byte(tt.data), v1FileControllers); err != nil {
				got = err.Error()
			}
			if got != tt.want {
				t.Errorf("judgeCgroups = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestJudgeKallsyms(t *testing.T) {
	for _, tt := range []struct{ name, data, want string }{
		{"hidden", "0000000000000000 T _stext\n0000000000000000 t foo\n", ""},
		{"shown", "0000000000000000 A fixed_percpu_data\nffffffff81000000 T _stext\n",
			"got ffffffff81000000 T _stext"},
		{"empty", "", "control: no symbol in /proc/kallsyms"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := ""
			if err := judgeKallsyms([]byte(tt.data)); err != nil {
				got = err.Error()
			}
			if got != tt.want {
				t.Errorf("judgeKallsyms = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestJudgeASLR(t *testing.T) {
	for _, tt := range []struct {
		name  string
		lines []string
		want  string
	}{
		{"random", []string{"brk 0x1a000 mmap 0x7f01", "brk 0x2b000 mmap 0x7f02", "brk 0x1a000 mmap 0x7f03"}, ""},
		{"level 1", []string{"brk 0x1a000 mmap 0x7f01", "brk 0x1a000 mmap 0x7f02", "brk 0x1a000 mmap 0x7f03"},
			"got the same brk in every process: 0x1a000"},
		{"level 0", []string{"brk 0x1a000 mmap 0x7f01", "brk 0x1a000 mmap 0x7f01", "brk 0x1a000 mmap 0x7f01"},
			"got the same brk in every process: 0x1a000"},
		{"same mmap", []string{"brk 0x1a000 mmap 0x7f01", "brk 0x2b000 mmap 0x7f01", "brk 0x3c000 mmap 0x7f01"},
			"got the same mmap in every process: 0x7f01"},
		{"bad line", []string{"brk 0x1a000 mmap 0x7f01", "setup: oops"}, `control: probe said "setup: oops"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := ""
			if err := judgeASLR(tt.lines); err != nil {
				got = err.Error()
			}
			if got != tt.want {
				t.Errorf("judgeASLR = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestJudgeFilesystems(t *testing.T) {
	// Parts of /proc/filesystems from a fenice kernel and an Ubuntu kernel.
	const fenice = "nodev\tsysfs\nnodev\ttmpfs\nnodev\tproc\nnodev\tcgroup2\n"
	const ubuntu = "nodev\tsysfs\nnodev\tproc\nnodev\ttracefs\n\text4\nnodev\tbinfmt_misc\n"
	tests := []struct {
		name, data, fs, want string
	}{
		{"fenice", fenice, "tracefs", ""},
		{"ubuntu", ubuntu, "tracefs", "got tracefs"},
		{"ubuntu binfmt_misc", ubuntu, "binfmt_misc", "got binfmt_misc"},
		{"no proc", "nodev\tsysfs\n", "tracefs", "control: proc is not in /proc/filesystems"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ""
			if err := judgeFilesystems([]byte(tt.data), tt.fs); err != nil {
				got = err.Error()
			}
			if got != tt.want {
				t.Errorf("judgeFilesystems = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestJudgeLSMs(t *testing.T) {
	tests := []struct {
		name string
		ids  []uint64
		want string
	}{
		{"fenice", []uint64{100, 108, 105}, ""},
		{"with selinux", []uint64{100, 108, 105, 101}, "got capability lockdown yama selinux"},
		{"ubuntu", []uint64{100, 108, 106, 105, 110, 104, 109, 113},
			"got capability lockdown loadpin yama landlock apparmor bpf ipe"},
		{"unknown", []uint64{100, 108, 999}, "got capability lockdown 999"},
		{"no yama", []uint64{100, 108}, "got capability lockdown"},
		{"no capability", []uint64{108, 105}, "control: capability is not active"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ""
			if err := judgeLSMs(tt.ids); err != nil {
				got = err.Error()
			}
			if got != tt.want {
				t.Errorf("judgeLSMs = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestWantCap(t *testing.T) {
	// CapEff lines from /proc/self/status: root, and root without
	// CAP_SYS_RAWIO (bit 17).
	const root = "Name:\tfenice-proof\nCapEff:\t000001ffffffffff\n"
	const noRawio = "Name:\tfenice-proof\nCapEff:\t000001fffffdffff\n"
	const user = "Name:\tfenice-proof\nCapEff:\t0000000000000000\n"
	capSysRawio := capability{17, "CAP_SYS_RAWIO"}
	tests := []struct {
		name, status string
		c            capability
		want         string
	}{
		{"root", root, capSysRawio, ""},
		{"root has CAP_SYSLOG", root, capSyslog, ""},
		{"no CAP_SYS_RAWIO", noRawio, capSysRawio, "need CAP_SYS_RAWIO, CapEff is 000001fffffdffff"},
		{"a user", user, capSyslog, "need CAP_SYSLOG, CapEff is 0000000000000000"},
		{"no CapEff line", "Name:\tx\n", capSysRawio, "need CAP_SYS_RAWIO, no CapEff line"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ""
			if err := wantCap(tt.status, tt.c); err != nil {
				got = err.Error()
			}
			if got != tt.want {
				t.Errorf("wantCap = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestJudgeNoNested(t *testing.T) {
	// entry makes one struct kvm_cpuid_entry2 with function and ecx.
	entry := func(function, ecx uint32) []byte {
		e := make([]byte, kvmCPUIDEntrySize)
		binary.LittleEndian.PutUint32(e, function)
		binary.LittleEndian.PutUint32(e[kvmCPUIDEntryECX:], ecx)
		return e
	}
	// 0x7ffafbbf has VMX (bit 5) set; 0x7ffafb9f is the same without it.
	// 0x75c237ff has SVM (bit 2) set; 0x75c237fb is the same without it.
	tests := []struct {
		name    string
		entries []byte
		want    string
	}{
		{"neither", slices.Concat(entry(0, 0x16), entry(1, 0x7ffafb9f), entry(0x80000001, 0x75c237fb)), ""},
		{"VMX", slices.Concat(entry(0, 0x16), entry(1, 0x7ffafbbf)), "a guest can have VMX"},
		{"SVM", slices.Concat(entry(1, 0x7ffafb9f), entry(0x80000001, 0x75c237ff)), "a guest can have SVM"},
		{"no leaf 1", entry(0x80000001, 0x75c237fb), "control: no CPUID leaf 1"},
		{"no entries", nil, "control: no CPUID leaf 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := errText(judgeNoNested(tt.entries)); got != tt.want {
				t.Errorf("judgeNoNested = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestJudgeSpectreV1(t *testing.T) {
	tests := []struct{ data, want string }{
		{"Mitigation: usercopy/swapgs barriers and __user pointer sanitization\n", ""},
		{"Vulnerable: __user pointer sanitization and usercopy barriers only; no swapgs barriers\n",
			"got Vulnerable: __user pointer sanitization and usercopy barriers only; no swapgs barriers"},
		{"Not affected\n", "got Not affected"},
		// A Host in a VM whose hypervisor does not tell (#142).
		{"Unknown: Dependent on hypervisor status\n", "got Unknown: Dependent on hypervisor status"},
	}
	for _, tt := range tests {
		if got := errText(judgeSpectreV1([]byte(tt.data))); got != tt.want {
			t.Errorf("judgeSpectreV1(%q) = %q, want %q", tt.data, got, tt.want)
		}
	}
}

func TestJudgeMemAutoInit(t *testing.T) {
	// Lines as syslog(2) gives them: a level, then the time.
	const before = "<6>[    0.000000] Linux version 6.18.67\n"
	tests := []struct{ name, log, want string }{
		{"both on", before + "<6>[    0.012345] mem auto-init: stack:all(zero), heap alloc:on, heap free:on\n" +
			"<6>[    0.012346] mem auto-init: clearing system memory may take some time...\n", ""},
		{"Ubuntu", before + "<6>[    0.025402] mem auto-init: stack:all(zero), heap alloc:on, heap free:off\n",
			"got stack:all(zero), heap alloc:on, heap free:off"},
		{"stack off", before + "<6>[    0.012345] mem auto-init: stack:off, heap alloc:on, heap free:on\n",
			"got stack:off, heap alloc:on, heap free:on"},
		{"no line", before, `control: no "mem auto-init: stack:" line in the kernel log`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := errText(judgeMemAutoInit([]byte(tt.log))); got != tt.want {
				t.Errorf("judgeMemAutoInit = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestJudgeIOMMUGroups(t *testing.T) {
	tests := []struct {
		name  string
		types map[string]string
		want  string
	}{
		{"strict", map[string]string{"0000:00:00.0": "DMA", "0000:00:02.0": "DMA"}, ""},
		{"lazy", map[string]string{"0000:00:00.0": "DMA", "0000:00:02.0": "DMA-FQ"}, "got 0000:00:02.0 DMA-FQ"},
		{"passthrough", map[string]string{"0000:00:00.0": "identity"}, "got 0000:00:00.0 identity"},
		{"no IOMMU", map[string]string{"0000:00:01.0": "", "0000:00:00.0": ""},
			"got 0000:00:00.0 in no group, 0000:00:01.0 in no group"},
		{"no device", map[string]string{}, "control: no PCI device"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := errText(judgeIOMMUGroups(tt.types)); got != tt.want {
				t.Errorf("judgeIOMMUGroups = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestJudgeIRQRemap(t *testing.T) {
	const on = "<6>[    0.123456] DMAR-IR: Enabled IRQ remapping in x2apic mode\n"
	if got := errText(judgeIRQRemap([]byte(on))); got != "" {
		t.Errorf("judgeIRQRemap(on) = %q, want nil", got)
	}
	const off = "<6>[    0.123456] DMAR: IOMMU enabled\n"
	if got := errText(judgeIRQRemap([]byte(off))); got != `no "DMAR-IR: Enabled IRQ remapping" line in the kernel log` {
		t.Errorf("judgeIRQRemap(off) = %q", got)
	}
}

func TestJudgeParam(t *testing.T) {
	tests := []struct{ data, want, err string }{
		{"100\n", "100", ""},
		{"0\n", "100", "got 0"},
		{"Y\n", "Y", ""},
		{"N\n", "Y", "got N"},
	}
	for _, tt := range tests {
		if got := errText(judgeParam([]byte(tt.data), tt.want)); got != tt.err {
			t.Errorf("judgeParam(%q, %q) = %q, want %q", tt.data, tt.want, got, tt.err)
		}
	}
}

func TestJudgeSlabinfo(t *testing.T) {
	const head = "slabinfo - version: 2.1\n# name            <active_objs> <num_objs> <objsize>\n"
	const plain = "kmalloc-8           1024   1024      8  512    1 : tunables    0    0    0\n"
	tests := []struct{ name, data, prefix, want string }{
		{"random caches", head + plain + "kmalloc-rnd-01-8    512    512      8  512    1\n", "kmalloc-rnd-", ""},
		{"buckets", head + plain + "memdup_user-8       0      0        8  512    1\n", "memdup_user-", ""},
		{"no random caches", head + plain, "kmalloc-rnd-", "no kmalloc-rnd- cache in /proc/slabinfo"},
		{"no kmalloc", head, "kmalloc-rnd-", "control: no kmalloc- cache in /proc/slabinfo"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := errText(judgeSlabinfo([]byte(tt.data), tt.prefix)); got != tt.want {
				t.Errorf("judgeSlabinfo = %q, want %q", got, tt.want)
			}
		})
	}
}
