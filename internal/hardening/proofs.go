// Package hardening lists the proofs of the Host hardening: for each item,
// a try of the dangerous thing that must fail on the running kernel. An
// item is a kernel option, a sysctl or a kernel command line parameter
// (docs/adr/0011-hardening-proofs.md). Every item has a proof, or an
// exception that says why it has none; the coverage test holds the lists
// to the files.
package hardening

import "fmt"

// A Proof tries one dangerous thing and must see it fail. Name is also its
// key in the run map of run_linux.go, which holds the code.
type Proof struct {
	Name   string
	Covers []string
}

// An Exception is an item without a proof, and why.
type Exception struct {
	reason string
}

// NotHardening is an item that the Host needs to work, not to be safe.
func NotHardening(reason string) Exception { return Exception{reason} }

// NoProof is hardening that no test on the Host can try, such as a fix that
// only matters when the kernel hits a bug. Say what checks it instead.
func NoProof(reason string) Exception { return Exception{reason} }

// Pending is hardening whose proof an open issue adds. #87 replaces every
// Pending and then deletes this function.
func Pending(issue int) Exception { return Exception{fmt.Sprintf("pending #%d", issue)} }

// Proofs is the table of proofs. Each name says the try and the expected
// failure; the code is in run_linux_amd64.go.
var Proofs = []Proof{
	{Name: "finit_module -> ENOSYS", Covers: []string{"CONFIG_MODULES"}},
	{Name: "int 0x80 -> SIGSEGV", Covers: []string{"CONFIG_IA32_EMULATION"}},
	{Name: "syslog as non-root -> EPERM", Covers: []string{"kernel.dmesg_restrict"}},
	{Name: "kexec_load -> ENOSYS", Covers: []string{"CONFIG_KEXEC"}},
	{Name: "kexec_file_load -> ENOSYS", Covers: []string{"CONFIG_KEXEC_FILE"}},
	{Name: "io_uring_setup -> ENOSYS", Covers: []string{"CONFIG_IO_URING"}},
	{Name: "bpf -> ENOSYS", Covers: []string{"CONFIG_BPF_SYSCALL"}},
	{Name: "swapon -> ENOSYS", Covers: []string{"CONFIG_SWAP"}},
	{Name: "call vsyscall page -> SIGSEGV", Covers: []string{"CONFIG_LEGACY_VSYSCALL_NONE"}},
	{Name: "open char 1:1 (mem) -> ENXIO", Covers: []string{"CONFIG_DEVMEM"}},
	{Name: "open char 1:4 (port) -> ENXIO", Covers: []string{"CONFIG_DEVPORT"}},
	{Name: "/proc/kcore -> ENOENT", Covers: []string{"CONFIG_PROC_KCORE"}},
	{Name: "/proc/bootconfig -> ENOENT", Covers: []string{"CONFIG_BOOT_CONFIG"}},
	{Name: "mount debugfs -> ENODEV", Covers: []string{"CONFIG_DEBUG_FS", "CONFIG_BLK_DEV_IO_TRACE"}},
	{Name: "/sys/kernel/kexec_loaded -> ENOENT", Covers: []string{"CONFIG_KEXEC_CORE", "CONFIG_CRASH_DUMP"}},
	{Name: "/sys/power/disk -> ENOENT", Covers: []string{"CONFIG_HIBERNATION"}},
	{Name: "/sys/firmware/efi/runtime-map -> ENOENT", Covers: []string{"CONFIG_EFI_RUNTIME_MAP"}},
	{Name: "/sys/module/kvm_amd -> ENOENT", Covers: []string{"CONFIG_KVM_AMD"}},
	{Name: "microcode reload file -> ENOENT", Covers: []string{"CONFIG_MICROCODE_LATE_LOADING"}},
	{Name: "active security modules are capability, lockdown and yama", Covers: []string{
		"CONFIG_LSM", "CONFIG_SECURITY_SELINUX", "CONFIG_SECURITY_LOCKDOWN_LSM", "CONFIG_SECURITY_YAMA",
	}},
	{Name: "/proc/cgroups lists no memory or cpuset", Covers: []string{"CONFIG_MEMCG_V1", "CONFIG_CPUSETS_V1"}},
	{Name: "/proc/kallsyms as root shows no address", Covers: []string{"kernel.kptr_restrict"}},
	{Name: "brk and mmap differ between processes", Covers: []string{"kernel.randomize_va_space"}},
	{Name: "iptables getsockopt as root -> ENOPROTOOPT", Covers: []string{"CONFIG_IP_NF_IPTABLES_LEGACY"}},
	{Name: "ip6tables getsockopt as root -> ENOPROTOOPT", Covers: []string{"CONFIG_IP6_NF_IPTABLES_LEGACY"}},
	{Name: "bind [::1] in a new network namespace as root -> EADDRNOTAVAIL", Covers: []string{"cmdline:ipv6.disable_ipv6=1"}},
	{Name: "KVM_SMI on a vCPU -> ENOTTY", Covers: []string{"CONFIG_KVM_SMM"}},
	{Name: "KVM_XEN_HVM_CONFIG on a VM -> ENOTTY", Covers: []string{"CONFIG_KVM_XEN"}},
	{Name: "KVM_GET_SUPPORTED_HV_CPUID -> EINVAL", Covers: []string{"CONFIG_KVM_HYPERV"}},
	{Name: "KVM_GET_SUPPORTED_CPUID has no VMX or SVM", Covers: []string{"cmdline:kvm_intel.nested=0"}},
	{Name: "/proc/filesystems lists no tracefs", Covers: []string{"CONFIG_TRACING", "CONFIG_FTRACE"}},
	{Name: "/sys/bus/event_source/devices/kprobe -> ENOENT", Covers: []string{"CONFIG_FTRACE"}},
	{Name: "/proc/cgroups lists no v1-only controller", Covers: []string{
		"CONFIG_CGROUP_DEBUG", "CONFIG_CGROUP_DEVICE", "CONFIG_CGROUP_FREEZER",
		"CONFIG_CGROUP_NET_CLASSID", "CONFIG_CGROUP_NET_PRIO", "CONFIG_NET_CLS_CGROUP",
	}},
	{Name: "iopl(3) as root -> EPERM", Covers: []string{"CONFIG_SECURITY_LOCKDOWN_LSM"}},
	{Name: "MSR write as root -> EPERM", Covers: []string{"CONFIG_SECURITY_LOCKDOWN_LSM"}},
	{Name: "PCI config write as root -> EPERM", Covers: []string{"CONFIG_SECURITY_LOCKDOWN_LSM"}},
	{Name: "perf REGS_INTR as root -> EPERM", Covers: []string{"CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY"}},
	{Name: "hardware module parameter write as root -> EPERM", Covers: []string{"CONFIG_SECURITY_LOCKDOWN_LSM"}},
	{Name: "ptrace attach to own child as non-root -> EPERM", Covers: []string{"CONFIG_SECURITY_YAMA", "kernel.yama.ptrace_scope"}},
	{Name: "perf kernel event as non-root -> EACCES", Covers: []string{"kernel.perf_event_paranoid"}},
	{Name: "mmap at 0xF000 as non-root -> EPERM", Covers: []string{"CONFIG_DEFAULT_MMAP_MIN_ADDR", "vm.mmap_min_addr"}},
	{Name: "TIOCSTI as non-root -> EIO", Covers: []string{"CONFIG_LEGACY_TIOCSTI", "dev.tty.legacy_tiocsti"}},
	{Name: "TIOCSETD 8 as non-root -> EPERM", Covers: []string{"CONFIG_LDISC_AUTOLOAD", "dev.tty.ldisc_autoload"}},
	{Name: "follow a symlink of another user in a sticky folder -> EACCES", Covers: []string{"fs.protected_symlinks"}},
	{Name: "hard link to a file of another user that is not writable -> EPERM", Covers: []string{"fs.protected_hardlinks"}},
	{Name: "O_CREAT open of a file of another user in a sticky group folder -> EACCES", Covers: []string{"fs.protected_regular"}},
	{Name: "O_CREAT open of a FIFO of another user in a sticky group folder -> EACCES", Covers: []string{"fs.protected_fifos"}},
	{Name: "setuid from root -> not dumpable", Covers: []string{"fs.suid_dumpable"}},
	{Name: "clone(CLONE_NEWUSER) as non-root -> EINVAL", Covers: []string{"CONFIG_USER_NS"}},
}

// Exceptions holds every item without a proof. Hardening starts as
// Pending(87); a reason for NotHardening repeats rules.txt in short.
var Exceptions = map[string]Exception{
	"CONFIG_EFI":                             NotHardening("the Host is one EFI file that the firmware starts"),
	"CONFIG_EFI_STUB":                        NotHardening("the Host is one EFI file that the firmware starts"),
	"CONFIG_BLK_DEV_INITRD":                  NotHardening("the initramfs is built into the EFI file"),
	"CONFIG_EFIVAR_FS":                       NotHardening("Host updates write boot entries and BootNext"),
	"CONFIG_DEVTMPFS":                        NotHardening("fenice-init mounts devtmpfs on /dev"),
	"CONFIG_TMPFS":                           NotHardening("fenice-init copies the initramfs to a tmpfs"),
	"CONFIG_CMDLINE_BOOL":                    NotHardening("CMDLINE_OVERRIDE needs it; the override is the hardening"),
	"CONFIG_KVM":                             NotHardening("Firecracker needs /dev/kvm"),
	"CONFIG_KVM_INTEL":                       NotHardening("Firecracker needs /dev/kvm"),
	"CONFIG_KVM_IOAPIC":                      NotHardening("Firecracker needs the in-kernel interrupt controller and PIT"),
	"CONFIG_MEMCG":                           NotHardening("the jailer writes the memory controller"),
	"CONFIG_CPUSETS":                         NotHardening("the jailer pins VMs to cores"),
	"CONFIG_CGROUP_PIDS":                     NotHardening("the jailer writes the pids controller"),
	"CONFIG_X86_PKG_TEMP_THERMAL":            NotHardening("off only because nothing reads it; with MODULES off it would be built in"),
	"CONFIG_PANIC_TIMEOUT":                   NotHardening("how long to wait before the reboot after a panic"),
	"CONFIG_EXPERT":                          NotHardening("only makes IO_URING visible, so that it can be turned off"),
	"cmdline:console=ttyS0":                  NotHardening("the serial console of the QEMU Board"),
	"cmdline:panic=10":                       NotHardening("how long to wait before the reboot after a panic"),
	"kernel.panic":                           NotHardening("how long to wait before the reboot after a panic"),
	"kernel.ctrl-alt-del":                    NotHardening("keeps PID 1 in charge of a reboot from the keyboard; someone at the keyboard can still power off"),
	"CONFIG_STACKPROTECTOR_STRONG":           Pending(87),
	"CONFIG_CPU_MITIGATIONS":                 Pending(87),
	"CONFIG_MITIGATION_VMSCAPE":              Pending(87),
	"CONFIG_CMDLINE_OVERRIDE":                NoProof("only a boot loader can give a command line; make test boots with one and rejects the line the kernel prints for its unknown parameter"),
	"CONFIG_NETFILTER_XTABLES":               NoProof("x_tables has no interface of its own: without nftables (off) or the legacy socket interface (proved gone), nothing reaches it. check-kernel-config holds it"),
	"CONFIG_IP_NF_IPTABLES":                  NoProof("the xt matches and targets: without nftables (off) or the legacy socket interface (proved gone), nothing reaches it. check-kernel-config holds it"),
	"CONFIG_IP6_NF_IPTABLES":                 NoProof("the xt matches and targets: without nftables (off) or the legacy socket interface (proved gone), nothing reaches it. check-kernel-config holds it"),
	"CONFIG_EFI_HANDOVER_PROTOCOL":           Pending(87),
	"CONFIG_EFI_MIXED":                       Pending(87),
	"CONFIG_ACPI_TABLE_UPGRADE":              Pending(87),
	"CONFIG_INTEL_IOMMU":                     Pending(87),
	"CONFIG_INTEL_IOMMU_DEFAULT_ON":          Pending(87),
	"CONFIG_IOMMU_DEFAULT_DMA_STRICT":        Pending(87),
	"CONFIG_IRQ_REMAP":                       Pending(87),
	"CONFIG_EFI_DISABLE_PCI_DMA":             Pending(87),
	"CONFIG_INIT_ON_ALLOC_DEFAULT_ON":        Pending(87),
	"CONFIG_INIT_ON_FREE_DEFAULT_ON":         Pending(87),
	"CONFIG_SLAB_MERGE_DEFAULT":              Pending(87),
	"CONFIG_RANDOMIZE_KSTACK_OFFSET_DEFAULT": Pending(87),
	"CONFIG_HARDENED_USERCOPY":               Pending(87),
	"CONFIG_INTEGRITY":                       NoProof("without IMA, EVM or signature checks nothing on the Host reaches it, and it has no file to look for; check-kernel-config holds it"),
	"CONFIG_SECURITY_LOCKDOWN_LSM_EARLY":     NoProof("it starts lockdown earlier in the boot and keeps lsm= from dropping it; nothing in the running kernel shows either, so check-kernel-config holds it"),
	"CONFIG_MAGIC_SYSRQ_DEFAULT_ENABLE":      Pending(87),
	"CONFIG_MAGIC_SYSRQ_SERIAL":              Pending(87),
	"CONFIG_PANIC_ON_OOPS":                   Pending(87),
	"CONFIG_MICROCODE":                       Pending(87),
	"cmdline:noinitrd":                       NoProof("only a boot loader can give an initrd; make test boots with one and rejects the RAMDISK: line the kernel prints when it takes it"),
	"kernel.sysrq":                           Pending(87),
	"kernel.panic_on_oops":                   Pending(87),
	"vm.mmap_rnd_bits":                       NoProof("32 bits of randomness instead of 28 shows only over many samples, and the address range a sample may fall in depends on the stack limit and more; the brk and mmap proof shows that mmap moves"),
	"user.max_user_namespaces":               NoProof("USER_NS is off, so the kernel never reads it; the clone proof covers USER_NS"),
	"net.ipv4.conf.all.accept_redirects":     Pending(87),
	"net.ipv4.conf.default.accept_redirects": Pending(87),
	"net.ipv6.conf.all.disable_ipv6":         NoProof("the ipv6 field of the health line checks it: after the uplink is up, /proc/net/if_inet6 must be empty. The command line parameter disables the Host's devices too, so only both together fail it"),
	"net.ipv6.conf.default.disable_ipv6":     NoProof("it reaches only devices made after boot, such as the TAP devices of Firecracker; TUN is off, so the Host makes none yet. Give it a proof when TUN comes"),
}
