// Package hardening lists the proofs of the Host hardening: for each item,
// a try of the dangerous thing that must fail on the running kernel. An
// item is a kernel option, a sysctl or a kernel command line parameter
// (docs/adr/0011-hardening-proofs.md). Every item has a proof, or an
// exception that says why it has none; the coverage test holds the lists
// to the files.
package hardening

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

// Proofs is the table of proofs. Each name says the try and the expected
// failure; the code is in run_linux_amd64.go.
var Proofs = []Proof{
	{Name: "finit_module -> ENOSYS", Covers: []string{"CONFIG_MODULES"}},
	{Name: "int 0x80 -> SIGSEGV", Covers: []string{"CONFIG_IA32_EMULATION"}},
	{Name: "syslog as non-root -> EPERM", Covers: []string{"kernel.dmesg_restrict", "CONFIG_SECURITY_DMESG_RESTRICT"}},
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
	{Name: "PCI config write as root -> EPERM", Covers: []string{"CONFIG_SECURITY_LOCKDOWN_LSM"}},
	{Name: "perf REGS_INTR as root -> EPERM", Covers: []string{"CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY"}},
	{Name: "hardware module parameter write as root -> EPERM", Covers: []string{"CONFIG_SECURITY_LOCKDOWN_LSM"}},
	{Name: "ptrace attach to own child as root -> EPERM", Covers: []string{"kernel.yama.ptrace_scope"}},
	{Name: "prctl PR_SCHED_CORE_GET is there", Covers: []string{"CONFIG_SCHED_CORE"}},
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
	{Name: "spectre_v1 file says Mitigation", Covers: []string{"CONFIG_CPU_MITIGATIONS"}},
	{Name: "every PCI device is in an IOMMU group of type DMA", Covers: []string{"CONFIG_INTEL_IOMMU", "CONFIG_INTEL_IOMMU_DEFAULT_ON", "CONFIG_IOMMU_DEFAULT_DMA_STRICT"}},
	{Name: "kernel log says DMAR-IR: Enabled IRQ remapping", Covers: []string{"CONFIG_IRQ_REMAP"}},
	{Name: "io_setup -> ENOSYS", Covers: []string{"CONFIG_AIO"}},
	{Name: "rseq -> ENOSYS", Covers: []string{"CONFIG_RSEQ"}},
	{Name: "cachestat -> ENOSYS", Covers: []string{"CONFIG_CACHESTAT_SYSCALL"}},
	{Name: "modify_ldt -> ENOSYS", Covers: []string{"CONFIG_MODIFY_LDT_SYSCALL", "CONFIG_X86_16BIT"}},
	{Name: "iopl(3) as root -> ENOSYS", Covers: []string{"CONFIG_X86_IOPL_IOPERM"}},
	{Name: "/sys/class/msr -> ENOENT", Covers: []string{"CONFIG_X86_MSR"}},
	{Name: "/sys/class/cpuid -> ENOENT", Covers: []string{"CONFIG_X86_CPUID"}},
	{Name: "/proc/filesystems lists no binfmt_misc", Covers: []string{"CONFIG_BINFMT_MISC"}},
	{Name: "/sys/class/net/sit0 -> ENOENT", Covers: []string{"CONFIG_IPV6_SIT"}},
	{Name: "/proc/sys/kernel/core_pattern -> ENOENT", Covers: []string{"CONFIG_COREDUMP"}},
	{Name: "write through /proc/self/mem to a read-only page -> EIO", Covers: []string{"CONFIG_PROC_MEM_NO_FORCE"}},
	{Name: "/proc/sys/debug/kprobes-optimization -> ENOENT", Covers: []string{"CONFIG_KPROBES"}},
	{Name: "/sys/class/pcmcia_socket -> ENOENT", Covers: []string{"CONFIG_PCCARD"}},
	{Name: "open a mounted loop device for writing as root -> EBUSY", Covers: []string{"CONFIG_BLK_DEV_WRITE_MOUNTED"}},
	{Name: "KFENCE sample_interval as root is 100", Covers: []string{"CONFIG_KFENCE", "CONFIG_KFENCE_SAMPLE_INTERVAL"}},
	{Name: "page_alloc shuffle as root is Y", Covers: []string{"CONFIG_SHUFFLE_PAGE_ALLOCATOR", "cmdline:page_alloc.shuffle=1"}},
	{Name: "/proc/slabinfo as root lists kmalloc-rnd- caches", Covers: []string{"CONFIG_RANDOM_KMALLOC_CACHES"}},
	{Name: "/proc/slabinfo as root lists memdup_user- caches", Covers: []string{"CONFIG_SLAB_BUCKETS"}},
	{Name: "kernel log says heap alloc:on, heap free:on", Covers: []string{"CONFIG_INIT_ON_ALLOC_DEFAULT_ON", "CONFIG_INIT_ON_FREE_DEFAULT_ON"}},
}

// Exceptions holds every item without a proof. A reason for NotHardening
// repeats rules.txt in short.
var Exceptions = map[string]Exception{
	"CONFIG_EFI":                                 NotHardening("the Host is one EFI file that the firmware starts"),
	"CONFIG_EFI_STUB":                            NotHardening("the Host is one EFI file that the firmware starts"),
	"CONFIG_BLK_DEV_INITRD":                      NotHardening("the initramfs is built into the EFI file"),
	"CONFIG_EFIVAR_FS":                           NotHardening("Host updates write boot entries and BootNext"),
	"CONFIG_DEVTMPFS":                            NotHardening("fenice-init mounts devtmpfs on /dev"),
	"CONFIG_TMPFS":                               NotHardening("fenice-init copies the initramfs to a tmpfs"),
	"CONFIG_ACPI_FPDT":                           NotHardening("fenice-init prints the firmware's boot record (#156)"),
	"CONFIG_INITRAMFS_COMPRESSION_NONE":          NotHardening("the image is decompressed once, at boot (#158)"),
	"CONFIG_KERNEL_LZ4":                          NotHardening("the image is decompressed once, at boot (#158)"),
	"CONFIG_KERNEL_GZIP":                         NotHardening("the image is decompressed once, at boot (#158)"),
	"CONFIG_CMDLINE_BOOL":                        NotHardening("CMDLINE_OVERRIDE needs it; the override is the hardening"),
	"CONFIG_KVM":                                 NotHardening("Firecracker needs /dev/kvm"),
	"CONFIG_KVM_INTEL":                           NotHardening("Firecracker needs /dev/kvm"),
	"CONFIG_KVM_IOAPIC":                          NotHardening("Firecracker needs the in-kernel interrupt controller and PIT"),
	"CONFIG_MEMCG":                               NotHardening("the jailer writes the memory controller"),
	"CONFIG_CPUSETS":                             NotHardening("the jailer pins VMs to cores"),
	"CONFIG_CGROUP_PIDS":                         NotHardening("the jailer writes the pids controller"),
	"CONFIG_X86_PKG_TEMP_THERMAL":                NotHardening("off only because nothing reads it; with MODULES off it would be built in"),
	"CONFIG_PANIC_TIMEOUT":                       NotHardening("how long to wait before the reboot after a panic"),
	"CONFIG_EXPERT":                              NotHardening("only makes IO_URING, AIO and other options visible, so that they can be turned off"),
	"cmdline:console=ttyS0":                      NotHardening("the serial console of the QEMU Board"),
	"cmdline:panic=10":                           NotHardening("how long to wait before the reboot after a panic"),
	"kernel.panic":                               NotHardening("how long to wait before the reboot after a panic"),
	"kernel.ctrl-alt-del":                        NotHardening("keeps PID 1 in charge of a reboot from the keyboard; someone at the keyboard can still power off"),
	"CONFIG_STACKPROTECTOR_STRONG":               NoProof("a canary only matters when a kernel bug overflows a stack buffer; check-kernel-config holds it"),
	"CONFIG_MITIGATION_VMSCAPE":                  NoProof("the vmscape file in /sys/devices/system/cpu/vulnerabilities shows it only on an affected CPU with KVM; QEMU's CPU is not affected, so no boot we run could fail. The spectre_v1 proof shows that mitigations are on; check-kernel-config holds this one"),
	"CONFIG_MITIGATION_GDS":                      NoProof("the gather_data_sampling file in /sys/devices/system/cpu/vulnerabilities shows it only on an affected CPU; QEMU's CPU is not affected, so no boot we run could fail. The laptop run of #77 reads it once by hand; check-kernel-config holds this one"),
	"CONFIG_CMDLINE_OVERRIDE":                    NoProof("only a boot loader can give a command line; make test boots with one and rejects the line the kernel prints for its unknown parameter"),
	"CONFIG_NETFILTER_XTABLES":                   NoProof("x_tables has no interface of its own: without nftables (off) or the legacy socket interface (proved gone), nothing reaches it. check-kernel-config holds it"),
	"CONFIG_IP_NF_IPTABLES":                      NoProof("the xt matches and targets: without nftables (off) or the legacy socket interface (proved gone), nothing reaches it. check-kernel-config holds it"),
	"CONFIG_IP6_NF_IPTABLES":                     NoProof("the xt matches and targets: without nftables (off) or the legacy socket interface (proved gone), nothing reaches it. check-kernel-config holds it"),
	"CONFIG_EFI_HANDOVER_PROTOCOL":               NoProof("only an old boot loader that skips the PE entry point uses it, and OVMF starts the kernel through the PE entry point; check-kernel-config holds it"),
	"CONFIG_EFI_MIXED":                           NoProof("only 32-bit firmware uses it; no firmware we boot is 32-bit. check-kernel-config holds it"),
	"CONFIG_ACPI_TABLE_UPGRADE":                  NoProof("it reads tables from an initrd; make test proves the kernel takes none (noinitrd), and check-kernel-config holds it"),
	"CONFIG_EFI_DISABLE_PCI_DMA":                 NoProof("the EFI stub stops bus mastering before the kernel runs, and nothing records it; check-kernel-config holds it"),
	"CONFIG_SLAB_MERGE_DEFAULT":                  NoProof("merged caches show only in /sys/kernel/slab, which SLUB_SYSFS (off) adds; check-kernel-config holds it"),
	"CONFIG_RANDOMIZE_KSTACK_OFFSET_DEFAULT":     NoProof("the offset of the kernel stack is not visible from user space; check-kernel-config holds it"),
	"CONFIG_HARDENED_USERCOPY":                   NoProof("the check only matters when a kernel bug copies past an object; check-kernel-config holds it"),
	"CONFIG_INTEGRITY":                           NoProof("without IMA, EVM or signature checks nothing on the Host reaches it, and it has no file to look for; check-kernel-config holds it"),
	"CONFIG_SECURITY_LOCKDOWN_LSM_EARLY":         NoProof("it starts lockdown earlier in the boot and keeps lsm= from dropping it; nothing in the running kernel shows either, so check-kernel-config holds it"),
	"CONFIG_MAGIC_SYSRQ_DEFAULT_ENABLE":          NoProof("the value before fenice-init sets kernel.sysrq; fenice-init writes 0 and reads it back (sysctl=ok). check-kernel-config holds it"),
	"CONFIG_MAGIC_SYSRQ_SERIAL":                  NoProof("only a BREAK on the serial line tries it, which no program on the Host can send; check-kernel-config holds it"),
	"CONFIG_PANIC_ON_OOPS":                       NoProof("a try needs a kernel oops; fenice-init also writes kernel.panic_on_oops=1 and reads it back (sysctl=ok). check-kernel-config holds it"),
	"CONFIG_MICROCODE":                           NoProof("the ucode field of the health line shows the revision the early loader left; milestone 7 compares it with the expected one"),
	"CONFIG_UPROBES":                             NoProof("it has no interface of its own: only uprobe events in the FTRACE menu (off, proved) and BPF (off, proved) reach it. check-kernel-config holds it"),
	"CONFIG_AMD_IOMMU":                           NoProof("on an Intel CPU the driver finds no IVRS table and adds no file; the IOMMU group proof shows the Intel IOMMU at work. check-kernel-config holds it"),
	"CONFIG_EFI_CUSTOM_SSDT_OVERLAYS":            NoProof("it loads an ACPI table only when efivar_ssdt= is on the command line, which make test proves a boot loader cannot add, and lockdown refuses it too. check-kernel-config holds it"),
	"CONFIG_PROVIDE_OHCI1394_DMA_INIT":           NoProof("it opens FireWire DMA only when ohci1394_dma=early is on the command line, which make test proves a boot loader cannot add. check-kernel-config holds it"),
	"CONFIG_SLAB_FREELIST_HARDENED":              NoProof("the check only matters when a kernel bug overwrites a free slab object; check-kernel-config holds it"),
	"CONFIG_SLAB_FREELIST_RANDOM":                NoProof("the order of free slab objects is not visible from user space; check-kernel-config holds it"),
	"CONFIG_LIST_HARDENED":                       NoProof("the check only matters when a kernel bug corrupts a linked list; check-kernel-config holds it"),
	"CONFIG_BUG_ON_DATA_CORRUPTION":              NoProof("it only acts when a check finds a corruption; check-kernel-config holds it"),
	"CONFIG_DEBUG_SG":                            NoProof("the check only matters when a kernel bug builds a bad scatterlist; check-kernel-config holds it"),
	"CONFIG_DEBUG_NOTIFIERS":                     NoProof("the check only matters when a kernel bug corrupts a notifier chain; check-kernel-config holds it"),
	"CONFIG_FORTIFY_SOURCE":                      NoProof("the check only matters when a kernel bug overflows a buffer in a str or mem function; check-kernel-config holds it"),
	"CONFIG_ZERO_CALL_USED_REGS":                 NoProof("the registers inside the kernel are not visible from user space; check-kernel-config holds it"),
	"CONFIG_DEBUG_VIRTUAL":                       NoProof("the check only matters when a kernel bug translates a bad address; check-kernel-config holds it"),
	"CONFIG_PAGE_TABLE_CHECK":                    NoProof("the check only matters when a kernel bug maps a page wrongly, and nothing shows that it is on; check-kernel-config holds it"),
	"CONFIG_PAGE_TABLE_CHECK_ENFORCED":           NoProof("it turns PAGE_TABLE_CHECK on without page_table_check=on, and nothing shows that it is on; check-kernel-config holds it"),
	"CONFIG_MITIGATION_SLS":                      NoProof("a compiler option for the kernel's own code, not visible from user space; check-kernel-config holds it"),
	"CONFIG_RESET_ATTACK_MITIGATION":             NoProof("the EFI stub sets the MemoryOverwriteRequestControl variable only on firmware with a TPM, and QEMU has none. A proof can read the variable on the laptop (#77); check-kernel-config holds it"),
	"cmdline:noinitrd":                           NoProof("only a boot loader can give an initrd; make test boots with one and rejects the RAMDISK: line the kernel prints when it takes it"),
	"kernel.sysrq":                               NoProof("root can still write /proc/sysrq-trigger, and a key press is not something a program can try; fenice-init reads the value back (sysctl=ok)"),
	"kernel.panic_on_oops":                       NoProof("a try needs a kernel oops; fenice-init reads the value back (sysctl=ok)"),
	"kernel.warn_limit":                          NoProof("a try needs 100 kernel warnings; fenice-init reads it back (sysctl=ok)"),
	"net.ipv4.conf.all.accept_source_route":      NoProof("the kernel default; a try needs a source routed packet from the LAN. fenice-init reads it back (sysctl=ok)"),
	"net.ipv4.conf.default.accept_source_route":  NoProof("a try needs a source routed packet from the LAN; fenice-init reads it back (sysctl=ok)"),
	"net.ipv4.icmp_echo_ignore_broadcasts":       NoProof("the kernel default, also in every new network namespace; a try needs a broadcast ping from the LAN. fenice-init reads it back (sysctl=ok)"),
	"net.ipv4.icmp_ignore_bogus_error_responses": NoProof("the kernel default, also in every new network namespace; it only keeps bogus ICMP errors out of the kernel log. fenice-init reads it back (sysctl=ok)"),
	"net.ipv4.tcp_syncookies":                    NoProof("the kernel default, also in every new network namespace; a try needs a SYN flood. fenice-init reads it back (sysctl=ok)"),
	"CONFIG_ARCH_MMAP_RND_BITS":                  NoProof("the default of vm.mmap_rnd_bits, from the first process on; see vm.mmap_rnd_bits. check-kernel-config holds it"),
	"vm.mmap_rnd_bits":                           NoProof("32 bits of randomness instead of 28 shows only over many samples, and the address range a sample may fall in depends on the stack limit and more; the brk and mmap proof shows that mmap moves"),
	"user.max_user_namespaces":                   NoProof("USER_NS is off, so the kernel never reads it; the clone proof covers USER_NS"),
	"net.ipv4.conf.all.accept_redirects":         NoProof("a try needs an ICMP redirect from the real router. A new network namespace copies the value (net.core.devconf_inherit_init_net is 0), so the jailer's gets it too. fenice-init reads it back (sysctl=ok)"),
	"net.ipv4.conf.default.accept_redirects":     NoProof("a try needs an ICMP redirect from the real router, on a device made after boot; fenice-init reads it back (sysctl=ok)"),
	"net.ipv6.conf.all.disable_ipv6":             NoProof("the ipv6 field of the health line checks it: after the uplink is up, /proc/net/if_inet6 must be empty. The command line parameter disables the Host's devices too, so only both together fail it"),
	"net.ipv6.conf.default.disable_ipv6":         NoProof("it reaches only devices made after boot, such as the TAP devices of Firecracker; TUN is off, so the Host makes none yet. Give it a proof when TUN comes"),
}
