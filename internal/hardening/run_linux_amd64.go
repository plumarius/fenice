package hardening

import (
	"fmt"
	"syscall"
	"unsafe"
)

// run holds the code of each proof in Proofs, by name, and where it runs.
// x86-64 only: some tries are system call numbers and assembly.
var run = map[string]try{
	"finit_module -> ENOSYS":             {inInit, tryFinitModule},
	"int 0x80 -> SIGSEGV":                {mustCrash, func() error { int80(); return nil }},
	"syslog as non-root -> EPERM":        {asNobody, trySyslog},
	"kexec_load -> ENOSYS":               {inInit, tryKexecLoad},
	"kexec_file_load -> ENOSYS":          {inInit, tryKexecFileLoad},
	"io_uring_setup -> ENOSYS":           {inInit, tryIOUringSetup},
	"bpf -> ENOSYS":                      {inInit, tryBPF},
	"swapon -> ENOSYS":                   {inInit, trySwapon},
	"call vsyscall page -> SIGSEGV":      {mustCrash, func() error { callVsyscall(); return nil }},
	"open char 1:1 (mem) -> ENXIO":       {asRoot, tryCharDevice(1, 1)},
	"open char 1:4 (port) -> ENXIO":      {asRoot, tryCharDevice(1, 4)},
	"/proc/kcore -> ENOENT":              {inInit, tryGone("/proc/kcore", "/proc/version")},
	"/proc/bootconfig -> ENOENT":         {inInit, tryGone("/proc/bootconfig", "/proc/version")},
	"mount debugfs -> ENODEV":            {asRoot, tryDebugfs},
	"/sys/kernel/kexec_loaded -> ENOENT": {inInit, tryGone("/sys/kernel/kexec_loaded", "/sys/kernel")},
	// /sys/power/state needs PM, which os/kernel/power.config keeps on.
	"/sys/power/disk -> ENOENT": {inInit, tryGone("/sys/power/disk", "/sys/power/state")},
	"/sys/firmware/efi/runtime-map -> ENOENT": {inInit,
		tryGone("/sys/firmware/efi/runtime-map", "/sys/firmware/efi")},
	// kvm_amd is built in on a kernel that has it, so its parameters show
	// in /sys/module even on an Intel CPU.
	"/sys/module/kvm_amd -> ENOENT": {inInit, tryGone("/sys/module/kvm_amd", "/sys/module/kvm_intel")},
	// Weak in QEMU and on the CI runner: the kernel turns off the microcode
	// loader in a virtual machine. Real on the laptop.
	"microcode reload file -> ENOENT": {inInit,
		tryGone("/sys/devices/system/cpu/microcode/reload", "/sys/devices/system/cpu")},
	"/proc/cgroups lists no memory or cpuset":                        {inInit, tryCgroups(v1FileControllers)},
	"/proc/kallsyms as root shows no address":                        {asRoot, tryKallsyms},
	"brk and mmap differ between processes":                          {asNobody, tryASLR},
	"iptables getsockopt as root -> ENOPROTOOPT":                     {asRoot, tryIptables(syscall.AF_INET, syscall.SOL_IP)},
	"ip6tables getsockopt as root -> ENOPROTOOPT":                    {asRoot, tryIptables(syscall.AF_INET6, solIPv6)},
	"bind [::1] in a new network namespace as root -> EADDRNOTAVAIL": {asRoot, tryIPv6NewNetns},
	"/proc/filesystems lists no tracefs":                             {inInit, tryFilesystems("tracefs")},
	"spectre_v1 file says Mitigation":                                {inInit, trySpectreV1},
	"every PCI device is in an IOMMU group of type DMA":              {inInit, tryIOMMUGroups},
	"kernel log says DMAR-IR: Enabled IRQ remapping":                 {inInit, tryIRQRemap},
	// The arguments make a kernel that has the call refuse it early.
	"io_setup -> ENOSYS":        {inInit, tryNoSyscall(syscall.SYS_IO_SETUP, 1, 0)},
	"rseq -> ENOSYS":            {inInit, tryNoSyscall(sysRseq, 0, 0, 0)},
	"cachestat -> ENOSYS":       {inInit, tryNoSyscall(sysCachestat, ^uintptr(0), 0, 0)},
	"modify_ldt -> ENOSYS":      {inInit, tryNoSyscall(syscall.SYS_MODIFY_LDT, 0, 0, 0)},
	"iopl(3) as root -> ENOSYS": {asRoot, tryNoSyscall(syscall.SYS_IOPL, 3)},
	// All flags include UFFD_USER_MODE_ONLY, so a kernel that has the call
	// passes the permission check, refuses the unknown flags with EINVAL,
	// and makes no fd.
	"userfaultfd -> ENOSYS": {inInit, tryNoSyscall(sysUserfaultfd, ^uintptr(0))},
	// In a child: a kernel with KSM would add the process to its list.
	"madvise MADV_MERGEABLE -> EINVAL": {asRoot, tryMadviseMergeable},
	// class msr and cpuid are the drivers of /dev/cpu/*/msr and cpuid; mem
	// (/dev/null and others) is always there.
	"/sys/class/msr -> ENOENT":                                     {inInit, tryGone("/sys/class/msr", "/sys/class/mem")},
	"/sys/class/cpuid -> ENOENT":                                   {inInit, tryGone("/sys/class/cpuid", "/sys/class/mem")},
	"/proc/filesystems lists no binfmt_misc":                       {inInit, tryFilesystems("binfmt_misc")},
	"/sys/class/net/sit0 -> ENOENT":                                {inInit, tryGone("/sys/class/net/sit0", "/sys/class/net/lo")},
	"/proc/sys/kernel/core_pattern -> ENOENT":                      {inInit, tryGone("/proc/sys/kernel/core_pattern", "/proc/sys/kernel/panic")},
	"write through /proc/self/mem to a read-only page -> EIO":      {asRoot, tryProcMemForce},
	"kernel log says stack:all(zero), heap alloc:on, heap free:on": {inInit, tryMemAutoInit},
	// KFENCE shows 0 when it is off, also after a warning turned it off.
	"KFENCE sample_interval as root is 100": {asRoot, tryParam("/sys/module/kfence/parameters/sample_interval", "100")},
	"page_alloc shuffle as root is Y":       {asRoot, tryParam("/sys/module/page_alloc/parameters/shuffle", "Y")},
	// The 16 random copies of each kmalloc cache, and the buckets of
	// memdup_user, which copies buffers of any size from user space.
	"/proc/slabinfo as root lists kmalloc-rnd- caches": {asRoot, trySlabinfo("kmalloc-rnd-")},
	"/proc/slabinfo as root lists memdup_user- caches": {asRoot, trySlabinfo("memdup_user-")},
	// The sysctl comes with OPTPROBES, which every x86 kernel with KPROBES
	// has (kernel/kprobes.c).
	"/proc/sys/debug/kprobes-optimization -> ENOENT": {inInit,
		tryGone("/proc/sys/debug/kprobes-optimization", "/proc/sys/kernel/panic")},
	// The sysctl exists only with BPF_JIT (net/core/sysctl_net_core.c), and
	// somaxconn exists always.
	"/proc/sys/net/core/bpf_jit_enable -> ENOENT": {inInit,
		tryGone("/proc/sys/net/core/bpf_jit_enable", "/proc/sys/net/core/somaxconn")},
	// The sysctl exists only with COMPAT (mm/mmap.c), which X86_X32_ABI or
	// IA32_EMULATION turns on, and mmap_rnd_bits exists always on x86-64.
	// An x32 system call would prove less: it gives ENOSYS on the stock
	// kernel too, which has X86_X32_ABI off.
	"/proc/sys/vm/mmap_rnd_compat_bits -> ENOENT": {inInit,
		tryGone("/proc/sys/vm/mmap_rnd_compat_bits", "/proc/sys/vm/mmap_rnd_bits")},
	// The class of PC Card sockets, which pcmcia_core registers at boot, with
	// or without a socket (drivers/pcmcia/cs.c).
	"/sys/class/pcmcia_socket -> ENOENT": {inInit, tryGone("/sys/class/pcmcia_socket", "/sys/class/mem")},
	// The Nitro Enclaves driver registers with the PCI bus at boot on any
	// machine, while /dev/nitro_enclaves appears only with AWS hardware.
	"/sys/bus/pci/drivers/nitro_enclaves -> ENOENT": {inInit,
		tryGone("/sys/bus/pci/drivers/nitro_enclaves", "/sys/bus/pci/drivers")},
	"open a mounted loop device for writing as root -> EBUSY":   {asRoot, tryWriteMounted},
	"active security modules are capability, lockdown and yama": {inInit, tryLSMs},
	// The perf PMU for kprobes, which KPROBE_EVENTS in the FTRACE menu adds.
	// software is the PMU of the software events, always there.
	"/sys/bus/event_source/devices/kprobe -> ENOENT": {inInit,
		tryGone("/sys/bus/event_source/devices/kprobe", "/sys/bus/event_source/devices/software")},
	"/proc/cgroups lists no v1-only controller":        {inInit, tryCgroups(v1OnlyControllers)},
	"PCI config write as root -> EPERM":                {asRoot, tryPCIConfigWrite},
	"perf REGS_INTR as root -> EPERM":                  {asRoot, tryPerfRegsIntr},
	"hardware module parameter write as root -> EPERM": {asRoot, tryHWParam},
	"ptrace attach to own child as non-root -> EPERM":  {asNobody, tryPtrace},
	// Scope 3 refuses root too; at scope 2 root's CAP_SYS_PTRACE attaches.
	"ptrace attach to own child as root -> EPERM":                               {asRoot, tryPtrace},
	"prctl PR_SCHED_CORE_GET is there":                                          {inInit, trySchedCore},
	"perf kernel event as non-root -> EACCES":                                   {asNobody, tryPerfKernel},
	"mmap at 0xF000 as non-root -> EPERM":                                       {asNobody, tryMmapMinAddr},
	"TIOCSTI as non-root -> EIO":                                                {asNobody, tryTIOCSTI},
	"TIOCSETD 8 as non-root -> EPERM":                                           {asNobody, tryTIOCSETD},
	"follow a symlink of another user in a sticky folder -> EACCES":             {asRoot, withFixture("check: symlink")},
	"hard link to a file of another user that is not writable -> EPERM":         {asRoot, withFixture("check: hardlink")},
	"O_CREAT open of a file of another user in a sticky group folder -> EACCES": {asRoot, withFixture("check: regular")},
	"O_CREAT open of a FIFO of another user in a sticky group folder -> EACCES": {asRoot, withFixture("check: fifo")},
	"setuid from root -> not dumpable":                                          {asRoot, trySuidDumpable},
	"clone(CLONE_NEWUSER) as non-root -> EINVAL":                                {asNobody, tryUserNamespace},
	// With no /dev/kvm, as in QEMU on the Mac, the KVM proofs hold: nothing
	// can reach KVM. The health line says kvm=no then.
	"KVM_SMI on a vCPU -> ENOTTY":               {asRoot, trySMI},
	"KVM_XEN_HVM_CONFIG on a VM -> ENOTTY":      {asRoot, tryXenConfig},
	"KVM_GET_SUPPORTED_HV_CPUID -> EINVAL":      {asRoot, tryHypervCPUID},
	"KVM_GET_SUPPORTED_CPUID has no VMX or SVM": {asRoot, tryNestedCPUID},
	// The seccomp target is a child of this child, so that the try can
	// judge how the kernel killed it.
	"seccomp filter in a child -> SIGSYS":         {asRoot, trySeccomp},
	"new tap device as root has disable_ipv6 1":   {asRoot, tryTapIPv6},
	"new tap device as root has send_redirects 0": {asRoot, tryTapSendRedirects},
	// A veth pair in a new network namespace, and forged ARP frames from
	// its peer (arp_linux_amd64.go).
	"300 ARP requests from senders outside the subnet, in a new network namespace as root -> no neighbour entry": {asRoot, tryARPIgnore},
	"300 unsolicited ARP replies, in a new network namespace as root -> no neighbour entry":                      {asRoot, tryARPAccept},
	// SIP runs over UDP and TCP; its helpers are registered for both.
	"nft ct helper \"ftp\" as root -> ENOENT": {asRoot, tryCTHelper("ftp", syscall.IPPROTO_TCP)},
	"nft ct helper \"irc\" as root -> ENOENT": {asRoot, tryCTHelper("irc", syscall.IPPROTO_TCP)},
	"nft ct helper \"sip\" as root -> ENOENT": {asRoot, tryCTHelper("sip", syscall.IPPROTO_UDP)},
	// The protocol must be the one each helper registers with
	// (nf_conntrack_<name>.c): the lookup matches name and protocol, so a
	// wrong one gives ENOENT also on a kernel with the helper. H.323
	// registers RAS over UDP and Q.931 over TCP.
	"nft ct helper \"tftp\" as root -> ENOENT":       {asRoot, tryCTHelper("tftp", syscall.IPPROTO_UDP)},
	"nft ct helper \"amanda\" as root -> ENOENT":     {asRoot, tryCTHelper("amanda", syscall.IPPROTO_UDP)},
	"nft ct helper \"RAS\" as root -> ENOENT":        {asRoot, tryCTHelper("RAS", syscall.IPPROTO_UDP)},
	"nft ct helper \"Q.931\" as root -> ENOENT":      {asRoot, tryCTHelper("Q.931", syscall.IPPROTO_TCP)},
	"nft ct helper \"netbios-ns\" as root -> ENOENT": {asRoot, tryCTHelper("netbios-ns", syscall.IPPROTO_UDP)},
	"nft ct helper \"snmp\" as root -> ENOENT":       {asRoot, tryCTHelper("snmp", syscall.IPPROTO_UDP)},
	"nft ct helper \"pptp\" as root -> ENOENT":       {asRoot, tryCTHelper("pptp", syscall.IPPROTO_TCP)},
	"nft ct helper \"sane\" as root -> ENOENT":       {asRoot, tryCTHelper("sane", syscall.IPPROTO_TCP)},
	// The gre sysctl exists only with NF_CT_PROTO_GRE
	// (nf_conntrack_standalone.c).
	"/proc/sys/net/netfilter/nf_conntrack_gre_timeout -> ENOENT": {inInit,
		tryGone("/proc/sys/net/netfilter/nf_conntrack_gre_timeout",
			"/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established")},
	// The sctp sysctls exist only with NF_CT_PROTO_SCTP
	// (nf_conntrack_standalone.c); the tcp ones whenever conntrack is there.
	"/proc/sys/net/netfilter/nf_conntrack_sctp_timeout_established -> ENOENT": {inInit,
		tryGone("/proc/sys/net/netfilter/nf_conntrack_sctp_timeout_established",
			"/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established")},
	"/proc/sys/net/netfilter/nf_conntrack_max is 262144": {inInit,
		tryParam("/proc/sys/net/netfilter/nf_conntrack_max", "262144")},
	"ctnetlink get UDP-Lite tuple without ports as root -> ENOENT": {asRoot, tryUDPLiteTuple},
	"nft add flowtable as root -> ENOENT":                          {asRoot, tryFlowtable},
	"RTM_NEWLINK kind macvlan as root -> EOPNOTSUPP":               {asRoot, tryNewLink("macvlan")},
	"RTM_NEWLINK kind macvtap as root -> EOPNOTSUPP":               {asRoot, tryNewLink("macvtap")},
	"RTM_NEWLINK kind ipvlan as root -> EOPNOTSUPP":                {asRoot, tryNewLink("ipvlan")},
	"RTM_NEWLINK kind vlan as root -> EOPNOTSUPP":                  {asRoot, tryNewLink("vlan")},
	"RTM_NEWLINK kind vxlan as root -> EOPNOTSUPP":                 {asRoot, tryNewLink("vxlan")},
	"RTM_NEWLINK kind geneve as root -> EOPNOTSUPP":                {asRoot, tryNewLink("geneve")},
	"RTM_NEWLINK kind bridge as root -> EOPNOTSUPP":                {asRoot, tryNewLink("bridge")},
	// NF_LOG_ARP, NF_LOG_IPV4 and NF_LOG_IPV6 each select NF_LOG_SYSLOG, so
	// with any of them on the syslog logger is there and the rule loads.
	"nft log rule without group as root -> ENOENT": {asRoot, trySyslogLog},
}

// System call numbers that the syscall package lacks, from the kernel's
// arch/x86/entry/syscalls/syscall_64.tbl. A wrong number gives ENOSYS and
// would look like a pass; the stock kernel test catches that.
const (
	sysFinitModule    = 313
	sysKexecFileLoad  = 320
	sysBPF            = 321
	sysIOUringSetup   = 425
	sysLSMListModules = 461
)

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

// kexecUnknownFlag is a flag bit that no kernel knows. A kernel with KEXEC
// answers root with EINVAL for it. With flags 0 the call would unload the
// kexec image that is loaded.
const kexecUnknownFlag = 0x8000

// tryKexecLoad calls kexec_load with no segments and a flag that no kernel
// knows. With KEXEC off the call does not exist. A kernel with it answers
// root with EINVAL, or EPERM to a user that is not root.
func tryKexecLoad() error {
	_, _, e := syscall.RawSyscall6(syscall.SYS_KEXEC_LOAD, 0, 0, 0, kexecUnknownFlag, 0, 0)
	return wantErrno(errnoOf(e), syscall.ENOSYS)
}

// tryKexecFileLoad loads a kernel from fd -1, with no command line. With
// KEXEC_FILE off the call does not exist. A kernel with it answers root
// with EBADF, or EPERM to a user that is not root.
func tryKexecFileLoad() error {
	_, _, e := syscall.RawSyscall6(sysKexecFileLoad, ^uintptr(0), ^uintptr(0), 0, 0, 0, 0)
	return wantErrno(errnoOf(e), syscall.ENOSYS)
}

// tryIOUringSetup makes a ring with no parameters. With IO_URING off the
// call does not exist. A kernel with it answers EFAULT, or EPERM when the
// sysctl kernel.io_uring_disabled says so.
func tryIOUringSetup() error {
	_, _, e := syscall.RawSyscall(sysIOUringSetup, 1, 0, 0)
	return wantErrno(errnoOf(e), syscall.ENOSYS)
}

// bpfProgLoad is BPF_PROG_LOAD.
const bpfProgLoad = 5

// tryBPF loads a BPF program with no attributes. With BPF_SYSCALL off the
// call does not exist. A kernel with it answers root with an error such as
// E2BIG (Ubuntu 24.04), or EPERM to a user that is not root when
// kernel.unprivileged_bpf_disabled is set.
func tryBPF() error {
	_, _, e := syscall.RawSyscall(sysBPF, bpfProgLoad, 0, 0)
	return wantErrno(errnoOf(e), syscall.ENOSYS)
}

// trySwapon turns on swap on /dev/null. With SWAP off the call does not
// exist. A kernel with it answers root with EINVAL, because /dev/null
// cannot be read page by page, or EPERM to a user that is not root.
func trySwapon() error {
	path := []byte("/dev/null\x00")
	_, _, e := syscall.RawSyscall(syscall.SYS_SWAPON, uintptr(unsafe.Pointer(&path[0])), 0, 0)
	return wantErrno(errnoOf(e), syscall.ENOSYS)
}

// callVsyscall calls time(NULL) in the vsyscall page at 0xffffffffff600400.
// With LEGACY_VSYSCALL_NONE the page is not mapped and the kernel sends
// SIGSEGV. A read of the page is not enough: in mode XONLY a read fails
// too, but the call works. In crash_linux_amd64.s.
func callVsyscall()

// tryLSMs asks the kernel for its active security modules (Linux 6.8 and
// later), for judgeLSMs. 16 ids is more than the kernel has.
func tryLSMs() error {
	ids := make([]uint64, 16)
	size := uint32(len(ids) * 8)
	n, _, e := syscall.RawSyscall(sysLSMListModules, uintptr(unsafe.Pointer(&ids[0])),
		uintptr(unsafe.Pointer(&size)), 0)
	if e != 0 {
		return fmt.Errorf("control: lsm_list_modules: %w", e)
	}
	return judgeLSMs(ids[:n])
}
