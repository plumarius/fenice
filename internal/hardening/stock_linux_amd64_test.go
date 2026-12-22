package hardening

import (
	"os"
	"strings"
	"testing"

	"github.com/plumarius/fenice/internal/boot"
)

// stock says what each proof does on a kernel without fenice's hardening:
// the Ubuntu kernel of the CI runner, where this test runs as root:
//
//	fails        the try gets to the dangerous step and the proof fails,
//	             as it must
//	same: why    the proof holds on the stock kernel too, for the reason why
//
// A proof that cannot fail proves nothing. This test runs every "fails"
// proof on the stock kernel and wants it to fail. It also catches a wrong
// system call number written by hand: that gives ENOSYS, which would look
// like a pass on the Host. make check runs it as a user that is not root
// too; there more tries fail early with EPERM, which proves less.
var stock = map[string]string{
	// The calls exist on Ubuntu. Root gets EBADF from finit_module and
	// kexec_file_load (fd -1), EINVAL from kexec_load (the unknown flag) and
	// swapon (/dev/null), E2BIG from bpf (no attributes), and EFAULT from
	// io_uring_setup. Under lockdown the kexec calls give EPERM.
	"finit_module -> ENOSYS":    "fails",
	"kexec_load -> ENOSYS":      "fails",
	"kexec_file_load -> ENOSYS": "fails",
	"io_uring_setup -> ENOSYS":  "fails",
	"bpf -> ENOSYS":             "fails",
	"swapon -> ENOSYS":          "fails",
	// Ubuntu has IA32_EMULATION, so int 0x80 returns.
	"int 0x80 -> SIGSEGV": "fails",
	// Ubuntu has BPF_JIT, and COMPAT through IA32_EMULATION.
	"/proc/sys/net/core/bpf_jit_enable -> ENOENT": "fails",
	"/proc/sys/vm/mmap_rnd_compat_bits -> ENOENT": "fails",
	// Ubuntu keeps the vsyscall page in mode XONLY, so the call returns.
	"call vsyscall page -> SIGSEGV": "fails",
	"syslog as non-root -> EPERM":   "same: Ubuntu sets kernel.dmesg_restrict=1 too",
	// Ubuntu has the drivers: root opens the node, or gets EPERM under
	// lockdown.
	"open char 1:1 (mem) -> ENXIO":  "fails",
	"open char 1:4 (port) -> ENXIO": "fails",
	// Ubuntu has debugfs, so root can mount it.
	"mount debugfs -> ENODEV": "fails",
	// Ubuntu has these files.
	"/proc/kcore -> ENOENT":                   "fails",
	"/proc/bootconfig -> ENOENT":              "fails",
	"/sys/kernel/kexec_loaded -> ENOENT":      "fails",
	"/sys/power/disk -> ENOENT":               "fails",
	"/sys/firmware/efi/runtime-map -> ENOENT": "fails",
	// Ubuntu runs AppArmor, Landlock and more.
	"active security modules are capability, lockdown and yama": "fails",
	// Ubuntu has tracing, with tracefs and kprobe events.
	"/proc/filesystems lists no tracefs":             "fails",
	"/sys/bus/event_source/devices/kprobe -> ENOENT": "fails",
	// Ubuntu builds devices, freezer, net_cls and net_prio in.
	"/proc/cgroups lists no v1-only controller": "fails",
	// The runner has no lockdown: the /dev/mem proof shows that root opens
	// it. So root gets: the PCI write gives 0, the perf event opens, and the
	// parameter write works.
	"PCI config write as root -> EPERM":                "fails",
	"perf REGS_INTR as root -> EPERM":                  "fails",
	"hardware module parameter write as root -> EPERM": "fails",
	// The child of these runs as a user that is not root. Ubuntu keeps
	// ptrace_scope 1, which lets it attach to its own child, and has user
	// namespaces. For the others, Ubuntu has the same hardening.
	"ptrace attach to own child as non-root -> EPERM": "fails",
	// Ubuntu's scope 1 lets root attach.
	"ptrace attach to own child as root -> EPERM": "fails",
	// A boot without SCHED_CORE fails it (#29, PR 4).
	"prctl PR_SCHED_CORE_GET is there":           "same: Ubuntu has core scheduling too",
	"clone(CLONE_NEWUSER) as non-root -> EINVAL": "fails",
	"perf kernel event as non-root -> EACCES": "same: 2 is the kernel default, and Ubuntu " +
		"sets a higher level; both refuse it",
	"mmap at 0xF000 as non-root -> EPERM": "same: Ubuntu sets vm.mmap_min_addr=65536 too",
	"TIOCSTI as non-root -> EIO":          "same: the runner's kernel has the old TIOCSTI off too",
	"TIOCSETD 8 as non-root -> EPERM": "same: the runner's kernel does not load line " +
		"disciplines on demand either",
	// Ubuntu sets fs.protected_fifos=1, which refuses the FIFO only in a
	// folder that anyone may write to, and fs.suid_dumpable=2.
	"O_CREAT open of a FIFO of another user in a sticky group folder -> EACCES": "fails",
	"setuid from root -> not dumpable":                                          "fails",
	"follow a symlink of another user in a sticky folder -> EACCES":             "same: Ubuntu sets fs.protected_symlinks=1 too",
	"hard link to a file of another user that is not writable -> EPERM":         "same: Ubuntu sets fs.protected_hardlinks=1 too",
	"O_CREAT open of a file of another user in a sticky group folder -> EACCES": "same: Ubuntu sets fs.protected_regular=2 too",
	// Ubuntu builds memory and cpuset with their v1 files, sets
	// kptr_restrict=1, which shows root the addresses, and has iptables
	// (CI loads the module).
	"/proc/cgroups lists no memory or cpuset":    "fails",
	"/proc/kallsyms as root shows no address":    "fails",
	"iptables getsockopt as root -> ENOPROTOOPT": "fails",
	"ip6tables getsockopt as root -> ENOPROTOOPT": "same: the runner's kernel (Ubuntu 7.0) " +
		"has no legacy ip6tables interface; modprobe ip6_tables loads nothing",
	"brk and mmap differ between processes": "same: Ubuntu sets kernel.randomize_va_space=2 too",
	// Ubuntu has IPv6 on.
	"bind [::1] in a new network namespace as root -> EADDRNOTAVAIL": "fails",
	"/sys/module/kvm_amd -> ENOENT": "same: Ubuntu builds kvm_amd as a module, " +
		"which the runner loads only on an AMD CPU",
	"microcode reload file -> ENOENT": "same: the kernel turns off the microcode " +
		"loader in a virtual machine, such as the runner",
	// The runner is a VM with no IOMMU.
	"every PCI device is in an IOMMU group of type DMA": "fails",
	"kernel log says DMAR-IR: Enabled IRQ remapping":    "fails",
	// Ubuntu has these calls: io_setup gives EFAULT (NULL), rseq EINVAL
	// (length 0), cachestat EBADF (fd -1), modify_ldt 0 (reads no bytes),
	// and iopl works in the child. CI loads msr, cpuid, binfmt_misc and sit,
	// which Ubuntu builds as modules; Ubuntu has core dumps and the
	// traditional /proc/pid/mem.
	"io_setup -> ENOSYS":                     "fails",
	"rseq -> ENOSYS":                         "fails",
	"cachestat -> ENOSYS":                    "fails",
	"modify_ldt -> ENOSYS":                   "fails",
	"iopl(3) as root -> ENOSYS":              "fails",
	"/sys/class/msr -> ENOENT":               "fails",
	"/sys/class/cpuid -> ENOENT":             "fails",
	"/proc/filesystems lists no binfmt_misc": "fails",
	"/sys/class/net/sit0 -> ENOENT":          "fails",
	// Ubuntu has userfaultfd and KSM: userfaultfd gives EINVAL (the
	// unknown flags), and madvise gives 0.
	"userfaultfd -> ENOSYS":            "fails",
	"madvise MADV_MERGEABLE -> EINVAL": "fails",
	// Ubuntu builds nitro_enclaves as a module, and CI loads it: the driver
	// registers with the PCI bus without the AWS device.
	"/sys/bus/pci/drivers/nitro_enclaves -> ENOENT": "fails",
	// Ubuntu has kprobes, and CI loads pcmcia_core, the PC Card core.
	"/proc/sys/debug/kprobes-optimization -> ENOENT": "fails",
	"/sys/class/pcmcia_socket -> ENOENT":             "fails",
	// Ubuntu keeps the default, so root opens the mounted device.
	"open a mounted loop device for writing as root -> EBUSY": "fails",
	// Ubuntu sets the KFENCE sample interval to 0 and leaves the page
	// allocator in order.
	"KFENCE sample_interval as root is 100": "fails",
	"page_alloc shuffle as root is Y":       "fails",
	// A boot with both off fails these (#200).
	"/proc/slabinfo as root lists kmalloc-rnd- caches":        "same: Ubuntu turns on RANDOM_KMALLOC_CACHES too",
	"/proc/slabinfo as root lists memdup_user- caches":        "same: Ubuntu turns on SLAB_BUCKETS too",
	"/proc/sys/kernel/core_pattern -> ENOENT":                 "fails",
	"write through /proc/self/mem to a read-only page -> EIO": "fails",
	// Ubuntu zeroes stack variables and clears memory on alloc, but not on
	// free.
	"kernel log says stack:all(zero), heap alloc:on, heap free:on": "fails",
	"spectre_v1 file says Mitigation":                              "same: Ubuntu has the mitigations on too",
	// Ubuntu builds KVM with SMM, Xen and Hyper-V emulation, and kvm_intel
	// and kvm_amd with nested on, and the runner has /dev/kvm.
	"KVM_SMI on a vCPU -> ENOTTY":               "fails",
	"KVM_XEN_HVM_CONFIG on a VM -> ENOTTY":      "fails",
	"KVM_GET_SUPPORTED_HV_CPUID -> EINVAL":      "fails",
	"KVM_GET_SUPPORTED_CPUID has no VMX or SVM": "fails",
	// A boot without SECCOMP fails it (#222).
	"seccomp filter in a child -> SIGSYS": "same: Ubuntu has seccomp filters too",
	// Ubuntu leaves net.ipv6.conf.default.disable_ipv6 at 0, so a new TAP
	// device gets IPv6.
	"new tap device as root has disable_ipv6 1": "fails",
	// Ubuntu leaves net.ipv4.conf.default.send_redirects at 1.
	"new tap device as root has send_redirects 0": "fails",
	// Ubuntu leaves net.ipv4.conf.all.arp_ignore at 0, so every request
	// makes an entry.
	"300 ARP requests from senders outside the subnet, in a new network namespace as root -> no neighbour entry": "fails",
	"300 unsolicited ARP replies, in a new network namespace as root -> no neighbour entry":                      "same: Ubuntu leaves net.ipv4.conf.all.arp_accept and default at 0 too",
	// Ubuntu builds the conntrack helpers and the inet flowtable as modules,
	// and the kernel loads them on request, so root adds the object and the
	// flowtable.
	"nft ct helper \"ftp\" as root -> ENOENT": "fails",
	"nft ct helper \"irc\" as root -> ENOENT": "fails",
	"nft ct helper \"sip\" as root -> ENOENT": "fails",
	// Ubuntu builds the other helpers as modules too. Each proof gets
	// "got success" only with the protocol its helper registers.
	"nft ct helper \"tftp\" as root -> ENOENT":       "fails",
	"nft ct helper \"amanda\" as root -> ENOENT":     "fails",
	"nft ct helper \"RAS\" as root -> ENOENT":        "fails",
	"nft ct helper \"Q.931\" as root -> ENOENT":      "fails",
	"nft ct helper \"netbios-ns\" as root -> ENOENT": "fails",
	"nft ct helper \"snmp\" as root -> ENOENT":       "fails",
	"nft ct helper \"pptp\" as root -> ENOENT":       "fails",
	"nft ct helper \"sane\" as root -> ENOENT":       "fails",
	// Ubuntu builds GRE tracking into the nf_conntrack module, which CI
	// loads.
	"/proc/sys/net/netfilter/nf_conntrack_gre_timeout -> ENOENT": "fails",
	// Ubuntu builds UDP-Lite tracking into the nf_conntrack module, which CI
	// loads, so the tuple without ports gives EINVAL.
	"ctnetlink get UDP-Lite tuple without ports as root -> ENOENT": "fails",
	"nft add flowtable as root -> ENOENT":                          "fails",
	// Ubuntu builds the syslog logger as a module, nf_log_syslog, and the
	// kernel loads it on request, so root adds the rule.
	"nft log rule without group as root -> ENOENT": "fails",
	// Ubuntu builds SCTP tracking into the nf_conntrack module, and CI loads
	// it, so the sctp sysctls are there.
	"/proc/sys/net/netfilter/nf_conntrack_sctp_timeout_established -> ENOENT": "fails",
	// The CI runner has more than 4 GiB of RAM, so the kernel sets
	// nf_conntrack_max to 262144 by default. A QEMU boot (1 GiB) without
	// the sysctl fails it (#392).
	"/proc/sys/net/netfilter/nf_conntrack_max is 262144": "same: the CI runner has more than 4 GiB of RAM, so the kernel defaults to 262144 too",
	// Ubuntu builds these link drivers as modules, and the kernel loads
	// them on request. The bridge is created; the others refuse the missing
	// lower device or attributes with EINVAL.
	"RTM_NEWLINK kind macvlan as root -> EOPNOTSUPP": "fails",
	"RTM_NEWLINK kind macvtap as root -> EOPNOTSUPP": "fails",
	"RTM_NEWLINK kind ipvlan as root -> EOPNOTSUPP":  "fails",
	"RTM_NEWLINK kind vlan as root -> EOPNOTSUPP":    "fails",
	"RTM_NEWLINK kind vxlan as root -> EOPNOTSUPP":   "fails",
	"RTM_NEWLINK kind geneve as root -> EOPNOTSUPP":  "fails",
	"RTM_NEWLINK kind bridge as root -> EOPNOTSUPP":  "fails",
}

func TestEveryProofFailsOnAStockKernel(t *testing.T) {
	r := boot.NewReaper()
	reapAllTheTime(t, r)
	for _, p := range Proofs {
		t.Run(p.Name, func(t *testing.T) {
			what, ok := stock[p.Name]
			switch {
			case !ok:
				t.Fatal("not in the stock table: say what the proof does on a stock kernel")
			case strings.HasPrefix(what, "same: ") && len(what) > len("same: "):
				t.Skip(what)
			case what != "fails":
				t.Fatalf("stock entry %q: want fails, or same: and a reason", what)
			}
			err := runOne(p.Name, run, startChild(r))
			switch {
			case err != nil && strings.HasPrefix(err.Error(), "control: ") &&
				os.Getenv("CI") != "" && os.Geteuid() == 0:
				// The try never ran, so a typing mistake in its path would
				// go unseen. Only as root: as a user that is not root, many
				// tries stop early, as they must.
				t.Errorf("a control failed, not the try: %v", err)
				return
			case err != nil:
				t.Logf("fails as it must: %v", err)
				return
			}
			// The developer's machine may run a hardened kernel too.
			if os.Getenv("CI") == "" {
				t.Skip("the proof holds on this kernel; CI runs it on a stock kernel")
			}
			t.Error("the proof holds on the stock kernel of CI, so it cannot fail")
		})
	}
}
