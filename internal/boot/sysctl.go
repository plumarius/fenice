package boot

// The hardening sysctls that PID 1 writes at boot (#54). No build tag: the code is plain file IO, so its tests
// run on the Mac against a temporary folder. The research behind it is
// docs/research/hardening-sysctls.md.

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// A Sysctl is one kernel setting under /proc/sys, such as kernel.sysrq.
type Sysctl struct {
	Name, Value string
}

// Sysctls is the table that fenice-init writes in stage 2, before any other
// program runs. Every file must exist on the kernel of every Board: a
// missing one fails the health line. So when a fragment in os/kernel
// compiles a feature out, the same change removes its line here.
//
// Not here, because the file does not exist: kernel.kexec_load_disabled
// (KEXEC_CORE is off), kernel.io_uring_disabled (IO_URING is off),
// vm.mmap_rnd_compat_bits (COMPAT is off), kernel.unprivileged_bpf_disabled
// (BPF_SYSCALL is off) and vm.unprivileged_userfaultfd (USERFAULTFD is off).
// kernel.modules_disabled waits for #58, which decides about modules.
//
// Some values are also the Kconfig default (os/kernel/hardening.config);
// their lines stay as a second check.
var Sysctls = []Sysctl{
	// Kernel pointers print as 0 for everyone.
	{"kernel.kptr_restrict", "2"},
	// Reading the kernel log needs CAP_SYSLOG.
	{"kernel.dmesg_restrict", "1"},
	// Users get only perf events of their own process, in user space.
	// Kernel and CPU-wide events give EACCES without CAP_PERFMON. 3 is the
	// KSPP value; mainline Linux has no level 3 (it is a Debian and Android
	// patch) and treats it like 2, which still allows those own-process
	// events (kernel/events/core.c, perf_allow_kernel).
	// The ring buffer pages of such an event are not charged to the memory
	// cgroup, so they sit outside memory.max. Only
	// kernel.perf_event_mlock_kb per uid and RLIMIT_MEMLOCK bound them
	// (kernel/events/ring_buffer.c, perf_mmap_alloc_page).
	{"kernel.perf_event_paranoid", "3"},
	// A serial BREAK or a keyboard SysRq cannot reboot the Host or dump
	// memory. Also CONFIG_MAGIC_SYSRQ_DEFAULT_ENABLE=0x0.
	{"kernel.sysrq", "0"},
	// Reboot 10 s after a panic, and panic on an oops, instead of hanging.
	// Also CONFIG_PANIC_TIMEOUT=10 and CONFIG_PANIC_ON_OOPS=y.
	{"kernel.panic", "10"},
	{"kernel.panic_on_oops", "1"},
	// Ctrl-Alt-Del sends SIGINT to PID 1 instead of an instant reboot.
	{"kernel.ctrl-alt-del", "0"},
	// Full address space randomization; already the default.
	{"kernel.randomize_va_space", "2"},
	// No process may trace another, root included, and the value cannot be
	// lowered again until a reboot (Yama locks it at its maximum). Yama
	// checks only attach access: reading /proc/<pid>/stat and core
	// scheduling (ADR 0010) still work.
	{"kernel.yama.ptrace_scope", "3"},
	// Panic after 100 kernel warnings: a kernel that warns that often is
	// not trusted. The default is no limit.
	{"kernel.warn_limit", "100"},
	// No line discipline modules on demand, and no typing into another
	// terminal with TIOCSTI. Also LDISC_AUTOLOAD and LEGACY_TIOCSTI off.
	{"dev.tty.ldisc_autoload", "0"},
	{"dev.tty.legacy_tiocsti", "0"},
	// No mappings near address 0. Also CONFIG_DEFAULT_MMAP_MIN_ADDR=65536.
	{"vm.mmap_min_addr", "65536"},
	// The most mmap randomization x86_64 allows (the default is 28).
	{"vm.mmap_rnd_bits", "32"},
	// No user namespaces: USER_NS is off already, and the jailer uses only
	// mount, PID and network namespaces.
	{"user.max_user_namespaces", "0"},
	// Link and open races in sticky folders. The kernel default is 0.
	{"fs.protected_symlinks", "1"},
	{"fs.protected_hardlinks", "1"},
	{"fs.protected_fifos", "2"},
	{"fs.protected_regular", "2"},
	// No core dumps of programs that changed privileges; the default.
	{"fs.suid_dumpable", "0"},
	// An ICMP redirect from the LAN does not change the Host's routes.
	{"net.ipv4.conf.all.accept_redirects", "0"},
	{"net.ipv4.conf.default.accept_redirects", "0"},
	// The Host sends no ICMP redirect, such as to a VM whose packet leaves
	// by the interface it came in on. The kernel sends one when all or the
	// device says 1 (IN_DEV_TX_REDIRECTS is IN_DEV_ORCONF), and a device made
	// after boot, such as a VM's veth, takes default, which the kernel sets
	// to 1. Writing default also sets every device that exists and was not
	// set by hand, the uplink included (devinet_copy_dflt_conf).
	{"net.ipv4.conf.all.send_redirects", "0"},
	{"net.ipv4.conf.default.send_redirects", "0"},
	// The neighbour table (ARP) is one table for the whole Host, shared by
	// every network namespace, so a LAN host or a guest that fills it cuts
	// the Host and every VM off. The Host answers, and learns, only ARP
	// senders in the subnet of the interface that received the request
	// (arp_ignore case 2 in net/ipv4/arp.c:408). A refused request makes no
	// neighbour entry: arp_process calls neigh_event_ns only when dont_send
	// is 0 (arp.c:849-853). A new network namespace copies all from the
	// root (devinet_init_net, net/ipv4/devinet.c:2790-2796, while
	// net.core.devconf_inherit_init_net is 0), so the VM namespaces get it
	// too.
	{"net.ipv4.conf.all.arp_ignore", "2"},
	// No neighbour entry from an unsolicited ARP reply or a gratuitous ARP
	// (arp.c:900-913). The kernel uses the larger of all and the device
	// (IN_DEV_ARP_ACCEPT is IN_DEV_MAXCONF), and a device made after boot
	// takes default, so both must be 0. 0 is the kernel default.
	{"net.ipv4.conf.all.arp_accept", "0"},
	{"net.ipv4.conf.default.arp_accept", "0"},
	// Room in the shared neighbour table, so that a burst does not reach the
	// limit before the garbage collection runs. The kernel defaults are 512
	// and 1024 (arp.c:182-183). Only the root namespace has these files:
	// arp_init registers them once, at boot (arp.c:1522,
	// net/core/neighbour.c:3848-3854), and netlink refuses the limits from
	// any other namespace (neighbour.c:2509-2513). The kernel checks neither
	// value against the other (proc_dointvec_minmax from 0 to INT_MAX), so
	// the order does not matter.
	{"net.ipv4.neigh.default.gc_thresh2", "4096"},
	{"net.ipv4.neigh.default.gc_thresh3", "8192"},
	// The rest of the IPv4 lines are the kernel defaults, written so that a
	// changed default fails the health line. No source routed packets: the
	// kernel takes one only when all and the device both say 1, and
	// default is 1.
	{"net.ipv4.conf.all.accept_source_route", "0"},
	{"net.ipv4.conf.default.accept_source_route", "0"},
	// No answer to a broadcast ping, no log of bogus ICMP errors, and SYN
	// cookies when the SYN queue is full.
	{"net.ipv4.icmp_echo_ignore_broadcasts", "1"},
	{"net.ipv4.icmp_ignore_bogus_error_responses", "1"},
	{"net.ipv4.tcp_syncookies", "1"},
	// A second layer for ipv6.disable_ipv6=1 on the built-in command line,
	// which sets only default: all reads 0 without this line.
	{"net.ipv6.conf.all.disable_ipv6", "1"},
	{"net.ipv6.conf.default.disable_ipv6", "1"},
	// Conntrack does not pick up a TCP connection from the middle: only a
	// SYN makes a new TCP entry, so a packet of a connection that conntrack
	// never saw start is not "established" (ADR 0013).
	{"net.netfilter.nf_conntrack_tcp_loose", "0"},
	// Room for the conntrack budget of 32 VMs x 8192 entries (ADR 0013,
	// #392). The kernel sizes the default from RAM: 262144 only above
	// 4 GiB, less on a smaller Host (net/netfilter/nf_conntrack_core.c).
	// Only the root namespace may write it.
	{"net.netfilter.nf_conntrack_max", "262144"},
}

// A SysctlError is a sysctl that could not be set.
type SysctlError struct {
	Name string
	Err  error
}

func (e *SysctlError) Error() string { return e.Name + ": " + e.Err.Error() }
func (e *SysctlError) Unwrap() error { return e.Err }

// WriteSysctls writes each sysctl of table under root, such as /proc/sys,
// and reads it back. It writes every line, also after a failed one, so one
// missing file does not leave the other settings at their defaults. It
// returns one error per failed line, in the table's order. It never
// creates a file: a missing one is an error.
func WriteSysctls(root string, table []Sysctl) []*SysctlError {
	var errs []*SysctlError
	for _, s := range table {
		if err := writeSysctl(root, s); err != nil {
			errs = append(errs, &SysctlError{s.Name, err})
		}
	}
	return errs
}

func writeSysctl(root string, s Sysctl) error {
	path := filepath.Join(root, strings.ReplaceAll(s.Name, ".", "/"))
	// No O_CREATE. O_TRUNC matters only for the tests' plain files; procfs
	// ignores it.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	// One write: procfs parses the value of each write on its own.
	_, err = f.WriteString(s.Value)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if got := string(bytes.TrimSpace(b)); got != s.Value {
		return fmt.Errorf("reads %q, want %q", got, s.Value)
	}
	return nil
}
