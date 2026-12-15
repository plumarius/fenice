package boot

// The hardening sysctls that PID 1 writes at boot (#54), and the IPv6 check
// of the health line. No build tag: the code is plain file IO, so its tests
// run on the Mac against a temporary folder. The research behind it is
// docs/research/hardening-sysctls.md.

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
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
	// No perf events for users. 3 is the KSPP value; mainline Linux has no
	// level 3 (it is a Debian and Android patch) and treats it like 2.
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
	// Only CAP_SYS_PTRACE may trace. 3, which cannot be lowered again, is
	// milestone 10.
	{"kernel.yama.ptrace_scope", "2"},
	// No line discipline modules on demand, and no typing into another
	// terminal with TIOCSTI. Also LDISC_AUTOLOAD and LEGACY_TIOCSTI off.
	{"dev.tty.ldisc_autoload", "0"},
	{"dev.tty.legacy_tiocsti", "0"},
	// No mappings near address 0. The kernel already uses 65536 from
	// CONFIG_LSM_MMAP_MIN_ADDR; the file shows 4096 until this write.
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
	// A second layer for ipv6.disable_ipv6=1 on the built-in command line,
	// which sets only default: all reads 0 without this line. Writing all
	// sets default too, so all comes first.
	{"net.ipv6.conf.all.disable_ipv6", "1"},
	{"net.ipv6.conf.default.disable_ipv6", "1"},
}

// SysctlPath returns the file of sysctl name under root, such as
// /proc/sys/kernel/ctrl-alt-del for kernel.ctrl-alt-del. A name with a /
// or an empty part is refused.
func SysctlPath(root, name string) (string, error) {
	parts := strings.Split(name, ".")
	for _, p := range parts {
		if p == "" || strings.Contains(p, "/") {
			return "", fmt.Errorf("bad sysctl name %q", name)
		}
	}
	return filepath.Join(append([]string{root}, parts...)...), nil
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
	path, err := SysctlPath(root, s.Name)
	if err != nil {
		return err
	}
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

// IPv6Addresses returns how many IPv6 addresses the kernel lists in path,
// /proc/net/if_inet6, one per line. A missing file counts as none: the
// kernel removes it when IPv6 is off with ipv6.disable=1.
func IPv6Addresses(path string) (int, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n := 0
	for line := range strings.Lines(string(b)) {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n, nil
}
