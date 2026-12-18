# Hardening sysctls and IPv6 off on the Host

Date: 2026-12-15. Issue #54, with #45 (hardening fragment), #29
(kernel-hardening-checker) and #44 (health line). PLAN.md decisions 9 and
27, milestones 2 and 10.

All kernel facts were checked in the Linux 6.18.67 tree on the build
machine (`~/.cache/fenice/output/qemu-test/build/linux-6.18.67`) and in its
resolved `.config`. File and line references point into that tree unless
another source is named. Live checks ran in QEMU (TCG, OVMF, user network)
with the debug image from `feat/42-uplink-dhcp` (commit `2e6e968`, so
`KeepUplink` runs), plus two copies of its kernel rebuilt with a different
built-in command line.

Status, 2026-12-15: #45 (PR #82) landed after this research, and #54 took
its recommendations with these changes. `internal/boot/sysctl.go` and the
fragments in `os/kernel` and `os/board` are the current state; this note is
the research as it was written.

- Three files in the recommended table no longer exist, so #54 leaves their
  lines out: `kernel.kexec_load_disabled` (`KEXEC_CORE` is off),
  `kernel.io_uring_disabled` (`IO_URING` is off) and
  `vm.mmap_rnd_compat_bits` (`IA32_EMULATION` is off, so `COMPAT` is off).
- Yama is on (`CONFIG_SECURITY_YAMA=y`), so `kernel.yama.ptrace_scope=2` is
  in the table.
- `kernel.sysrq`, `kernel.panic`, `kernel.panic_on_oops`,
  `dev.tty.ldisc_autoload` and `dev.tty.legacy_tiocsti` now also get their
  values from Kconfig. Their lines stay as a second check.
- `kernel.modules_disabled` is not in the table: #58 decides about modules.
- `kernel.perf_event_paranoid` stays 3; the kernel treats it as 2.
- The qemu-test command line also has `panic=10` now, so it reads
  `console=ttyS0 kvm_intel.nested=0 noinitrd panic=10 ipv6.disable_ipv6=1`.
  The Dell Board gets `ipv6.disable_ipv6=1` too.
- The health line has two new checks: `sysctl=ok`, or the name and error of
  every failed sysctl, and `ipv6=off`.

## Summary

- Four entries in the issue #54 table do not exist in today's kernel,
  because their Kconfig option is off: `kernel.yama.ptrace_scope`
  (`CONFIG_SECURITY_YAMA` is not set), `kernel.unprivileged_bpf_disabled`
  (`CONFIG_BPF_SYSCALL` is not set, on purpose, rules.txt), and
  `vm.unprivileged_userfaultfd` (`CONFIG_USERFAULTFD` is not set). Writing
  them fails with "no such file or directory" (seen live). The two BPF and
  userfaultfd lines should leave the table, because the feature is compiled
  out, which is stronger. Yama needs a decision in #45: turn it on, or drop
  the line.
- `net.ipv6.conf.{all,default}.disable_ipv6=1` written by fenice-init does
  not reach new network namespaces. A new netns starts with
  `default.disable_ipv6=0`, even with `net.core.devconf_inherit_init_net=1`
  (seen live, and explained by `net/ipv6/addrconf.c` lines 7484 to 7486).
  So a TAP or veth in a VM's netns would get an IPv6 link-local address.
- Recommendation for IPv6: keep `CONFIG_IPV6=y`, add
  `ipv6.disable_ipv6=1` to the built-in command line, and keep the two
  sysctl lines in the table. Details in the next section.
- `kernel.ctrl-alt-del=0` does send `SIGINT` to PID 1 (`kernel/reboot.c`
  lines 838 to 846). With the default value 1, a Ctrl-Alt-Del from the
  keyboard rebooted the debug image at once (seen live). With 0 the Host
  stayed up, and fenice-init dropped the signal.
- `kernel.io_uring_disabled` is not one-way: writing 0 after 2 worked live.
  `kernel.kexec_load_disabled` and `kernel.modules_disabled` are one-way:
  writing 0 after 1 fails with `EINVAL` (seen live).
- Add from KSPP and kernel-hardening-checker, now: `kernel.modules_disabled`,
  `kernel.perf_event_paranoid`, `kernel.randomize_va_space`,
  `dev.tty.ldisc_autoload`, `dev.tty.legacy_tiocsti`, `vm.mmap_min_addr`,
  `vm.mmap_rnd_bits`, `vm.mmap_rnd_compat_bits`, `user.max_user_namespaces`,
  and `net.ipv4.conf.{all,default}.accept_redirects`. Several of these are
  better as Kconfig options in #45; the table then keeps them only while
  the option is on.
- Write the table in stage 2, right after `MountAll` (which mounts
  `/proc`), before the console is reopened, before the getty, and before
  `KeepUplink`. Nothing in the table must wait for a module.

### Recommended table

"One-way" means the kernel refuses to lower the value until reboot.

| sysctl | Value | Why | One-way | Milestone |
|---|---|---|---|---|
| `kernel.kptr_restrict` | 2 | Kernel pointers print as 0 for everyone | no | M1 |
| `kernel.dmesg_restrict` | 1 | Reading the kernel log needs `CAP_SYSLOG` | no | M1 (or `CONFIG_SECURITY_DMESG_RESTRICT=y` in #45) |
| `kernel.perf_event_paranoid` | 3 | KSPP value; upstream it acts like 2, the default | no | M1 |
| `kernel.io_uring_disabled` | 2 | Nothing on the Host uses io_uring (the `Async` engine is not used, milestone 4) | no | M1 (better: `CONFIG_IO_URING=n` in #45, then drop the line) |
| `kernel.kexec_load_disabled` | 1 | No kexec | yes | M1 (exists while `KEXEC_CORE` is set) |
| `kernel.modules_disabled` | 1 | The image loads no modules; blocks loading for good | yes | M1 (or `CONFIG_MODULES=n` in #45) |
| `kernel.sysrq` | 0 | A serial BREAK or a keyboard SysRq cannot reboot or dump | no | M1 |
| `kernel.panic` | 10 | Reboot 10 s after a panic | no | M1 (also `CONFIG_PANIC_TIMEOUT=10` in #45) |
| `kernel.panic_on_oops` | 1 | An oops panics, then reboots | no | M1 (also `CONFIG_PANIC_ON_OOPS=y` in #45) |
| `kernel.ctrl-alt-del` | 0 | Ctrl-Alt-Del sends `SIGINT` to PID 1 instead of an instant reboot | no | M1 |
| `kernel.randomize_va_space` | 2 | Full ASLR; already the default, the line is a read-back check | no | M1 |
| `kernel.yama.ptrace_scope` | 2 | Only `CAP_SYS_PTRACE` may trace. Only if #45 sets `CONFIG_SECURITY_YAMA=y` | no (3 is) | M1 if Yama is on; 3 in M10 |
| `fs.protected_symlinks` | 1 | Symlink races in sticky directories | no | M1 |
| `fs.protected_hardlinks` | 1 | Hardlink races and pinning | no | M1 |
| `fs.protected_fifos` | 2 | `O_CREAT` on someone else's FIFO in a sticky directory | no | M1 |
| `fs.protected_regular` | 2 | Same for regular files | no | M1 |
| `fs.suid_dumpable` | 0 | No core dumps after a privilege change; already the default | no | M1 |
| `dev.tty.ldisc_autoload` | 0 | No line discipline autoload | no | M1 (or `CONFIG_LDISC_AUTOLOAD=n` in #45) |
| `dev.tty.legacy_tiocsti` | 0 | No keystroke injection with `TIOCSTI` | no | M1 (or `CONFIG_LEGACY_TIOCSTI=n` in #45) |
| `vm.mmap_min_addr` | 65536 | Matches the effective value; read-back check | no | M1 (or `CONFIG_DEFAULT_MMAP_MIN_ADDR=65536` in #45) |
| `vm.mmap_rnd_bits` | 32 | Maximum ASLR bits on x86_64 (default 28) | no | M1 |
| `vm.mmap_rnd_compat_bits` | 16 | Maximum for 32-bit programs (default 8); gone if #45 turns off `IA32_EMULATION` | no | M1 |
| `user.max_user_namespaces` | 0 | Second layer: `CONFIG_USER_NS` is already off; the jailer uses no user namespace | no | M1 |
| `net.ipv4.conf.all.accept_redirects`, `net.ipv4.conf.default.accept_redirects` | 0 | The uplink is live in M1; an ICMP redirect from the LAN should not change the Host's routes | no | M1 |
| `net.ipv6.conf.all.disable_ipv6`, `net.ipv6.conf.default.disable_ipv6` | 1 | Second layer for `ipv6.disable_ipv6=1` on the command line; `all` reads 0 without it | no | M1 |

Removed from the issue #54 table: `kernel.unprivileged_bpf_disabled`
(no `bpf(2)` at all, `CONFIG_BPF_SYSCALL` is off) and
`vm.unprivileged_userfaultfd` (no userfaultfd at all, `CONFIG_USERFAULTFD`
is off; the default value is 0 anyway).

Later: `net.ipv4.ip_forward=1`, `rp_filter`, `send_redirects=0`,
`log_martians` (milestone 2); `kernel.yama.ptrace_scope=3` and
`kernel.warn_limit` (milestone 10).

## IPv6 recommendation

Keep `CONFIG_IPV6=y`. Add `ipv6.disable_ipv6=1` to `CONFIG_CMDLINE` in the
board fragment, and keep `net.ipv6.conf.{all,default}.disable_ipv6=1` in the
table. Example for the `qemu-test` board:

```
CONFIG_CMDLINE="console=ttyS0 kvm_intel.nested=0 noinitrd ipv6.disable_ipv6=1"
```

Reasons:

- It is the only way of the ones tested that covers every interface in
  every network namespace from the first moment, including TAP devices in
  the VM network namespaces of decision 9. The value is the default that
  `addrconf_init_net()` gives to every new netns
  (`net/ipv6/addrconf.c` lines 7484 to 7486). Live, a new netns had
  `default.disable_ipv6 = 1` and its `lo` had no `::1`.
- IPv6 sockets still work, so nothing that opens an `AF_INET6` socket
  breaks: Go listens on `[::]` with IPv4-mapped addresses, and dnsmasq is
  unchanged.
- `nftables` `inet` tables (decision 9) need `CONFIG_NF_TABLES_INET`, which
  `depends on IPV6` (`net/netfilter/Kconfig` lines 483 to 486). So
  `CONFIG_IPV6=n` is not possible with decision 9.
- `ipv6.disable=1` is stronger but has costs that are not tested yet: no
  `/proc/sys/net/ipv6` at all (the table lines fail), and its effect on
  `inet` tables, conntrack and NAT could not be tried, because
  `CONFIG_NF_TABLES` is off today. Reconsider it in milestone 2, when
  nftables is in the kernel and can be tested.

The command line change belongs to the board fragment (decision 24), with
a rule in `os/kernel/rules.txt` only if the check script can test part of
`CONFIG_CMDLINE`; today it holds the whole line to the fragment.

## 1. IPv6 off on the Host: four ways compared

### What the kernel does today

- `CONFIG_IPV6=y` in the resolved config. Nothing selects it: the symbol
  is `tristate`, `default y` (`net/ipv6/Kconfig` lines 7 to 9), and
  `x86_64_defconfig` does not name it. Many options `depends on IPV6 ||
  IPV6=n`, which only stops IPv6 from being `m` when they are `y`.
- The kernel does not set any interface up by itself. `CONFIG_IP_PNP=y`,
  but without `ip=` on the command line `ip_auto_config()` returns before it
  opens devices (`net/ipv4/ipconfig.c` line 1503). Live, `lo` was still
  `qdisc noop` (down) after boot.
- An interface gets IPv6 addresses only when it goes up, and only if its
  `disable_ipv6` is 0 (`net/ipv6/addrconf.c` lines 3718 to 3721). So no
  IPv6 address can appear before fenice-init sets the uplink up.
- A new interface copies its settings from the `default` set of its
  namespace (`net/ipv6/addrconf.c` line 396).
- With `disable_ipv6=1` on a device, the kernel drops IPv6 packets on
  receive (`net/ipv6/ip6_input.c` lines 169 to 174) and on send
  (`net/ipv6/ip6_output.c` lines 242 to 247).

Live, without any change, `KeepUplink` sets `eth0` up and the kernel adds
two addresses from QEMU's router advertisement:

```
# ip addr show eth0
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc pfifo_fast qlen 1000
    link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff
    inet 10.0.2.15/24 brd 10.0.2.255 scope global eth0
       valid_lft forever preferred_lft forever
    inet6 fec0::5054:ff:fe12:3456/64 scope site dynamic flags 100
       valid_lft 86376sec preferred_lft 14376sec
    inet6 fe80::5054:ff:fe12:3456/64 scope link
       valid_lft forever preferred_lft forever
```

### Way A: sysctls written by fenice-init

`net.ipv6.conf.all.disable_ipv6=1` and `net.ipv6.conf.default.disable_ipv6=1`.

- When: at the write. Writing `all` also sets `default` and every existing
  device of that namespace (`net/ipv6/addrconf.c` lines 6459 to 6461 and
  6426 to 6440). Writing `default` alone changes only new devices (lines
  6448 to 6451).
- Addresses on the uplink: none, if the write comes before `KeepUplink`.
  Written after the link was up, the addresses go away (seen live):

  ```
  # /tmp/p write net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
  write net.ipv6.conf.all.disable_ipv6=1: ok -> 1
  write net.ipv6.conf.default.disable_ipv6=1: ok -> 1
  # ip addr show eth0
  2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc pfifo_fast qlen 1000
      link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff
      inet 10.0.2.15/24 brd 10.0.2.255 scope global eth0
         valid_lft forever preferred_lft forever
  ```

- New devices in the init netns (a TAP made there): disabled, from
  `default`.
- New network namespaces: not covered. `addrconf_init_net()` copies the
  `all` and `default` sets from the compiled values, or from `init_net`
  when `net.core.devconf_inherit_init_net=1`, but then always sets
  `dflt->disable_ipv6 = ipv6_defaults.disable_ipv6`, the boot parameter
  (`net/ipv6/addrconf.c` lines 7462 to 7486). The documentation of
  `devconf_inherit_init_net` (`Documentation/admin-guide/sysctl/net.rst`
  line 384) does not mention this exception. Live, in a namespace made
  with `unshare(CLONE_NEWNET)` after the writes:

  ```
  # /tmp/p write net.core.devconf_inherit_init_net=1
  write net.core.devconf_inherit_init_net=1: ok -> 1
  # /tmp/p netns
  netns: net.ipv6.conf.all.disable_ipv6 = 1
  netns: net.ipv6.conf.default.disable_ipv6 = 0
  netns: net.ipv6.conf.lo.disable_ipv6 = 0
  netns: lo flags=up|loopback|running addrs=[127.0.0.1/8 ::1/128]
  ```

  With `devconf_inherit_init_net=0` (the default) the result is the same,
  and `all` is 0 too. A moved device (a veth end moved into the netns) is
  registered again there and takes that netns's `default`. So with way A,
  milestone 2 code must write `disable_ipv6=1` inside every VM netns
  before it creates or moves the TAP, or the TAP gets a link-local
  address that a hostile guest can talk to.
- Breaks: nothing. `AF_INET6` sockets still open. Go: the probe in
  `net/ipsock_posix.go` (line 28 onward) binds `[::1]`; that fails with
  `EADDRNOTAVAIL`, so Go marks IPv6 as missing but keeps IPv4-mapped
  sockets. Live: `net.Listen("tcp", ":0")` gave `0.0.0.0:45269`, and a dial
  to an IPv6 literal failed at once with "connect: cannot assign requested
  address", which makes Go's dialer start the IPv4 fallback at once
  (`net/dial.go` lines 729 to 745).

### Way B: `ipv6.disable_ipv6=1` on the command line

This is the module parameter `disable_ipv6` of the built-in IPv6 code
(`net/ipv6/af_inet6.c` line 94; `Documentation/networking/ipv6.rst` line 62:
"Specifies whether to disable IPv6 on all interfaces ... No IPv6 addresses
will be added to interfaces"). It was not one of the three ways in the
issue, but it fills the gap of way A.

- When: before any device exists. Built-in module parameters are parsed
  before the initcalls run, and `addrconf_init_net()` uses the value for
  `init_net` and every later netns.
- Test: the built-in command line wins (`CONFIG_CMDLINE_OVERRIDE=y`), and
  the image boots from an EFI file with no boot loader, so QEMU's
  `-append` cannot be used. The test rebuilt a copy of the debug kernel
  with only `CONFIG_CMDLINE` changed. Live result:

  ```
  # cat /proc/cmdline
  console=ttyS0 kvm_intel.nested=0 noinitrd ipv6.disable_ipv6=1
  # /tmp/p v6
  init: net.ipv6.conf.all.disable_ipv6 = 0
  init: net.ipv6.conf.default.disable_ipv6 = 1
  init: net.ipv6.conf.lo.disable_ipv6 = 1
  init: net.ipv6.conf.eth0.disable_ipv6 = 1
  init: eth0 flags=up|broadcast|multicast|running addrs=[10.0.2.15/24]
  # /tmp/p netns
  netns: net.ipv6.conf.default.disable_ipv6 = 1
  netns: net.ipv6.conf.lo.disable_ipv6 = 1
  netns: lo flags=up|loopback|running addrs=[127.0.0.1/8]
  ```

  `all` reads 0, because the parameter sets only `default`. Writing
  `all=1` in the table makes the read-back clear.
- Root can turn it back on per device. Live, writing
  `net.ipv6.conf.eth0.disable_ipv6=0` brought both `inet6` lines back. Root
  on the Host already controls everything, so this is not a new risk.
- Breaks: the same as way A, which is nothing found.

### Way C: `ipv6.disable=1` on the command line

`inet6_init()` stops after printing a line and registers no IPv6 socket
family, no addrconf and no IPv6 sysctls (`net/ipv6/af_inet6.c` lines 1077
to 1080). `ipv6.rst` line 20: "No IPv6 addresses will be added to
interfaces, and it will not be possible to open an IPv6 socket. A reboot is
required to enable IPv6."

- When: at boot, for every namespace. One-way until reboot.
- Live:

  ```
  [    1.505292] IPv6: Loaded, but administratively disabled, reboot required to enable
  # ls /proc/sys/net/ipv6
  ls: /proc/sys/net/ipv6: No such file or directory
  # /tmp/p v6
  init: socket(AF_INET6): address family not supported by protocol
  # /tmp/p netns
  netns: lo flags=up|loopback|running addrs=[127.0.0.1/8]
  ```

- Breaks:
  - The `net.ipv6.*` table lines fail with "no such file or directory", so
    the table must drop them.
  - Go: `socket(AF_INET6)` fails with `EAFNOSUPPORT`, so both IPv6 and
    IPv4-mapped support are off and Go uses `AF_INET` sockets
    (`net/ipsock_posix.go` probe). Go's resolver still asks for `A` and
    `AAAA` records for the network "tcp" (`net/dnsclient_unix.go` line
    672); an IPv6 answer then fails to dial and the IPv4 fallback runs.
  - dnsmasq 2.93: a failed socket with `EAFNOSUPPORT` or
    `EPROTONOSUPPORT` is "No error if the kernel just doesn't support this
    IP flavour" (`src/network.c` lines 905 to 909).
  - Firecracker and the jailer: no `AF_INET6` in the Firecracker source
    (GitHub code search, `main` branch). The jailer only joins the netns
    with `setns` (`src/jailer/src/env.rs` line 557, v1.18.0).
  - nftables `inet` tables, conntrack and NAT: the netfilter hook code has
    no check for `ipv6_mod_enabled()` outside `nft_fib_netdev.c` and
    `ipvs`, so `inet` chains should still register their IPv6 hooks; they
    would just never see a packet. Not tested: `CONFIG_NF_TABLES` is off
    today. See "Unverified claims".
  - Two harmless log lines at boot: `ah6_init: can't add xfrm type` and
    the same for `esp6`.

### Way D: `CONFIG_IPV6=n`

- When: build time. No IPv6 code at all.
- Breaks decision 9: `CONFIG_NF_TABLES_INET` `depends on IPV6`
  (`net/netfilter/Kconfig` line 484), so there would be no `inet` family
  tables. The ruleset would need separate `ip` tables. It also removes the
  `ip6tables` options and `sit0`.
- Go, dnsmasq and Firecracker behave as in way C.

### Choice

| Way | Covers new netns | `AF_INET6` sockets | `inet` tables | One-way |
|---|---|---|---|---|
| A: sysctls only | no | yes | yes | no |
| B: `ipv6.disable_ipv6=1` | yes | yes | yes | no (per device) |
| C: `ipv6.disable=1` | yes | no | untested | yes |
| D: `CONFIG_IPV6=n` | yes | no | no | build time |

B plus the table lines (A). B covers the VM namespaces without code in
milestone 2, and changes nothing else. Milestone 2 should still check that
each TAP has `disable_ipv6=1` inside its netns, as a test.

`sit0` exists in every namespace because `CONFIG_IPV6_SIT=y` (seen live).
It stays down. #45 can turn `CONFIG_IPV6_SIT` off; nothing in fenice uses
IPv6-in-IPv4 tunnels.

## 2. The issue #54 table, entry by entry

Values read live from the debug image before any write are in the
"Default" column. Doc lines are in
`Documentation/admin-guide/sysctl/kernel.rst` unless another file is named.

| sysctl | Exists with our config | Default (live) | One-way |
|---|---|---|---|
| `kernel.kptr_restrict` | yes (`kernel/printk/sysctl.c` line 71) | 0 | no |
| `kernel.dmesg_restrict` | yes (`kernel/printk/sysctl.c` line 62) | 0 | no |
| `kernel.unprivileged_bpf_disabled` | no: lives in `kernel/bpf/syscall.c` line 6572, built only with `CONFIG_BPF_SYSCALL` | missing | 1 is one-way |
| `kernel.yama.ptrace_scope` | no: `security/yama/yama_lsm.c` line 452, needs `CONFIG_SECURITY_YAMA` | missing | 3 is one-way |
| `kernel.io_uring_disabled` | yes (`io_uring/io_uring.c` line 153) | 0 | no (live: 0 accepted after 2) |
| `kernel.kexec_load_disabled` | yes (`kernel/kexec_core.c` line 1092) | 0 | yes |
| `kernel.sysrq` | yes (`drivers/tty/sysrq.c` line 1147) | 1 (all functions) | no |
| `kernel.panic` | yes (`kernel/panic.c` line 158) | 0 | no |
| `kernel.panic_on_oops` | yes (`kernel/panic.c` line 165) | 0 | no |
| `kernel.ctrl-alt-del` | yes (`kernel/reboot.c` line 1421) | 1 | no |
| `vm.unprivileged_userfaultfd` | no: `fs/userfaultfd.c` line 41, needs `CONFIG_USERFAULTFD` | missing | no |
| `fs.protected_symlinks`, `fs.protected_hardlinks` | yes (`fs/namei.c` lines 1106, 1115) | 0, 0 | no |
| `fs.protected_fifos`, `fs.protected_regular` | yes (`fs/namei.c` lines 1124, 1133) | 0, 0 | no |
| `fs.suid_dumpable` | yes (`fs/exec.c` line 2084) | 0 | no |
| `net.ipv6.conf.{all,default}.disable_ipv6` | yes (`net/ipv6/addrconf.c` line 7151) | 0, 0 | no |

### What each value means

- `kernel.kptr_restrict=2` (line 551): "When `kptr_restrict` is set to 2,
  kernel pointers printed using %pK will be replaced with 0s regardless of
  privileges." KSPP: "There is no CONFIG for the changing the initial
  value".
- `kernel.dmesg_restrict=1` (line 253): "users must have `CAP_SYSLOG` to
  use `dmesg(8)`". `CONFIG_SECURITY_DMESG_RESTRICT` sets the default; it is
  off today.
- `kernel.unprivileged_bpf_disabled=1` (line 1636): "Once set to 1, this
  can't be cleared from the running kernel anymore." The handler refuses
  any other value once it is 1 (`kernel/bpf/syscall.c` lines 6555 to
  6560). Not needed: with `CONFIG_BPF_SYSCALL` off there is no `bpf(2)`
  for anyone. Classic BPF for seccomp and socket filters still works, and
  with `CONFIG_BPF_JIT` off it runs in the interpreter.
- `kernel.yama.ptrace_scope=2` (`Documentation/admin-guide/LSM/Yama.rst`
  line 67): "only processes with `CAP_SYS_PTRACE` may use ptrace". Line 71
  to 73 for 3: "no processes may use ptrace ... Once set, this sysctl value
  cannot be changed." `CONFIG_LSM` already lists `yama`, but
  `CONFIG_SECURITY_YAMA` is not set, so the LSM is not built. Without Yama
  the kernel keeps the classic rule (same uid may trace). On the Host
  every process runs as root or as the jailer's per-VM uid, so Yama mostly
  stops one jailed Firecracker from tracing another one with the same uid
  (the jailer gives each VM its own uid in fenice's plan, so the gain is
  small). Firecracker's seccomp filter also blocks `ptrace`. Decision for
  #45: turn on `CONFIG_SECURITY_YAMA=y` (cheap, and kernel-hardening-checker
  wants `ptrace_scope=3`), or drop the line.
- `kernel.io_uring_disabled=2` (line 489): "io_uring creation is disabled
  for all processes. `io_uring_setup()` always fails with -EPERM. Existing
  io_uring instances can still be used." The range is 0 to 2 with a plain
  min/max handler (`io_uring/io_uring.c` lines 153 to 160), so it can be
  lowered again. Firecracker uses io_uring only for the `Async` block
  engine (`src/vmm/src/io_uring`), which fenice does not use (PLAN.md
  milestone 4). The Go runtime and `net` package do not use io_uring
  (no hits in `runtime`, `internal/poll`, `os`, `net` of Go 1.27.4). Since
  nothing uses it, `CONFIG_IO_URING=n` in #45 is stronger. If #45 does
  that, the sysctl file disappears and the line must leave the table.
- `kernel.kexec_load_disabled=1` (line 518): "Once true, kexec can no
  longer be used, and the toggle cannot be set back to false." The handler
  accepts only 1 (`kernel/kexec_core.c` lines 1092 to 1099: `extra1` and
  `extra2` are both `SYSCTL_ONE`). Live: writing 0 gave "invalid argument";
  writing 1 again was accepted. The file exists while `CONFIG_KEXEC_CORE`
  is set. Today `CONFIG_KEXEC=y` and `CONFIG_CRASH_DUMP=y` both select it.
  #45 turns `CONFIG_KEXEC` off; if `CONFIG_CRASH_DUMP` stays on, the file
  stays too. If both go, drop the line.
- `kernel.sysrq=0` (`Documentation/admin-guide/sysrq.rst` lines 22 to 23):
  "0 - disable sysrq completely". Our config has
  `CONFIG_MAGIC_SYSRQ_DEFAULT_ENABLE=0x1`, so until fenice-init writes 0,
  every SysRq function is on, also through a serial BREAK
  (`CONFIG_MAGIC_SYSRQ_SERIAL=y`; `sysrq.rst` lines 65 to 67). The value
  does not limit `/proc/sysrq-trigger` for root (`sysrq.rst` line 45). To
  close the window before PID 1 runs, #45 can set
  `CONFIG_MAGIC_SYSRQ_DEFAULT_ENABLE=0x0` or `CONFIG_MAGIC_SYSRQ_SERIAL=n`;
  kernel-hardening-checker also accepts `CONFIG_MAGIC_SYSRQ` not set.
- `kernel.panic=10` (line 801): "if positive, the kernel will reboot after
  the corresponding number of seconds". The default comes from
  `CONFIG_PANIC_TIMEOUT=0` (`kernel/panic.c` line 72): hang. A panic before
  fenice-init writes the value (for example "Attempted to kill init" when
  stage 1 fails) still hangs. `CONFIG_PANIC_TIMEOUT=10` in #45, or
  `panic=10` on the built-in line (decision 20), covers the whole boot.
- `kernel.panic_on_oops=1` (line 831): "Panic immediately. If the `panic`
  sysctl is also non-zero then the machine will be rebooted." Default from
  `CONFIG_PANIC_ON_OOPS` (`kernel/panic.c` line 56), off today. Note for
  decision 20: a guest that can trigger a host oops can now reboot the
  Host, which stops every VM. That is the accepted trade-off: an oopsed
  kernel is not trusted to keep running.
- `kernel.ctrl-alt-del=0` (line 237): "When the value in this file is 0,
  ctrl-alt-del is trapped and sent to the `init(1)` program to handle a
  graceful restart. When, however, the value is > 0, Linux's reaction to
  a Vulcan Nerve Pinch (tm) will be an immediate reboot, without even
  syncing its dirty buffers." See "Ctrl-Alt-Del and fenice-init" below.
- `vm.unprivileged_userfaultfd=0` (`Documentation/admin-guide/sysctl/vm.rst`
  line 984): "users without SYS_CAP_PTRACE must pass UFFD_USER_MODE_ONLY
  ... The default value is 0." So the line only repeats the default, and
  with `CONFIG_USERFAULTFD` off it fails. Firecracker uses userfaultfd only
  to restore a snapshot with a `Uffd` memory backend
  (`docs/snapshotting/handling-page-faults-on-snapshot-resume.md`, v1.18.0).
  On 6.1 and later it opens `/dev/userfaultfd`, which the jailer exposes in
  the jail when the host has it (same file lines 34 to 40; jailer
  `src/jailer/src/env.rs` lines 57 and 283). That path ignores this sysctl
  and uses file permissions. fenice does not plan snapshot restore
  (backups copy disks, decision 18), so `CONFIG_USERFAULTFD=n` costs
  nothing today. If snapshots come later, they need `CONFIG_USERFAULTFD=y`,
  and this sysctl can stay 0.
- `fs.protected_symlinks=1`, `fs.protected_hardlinks=1`
  (`Documentation/admin-guide/sysctl/fs.rst` lines 229 and 193): symlinks
  in sticky world-writable directories are followed only when the owners
  match; hardlinks need ownership of, or read/write access to, the source.
  Kernel default 0 (`fs/namei.c` lines 1098 to 1101, plain `static int`).
  Many distributions set them from userspace (systemd's sysctl files); the
  kernel does not.
- `fs.protected_fifos=2`, `fs.protected_regular=2` (`fs.rst` lines 175 and
  213): no `O_CREAT` open of a FIFO or regular file we do not own in a
  sticky world-writable directory; "When set to "2" it also applies to
  group writable sticky directories." Default 0.
- `fs.suid_dumpable=0` (`fs.rst` line 249): "(default) Traditional
  behaviour. Any process which has changed privilege levels or is execute
  only will not be dumped." The line is a read-back check of the default
  (`fs/exec.c` line 87). The jailer changes uid before exec, so Firecracker
  is not dumpable unless it sets that itself.
- `net.ipv6.conf.*.disable_ipv6=1`: see section 1.
- `vm.panic_on_oom=0` (in `init-process-design.md`, not in the issue
  table) is the default (live). Leave it out of the table or keep it as a
  read-back check; it changes nothing.

### Ctrl-Alt-Del and fenice-init

- Source: `ctrl_alt_del()` schedules `kernel_restart(NULL)` when the value
  is non-zero, otherwise `kill_cad_pid(SIGINT, 1)` (`kernel/reboot.c`
  lines 838 to 846). `cad_pid` is set to PID 1 when init starts
  (`init/main.c` line 1534). Callers on x86 are the VT keyboard driver
  (`drivers/tty/vt/keyboard.c` line 624); our config has `CONFIG_VT=y` and
  `CONFIG_KEYBOARD_ATKBD=y`, so the laptop's built-in keyboard can send it.
  `reboot(2)` with `LINUX_REBOOT_CMD_CAD_OFF` sets the same flag
  (`kernel/reboot.c` lines 781 to 785); BusyBox init and systemd use that
  call. The sysctl is the same thing.
- Live, value 1 (default): QMP `send-key ctrl-alt-delete` gave, at once:

  ```
  [   98.821034] ACPI: PM: Preparing to enter system sleep state S5
  [   98.822008] reboot: Restarting system
  ```

- Live, value 0: after the same key, `echo still-alive-after-cad` still
  printed, and QEMU was still running.
- fenice-init today: `CatchSignals` uses `signal.Notify(s.other)` for
  every signal, and `ReapForever` drops them (`internal/boot/reaper.go`).
  So `SIGINT` is caught and ignored. A PID 1 receives only signals it has
  a handler for, and Go installs one, so the signal does arrive.
- What it should do: for now, print one line, for example
  `fenice-init: SIGINT (ctrl-alt-del?) ignored`, so a person at the
  keyboard sees that the key was received. Go cannot tell a kernel
  Ctrl-Alt-Del from `kill -INT 1` by root (it gets no `siginfo`). When the
  shutdown work comes (the reaper comment says "Later issues give SIGTERM
  and SIGINT a shutdown"), SIGINT can start the same orderly reboot as
  `fenice host` would: stop VMs, sync, `reboot(2)`. Keep a rate limit or a
  second-press rule so a stuck key cannot cause many reboots. This is a
  product decision; nothing in the kernel forces it.

## 3. What KSPP and kernel-hardening-checker add

Sources: KSPP "Recommended Settings", sysctls section
(https://kspp.github.io/Recommended_Settings, the page that replaced the
kernsec.org wiki page), and kernel-hardening-checker
`kernel_hardening_checker/checks.py`, function `add_sysctl_checks`, at commit
`b2acfd4f8fba4e91996224b29c992cf83be30904` (lines 913 to 1058).

Items already in the issue table (kptr_restrict, dmesg_restrict,
unprivileged_bpf_disabled, ptrace_scope, io_uring_disabled,
kexec_load_disabled, sysrq, unprivileged_userfaultfd, the four
`fs.protected_*`, suid_dumpable) are covered in section 2. Note that both
sources want `kernel.yama.ptrace_scope=3`, not 2.

### Kernel and memory

| Item | Source | Default (live) | Fit | Why |
|---|---|---|---|---|
| `kernel.modules_disabled=1` | KSPP; checker line 975 | 0 | now | The normal image has no `modprobe` and fenice-init loads nothing. One-way (live: 0 refused). 12 options are `=m` today (for example `CONFIG_EFIVAR_FS=m`, `CONFIG_NF_LOG_IPV4=m`); none is loaded. Milestone 7 needs efivarfs for `BootNext`, so it must become `=y` then. Cleaner: `CONFIG_MODULES=n` in #45, then drop the line |
| `kernel.modprobe=""` | checker line 985 | `/sbin/modprobe` | no | Not needed with `modules_disabled=1`; the checker accepts either |
| `kernel.perf_event_paranoid=3` | KSPP; checker line 950 | 2 | now | Upstream checks only `> 1` and lower (`kernel/events/core.c` line 14636, `include/linux/perf_event.h` lines 1799 to 1814), so 3 acts like 2. KSPP says the same. It costs nothing and passes the checker |
| `kernel.randomize_va_space=2` | KSPP; checker line 1050 | 2 | now | Already the default; keep as a read-back check |
| `user.max_user_namespaces=0` | KSPP; checker line 958 | 3814 | now | `CONFIG_USER_NS` is off, so `CLONE_NEWUSER` already fails. The jailer uses `CLONE_NEWNS` (`chroot.rs` line 23), `CLONE_NEWPID` (`env.rs` line 394) and `setns(CLONE_NEWNET)` (`env.rs` line 557), never a user namespace. So 0 breaks nothing |
| `kernel.unprivileged_userns_clone=0` | checker (Debian only) | missing | no | Not an upstream sysctl |
| `dev.tty.ldisc_autoload=0` | KSPP; checker line 955 | 1 | now | `CONFIG_LDISC_AUTOLOAD=y` sets the default; #45 can turn the option off instead |
| `dev.tty.legacy_tiocsti=0` | KSPP; checker line 957 | 1 | now | `CONFIG_LEGACY_TIOCSTI=y` sets the default; #45 can turn it off. The debug getty does not need `TIOCSTI` |
| `kernel.warn_limit` | KSPP 1; checker 100 | 0 (no limit) | M10 | A guest that can trigger kernel WARNs (KVM has many `WARN_ON_ONCE`) could reboot the Host with a low limit. Decide with data |
| `kernel.oops_limit` | KSPP 1; checker 100 | 10000 | no | No effect while `panic_on_oops=1`: the first oops panics (`kernel.rst` line 760). Set 100 only if the checker's score matters |
| `net.core.bpf_jit_harden=2` | KSPP; checker line 921 | missing | no | `CONFIG_BPF_JIT` is off; the checker accepts that |
| `vm.mmap_min_addr=65536` | checker line 926 | 4096 | now | The sysctl shows `CONFIG_DEFAULT_MMAP_MIN_ADDR=4096`, but the kernel already uses `max(4096, CONFIG_LSM_MMAP_MIN_ADDR=65536)` (`security/min_addr.c`, `update_mmap_min_addr`). Writing 65536 changes nothing real; `CONFIG_DEFAULT_MMAP_MIN_ADDR=65536` in #45 is the clean fix |
| `vm.mmap_rnd_bits=32` | checker line 1054 | 28 | now | `CONFIG_ARCH_MMAP_RND_BITS_MAX=32`. Or `CONFIG_ARCH_MMAP_RND_BITS=32` in #45 |
| `vm.mmap_rnd_compat_bits=16` | checker line 1056 | 8 | now | Only while `CONFIG_COMPAT=y` (`IA32_EMULATION=y`). The checker also passes with `COMPAT` off, which #45 may choose |
| `kernel.apparmor_restrict_unprivileged_unconfined` | checker line 943 | missing | no | AppArmor is not built; the checker accepts "is not set" |

### Network (brief)

The checker takes these from the CIS benchmark (lines 1007 to 1042); KSPP
lists none. Defaults read live from the debug image.

| Item | Default (live) | Fit | Why |
|---|---|---|---|
| `net.ipv4.conf.{all,default}.accept_redirects=0` | 1 | now | The uplink is live in M1. With forwarding off, one of `all` or the interface being 1 is enough to accept (`ip-sysctl.rst` line 1868), so set both. Writing `default` also updates existing devices that were not set by hand (`net/ipv4/devinet.c` lines 2406 to 2418 and 2483) |
| `net.ipv4.conf.all.secure_redirects=0` | 1 | M2 | Moot when `accept_redirects=0`; the checker leaves it commented out |
| `net.ipv4.conf.all.send_redirects=0` | 1 | M2 | Only matters with forwarding. A router should not tell VMs about better routes |
| `net.ipv4.conf.{all,default}.accept_source_route=0` | 0 | M2 (read-back) | Already 0 on a host |
| `net.ipv4.conf.{all,default}.rp_filter=1` | 0 | M2 | Strict reverse path check (`ip-sysctl.rst` line 2009); the max of `all` and the interface counts. Fits the `/30` design; the per-TAP source rule in nftables is the main defense |
| `net.ipv4.conf.{all,default}.log_martians=1` | 0 | M2 or M10 | Useful, but a guest can fill the log with martians; needs the capped logs of M4 |
| `net.ipv4.tcp_syncookies=1` | 1 | M2 (read-back) | Already the default with `CONFIG_SYN_COOKIES=y` |
| `net.ipv4.icmp_echo_ignore_broadcasts=1`, `icmp_ignore_bogus_error_responses=1` | 1, 1 | read-back only | Already the defaults |
| `net.ipv6.conf.*.accept_ra=0`, `accept_redirects=0`, `accept_source_route=0` | 1, 1, 0 | no | Moot with `disable_ipv6=1` on every device. With `ipv6.disable=1` the files do not exist; the checker accepts that |
| `net.ipv4.ip_forward=1` | 0 | M2 | Needed for NAT. Note that a new netns copies the IPv4 `all` and `default` sets from `init_net` by default (`net/ipv4/devinet.c` lines 2780 to 2797), so M2's IPv4 settings reach VM namespaces without extra code |

### The neighbour table (#403)

The ARP neighbour table is one table for the whole Host. Every network
namespace shares it, and only the root namespace has its limits. When it is
full, the Host and every VM namespace can no longer learn a neighbour, such
as the uplink's gateway. Linux 6.18 sources:

| sysctl | Value | Default | Why |
|---|---|---|---|
| `net.ipv4.conf.all.arp_ignore` | 2 | 0 | Answer, and learn, only senders in the subnet of the interface that got the request (`net/ipv4/arp.c` line 408). A request that `arp_ignore` refuses makes no entry, because `neigh_event_ns` runs only when `dont_send` is 0 (lines 849 to 853). With 0, any sender address of a request for the Host's address makes an entry |
| `net.ipv4.conf.{all,default}.arp_accept` | 0 | 0 | No entry from an unsolicited ARP reply or a gratuitous ARP (lines 900 to 913). The kernel uses the larger of `all` and the device, and a device made after boot takes `default`, so both are written |
| `net.ipv4.neigh.default.gc_thresh2` | 4096 | 512 | Room for a burst before the garbage collection starts (`arp.c` lines 182 and 183) |
| `net.ipv4.neigh.default.gc_thresh3` | 8192 | 1024 | The hard limit. The files exist only in the root namespace (`arp.c` line 1522, `net/core/neighbour.c` lines 3848 to 3854), and netlink refuses the limits from another namespace (lines 2509 to 2513). The kernel checks neither value against the other |

A new namespace copies the root's IPv4 `all` and `default` (above), so the
VM namespaces get `arp_ignore` and `arp_accept` too. rp_filter does not
help on the uplink: the default route lets every sender pass. Two boot
proofs send 300 forged ARP frames over a veth pair in a new namespace and
want no entry: requests from senders outside the subnet, and replies that
nothing asked for. Each then sets the value back in that namespace and
wants at least 250 entries from 300 new senders, so the proof could fail.

## 4. When to write them

- They need `/proc/sys`, so after `/proc` is mounted. Stage 1 does not
  mount `/proc` (`internal/boot/switch.go` mounts only the new tmpfs and
  moves it). So: in `stage2`, right after `boot.MountAll(boot.BaseMounts)`.
- Before any child: today the first child is the debug getty
  (`keepGetty`), and later `feniced`, ntpd and the jailer. Settings like
  `fs.protected_*` and `user.max_user_namespaces` should hold before any
  other program runs.
- Before `KeepUplink`, so no IPv6 address and no accepted redirect ever
  exists on the uplink. With `ipv6.disable_ipv6=1` on the command line,
  IPv6 no longer depends on this order, but the redirect lines still do.
- Proposed order in `stage2`:

  ```go
  reaper := boot.NewReaper()
  if err := boot.MountAll(boot.BaseMounts); err != nil { ... }
  sysctlErrs := boot.WriteSysctls("/proc/sys", boot.Sysctls) // new
  if err := boot.ReopenConsole(); err != nil { ... }
  ...
  if gettyPort != "" { go keepGetty(reaper, gettyPort) }
  go boot.KeepUplink(say)
  ```

- Nothing in the recommended table waits for a module: every file exists
  when the kernel starts init, because all of it is built in. Sysctls that
  a module registers appear only after the module loads, and the
  `sysctl.*=` command-line path has the same limit
  (`kernel-parameters.txt` line 7380). With `modules_disabled=1` no module
  can load later, so that case cannot happen.
- Order inside the table: write `kernel.modules_disabled` and
  `kernel.kexec_load_disabled` last, so a failed write of another line is
  not mixed up with them. Write `net.ipv6.conf.all.disable_ipv6` before
  `default` (writing `all` sets `default` too, so `default` is then a
  check).
- Milestone 2: sysctls inside each VM netns (for example
  `disable_ipv6` on the TAP if way B were not used) are written by
  `feniced` after it enters the netns, before it creates the TAP.
- Command-line alternative: `sysctl.kernel.sysrq=0` and similar on the
  built-in line are applied "right before loading the init process"
  (`kernel-parameters.txt` lines 7374 to 7381), which closes the short
  window before fenice-init runs. Section 5 of `init-process-design.md`
  chose the Go table for its errors and tests; keep that, and use Kconfig
  options (#45) for the values that matter during early boot (`sysrq`,
  `panic`, `dmesg_restrict`).

### Reporting a failed write

- Write every line, even after a failure. One missing file should not
  leave the other settings at their defaults.
- After each write, read the file back and compare. A value outside the
  allowed range already fails with `EINVAL` (live: `kexec_load_disabled=0`
  gave "invalid argument"), but a read-back also catches a value that
  something else changed.
- Give the health check one name, `sysctl`, and a result. On success the
  health line can carry `sysctl=ok`; on failure the failure line names the
  first bad sysctl and its error, for example:

  ```
  fenice: FAILED sysctl: kernel.yama.ptrace_scope: open /proc/sys/kernel/yama/ptrace_scope: no such file or directory
  ```

  Print every failure as its own line before that, so a second failure is
  not hidden.
- A missing file is a failure, not a skip. The table and the Kconfig
  fragments must agree; when #45 removes a feature, the same pull request
  removes its line. The QEMU boot test catches a mismatch.

## 5. How to test

### Unit test (Mac)

- A test that holds the expected names and values as a literal map and
  compares it with the table, so a removed or changed line fails, as the
  issue asks:

  ```go
  func TestSysctlTable(t *testing.T) {
      want := map[string]string{
          "kernel.kptr_restrict": "2",
          "kernel.ctrl-alt-del":  "0",
          "net.ipv6.conf.all.disable_ipv6": "1",
          // ... every line of the recommended table
      }
      got := map[string]string{}
      for _, s := range boot.Sysctls {
          if _, dup := got[s.Name]; dup {
              t.Errorf("%s twice", s.Name)
          }
          got[s.Name] = s.Value
      }
      if !maps.Equal(got, want) {
          t.Errorf("table = %v, want %v", got, want)
      }
  }
  ```

- A test of the name-to-path rule: `kernel.ctrl-alt-del` ->
  `kernel/ctrl-alt-del`, `net.ipv6.conf.all.disable_ipv6` ->
  `net/ipv6/conf/all/disable_ipv6`. Interface names with a dot (VLANs) do
  not occur in the table; the code can refuse a name with `/`.
- A test of `WriteSysctls` against `t.TempDir()` as the root: create some
  files, leave one out, and check that every present file got its value
  and that the result names the missing one. The function takes the root
  directory as a parameter for this. This test is pure file IO, so it can
  run on the Mac if the file has no `linux` build tag.

### Boot test (QEMU, `make test`)

- fenice-init prints one line after the writes, for example
  `fenice-init: sysctl: 25 set`, or a line per failure. `tests/boot/run.sh`
  can check that no `sysctl:` failure line appears, and the health line
  check (`sysctl=ok`) covers the rest.
- IPv6 check from fenice-init, with no shell needed: read
  `/proc/net/if_inet6`. It is empty when no device has an IPv6 address
  (live, way B: `cat /proc/net/if_inet6` printed nothing) and missing with
  `ipv6.disable=1`. Report `ipv6=off` on the health line when it is empty
  or missing, and fail otherwise. Do the check after the uplink has an
  address, since addresses appear only on an up interface.
- Debug build, by hand: `ip addr show eth0` has no `inet6` line, and
  `cat /proc/sys/net/ipv6/conf/default/disable_ipv6` prints 1.
- Milestone 2: after the jailer starts, read
  `/proc/sys/net/ipv6/conf/<tap>/disable_ipv6` inside the VM netns, and
  check that it is 1.

### How the live checks here were run

- A small static Go program (`probe`) read and wrote sysctls, made a new
  netns with `unshare(CLONE_NEWNET)` in a locked thread, set `lo` up there,
  listed addresses, and tried `AF_INET6` sockets, `net.Listen` and a dial
  to `[2001:db8::1]:80` with a 2 s timeout. The debug image fetched it with
  `wget` from `10.0.2.2` (QEMU's host address).
- A Python script booted QEMU like `debug-net.sh`, with an extra
  `-qmp unix:...` socket for `send-key ctrl-alt-delete`, logged in on the
  serial console, and typed commands.
- For ways B and C, a copy of the debug kernel tree was rebuilt with only
  `CONFIG_CMDLINE` changed (Buildroot toolchain, `HOSTCC` pointed at
  `output/host/include` for objtool's `gelf.h`). The copies were deleted
  afterwards.

## Pitfalls

- Missing files: three issue lines fail today, because their features are
  compiled out. More lines will disappear when #45 lands
  (`io_uring_disabled` with `CONFIG_IO_URING=n`, `kexec_load_disabled` if
  `KEXEC_CORE` goes, `mmap_rnd_compat_bits` if `COMPAT` goes). The table
  and the fragments must change together.
- `devconf_inherit_init_net=1` does not carry `disable_ipv6` for
  `default` into a new netns. The documentation suggests it does.
- `net.ipv6.conf.all.disable_ipv6` reads 0 with `ipv6.disable_ipv6=1`,
  because the parameter sets only `default`. A read-back of `all` without
  the table line would look like a failure.
- Writing `kernel.kexec_load_disabled=1` twice is fine; writing 0 fails.
  Do not build a "reset to default" step that writes defaults back.
- `kernel.sysrq` and `kernel.ctrl-alt-del` are open from kernel start until
  fenice-init writes them, about two seconds in QEMU. Kconfig closes the
  `sysrq` part.
- `kernel.panic_on_oops=1` turns a guest-triggered host oops into a Host
  reboot. That is intended, but it is a denial of service for every VM.
- With IPv6 on, a dial to an IPv6 address in QEMU's user network hung until
  the timeout (`i/o timeout`) instead of failing fast. With IPv6 off it
  fails at once. Go's dialer falls back to IPv4 in both cases, but the
  hang costs 300 ms per dial (the fallback delay).
- `/proc/sys/net/core/devconf_inherit_init_net` exists only in `init_net`
  (live: missing inside a new netns).

## Unverified claims

- `ipv6.disable=1` with nftables `inet` tables, conntrack and NAT: no test,
  because `CONFIG_NF_TABLES` is off in today's config. The reading of
  `net/netfilter/core.c` (no `ipv6_mod_enabled()` checks in the hook code)
  suggests it works, but this is not proven. Test it in milestone 2 before
  choosing way C.
- Firecracker never opens an `AF_INET6` socket: based on a GitHub code
  search of the `main` branch, not a full read of the v1.18.0 tag.
- Go's behavior with `ipv6.disable=1` beyond the socket probe (that
  `net.Listen("tcp", ":0")` falls back to `AF_INET`) is from reading
  `favoriteAddrFamily` in `net/ipsock_posix.go`; the live probe stopped
  after the failed `AF_INET6` socket and did not print it.
- dnsmasq with `ipv6.disable=1`: from reading `src/network.c` of 2.93, not
  run.
- The jailer gives each VM its own uid (used in the Yama note): this is
  the usual jailer setup with `--uid`, not yet decided in fenice.
- Whether a serial BREAK reaches SysRq on the laptop: the Dell has no
  serial port as far as this note knows; the BREAK path was not tested in
  QEMU.

## Sources

Kernel (Linux 6.18.67 tree on the build machine):

- `Documentation/admin-guide/sysctl/kernel.rst` lines 237 (ctrl-alt-del),
  253 (dmesg_restrict), 489 (io_uring_disabled), 518 (kexec_load_disabled),
  551 (kptr_restrict), 612 (modules_disabled), 760 (oops_limit), 801
  (panic), 831 (panic_on_oops), 968 (perf_event_paranoid), 1184
  (randomize_va_space), 1512 (sysrq), 1636 (unprivileged_bpf_disabled),
  1658 (warn_limit)
- `Documentation/admin-guide/sysctl/fs.rst` lines 175, 193, 213, 229, 249
- `Documentation/admin-guide/sysctl/vm.rst` lines 587, 600, 613, 984
- `Documentation/admin-guide/sysctl/net.rst` line 384
  (devconf_inherit_init_net)
- `Documentation/admin-guide/sysctl/user.rst` line 74
- `Documentation/admin-guide/LSM/Yama.rst` lines 10 to 73
- `Documentation/admin-guide/sysrq.rst` lines 22 to 67
- `Documentation/admin-guide/kernel-parameters.txt` lines 1298, 1312,
  7374 to 7381
- `Documentation/networking/ipv6.rst` lines 20 to 70
- `Documentation/networking/ip-sysctl.rst` lines 924, 1862, 1868, 1967,
  1987, 2009, 2966
- `net/ipv6/addrconf.c` lines 396, 3718 to 3721, 6412 to 6466, 7151,
  7441 to 7487
- `net/ipv6/af_inet6.c` lines 84 to 104, 1077 to 1080
- `net/ipv6/ip6_input.c` lines 169 to 174; `net/ipv6/ip6_output.c` lines
  242 to 247
- `net/ipv6/Kconfig` lines 7 to 9; `net/netfilter/Kconfig` lines 483 to 486
- `net/ipv4/ipconfig.c` line 1503; `net/ipv4/devinet.c` lines 2406 to
  2418, 2483, 2780 to 2797
- `net/core/sysctl_net_core.c` lines 52, 594; `include/linux/netdevice.h`
  lines 752 to 758
- `kernel/reboot.c` lines 29, 781 to 785, 838 to 846, 1421;
  `init/main.c` line 1534; `drivers/tty/vt/keyboard.c` line 624
- `kernel/kexec_core.c` lines 1092 to 1099; `kernel/module/main.c` lines
  141 to 148; `kernel/bpf/syscall.c` lines 6555 to 6580;
  `io_uring/io_uring.c` lines 153 to 168; `fs/userfaultfd.c` line 41;
  `fs/namei.c` lines 1098 to 1140; `fs/exec.c` lines 87, 2084;
  `kernel/panic.c` lines 56, 72, 158, 165; `kernel/exit.c` line 87;
  `security/min_addr.c` (`update_mmap_min_addr`); `security/yama/yama_lsm.c`
  line 452; `kernel/events/core.c` line 14636;
  `include/linux/perf_event.h` lines 1799 to 1814
- Resolved config: `~/.cache/fenice/output/qemu-test/build/linux-6.18.67/.config`

Other:

- KSPP Recommended Settings, sysctls:
  https://kspp.github.io/Recommended_Settings
- kernel-hardening-checker `kernel_hardening_checker/checks.py` at
  `b2acfd4f8fba4e91996224b29c992cf83be30904`, lines 913 to 1058:
  https://github.com/a13xp0p0v/kernel-hardening-checker/blob/b2acfd4f8fba4e91996224b29c992cf83be30904/kernel_hardening_checker/checks.py
- Firecracker v1.18.0: `docs/jailer.md`,
  `docs/snapshotting/handling-page-faults-on-snapshot-resume.md` lines 25
  to 46, `src/jailer/src/chroot.rs` line 23, `src/jailer/src/env.rs` lines
  57, 283, 394, 557:
  https://github.com/firecracker-microvm/firecracker/tree/v1.18.0
- Go 1.27.4 (Buildroot `host-go`): `src/net/ipsock_posix.go` lines 28 to
  80, `src/net/ipsock.go` lines 280 to 307, `src/net/dial.go` lines 680 to
  745, `src/net/dnsclient_unix.go` line 672
- dnsmasq 2.93 (`dnsmasq-2.93.tar.xz`, sha256 `0c00d4e5...bc19`, the hash
  in Buildroot's `package/dnsmasq/dnsmasq.hash`): `src/network.c` lines
  905 to 909
- fenice: `internal/boot/boot.go`, `internal/boot/reaper.go`,
  `cmd/fenice-init/main.go`, `internal/boot/uplink.go` on
  `feat/42-uplink-dhcp`, `os/kernel/rules.txt`, PLAN.md, issues #29, #44,
  #45, #54
