# eBPF: how others use it, what it costs, and whether fenice needs it

Date: 2026-12-16. Background for `os/kernel/rules.txt` (lines 110 to 112,
`CONFIG_BPF_SYSCALL` is not set), the proof `bpf -> ENOSYS`
(`internal/hardening/proofs.go` line 37), PLAN.md decisions 9, 11 and 12,
and ADRs 0002, 0004, 0010 and 0011.

## How each claim is known

- **[code]**: read in the source at a pinned version. Kernel facts come
  from Linux `v6.18.67`, the Host kernel: the partial tree in
  `.claude/research-src/linux-6.18.67-net/linux-6.18.67` and the full tree
  on the build machine. Kernel options come from the resolved `.config` of
  the `dell-precision-5540-debug` image on the build machine
  (`~/.cache/fenice/output/m01b-laptop-prep/.../linux-6.18.67/.config`).
- Other source, read at these versions:
  Firecracker `v1.18.0`; Kata Containers `4.4.0` (commit `f9cbda4d`);
  gVisor `release-20261207.4` (commit `45c1d7d9`); E2B infra (commit
  `f32ee8a2`); systemd `257.13`; Buildroot `2026.11`; and, downloaded on
  2026-12-16 from the default branch: runc `13db9e1e`, crun `a70b5c2e`,
  cilium/ebpf `6f2b5e56` (latest release `v0.22.0`), Cloud Hypervisor
  `e93e6fa0`, Tetragon `9cd70d36`, Falco libs `43ae1609`, Tracee
  `2f9dc40c`, kernel-hardening-checker `b2acfd4f`.
- **[docs]**: a project's own documentation, blog or advisory, read on
  2026-12-16. URLs are in the text.
- Nothing was built or run for this note. Where a claim is my reading of
  code and was not tried, it says "from the code". Where I could not find a
  primary source, it says "unconfirmed".

## Summary

- **Keep eBPF off.** `CONFIG_BPF_SYSCALL` and `CONFIG_BPF_JIT` stay off.
  Nothing planned for milestones 2 to 3b needs them. Every use that others
  make of eBPF has a non-eBPF tool that fenice already plans or already has.
- **The microVM projects closest to fenice do not use eBPF on the host.**
  Firecracker, its jailer and Cloud Hypervisor only use classic BPF, for
  seccomp. AWS Lambda's whitepaper lists seccomp-bpf, iptables and
  Firecracker's rate limiter, not eBPF. E2B moved its sandbox network to
  nftables; its "eBPF observer" is netlink interface counters, with a
  comment that eBPF may come later. Kata uses eBPF only inside the guest,
  for cgroup v2 device rules.
- **Where others do use eBPF, it is for three things:**
  1. Networking at scale: Cilium (XDP, tc, socket hooks), Fly.io (XDP and
     tc for UDP), gVisor (an optional, experimental AF_XDP path).
  2. Runtime security and tracing: Falco, Tetragon, Tracee (kprobes,
     tracepoints, BPF LSM). All three need BTF, and they read kernel memory
     with `bpf_probe_read_kernel`, which fenice's lockdown in
     confidentiality mode turns off.
  3. cgroup v2 device rules: runc, crun, systemd, gVisor's runsc. cgroup v2
     has no other way to filter device access.
- **fenice does not need any of the three today.** Per-VM egress policy is
  nftables on the TAP (decision 9). Per-VM counters come from nftables,
  netlink and Firecracker's own metrics. Rate limits come from Firecracker's
  rate limiter. Device access is already limited by the jailer's chroot,
  which holds only the device nodes the VM needs. Core scheduling (ADR 0010)
  does not need sched_ext.
- **The cost is real and well documented.** Verifier and JIT bugs have
  given kernel code execution many times (examples: CVE-2017-16995,
  CVE-2020-8835, CVE-2021-3490, CVE-2021-29154, CVE-2022-23222,
  CVE-2023-2163). Unprivileged `bpf(2)` is off by default since the
  `BPF_UNPRIV_DEFAULT_OFF` option, but root can still load programs, and
  root in fenice is the Host. Signed BPF programs exist in 6.18, but the
  kernel only checks a signature when the loader sends one; refusing
  unsigned programs needs an LSM that is not in mainline (unconfirmed).
- **One surprise for fenice:** a cgroup BPF program on the VM's cgroup would
  not see guest traffic. The `cgroup_skb` hooks run only for packets that
  belong to a local socket, and Firecracker writes guest frames to a TAP
  file descriptor, not to a socket (from the code). So per-VM network policy
  with eBPF would have to sit on the TAP (tc or XDP), the same place where
  the nftables rules already sit.
- **If eBPF is ever turned on**, turn on the smallest profile for one named
  use, with root only, the JIT always on and hardened, no tracing, no BPF
  LSM and no sched_ext. The section "If it is turned on" lists the options
  and the proofs that must come with them.

## 1. What fenice has today

### Kernel options

From the resolved `.config` (lines in that file):

```
CONFIG_BPF=y                   # line 112, the classic BPF interpreter
CONFIG_HAVE_EBPF_JIT=y         # line 113
# CONFIG_BPF_SYSCALL is not set   (line 119)
# CONFIG_BPF_JIT is not set       (line 120)
# CONFIG_KPROBES is not set       (line 758)
# CONFIG_NF_TABLES is not set     (line 1204, milestone 2 turns it on)
CONFIG_NET_SCHED=y             # line 1252
# CONFIG_NET_CLS_BPF is not set   (line 1298)
CONFIG_NET_CLS_ACT=y           # line 1308
# CONFIG_NET_ACT_BPF is not set   (line 1320)
CONFIG_LSM="lockdown,yama"     # line 4700
CONFIG_DEBUG_INFO_NONE=y       # line 5099, so no BTF
# CONFIG_FTRACE is not set        (line 5284)
```

`CONFIG_BPF` is a hidden option that classic BPF needs (`kernel/bpf/Kconfig`
lines 3 to 6). It cannot be turned off while seccomp and socket filters are
used. `os/kernel/hardening.config` lines 54 to 56 set lockdown in
confidentiality mode (`CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY=y`).

### What uses classic BPF

- The DHCP client's socket filter (`internal/boot/dhcpconn.go`; the filter
  is in `docs/research/dhcp-client.md` lines 817 to 825).
- Firecracker's seccomp filters. Firecracker compiles them at build time
  with libseccomp (`src/seccompiler/src/lib.rs` line 60) and installs them
  with `seccomp(2)` (`src/vmm/src/seccomp.rs` lines 118 to 128).
- The kernel turns every classic program into an internal eBPF program
  before it runs it, or JIT-compiles it if the JIT is on
  (`net/core/filter.c` lines 1339 to 1376, `bpf_prepare_filter`). With
  `BPF_JIT` off, both run in the interpreter.

### The proof that exists

`internal/hardening/run_linux_amd64.go` lines 184 to 190 call
`bpf(BPF_PROG_LOAD, NULL, 0)` and want `ENOSYS`. The proof covers
`CONFIG_BPF_SYSCALL` (`proofs.go` line 37). The LSM judge wants exactly
`capability`, `lockdown` and `yama` to be active
(`internal/hardening/judge.go` lines 195 to 204), so a BPF LSM would fail
it.

## 2. How others use eBPF

### 2.1 MicroVM and sandbox projects

| Project | eBPF on the host? | What it uses | Source |
|---|---|---|---|
| Firecracker and jailer | No | Classic BPF for seccomp only | [code] a search of the whole `v1.18.0` tree for `ebpf`, `bpf_prog` and `BPF_PROG` finds only seccomp code and guest kernel configs |
| Cloud Hypervisor | No | Classic BPF for seccomp (`seccompiler` crate) | [code] the same search finds nothing outside seccomp |
| AWS Lambda | Not documented | "seccomp-bpf", "iptables and routing tables", "Firecracker configuration - Used to rate limit block device and network device throughput" | [docs] Lambda security whitepaper, `l.txt` lines 641 to 657 in `.claude/research-src/aws-lambda-security-whitepaper` |
| AWS Fargate | Not documented | | unconfirmed: no first-party document found |
| E2B | No (counters through netlink) | nftables for NAT and the host firewall; "eBPF: observer.Attach() adds optional per-veth counters (best-effort)", but the observer reads netlink interface statistics | [code] `packages/orchestrator/pkg/sandbox/network/v2/network.go` lines 30 to 38; `observability.go` lines 12 to 16: "The abstraction is kept so tc/eBPF can replace netlink stats later" |
| Kata Containers | Only in the guest | The guest kernel turns on `BPF_SYSCALL` and `CGROUP_BPF` "for cgroups v2" (device rules inside the VM); a debug guest kernel adds tracing. On the host, the runtime only warns when `bpf_jit_enable` is 0, to speed up QEMU's seccomp filter | [code] `tools/packaging/kernel/configs/fragments/common/cgroup.conf` lines 24 to 26; `fragments/debug/ebpf.conf`; `src/runtime/virtcontainers/qemu.go` lines 1348 to 1362 |
| gVisor (runsc) | Yes, two small uses | 1. cgroup v2 device rules: `BPF_PROG_TYPE_CGROUP_DEVICE` built by hand and attached with `BPF_PROG_ATTACH`. 2. An experimental AF_XDP network path, compiled in only with the `xdp` build tag, using cilium/ebpf | [code] `runsc/cgroup/devices_unsafe.go` lines 40 to 64; `runsc/sandbox/xdp.go` lines 15 to 50; `runsc/config/config.go` line 379 (`EXPERIMENTAL-xdp`) |
| gVisor (inside the sandbox) | | The Sentry emulates `bpf(2)` for the sandboxed program, for cgroup device programs only; "gVisor currently does not support running eBPF programs" in general | [code] `pkg/sentry/syscalls/linux/sys_ebpf.go` lines 60 to 77; `pkg/ebpf/ebpf.go` line 17 |
| Fly.io | Yes, for UDP | "We do this by transparently encapsulating and routing UDP in the kernel using XDP and TC BPF. The routing logic for this scheme is written into BPF maps by a process (`udpcatalogd`)" | [docs] https://fly.io/infra-log/2024-05-25/ |

Fly.io's later post is the most useful lesson here. It describes
`udp-xdp`, "an eBPF program hooked onto every Machine's network interface",
and a BPF map on every host fed with the location of every Machine in the
fleet. They had "incidents where syncing Corrosion into the map broke", and
call `udp-xdp` "the component we already couldn't debug". They moved the
routing to VXLAN and kernel routing tables, and kept in eBPF only a check
that "depend[s] on no external data at all": "That's the kind of thing that
belongs in eBPF. Complex logic and a synchronized copy of the fleet don't"
(https://fly.io/blog/throwing-out-the-phonebook/; the page shows no date).

`docs/research/egress-allowlist.md` line 576 notes that one self-hosted
Firecracker product, CreateOS Sandbox, says in a blog post that it filters
egress with eBPF. Its own docs do not say so; that stays unconfirmed.

### 2.2 Networking

- **Cilium** is a Kubernetes network plugin built on eBPF. Its docs name
  four hooks: XDP ("the earliest point possible in the networking
  driver"), tc ingress and egress ("after the networking stack has done
  initial processing of the packet"), socket operations, and socket
  send/recv (https://docs.cilium.io/en/stable/network/ebpf/intro/). Its
  base kernel options are `BPF_SYSCALL`, `NET_CLS_BPF`, `BPF_JIT`,
  `NET_CLS_ACT`, `NET_SCH_INGRESS`, `DEBUG_INFO_BTF`, `CGROUP_BPF`,
  `PERF_EVENTS` and more, and "In order to install eBPF programs
  system-wide, `CAP_SYS_ADMIN` privileges are required"
  (https://docs.cilium.io/en/stable/operations/system_requirements/).
- **bpfilter**, the plan to run iptables rules as eBPF inside the kernel,
  was removed in Linux 6.8 by commit `98e20e5e13d2` ("bpfilter: remove
  bpfilter"). The project now lives in user space
  (https://lore.kernel.org/bpf/20240105170105.21070-1-daniel@iogearbox.net/T/).
  6.18 has no `net/bpfilter` [code].
- **nftables versus XDP.** For fenice the question is where a filter can
  run. Both nftables and tc or XDP can sit on the VM's TAP. The TAP driver
  runs an attached XDP program on frames that Firecracker writes, that is
  on guest egress, in `tun_build_skb` (`drivers/net/tun.c` lines 1676 to
  1690) and `tun_xdp_one` (line 2477). So XDP on the TAP would see every
  guest packet before the kernel stack. nftables sees them a little later,
  in the forward hook, which is early enough for a home Host.
- **cgroup socket hooks do not see guest traffic** (from the code). The
  egress hook runs only when the packet has a socket and that socket is a
  full socket of the cgroup (`include/linux/bpf-cgroup.h` lines 203 to
  214). The ingress hook needs `sk && sk_fullsock(sk)` (lines 191 to 199).
  A frame that Firecracker writes to the TAP enters the stack as a
  received packet with no local socket, and is then forwarded. So
  systemd-style `IPAddressDeny=` (a `cgroup_skb` program,
  `src/core/bpf-firewall.c` line 228) on the VM's cgroup would filter
  Firecracker's own sockets (the API socket, vsock is not IP), not the
  guest. This was not tried.

### 2.3 Runtime security and tracing

| Tool | Program types | Kernel needs | Source |
|---|---|---|---|
| Falco | "Modern eBPF probe (default)" or a kernel module | "A kernel that exposes BTF"; "Usually, all versions >=5.8 are enough"; capabilities `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_RESOURCE`, `CAP_SYS_PTRACE` (the page spells the first two `CAP_SYS_BPF` and `CAP_SYS_PERFMON`) | [docs] https://falco.org/docs/concepts/event-sources/kernel/; [code] the modern probe uses `BPF_CORE_READ`, kprobes and task iterators (`driver/modern_bpf/programs`) |
| Tetragon | kprobes, tracepoints, LSM hooks; it can enforce by overriding a return value or sending `SIGKILL` | `BPF_SYSCALL`, `BPF_JIT`, `BPF_EVENTS`, `FTRACE_SYSCALLS`, `DEBUG_INFO_BTF`, `BPF_KPROBE_OVERRIDE`, `CGROUP_BPF`, and more; `CONFIG_BPF_LSM` and `bpf` in `lsm=` for LSM hooks | [docs] `docs/content/en/docs/installation/faq.md` lines 113 to 142; `concepts/enforcement/_index.md` lines 12 to 26; `concepts/tracing-policy/hooks.md` lines 596 to 620 |
| Tracee | kprobes, tracepoints, LSM | "Linux kernel version 5.4 or newer"; BTF at `/sys/kernel/btf/vmlinux`; some events need the kernel symbol table | [docs] `docs/docs/install/prerequisites.md` lines 44 to 78 |

All three read kernel structures. Tetragon calls `probe_read_kernel`
directly (`bpf/lib/bpf_cgroup.h` lines 112 to 158), and libbpf's
`BPF_CORE_READ` uses the same helper. In 6.18 the helper is offered only
when lockdown allows `LOCKDOWN_BPF_READ_KERNEL`
(`kernel/bpf/helpers.c` lines 2082 to 2089). That reason sits in the
confidentiality group (`include/linux/security.h` lines 148 to 157), which
fenice forces. So on fenice these tools would fail to load their programs
even with every BPF option on (from the code; not tried). Making them work
would mean lowering lockdown to integrity mode, which also gives back
`/proc/kcore`, kprobes, perf and tracefs reads to root.

### 2.4 cgroup v2 device control

cgroup v2 has no device files. Device rules are a `BPF_PROG_TYPE_CGROUP_DEVICE`
program attached to the cgroup, which needs `CGROUP_BPF`, and that needs
`BPF_SYSCALL` (`init/Kconfig` lines 1308 to 1310).

- **runc** (through `github.com/opencontainers/cgroups`) builds the program
  from the device rules and attaches it with its own raw `bpf(2)` calls,
  "roughly equivalent" to cilium/ebpf (`devices/ebpf_linux.go` lines 97,
  178, 345 and 401). If loading fails, runc goes on only when every rule
  is an allow-all rule (`devices/v2.go` lines 28 to 73).
- **crun** does the same in C (`src/libcrun/ebpf.c` line 489).
- **systemd** uses it for `DeviceAllow=` (`src/core/bpf-devices.c` line
  174). It also uses `cgroup_skb` for `IPAddressAllow=` and
  `RestrictNetworkInterfaces=`, `cgroup/bind4` and `bind6` for
  `SocketBindAllow=`, and a BPF LSM program on `file_open` for
  `RestrictFileSystems=` (`src/core/bpf/*/*.bpf.c`; man page
  `systemd.resource-control.xml` line 946).
- **gVisor's runsc**: see the table in 2.1.
- **Firecracker's jailer** has no device control. It makes `/dev/kvm`,
  `/dev/net/tun` and `/dev/urandom` with `mknod` inside the chroot and
  gives them to the VM's uid (`docs/research/kernel-cmdline-kvm-cgroups.md`
  section 4, citing `src/jailer/src/env.rs` lines 702 to 727).

### 2.5 BPF LSM

`CONFIG_BPF_LSM` needs `BPF_EVENTS`, `BPF_SYSCALL`, `SECURITY` and
`BPF_JIT` (`kernel/bpf/Kconfig` lines 92 to 102), and `bpf` in the LSM
list. `BPF_EVENTS` needs `KPROBE_EVENTS` or `UPROBE_EVENTS` and
`PERF_EVENTS` (`kernel/trace/Kconfig` lines 810 to 817). Users seen here:
systemd's `RestrictFileSystems=` and Tetragon's LSM hooks. Loading an LSM
program needs `CAP_PERFMON` (`is_perfmon_prog_type`,
`kernel/bpf/syscall.c` lines 2807 to 2822) as well as `CAP_BPF`.

### 2.6 Scheduling: sched_ext

`CONFIG_SCHED_CLASS_EXT` needs `BPF_SYSCALL`, `BPF_JIT` and
`DEBUG_INFO_BTF` (`kernel/Kconfig.preempt` line 168). The kernel docs
promise that "the default scheduling behavior is restored anytime an error
is detected, a runnable task stalls, or on invoking the SysRq key sequence
SysRq-S" (`Documentation/scheduler/sched-ext.rst` lines 18 to 21). fenice
sets `kernel.sysrq=0`, so that last escape is not there.

sched_ext does not replace core scheduling. With `CONFIG_SCHED_CORE`, the
core scheduling layer still decides which tasks may share a core, and asks
the BPF scheduler only for the order of two tasks through the optional
`ops.core_sched_before()` (`kernel/sched/ext.c` lines 2541 to 2585). No
microVM project above uses sched_ext. Nothing in ADR 0010 needs a
scheduling policy that the default scheduler, cpusets and `cpu.weight`
cannot give.

### 2.7 Loading eBPF from Go without cgo

cilium/ebpf is "a pure Go library" for loading eBPF programs (`README.md`
line 7). No file in the tree has `import "C"` [code]. Programs can be
written in C and compiled with `bpf2go`, which needs clang only at build
time (`docs/ebpf/guides/getting-started.md` line 22), or written as
instructions in Go with the `asm` package (`README.md` lines 38 to 40). So
ADR 0004 does not block eBPF. runc shows the other way: a few raw `bpf(2)`
calls through `golang.org/x/sys/unix`, with no library at all.

## 3. What turning it on costs

### 3.1 Verifier and JIT bugs

The verifier is the only thing between a loaded program and kernel memory.
These are some of the bugs that broke it, each from the CVE record at
`https://cveawg.mitre.org/api/cve/<id>`:

| CVE | Part | What it gave | Fix commit |
|---|---|---|---|
| CVE-2017-16995 | verifier, sign extension in `check_alu_op` | "memory corruption"; local users | `95a762e2c8c9` |
| CVE-2020-8835 | verifier, 32-bit register bounds | "out-of-bounds reads and writes in kernel memory" | `f2d67fec0b43` |
| CVE-2021-3490 | verifier, ALU32 bounds for AND, OR, XOR | "out of bounds reads and writes ... arbitrary code execution" | `049c4e13714e` |
| CVE-2021-31440 | verifier, 64-bit to 32-bit bounds | local privilege escalation | `10bf4e83167c` |
| CVE-2021-29154 | x86 JIT, branch displacement | "execute arbitrary code within the kernel context" | `26f55a59dc65`, `e4d4d456436b` |
| CVE-2021-33624 | verifier, speculative type confusion | "an unprivileged BPF program can read arbitrary memory locations via a side-channel attack" | `9183671af6db` |
| CVE-2022-23222 | verifier, pointer arithmetic on `*_OR_NULL` types | "local users to gain privileges" | `64620e0a1e71` |
| CVE-2023-2163 | verifier, state pruning | "arbitrary read/write in kernel memory, lateral privilege escalation, and container escape" | `71b547f56124` |

Most of these were exploited through unprivileged `bpf(2)`. That path is
closed by default today (3.2). But the same verifier runs for root, so on
a Host where root loads programs, a bug matters only if an attacker can
already run code as root or can change what root loads.

### 3.2 Who can call bpf(2)

- `kernel.unprivileged_bpf_disabled` starts at 2 when
  `CONFIG_BPF_UNPRIV_DEFAULT_OFF=y` (`kernel/bpf/syscall.c` lines 67 to
  68). That option defaults to `y` (`kernel/bpf/Kconfig` lines 73 to 88).
  Value 2 can be changed back to 0 by root. Value 1 cannot be changed
  until reboot (`syscall.c` lines 6546 to 6566, the check is line 6559; kernel docs
  `Documentation/admin-guide/sysctl/kernel.rst` lines 1636 to 1655).
- With the sysctl at 1 or 2, map creation and program loading without
  `CAP_BPF` fail with `EPERM` (`syscall.c` lines 1456 and 2928).
- Even with the sysctl at 0, a process without `CAP_BPF` may load only
  `BPF_PROG_TYPE_SOCKET_FILTER` and `BPF_PROG_TYPE_CGROUP_SKB`
  (`syscall.c` lines 2936 to 2939).
- Network program types (tc, XDP, cgroup device and socket hooks) also
  need `CAP_NET_ADMIN`; tracing, LSM and struct_ops types also need
  `CAP_PERFMON` (`is_net_admin_prog_type` and `is_perfmon_prog_type`,
  `syscall.c` lines 2776 to 2822).
- On fenice, the jailed Firecracker process has none of these
  capabilities. Its seccomp filter also has no rule for `bpf`, and its
  default action is `trap` (Firecracker `resources/seccomp/
  x86_64-unknown-linux-musl.json`: no `"syscall": "bpf"` entry; line 3).
  So a guest that took over Firecracker would meet two walls before the
  verifier.

### 3.3 BPF token

A BPF token lets a process in a user namespace use chosen BPF commands and
program types. A token can only be made from a BPF filesystem mounted with
`delegate_*` options, by a process in that filesystem's user namespace,
and never in the initial user namespace: "Creating BPF token in
init_user_ns doesn't make much sense" (`kernel/bpf/token.c` lines 138 to
158). fenice has `CONFIG_USER_NS` off and `user.max_user_namespaces=0`
(`docs/research/hardening-sysctls.md`), so no token can exist on the Host.

### 3.4 Signed BPF programs

6.18 can check a PKCS#7 signature over a program's instructions against a
kernel keyring (`bpf_prog_verify_signature`, `kernel/bpf/syscall.c` lines
2825 to 2864). But it runs only `if (attr->signature)`, that is only when
the loader sends a signature (lines 3033 to 3037). An unsigned program
still loads. Refusing unsigned programs is left to an LSM. The Hornet LSM
for that was merged into the LSM maintainer's `lsm/dev` branch in May
2026 (mailing list thread "[PATCH v7 00/10] Reintroduce Hornet LSM",
https://ratatoskr.run/linux-security-module/2026/05/6365850/t). Whether it
is in a released kernel is unconfirmed, and it is not in 6.18.

### 3.5 JIT spraying, the interpreter, and Spectre

- `net.core.bpf_jit_harden` blinds constants in JIT output. "Enabling
  hardening trades off performance, but can mitigate JIT spraying"; 1
  hardens only unprivileged programs, 2 hardens all
  (`Documentation/admin-guide/sysctl/net.rst` lines 94 to 108;
  `include/linux/filter.h` lines 1396 to 1410).
- `CONFIG_BPF_JIT_ALWAYS_ON` "removes BPF interpreter to avoid speculative
  execution of BPF instructions by the interpreter" (`kernel/bpf/Kconfig`
  lines 58 to 67). The interpreter is compiled only without it
  (`kernel/bpf/core.c` line 1783). It needs `BPF_SYSCALL`.
- Project Zero's Spectre variant 2 proof of concept read host memory from
  a KVM guest by using "the eBPF interpreter, which is built into the host
  kernel": "the presence of the code in the host kernel's text section is
  sufficient", and "there is no legitimate way to invoke it from inside a
  VM" (https://projectzero.google/2018/01/reading-privileged-memory-with-side.html).
  fenice has that interpreter today, because classic BPF needs it. The
  defense is the CPU mitigations (`CONFIG_CPU_MITIGATIONS=y`,
  `rules.txt`), not eBPF being off. This is the one place where turning
  eBPF on (with `JIT_ALWAYS_ON`) would remove code instead of adding it,
  and it is a weak reason: retpolines and IBRS are the real fix.
- `BPF_JIT` without `BPF_SYSCALL` is possible. It would JIT the seccomp
  filters and socket filters only. Kata warns when the JIT is off, because
  QEMU's seccomp filter is slower then (`qemu.go` lines 1361 to 1362). It
  would also let any process on the Host feed classic BPF to the JIT
  (CVE-2021-29154 was a JIT bug). fenice has not measured its seccomp cost
  (`docs/research/speed-and-efficiency.md`, section "seccomp"), so there is
  no reason yet.

### 3.6 What hardening guides say

- KSPP: "Turn off unprivileged eBPF access. kernel.unprivileged_bpf_disabled
  = 1" and "Turn on BPF JIT hardening, if the JIT is enabled.
  net.core.bpf_jit_harden = 2" (https://kspp.github.io/Recommended_Settings).
- kernel-hardening-checker accepts `BPF_SYSCALL` "is not set" in place of
  each BPF check: `BPF_UNPRIV_DEFAULT_OFF=y` (checks.py lines 402 to 403),
  `BPF_JIT_ALWAYS_ON=y` from CLIP OS (lines 545 to 546), the sysctl
  `kernel.unprivileged_bpf_disabled=1` (lines 967 to 969), and
  `net.core.bpf_jit_harden=2` or `BPF_JIT` not set (lines 921 to 923). It
  also lists `BPF_SYSCALL` "is not set" as a lockdown item on its own
  (line 558).
- Lockdown in confidentiality mode already turns off `bpf_probe_read_kernel`
  (3.1 above), so most tracing use is gone on fenice in any case.

### 3.7 Build cost

- BTF (`CONFIG_DEBUG_INFO_BTF`) needs DWARF debug info and pahole at build
  time (`lib/Kconfig.debug` lines 377 to 390). Buildroot has
  `BR2_LINUX_KERNEL_NEEDS_HOST_PAHOLE` for it (`linux/Config.in` lines 581
  to 588). fenice builds with `DEBUG_INFO_NONE`. BTF also makes the EFI
  file larger; the size was not measured.
- sched_ext, BPF LSM, Tetragon, Falco and Tracee all need BTF. tc, XDP and
  cgroup device programs do not, if written without CO-RE.

## 4. Fit for fenice, use by use

| Use | What eBPF would add | The non-eBPF way | Kconfig for eBPF | Surface added |
|---|---|---|---|---|
| Per-VM egress policy on the TAP | Packet logic in C at the TAP; XDP sees guest frames first | nftables `inet` tables on each TAP, already decision 9 and #147; dnsmasq `--nftset` for names | `BPF_SYSCALL`, `BPF_JIT`, and `NET_CLS_BPF` or tcx (needs `NET_XGRESS`, which `BPF_SYSCALL` selects) | Verifier, JIT, maps; a second firewall beside nftables that must agree with it |
| Per-VM rate limits | Policers in tc or XDP | Firecracker's rate limiter (token buckets per device, `docs/design.md` lines 136 to 140; `PATCH /network-interfaces`), nftables `limit`, tc `police` (`NET_CLS_ACT=y` today) | as above | as above |
| Per-VM traffic counters | Per-flow counters | nftables counters (already planned for connection logs), netlink interface statistics (what E2B does), Firecracker metrics `net_{iface_id}` (`docs/metrics.md` line 188) | as above | as above |
| Observing VM processes on the Host | Syscall and file events for the Firecracker processes | The jailer's seccomp already traps anything unexpected; cgroup files (`cpu.stat`, `memory.current`, `pids.current`); `/proc/<pid>`; PSI | `BPF_SYSCALL`, `BPF_JIT`, `BPF_EVENTS` (needs `KPROBE_EVENTS` or `UPROBE_EVENTS`), `DEBUG_INFO_BTF`, `FTRACE` | Kprobes, tracing, BTF; and lockdown must drop to integrity mode, or the tools cannot read kernel memory |
| cgroup v2 device control for the jailer | A second wall: even if a device node appeared in the chroot, the cgroup would refuse it | The chroot holds only `kvm`, `net/tun` and `urandom`; the jailer execs Firecracker with `.uid()` and `.gid()` set to the VM's ids (`src/jailer/src/env.rs` lines 574 to 577), and a change from uid 0 to another uid clears all capabilities (capabilities(7)), so Firecracker has no `CAP_MKNOD` | `BPF_SYSCALL`, `CGROUP_BPF` | Verifier for root; smallest of all uses: one tiny program per VM, no BTF, no tracing |
| sched_ext with core scheduling (ADR 0010) | A custom policy, for example idle coding VMs behind a fuzzer | Default scheduler with cpusets, `cpu.weight` and core scheduling cookies | `BPF_SYSCALL`, `BPF_JIT`, `DEBUG_INFO_BTF`, `SCHED_CLASS_EXT` | Scheduler logic loaded at run time; with `kernel.sysrq=0` no SysRq-S fallback; no measured need |
| Health line and metrics | Nothing the health line needs | `/proc`, `/sys`, cgroup files, netlink, which fenice-init and feniced already read | none | none |
| Faster seccomp | JIT for Firecracker's filters | Measure first (`speed-and-efficiency.md`) | `BPF_JIT` only | The JIT, reachable by any process through classic BPF |

## 5. Recommendation

**Default: keep `CONFIG_BPF_SYSCALL` and `CONFIG_BPF_JIT` off.** Keep the
proof `bpf -> ENOSYS`. Reasons:

1. No planned feature needs it. Every row in section 4 has a non-eBPF way
   that fenice already plans, and the projects closest to fenice
   (Firecracker, Lambda, E2B) do the same.
2. The main threat is a hostile VM (THREAT_MODEL.md). eBPF adds nothing
   between the guest and the Host that nftables, seccomp and the jailer
   do not already give, and it adds a large verifier and JIT to the
   kernel.
3. The useful security tools (Falco, Tetragon, Tracee) would also need
   BTF, tracing and lockdown in integrity mode. That is three more
   hardening items to give up, not one.
4. Fly.io's experience says to keep complex, stateful logic out of eBPF
   even when you have it.

**When to look again.** Reopen this only for one named use, with a
measurement or a threat that the non-eBPF way cannot meet. The two
plausible ones are:

- cgroup v2 device rules for the jailer, as a second wall behind the
  chroot. This is the smallest profile.
- Per-VM networking that nftables cannot do at the needed speed. This is
  unlikely on one Host with a 1 Gbit uplink.

### If it is turned on

Fragment (for the device-rule use; add `NET_CLS_BPF` only for tc):

```
CONFIG_BPF_SYSCALL=y
CONFIG_CGROUP_BPF=y
CONFIG_BPF_UNPRIV_DEFAULT_OFF=y
CONFIG_BPF_JIT=y
CONFIG_BPF_JIT_ALWAYS_ON=y
# CONFIG_BPF_LSM is not set
# CONFIG_SCHED_CLASS_EXT is not set
# CONFIG_DEBUG_INFO_BTF is not set
# CONFIG_KPROBES is not set
# CONFIG_FTRACE is not set
```

Sysctls, written by fenice-init in stage 2 and read back:

```
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
```

Lockdown stays in confidentiality mode. The loader runs in feniced, with
cilium/ebpf or raw `bpf(2)` calls, and loads programs built into the
feniced binary, never from a file or the API.

### Proofs that must come with it (ADR 0011)

Each line is a proof name in the style of `internal/hardening/proofs.go`.
The expected errors come from the code in section 3 and must be checked
on the first run.

| Proof | Covers | How |
|---|---|---|
| `bpf prog load as nobody -> EPERM` | `CONFIG_BPF_UNPRIV_DEFAULT_OFF`, `kernel.unprivileged_bpf_disabled` | As nobody (the `asNobody` runner of `nonroot_linux_amd64.go`), load a two-instruction `BPF_PROG_TYPE_SOCKET_FILTER` (`r0 = 0; exit`), the one type an unprivileged user could load. Control: the same load as root succeeds, so the `EPERM` is not from a bad program |
| `bpf map create as nobody -> EPERM` | same | `BPF_MAP_CREATE` of a one-entry array as nobody (`syscall.c` line 1456) |
| `unprivileged_bpf_disabled 1 -> 0 -> EPERM` | `kernel.unprivileged_bpf_disabled` is one-way | As root, write 0 after 1 (`syscall.c` line 6559) |
| `kprobe prog load as root -> EINVAL` | `BPF_EVENTS`, `KPROBES` off | As root, load `BPF_PROG_TYPE_KPROBE`; with `BPF_EVENTS` off the type is not registered (`include/linux/bpf_types.h` lines 38 to 39; `find_prog_type`, `syscall.c` lines 2296 to 2305) |
| `/sys/kernel/sched_ext -> ENOENT` | `SCHED_CLASS_EXT` off | `tryGone`, like `/proc/kcore` |
| LSM judge unchanged | `BPF_LSM` off | The judge already fails if `bpf` is active (`judge.go` lines 195 to 204) |
| `net.core.bpf_jit_harden` | JIT hardening | `NoProof`: the effect is not visible from user space; fenice-init reads the value back (`sysctl=ok`) |
| `bpf_jit_enable 0 -> EINVAL` | `CONFIG_BPF_JIT_ALWAYS_ON` | As root, write 0 to `/proc/sys/net/core/bpf_jit_enable`. With `JIT_ALWAYS_ON` the allowed range is 1 to 1 (`net/core/sysctl_net_core.c` lines 439 to 452), so `proc_dointvec_minmax` refuses 0 |
| `bpf as jailed Firecracker -> SIGSYS` | Firecracker's seccomp filter | Optional; it tests Firecracker's filter, not our kernel |

The existing `bpf -> ENOSYS` proof would be removed in the same change.

## Not confirmed

- AWS Fargate: no first-party document says whether it uses eBPF.
- CreateOS Sandbox's eBPF egress filter: blog only.
- That `cgroup_skb` on the VM's cgroup misses guest traffic: read in
  `bpf-cgroup.h`, not tried.
- That Falco, Tetragon and Tracee fail under confidentiality lockdown: read
  in `helpers.c`, not tried.
- That the jailed Firecracker has no `CAP_MKNOD`: follows from the uid
  change in `env.rs` and capabilities(7), not tested.
- Whether the Hornet LSM, which can refuse unsigned BPF programs, is in a
  released kernel.
- The exact error codes in the proof table; they come from reading the
  code.
- The size BTF would add to the EFI file.

## Sources

- Linux 6.18.67 (`v6.18.67`):
  `kernel/bpf/Kconfig` lines 3 to 104; `kernel/bpf/syscall.c` lines 67,
  1456, 2776 to 2822, 2825 to 2864, 2928 to 2939, 3033 to 3037, 6546 to
  6590; `kernel/bpf/token.c` lines 138 to 158; `kernel/bpf/core.c` lines
  130, 552 to 556, 1783; `kernel/bpf/helpers.c` lines 2082 to 2089;
  `include/linux/bpf-cgroup.h` lines 191 to 214;
  `include/linux/filter.h` lines 1396 to 1410;
  `include/linux/security.h` lines 127 to 157;
  `include/linux/bpf_types.h` lines 38 to 39; `net/core/filter.c` lines
  1339 to 1376; `net/core/sysctl_net_core.c` lines 357 to 481;
  `drivers/net/tun.c` lines 1627 to 1690 and 2438 to 2477;
  `init/Kconfig` lines 1308 to 1316; `kernel/Kconfig.preempt` lines 166
  to 178; `lib/Kconfig.debug` lines 377 to 390; `kernel/trace/Kconfig`
  lines 810 to 817; `kernel/sched/ext.c` lines 2541 to 2585;
  `Documentation/scheduler/sched-ext.rst` lines 18 to 21;
  `Documentation/admin-guide/sysctl/kernel.rst` lines 1636 to 1655;
  `Documentation/admin-guide/sysctl/net.rst` lines 94 to 108.
  https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/?h=v6.18.67
- CVE records: https://cveawg.mitre.org/api/cve/CVE-2017-16995 (and the
  same path for each CVE in 3.1).
- Project Zero, "Reading privileged memory with a side-channel":
  https://projectzero.google/2018/01/reading-privileged-memory-with-side.html
- KSPP recommended settings: https://kspp.github.io/Recommended_Settings
- bpfilter removal: https://lore.kernel.org/bpf/20240105170105.21070-1-daniel@iogearbox.net/T/
- Hornet LSM v7: https://ratatoskr.run/linux-security-module/2026/05/6365850/t
- Cilium: https://docs.cilium.io/en/stable/network/ebpf/intro/ and
  https://docs.cilium.io/en/stable/operations/system_requirements/
- Falco: https://falco.org/docs/concepts/event-sources/kernel/
- Fly.io: https://fly.io/infra-log/2024-05-25/ and
  https://fly.io/blog/throwing-out-the-phonebook/
- AWS Lambda security whitepaper (publication date December 27, 2022,
  copy in `.claude/research-src/aws-lambda-security-whitepaper`).
- Source trees listed in "How each claim is known".
