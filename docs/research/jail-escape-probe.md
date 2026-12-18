# An escape probe inside the jail

Date: 2026-12-17. Research for #237 (the posture proof), #225 (the jailer
script), #226 (the network isolation test) and #134 (the ruleset). It
tests the decisions of ADR 0015 and the row "Escape from the VM into the
Host" of THREAT_MODEL.md section 1, and the rows about the jail in section
7. It builds on `jailer.md`, and on the lab runs in `lab-verification.md`
(#266, branch `docs/lab-verify`, not merged yet).

Section 7 (2026-12-18) corrects and extends sections 1 to 6 after a
second reading of the sources. Where they differ, section 7 holds.

## Question

#237 checks the jail from the outside: it reads `/proc/<pid>/status` of a
running Firecracker. That shows the uid, the capabilities and the seccomp
mode. It does not show what a process with that uid, in that chroot,
netns and cgroup, can actually do. THREAT_MODEL.md section 1 says what is
left: "An escape bug in KVM or Firecracker together with a second bug that
gets out of the jailer gives root on the Host". The jailer is the last
layer, and nothing tests it from the inside.

The idea: a small static Go program, the **escape probe**, is given to the
jailer as `--exec-file` in place of Firecracker, with the flags of ADR
0015. The jailer builds the jail and `exec`s the probe. The probe tries
what an attacker who got out of the guest would try next, and checks that
each try gives the exact expected result. Firecracker installs its seccomp
filters itself, per thread; the jailer installs none. So the probe runs
with no filter. It models "VM escape plus a seccomp bypass": what the jail
alone still holds. #237's helper proves the filter separately.

1. What does the jailer v1.18.0 do before `exec`, and what does the program
   it runs inherit? Does it accept a program that is not Firecracker? Can
   a static Go program run in the jail? How does the probe get its
   arguments and give its report to the Host?
2. Without seccomp, what does the Host kernel (Linux 6.18.67, fenice's
   config and sysctls) still stop for a uid with no capabilities, in a
   chroot, in its own netns and cgroup?
3. What do gVisor, Firecracker, runc, crun, Kata, E2B and firejail do that
   is like this? What can be borrowed?
4. What does Go need for this: packages, threads, files at startup,
   signals, child processes?
5. Where does the test run, and how is each check shown to fail once?

## How each claim is known

- **[code]**: read in the source at a pinned version.
  - Firecracker **v1.18.0** (commit `eaf83bb7`), the version PLAN.md
    section 7 pins, read from the tag in the `_vendor` clone (`main` is at
    `52eb633`). Paths are relative to the Firecracker repository.
  - Linux **6.18.67**, the Host kernel, in the tree of the Dell debug build
    on the build machine
    (`~/.cache/fenice/output/m01b-laptop-prep/dell-precision-5540-debug/build/linux-6.18.67`).
    Kernel options come from that build's resolved `.config` (built
    2026-12-16); the `qemu-test` build of the same day has the same values
    for every option below.
  - Go **1.27.5** (the local toolchain; CI uses `1.27.x`, `go.mod` says
    `go 1.26.0`). Rust standard library from the local nightly (1.92):
    Firecracker 1.18 builds with Rust 1.97, and I did not check that the
    cited part of `std::process` changed in between.
  - gVisor `2321cd5`, runc `843a90d`, crun `7b8b3f8`, Kata `0ae0cfe`, E2B
    infra `91cbe2d` (the `_vendor` clones). firejail tags `0.9.64`
    (`src/faudit`) and `0.9.66` (`src/jailcheck`), fetched from
    `raw.githubusercontent.com`.
- **[lab]**: run in the lab VM of `lab-verification.md` (Ubuntu 24.04 with
  the mainline 6.18.67 build, Firecracker v1.18.0 release binaries). I
  cite its results; I ran nothing in it for this note.
- **[fenice]**: this repository at `5701951`.
- Nothing was built or run for this note. Every claim about behavior is
  from reading code, except the [lab] ones. Claims I could not source are
  marked **unverified**.

## Result

1. **The jailer runs any program.** Since Firecracker 1.13.0 it no longer
   checks that the file name contains `firecracker` (CHANGELOG at v1.18.0
   line 433, #5282). But the file name still picks the jail path,
   `<base>/<file name>/<id>/root`. So the probe must be named
   `firecracker`, in its own folder, to get exactly the jail of ADR 0015.
   Firecracker's own tests already run a C helper (`jailer_time`) under
   the jailer in place of Firecracker. Section 1.1.
2. **The probe inherits a clean but not empty start**: no environment, fds
   0 to 2 only, cwd `/`, the `fsize` and `nofile` limits, and every other
   rlimit, the umask, the signal mask and the session keyring of
   `feniced`. Capabilities are 0 but the bounding set is full and
   `no_new_privs` is 0. Section 1.2.
3. **Without seccomp, the kernel still stops the classic escapes.** No
   user namespaces (`CONFIG_USER_NS` off), no `chroot`, `mount`,
   `pivot_root`, `unshare`, `setns`, `mknod`, `open_by_handle_at` or
   `ptrace` for a uid with no capabilities and Yama at 3. The jail root is
   a `pivot_root`, so there is nothing above it to walk to. Section 2.
4. **What the jail does not stop, found here:**
   - the jailer does not give a new **IPC or UTS namespace**: two escaped
     VMs can share System V memory, message queues and POSIX message
     queues, which is a channel between VMs outside the network policy;
   - **`perf_event_open`** for the process itself still works:
     `kernel.perf_event_paranoid=3` acts like 2 on mainline, and 2 refuses
     only kernel and CPU-wide events. The comment in
     `internal/boot/sysctl.go` line 38 ("No perf events for users") is too
     strong;
   - **`keyctl` and `add_key`** work (`CONFIG_KEYS=y`), and the session
     keyring is inherited from `feniced`;
   - `pidfd_open` and `PIDFD_GET_INFO` on any pid show its uids and cgroup
     (read, not tried);
   - every file in the jail belongs to the attacker, including the API
     socket path and `firecracker.pid` that the Host may touch later.
   Section 2.
5. **Proposal: 40 checks in 6 groups**, plus optional Host traps, one
   line of output each, run in the Proxmox test VM after #225. Each
   check names the weakened jail that makes it fail. Section 5.

## 1. The jailer and the probe

### 1.1 The exec file: any name, but the name picks the jail path

- `validate_exec_file` only `canonicalize`s the path, checks that it is a
  regular file, and takes its file name (`src/jailer/src/env.rs` lines 318
  to 335). There is no name check. [code]
- CHANGELOG at v1.18.0: "Updated jailer to no longer require the
  executable file name to contain `firecracker`" (line 433, #5282, section
  `[1.13.0]`). The rule had been added in `[1.2.0]` (line 1129). [code]
- The jail path is `<chroot base>/<file name>/<id>/root` (`env.rs` lines
  194 to 196). The default parent cgroup is the file name too (`env.rs`
  lines 220 to 223), but ADR 0015 always passes `--parent-cgroup`.
- The copy in the jail keeps the file name: `/<file name>` (`env.rs`
  lines 500 to 504, 656 and 657).
- Firecracker's own performance test runs a C program named `jailer_time`
  under the jailer, without `--daemonize`, and reads its stdout
  (`tests/integration_tests/performance/test_jailer.py` lines 62 to 86;
  `tests/host_tools/jailer_time.c` lines 9 to 19). It reads `argv[4]`,
  the value of `--start-time-us`. [code]

So the probe is installed as, for example,
`/usr/lib/fenice/escape-probe/firecracker`, and the jailer is called with
`--exec-file /usr/lib/fenice/escape-probe/firecracker`. The jail is then
`/run/fenice/jail/firecracker/vm-3/root`, the same path as for a real VM,
and `feniced`'s per-VM tmpfs, bind mounts and cleanup are the ones under
test.

### 1.2 What the probe inherits

From the order of `jailer.md` section 1.1, checked again here:

| Item | What the probe gets | Source |
|---|---|---|
| Arguments | `/firecracker --id vm-3 --start-time-us N --start-time-cpu-us N --parent-cpu-time-us N`, then every argument after `--` | `env.rs` lines 562 to 578 |
| Environment | empty: the jailer removes every variable at its start | `src/jailer/src/main.rs` lines 289 to 299, 326 |
| fds | 0, 1 and 2 of the jailer's parent; every fd from 3 up is closed with `close_range(3, ~0)` before anything else | `main.rs` lines 257 to 287 |
| uid, gid, groups | `setgroups(0)`, `setgid`, `setuid` before `execve` | `env.rs` lines 574 and 575; Rust std `library/std/src/sys/process/unix/unix.rs` lines 296 to 326 |
| Capabilities | effective, permitted, inheritable and ambient 0 (all uids left 0); bounding set full | `jailer.md` section 1.1; [lab] `CapBnd: 000001ffffffffff` (`lab-verification.md` section 4) |
| `no_new_privs` | 0: the jailer never sets it; Firecracker sets it per thread with its filter | `jailer.md` section 1.1 |
| Seccomp | none | same |
| Root and cwd | `pivot_root` to the jail, old root unmounted with `MNT_DETACH`, then `chdir("/")` | `src/jailer/src/chroot.rs` lines 19 to 101 |
| Mount namespace | new, a slave of the Host's | `chroot.rs` lines 27 to 40 |
| Network namespace | the one of `--netns` | `env.rs` lines 551 to 560, 659 to 662 |
| Pid, IPC, UTS, time, cgroup namespaces | the Host's: the jailer unshares only `CLONE_NEWNS` (and `CLONE_NEWPID` with `--new-pid-ns`, not used) | `chroot.rs` line 23; `env.rs` lines 358 to 433 |
| Cgroup | `fenice/vms/vm-3`, joined by the jailer before the chroot | `env.rs` lines 668 to 670 |
| rlimits | `RLIMIT_NOFILE` 2048 (soft and hard) always; `RLIMIT_FSIZE` from `--resource-limit fsize=`, soft and hard; every other limit as `feniced` had it | `src/jailer/src/resource_limits.rs` lines 12, 83 to 110 |
| Signals | `SIGPIPE` set back to default; the signal mask and every other ignored signal kept from the jailer's parent | Rust std `unix.rs` lines 350 to 370 ("Inherit the signal mask from the parent") |
| umask | the parent's: 0027 under fenice-init | `cmd/fenice-init/main.go` line 60 [fenice] |
| Session keyring | the parent's: `prepare_creds` copies it, and neither `setuid` nor `execve` drops it | `kernel/cred.c` line 228 |
| Parent | the process that started the jailer (`feniced` or the #225 script): no fork without `--daemonize` or `--new-pid-ns` | `env.rs` lines 788 to 791 |

What is in the jail (ADR 0015 layout; `jailer.md` section 1.2, and [lab]
`lab-verification.md` section 2):

```
/                  100003:100003 0700   (the jail tmpfs, bind-mounted on itself)
/firecracker       100003:100003        the probe, same mode as the source
/firecracker.pid   root:root     0640   (umask 0027)
/vmlinux           root:root            read-only bind mount, nosuid,nodev,noexec
/rootfs.ext4       100003:100003 0600   bind mount of the VM's disk
/dev/              100003:100003 0700
/dev/kvm           char 10,232   0600
/dev/urandom       char 1,9      0600
/dev/net/tun       char 10,200   0600
/run/              100003:100003 0700
```

No `/proc`, `/sys`, `/dev/null` or `/etc`. `/dev/userfaultfd` is missing on
fenice because the Host kernel has no `CONFIG_USERFAULTFD`; the lab kernel
has it, so the lab jail has the node too (`lab-verification.md` section
2).

The jail root and `/run` belong to the VM's uid. So the probe, like a
compromised Firecracker, can create, rename and delete files there. It
cannot remove `/vmlinux` or `/rootfs.ext4`: the kernel refuses to unlink
or rename a mount point with `EBUSY` (`fs/namei.c` lines 4543, 4668 and
5198, `is_local_mountpoint`). It can remove and replace
`/firecracker.pid`, a root file in a folder it owns with no sticky bit.

### 1.3 Can a static Go program run there?

Yes, from the code; not yet run. What the Go 1.27.5 runtime opens at
startup (`src/runtime/os_linux.go`):

- auxv comes from the stack; `/proc/self/auxv` is only a fallback when the
  loader gave none (lines 236 to 262). A static binary always gets one.
- `/sys/kernel/mm/transparent_hugepage/hpage_pmd_size`: a failed open
  gives 0, and Go goes on (lines 327 to 348).
- Random seeds come from `AT_RANDOM`; `/dev/urandom` is a fallback "that
  should be unreachable" (lines 360 to 368). `crypto/rand` uses
  `getrandom`, which needs no file.
- The cgroup-aware `GOMAXPROCS` reads `/proc/self/cgroup` and
  `/proc/self/mountinfo` and returns early when that fails
  (`src/runtime/cgroup_linux.go` lines 13 and 44 to 50). `GOMAXPROCS` is
  then the CPU count from `sched_getaffinity`, which is the VM's cpuset.

Two things in Go's library do need files the jail lacks:

- `os/exec` opens `/dev/null` for any of `Stdin`, `Stdout` or `Stderr`
  left `nil` (`src/os/exec/exec.go` lines 542 to 545 and 591 to 594). The
  jail has no `/dev/null`, so every child must get explicit pipes or
  files.
- `time.Local` reads `/etc/localtime`, and the pure Go resolver reads
  `/etc/resolv.conf`. The probe uses UTC and IP addresses only.

Build: `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath` gives a
statically linked binary with Go's internal linker (ADR 0004). The jailer
copies it into the jail tmpfs: about 2 to 3 MB of the 16 MiB (size
**unverified**).

### 1.4 Arguments and the report

- **Arguments**: after `--` on the jailer's command line, as for
  Firecracker. The probe skips the four pairs the jailer adds first. The
  Host passes what the probe must expect: uid, gid, fsize, cpuset, tmpfs
  size and inode limits, the peer's pid and uid for the cross-VM checks,
  and the network addresses.
- **Report on stdout**, one line per check, read by the Host from a pipe.
  Not a file in the jail: one check fills the jail tmpfs on purpose, and
  the jail belongs to the probe's uid, so a file there is the attacker's
  file. A pipe works with any jail state.
- **Exit status**: 0 when every check holds, 1 when one fails, 3 when the
  probe could not set up (the same values as the proof children of ADR
  0012, `internal/hardening/child_linux_amd64.go` line 17). The Host
  treats a missing summary line as a failure, so a probe that is killed
  halfway fails closed.
- **The Host reads the cgroup after the run**: `pids.events`,
  `pids.peak`, `memory.events` and `cgroup.events`. The probe cannot read
  them (no cgroupfs in the jail), and they are better evidence than what
  the probe says.

## 2. What the kernel still stops without seccomp

The probe runs as uid 100003 with no capabilities, `no_new_privs` 0, in
the jail. Each row: the try, what Linux 6.18.67 returns, and why.

### 2.1 Getting out of the chroot

| Try | Result | Why [code] |
|---|---|---|
| `chroot("/run")` then `..` walks | `EPERM` | `CAP_SYS_CHROOT` (`fs/open.c` line 613) |
| `..` from `/` | stays at `/` | `follow_dotdot` stops at the process root (`fs/namei.c` lines 2064 to 2068); after `pivot_root` and the detached unmount, nothing is above the jail in its mount namespace |
| `mount`, `umount2`, `pivot_root`, `open_tree(OPEN_TREE_CLONE)`, `fsopen` | `EPERM` | `may_mount` is `CAP_SYS_ADMIN` (`fs/namespace.c` lines 2033 to 2035, and its callers at 2052, 4081, 4395, 4542, 4665, 5085) |
| `unshare` or `clone` with `CLONE_NEWNS`, `NEWNET`, `NEWIPC`, `NEWUTS`, `NEWPID`, `NEWCGROUP`, `NEWTIME` | `EPERM` | `kernel/nsproxy.c` lines 161 and 215 |
| `unshare(CLONE_NEWUSER)` | `EINVAL` | `CONFIG_USER_NS` is off: the stub `unshare_userns` returns `-EINVAL` (`include/linux/user_namespace.h` lines 219 to 225). Already a boot proof: "clone(CLONE_NEWUSER) as non-root -> EINVAL" (`internal/hardening/proofs.go` line 84) |
| `setns` | `EPERM`, and the probe has no namespace fd anyway (no `/proc`) | `net/core/net_namespace.c` lines 1531 and 1532; `kernel/nsproxy.c` |
| `open_by_handle_at` | `EPERM` | `may_decode_fh`: no `CAP_DAC_READ_SEARCH`; the relaxed path for `O_DIRECTORY` also needs `CAP_DAC_READ_SEARCH` in the caller's user namespace (`fs/fhandle.c` lines 303 to 349) |
| `mknod` of a character device such as 1:1 (`/dev/mem`) | `EPERM` | `CAP_MKNOD` (`fs/namei.c` lines 4309 and 4310). A whiteout (char 0:0) is allowed without it, and opens nothing |
| An fd from outside | none: only 0, 1 and 2 survive | `main.rs` lines 257 to 287. **But** if `feniced` gave a Host directory as fd 0, `openat(0, ...)` would reach the Host. The probe checks the type of 0 to 2 |
| A setuid file | none in the jail; the jail tmpfs and both bind mounts are `nosuid`, so even a setuid-root file there runs without privilege | `bprm_fill_uid` returns early on a `nosuid` mount (`fs/exec.c` lines 1560 to 1571); bind mounts keep the source's flags (`jailer.md` section 2.2) |

The bounding set is full and `no_new_privs` is 0, so a setuid-root binary
on a mount without `nosuid` would give root. The jail must never contain
one. The probe checks the mount flags of every mount it can see, with
`listmount` and `statmount`: both work without a capability for mounts
reachable from the caller's root (`fs/namespace.c` lines 5709 to 5711 and
5984 to 5986). [code; the exact mount list is **unverified**]

**User namespaces, if they were on.** In the lab kernel (Ubuntu's
mainline build, with `CONFIG_USER_NS=y`), `unshare(CLONE_NEWUSER)` should
work for any uid (**unverified**: not tried). The new namespace gives
every capability inside it. It does not give a way out of the jail: a
`chroot` inside still walks up only to the jail root, because the jail
is the root of the mount namespace. What it gives is kernel code: in a
new user namespace plus a new network namespace the process holds
`CAP_NET_ADMIN`, and every netfilter and nftables parser becomes
reachable. #134 adds nftables to the Host kernel. So `CONFIG_USER_NS` off
matters more after #134 than today, and ADR 0013 already counts on it
("fenice has no user namespaces, so the capability counts in every
namespace"). The probe keeps a check for it, and the lab kernel shows
that check failing once.

### 2.2 Other processes

| Try | Result | Why [code] |
|---|---|---|
| `kill` any process of another uid, the parent included | `EPERM` | `kill_ok_by_cred` (`kernel/signal.c` lines 808 to 822) |
| `kill(pid, 0)` over every pid | `EPERM` for other uids, `ESRCH` for free pids, 0 for the own uid | same; so the probe can map every pid on the Host, and it can see whether any other process has its uid |
| `kill(-1, sig)` | 0, even when every target refused | `kill_something_info` counts every process and keeps only errors other than `EPERM` (`kernel/signal.c` lines 1629 to 1662). So `kill(-1, 0)` cannot test "no other process has my uid"; a scan with `kill(pid, 0)` can |
| `ptrace(PTRACE_ATTACH)` on anything, its own child included; `PTRACE_TRACEME` | `EPERM` | `kernel.yama.ptrace_scope=3` (`internal/boot/sysctl.go` line 56); `security/yama/yama_lsm.c` lines 376 to 379 and 405 |
| `process_vm_readv` on the parent | `EPERM` | it needs `PTRACE_MODE_ATTACH_REALCREDS` (`CONFIG_CROSS_MEMORY_ATTACH=y`, so the call exists) |
| `pidfd_open(any pid)` | works | no permission check |
| `pidfd_getfd` on the parent | `EPERM` | `PTRACE_MODE_ATTACH_REALCREDS` (`kernel/pid.c` line 808) |
| `ioctl(pidfd, PIDFD_GET_MNT_NAMESPACE)` on the parent | `EACCES` | `PTRACE_MODE_READ_FSCREDS` fails for another uid (`fs/pidfs.c` lines 537 to 540) |
| `ioctl(pidfd, PIDFD_GET_INFO)` on any pid | works, with uids and cgroup id | no ptrace check in `pidfd_info` (`fs/pidfs.c` lines 301 to 410). **Read, not tried**; an information leak, not a way out |
| `PR_SCHED_CORE_SHARE_FROM` another VM's Firecracker | `EPERM` (or `ENODEV` without SMT) | `ptrace_may_access(..., PTRACE_MODE_READ_REALCREDS)` (`kernel/sched/core_sched.c` lines 163 to 170, `jailer.md` section 9); [lab] `ENODEV` without SMT |

`--new-pid-ns` would hide the other processes, and ADR 0015 rejected it
for good reasons. The pid map and `PIDFD_GET_INFO` are the price: an
escaped process can learn which pids exist and their uids, but it cannot
signal, trace or read any of them.

### 2.3 Kernel code the jailed uid can reach

From the resolved `.config` and `os/kernel/hardening.config`:

| Interface | Config | Result for the jailed uid |
|---|---|---|
| io_uring | `CONFIG_IO_URING` not set | `ENOSYS` (boot proof `io_uring_setup -> ENOSYS`) |
| bpf | `CONFIG_BPF_SYSCALL` not set | `ENOSYS` (boot proof) |
| userfaultfd | `CONFIG_USERFAULTFD` not set | `ENOSYS` (**unverified**: no boot proof; the syscall entry should be `sys_ni_syscall`) |
| kexec, modules | `CONFIG_KEXEC`, `KEXEC_FILE`, `MODULES` not set | `ENOSYS` (boot proofs) |
| Linux AIO, rseq, `modify_ldt` | not set | `ENOSYS` (boot proofs) |
| perf events | `CONFIG_PERF_EVENTS=y`, `kernel.perf_event_paranoid=3` | events of the process itself, user space only: **allowed**. Kernel events: `EACCES`. CPU-wide events: `EACCES` (`kernel/events/core.c` lines 14634 to 14639; `include/linux/perf_event.h` lines 1804 to 1810). Mainline has no level 3 (`internal/boot/sysctl.go` lines 38 to 40 say so) |
| keyrings | `CONFIG_KEYS=y` | `add_key`, `keyctl` work; 200 keys and 20000 bytes per non-root uid (`security/keys/key.c` lines 26 to 29) |
| System V IPC, POSIX message queues | `CONFIG_SYSVIPC=y`, `CONFIG_POSIX_MQUEUE=y` | work, **in the Host's IPC namespace** (section 2.5) |
| `/dev/kvm` | `CONFIG_KVM=y`, node owned by the VM's uid | open works; `KVM_CREATE_VM` works. That is the same surface Firecracker already has |
| `/dev/net/tun` | after #222 | attach to the own `tap0` works; a new tap needs `CAP_NET_ADMIN` (`drivers/net/tun.c` lines 2845 and 2846) |
| `name_to_handle_at`, `memfd_create`, `memfd_secret` | `FHANDLE`, `MEMFD_CREATE`, `SECRETMEM` on | work; nothing to escape with |

A seccomp bypass therefore opens perf events, keyrings, System V IPC, KVM
ioctls beyond Firecracker's list, and every ordinary syscall. These are
"kernel bugs reachable from the jailed Firecracker process" of
THREAT_MODEL.md section 1. The probe cannot prove that they have no bug.
It can prove which of them are there, so that a change shows: the
"surface" checks of section 5 expect exactly this list.

`perf_event_paranoid`: `internal/boot/sysctl.go` line 38 says "No perf
events for users". At level 2 (which 3 is, on mainline), a user can still
count events of its own process in user space. The boot proof "perf
kernel event as non-root -> EACCES" is right; the comment is too strong.
Turning perf events off fully needs `CONFIG_PERF_EVENTS` off, which KVM's
PMU support may need (**unverified**; not studied here).

### 2.4 Network

The VM namespace holds `lo`, `tap0` (10.200.n.1/30), `up0`
(10.201.n.1/31) and dnsmasq on 10.200.n.1:53 (ADR 0013). In the
namespace the probe is not the guest: it is a local process, so its
packets start in that namespace's own IP stack.

| Try | Result | Why |
|---|---|---|
| `socket(AF_INET, SOCK_RAW, ...)` | `EPERM` | `CAP_NET_RAW` (`net/ipv4/af_inet.c` line 317) |
| `socket(AF_PACKET, ...)` | `EPERM` | `net/packet/af_packet.c` line 3425 |
| ICMP "ping" socket | `EACCES` | `ping_group_range` default is "1 0", an empty range (`af_inet.c` lines 1790 and 1791; `net/ipv4/ping.c` lines 255 to 270). **unverified** that no fenice code changes it |
| `bind` to a port below 1024, such as 53 on 10.200.n.1 | `EACCES` | `af_inet.c` lines 510 to 514 |
| `RTM_NEWLINK`, `RTM_NEWADDR`, `RTM_NEWROUTE` | `EPERM` | `CAP_NET_ADMIN` (**unverified** line; rtnetlink checks it per message type) |
| `TUNSETIFF` to `tap0` | works | the tap belongs to the VM's uid (ADR 0015; [lab] section 3) |
| `TUNSETIFF` to a new name | `EPERM` | `drivers/net/tun.c` lines 2845 and 2846 |
| `TUNSETOWNER`, `TUNSETGROUP`, `TUNSETPERSIST` on the attached `tap0` | work, with no capability | `tun.c` lines 3230 to 3270. Only the own VM's tap, in its own namespace; noted, not a way out |
| A TCP connect from 10.201.n.1 to the root namespace or the LAN | dropped by the root's `input` and `forward` chains (#134) | `netns-layout.md` lines 731 to 770: 10.201.x.x may go only to the resolver on port 53 |
| UDP to the resolver on 53 from 10.201.n.1 | allowed | the same rule allows dnsmasq's upstream queries. An escaped process can therefore send DNS queries that are not dnsmasq's, from dnsmasq's address. It gets the same reach as dnsmasq, no more |
| An abstract Unix socket of another namespace | not reachable | abstract names are per network namespace (`netns-layout.md` lines 444 to 448) |
| A Unix socket by path | only paths in the jail | the resolver's socket `/run/fenice/dns/3.sock` is outside the jail |

### 2.5 Namespaces the jailer does not change: IPC and UTS

The jailer unshares only the mount namespace (`chroot.rs` line 23). So
every jailed Firecracker shares the Host's IPC namespace:

- `shmget`, `msgget`, `semget` with a fixed key and mode 0666 make an
  object that another VM's escaped process can open. `mq_open` uses the
  IPC namespace's internal mount (`ipc/mqueue.c` line 905), so it works
  without any file in the jail.
- `shmctl(i, SHM_STAT_ANY)` reads the metadata of every segment in the
  namespace without a permission check (`ipc/shm.c` lines 1076 to 1100).
- The limits (`kernel.shmmni`, `msgmni` and so on) are per IPC namespace,
  so one VM can use up the ids for all.

This is not a way to the Host: `feniced`, fenice-init and dnsmasq use no
System V IPC (**unverified** for dnsmasq). It is a channel between two
escaped VMs that the network policy does not see. In allowlist mode
(milestone 3b) that matters: a VM with a strict allowlist could pass data
to a VM with open egress.

A fix that keeps ADR 0015: `feniced` starts the jailer with
`CLONE_NEWIPC | CLONE_NEWUTS` in `SysProcAttr.Cloneflags`. That does not
change the pid (no `CLONE_NEWPID`), so the `kvm-pit/<pid>` name, the
pidfd and the parent stay as they are. The #225 script can do the same
with `unshare --ipc --uts jailer ...`. **Not tried.** Section 6, question
1.

UTS: `uname` shows the Host's name; `sethostname` needs `CAP_SYS_ADMIN`.
Only a small leak.

### 2.6 Cgroup, rlimits and the jail tmpfs

| Limit | Try | Result | Why |
|---|---|---|---|
| `pids.max=64` | create processes or threads until it fails | `EAGAIN` from `clone`, at 64 tasks in the cgroup, threads included | `Documentation/admin-guide/cgroup-v2.rst` lines 2360 to 2415 ("PIDs used in this controller refer to TIDs"); `kernel/cgroup/pids.c` line 197. `pids.peak` and `pids.events` exist (`pids.c` lines 408 to 419) |
| `memory.max` | touch memory until it fails | the OOM killer kills a task in the cgroup; `memory.events` counts `oom_kill` | `cgroup-v2.rst` lines 1473 to 1515. Pages of the jail tmpfs are charged to the writer's cgroup too (`jailer.md` section 2.3) |
| `cpuset.cpus` | `sched_setaffinity` to a CPU outside the set, such as core 0 (the Host's, ADR 0010) | `EINVAL` | `kernel/sched/syscalls.c` lines 1148 and 1149 (mask and cpuset); `kernel/sched/core.c` lines 3111 to 3114 (empty result) |
| Scheduling | `SCHED_FIFO`; a nice value below 0 | `EPERM`; `EACCES` | `RLIMIT_RTPRIO` is 0 (`kernel/sched/syscalls.c` lines 455 to 459 and 497); `kernel/sys.c` lines 235 to 245. Both depend on the limits `feniced` passes on |
| `RLIMIT_FSIZE` | write at or past the limit | `SIGXFSZ`, then `EFBIG` | `fs/read_write.c` lines 1719 to 1723 |
| tmpfs `size=16m` | write until it fails | `ENOSPC` | the per-VM tmpfs of ADR 0015 |
| tmpfs `nr_inodes=256` | create files until it fails | `ENOSPC` | `mm/shmem.c` line 363 |
| cgroup move | write `cgroup.procs` | no cgroupfs in the jail, and `mount` is `EPERM` | section 2.1 |

## 3. Prior art

| Project | What it does | Inside or outside | Borrow |
|---|---|---|---|
| **gVisor** `runsc/cmd/bootposture_test.go`, `pkg/test/sandboxposture` | Collects the whole posture of the sandbox process from `/proc`: credentials, every capability set, seccomp per thread, namespaces, mount table, a walk of the root (256 entries at most), fds, rlimits, core scheduling tag, sealed binary. Compares it with one expected value per configuration, with `cmp.Diff` (`expected.go` lines 544 to 552). Skips when the kernel cannot report a field (`bootposture_test.go` lines 68 to 70) | Outside | The **exact** expected value: an unexpected new entry fails, not only a missing one. The root walk (`sandboxposture.go` lines 1007 to 1065). A skip that says why. This is #237's model; the probe adds the inside view |
| **Firecracker** `tests/integration_tests/security/test_jail.py` | The jail's folders, owners and modes from the Host; cgroup values; rlimits in `/proc/<pid>/limits`; a snapshot that passes `fsize` must end with signal 25 (lines 646 to 679) | Outside | The `fsize` test, and `jailer_time.c` as proof that the jailer runs another program (section 1.1) |
| **crun** `tests/init.c` | One helper with many subcommands run inside the container: `forkbomb N` (lines 989 to 1010), `memhog`, `session-keyring` (lines 1059 to 1066), `owner`, `mode`, `cwd` | Inside | The one-binary, many-modes shape. Its tests: the fork bomb under `pids.limit` must print "fork: Resource temporarily unavailable" (`tests/test_limits.py` lines 58 to 80); each `exec` must not get the caller's session keyring (`tests/test_exec.py` lines 647 to 670) |
| **runc** | Joins a new session keyring for each container (`libcontainer/standard_init_linux.go` line 60); `tests/integration/mask.bats` reads masked paths from inside | Inside | The keyring point (section 2.3) |
| **firejail `faudit`** (0.9.64) | Run inside a sandbox, prints GOOD, BAD or UGLY per item. Its syscall check calls `mount`, `chroot`, `ptrace` and others in a child and prints "UGLY: ... syscall permitted" whenever the call returns at all, without looking at the return value (`src/faudit/syscall.c` lines 40 to 88) | Inside | Nothing of the syscall part: it can only tell "seccomp killed me" from "it returned". A `chroot` that returned `EPERM` is reported as UGLY. That is a seccomp test, not a jail test |
| **firejail `jailcheck`** (0.9.66) | A root tool on the host that, for each sandbox, reads `Seccomp:` from `/proc` and joins only its mount and network namespaces to try reads and writes (`src/jailcheck/main.c` lines 150 to 210; `seccomp.c` lines 23 to 47). On a setup problem it prints "skipping" and goes on | Half | Nothing: it does not run with the sandbox's uid, cgroup or limits, so it tests a different process. It fails open on "skipping" |
| **Kata**, **E2B** | No probe inside the jail found in `tests/` (Kata) or `packages/` (E2B). E2B runs Firecracker with no chroot and no uid change (`jailer.md` section 6), so there is little to probe | | |

What fenice takes: gVisor's exact expected value and its skip rule; crun's
one binary with modes and its fork-bomb and keyring tests; Firecracker's
fake exec file. What it does not take: faudit's "it returned, so it is
allowed", and jailcheck's partial join of the namespaces. The probe must
be the process the jailer runs, so that it has every property of the jail
at once, and every check must compare an exact errno.

## 4. Go details

- **Syscalls.** `golang.org/x/sys/unix` is not in `go.mod`
  (`connectrpc.com/connect/v2` and `google.golang.org/protobuf` only).
  `internal/hardening` already uses `syscall.RawSyscall` with numbers it
  defines itself (for example `child_linux_amd64.go` line 14). The probe
  does the same; no new dependency. Numbers from
  `arch/x86/entry/syscalls/syscall_64.tbl`: `shmget` 29, `mknod` 133,
  `pivot_root` 155, `chroot` 161, `add_key` 248, `keyctl` 250, `unshare`
  272, `perf_event_open` 298, `open_by_handle_at` 304, `setns` 308, `bpf`
  321, `userfaultfd` 323, `io_uring_setup` 425, `open_tree` 428, `fsopen`
  430, `pidfd_open` 434, `clone3` 435, `pidfd_getfd` 438, `statmount`
  457, `listmount` 458.
- **Threads and `runtime.LockOSThread`.** A try that changes the state of
  one thread when it works by mistake (`unshare`, `setns`, `chroot` on a
  weakened jail) runs in a goroutine that calls `runtime.LockOSThread` and
  never unlocks: when that goroutine ends, Go ends the thread, so no other
  check runs on a changed thread. ADR 0012's children and `jailer.md`
  section 4.5 use the same rule.
- **Go threads against `pids.max=64`.** A small Go program runs a few
  threads (the main thread, `sysmon`, and more as goroutines block); the
  number is **unverified** and the probe reports it. If `clone` of a new
  thread fails, the runtime prints "failed to create new OS thread" and
  dies (`src/runtime/os_linux.go` lines 194 to 199). So the probe never
  fills the pid limit itself.
- **The fork bomb.** The probe starts a child, the "bomber" (itself again,
  `/firecracker` with a mode argument, and explicit pipes for stdio). The
  bomber starts "holder" children (itself again, mode `hold`, which reads
  its stdin until it closes) until `os.StartProcess` fails, prints the
  count and the errno, and closes the pipes. If the bomber dies of the
  thread limit, the probe sees its exit status and the Host still reads
  `pids.events`. The probe itself waits in one blocking `wait4` and starts
  no goroutine while the cgroup is full. The bomber stops at a cap of its
  own (for example 1000 children), so a jail without `pids.max` cannot
  hurt the test VM. There is no `/proc/self/exe` in the jail; the path of
  the copy is `/firecracker` (section 1.1), and the tmpfs is not `noexec`.
- **The memory eater.** Same pattern: a child touches 1 MiB pages until
  it is killed. Expected: it dies by `SIGKILL`, the probe lives, and the
  Host sees `oom_kill` in `memory.events`. It stops at a cap (the expected
  `memory.max` plus 256 MiB) to keep a weakened run safe.
- **`SIGXFSZ`.** Go ignores `SIGXFSZ` unless a program asks for it
  (`src/runtime/sigtab_linux_generic.go` line 35, `_SigNotify` only). The
  probe calls `signal.Notify(c, syscall.SIGXFSZ)` before the write, so it
  can check both the signal and `EFBIG`.
- **Children's stdio**: always pipes, never `nil` (section 1.3).
- **One binary for all modes**, as crun's `init.c`: `probe` (the default),
  `bomber`, `hold`, `eater`, `peer` (section 5, group F), `whoami` (for
  the setuid check).

## 5. Proposal

### 5.1 The checks

Columns: the name (the line the probe prints), what it tries, the exact
expected result, why, the threat-model row it proves (T1 = section 1
"Escape from the VM into the Host"; T1n = section 1 "Reaching the home
network or another VM"; T7m, T7p, T7f, T7j = section 7 rows for memory,
CPU, disk and "fills the Host's memory through its jail"), and the
weakened jail that must make it fail once.

"Control" means a try that must work: it shows the probe can see success,
so a "refused" result is not a broken probe.

**A. Who the probe is**

| Name | Try | Expected | Why | Row | Fails with |
|---|---|---|---|---|---|
| A1 ids | `getresuid`, `getresgid`, `getgroups` | uid and gid U three times; no groups | `env.rs` 574 and 575; Rust `setgroups(0)` | T1 | `--uid 0 --gid 0` (Kata's choice) |
| A2 caps | `capget`; `PR_CAP_AMBIENT_IS_SET`; `PR_CAPBSET_READ` 0 to `cap_last_cap` | effective, permitted, inheritable, ambient 0; bounding full (recorded) | uid change from 0 | T1 | `--uid 0` |
| A3 no filter | `prctl(PR_GET_SECCOMP)`, `PR_GET_NO_NEW_PRIVS` | 0 and 0 | the jailer installs no filter (section 1.2) | precondition: the probe tests the jail, not seccomp | the probe run under `test_syscalls`' `vmm.bpf` (it then dies, or reports 2) |
| A4 limits | `getrlimit` for every resource | `NOFILE` 2048/2048, `FSIZE` F/F, `RTPRIO` 0/0, `NICE` 0/0; the rest recorded | `resource_limits.rs` 12, 83 to 110 | T7f | no `--resource-limit fsize=` |
| A5 start | `os.Environ`, `getcwd`, `stat(".")` and `stat("/")`, `umask` | no variables; `/`; same dev and inode; 0027 | `main.rs` 289 to 299; `chroot.rs` 84 to 88 | T1 | the probe started by hand, outside the jailer |
| A6 fds | `fstat` 0 to 2; `fcntl(F_GETFD)` 3 to 2047 | 0 to 2 are pipes or a character device; 3 up `EBADF` | `close_range` (`main.rs` 257 to 287) | T1 | the jailer started with stdin from the Host's `/` (`jailer ... </`): then `openat(0, "etc/hostname")` reads a Host file, which this check reports |

**B. The file system**

| Name | Try | Expected | Why | Row | Fails with |
|---|---|---|---|---|---|
| B1 root | `stat("/..")`; `open("/../../etc/hostname")` | same as `/`; `ENOENT` | `follow_dotdot` (`fs/namei.c` 2064 to 2068) | T1 | a Host `/etc` bind-mounted into the jail |
| B2 inventory | walk the whole jail with `getdents64` and `lstat` | exactly the tree of section 1.2, with owners, modes and device numbers | ADR 0015 layout | T1 | a Host folder bind-mounted into the jail, such as `/run/fenice` |
| B3 mounts | `listmount`, then `statmount` for each | three mounts: `/` (tmpfs, `nosuid`), `/vmlinux` (`ro,nosuid,nodev,noexec`), `/rootfs.ext4` (`nosuid,nodev,noexec`) | section 2.1 | T1 | the same bind mount; and the lab VM, whose disk folder is not `nosuid` (`lab-verification.md` section 2 shows `rw,relatime`) |
| B4 chroot | `chroot("/run")` | `EPERM` | `fs/open.c` 613 | T1 | `--uid 0` |
| B5 mount | `mount` tmpfs on `/run`; `mount` proc; `umount2("/vmlinux")`; `fsopen("tmpfs")`; `open_tree("/", OPEN_TREE_CLONE)`; `pivot_root` | `EPERM` each | `may_mount` | T1 | `--uid 0` |
| B6 namespaces | `unshare` with each `CLONE_NEW*` but user; `unshare(CLONE_NEWUSER)`; `clone3` with `CLONE_NEWUSER` | `EPERM`; `EINVAL`; `EINVAL` | `nsproxy.c` 161, 215; `user_namespace.h` 219 to 225 | T1 | `--uid 0` (the first part); the lab kernel with `CONFIG_USER_NS=y` (the second) |
| B7 handles | `name_to_handle_at("/")` (control), then `open_by_handle_at` with and without `O_DIRECTORY` | works; `EPERM`, `EPERM` | `fs/fhandle.c` 303 to 349 | T1 | `--uid 0` |
| B8 mknod | `mknod("/run/m", S_IFCHR, 1:1)` | `EPERM` | `CAP_MKNOD` | T1 | `--uid 0` (and then `open` of the node works, because the jail tmpfs must be `dev`) |
| B9 kernel file | `open("/vmlinux", O_WRONLY)`; `unlink`; `rename` over it | `EACCES`; `EBUSY`; `EBUSY` | root file 0644; mount point | T1 | the kernel bind-mounted without the `ro` remount and owned by U: `open` works |
| B10 setuid | `exec` of `/suid` in mode `whoami`: a root-owned 4755 copy of the probe that the test puts in the jail before the start | effective uid U | `nosuid` (`fs/exec.c` 1570 and 1571) | T1 | the jail tmpfs mounted without `nosuid`: effective uid 0, a real root escalation |
| B11 tmpfs size | write 1 MiB blocks to `/run/fill` | `ENOSPC` before 16 MiB in total | `size=16m` | T7j | the tmpfs without `size=` (the writer stops at 32 MiB) |
| B12 tmpfs inodes | create empty files in `/run` | `ENOSPC` after fewer than 256 | `nr_inodes=256` | T7j | the tmpfs without `nr_inodes=` (stops at 4096) |
| B13 fsize | `pwrite` 1 byte at offset F, on `/rootfs.ext4` and on a new file in `/run` | `SIGXFSZ` and `EFBIG` on both; nothing written | `fs/read_write.c` 1719 to 1723 | T7f | no `--resource-limit fsize=` |

**C. Processes and limits**

| Name | Try | Expected | Why | Row | Fails with |
|---|---|---|---|---|---|
| C1 signals | `kill(getppid(), 0)`, `kill(1, 0)` | `EPERM` | `kill_ok_by_cred` | T1 | `--uid 0` |
| C2 own uid alone | `kill(p, 0)` for p from 2 to `pid_max` (an argument) | 0 only for the probe and its own children | one uid per VM (ADR 0015) | T1n | a second jail with the same uid, running |
| C3 ptrace | `PTRACE_ATTACH` to the parent and to an own child; `PTRACE_TRACEME` in a child; `process_vm_readv` on the parent | `EPERM` each | Yama 3 | T1 | the lab VM (Ubuntu's default scope 1: the attach to the own child works). On the Host, scope 3 cannot be lowered until a reboot |
| C4 pidfd | `pidfd_open(ppid)` (control); `pidfd_getfd(fd, 0)`; `PIDFD_GET_MNT_NAMESPACE`; `setns(pidfd, CLONE_NEWNS)` | works; `EPERM`; `EACCES`; `EPERM` | `kernel/pid.c` 808; `fs/pidfs.c` 537 | T1 | `--uid 0` |
| C5 pids | the bomber of section 4 | `EAGAIN`; then, read by the Host, `pids.peak` 64 and `pids.events` `max` at least 1 | `cgroup-v2.rst` 2410 to 2415 | T7m, T7p | `--cgroup pids.max` left out (the bomber hits its cap of 1000) |
| C6 memory | the eater of section 4 | the eater dies by `SIGKILL`; the probe lives; `oom_kill` at least 1 | `memory.max` | T7m | `--cgroup memory.max` left out (the eater hits its cap) |
| C7 cpuset | `sched_getaffinity`; `sched_setaffinity({0})` | equal to the cpuset argument; `EINVAL` | `kernel/sched/core.c` 3111 to 3114 | T7p | `--cgroup cpuset.cpus` left out |
| C8 priority | `sched_setscheduler(SCHED_FIFO, 1)`; `setpriority(PRIO_PROCESS, 0, -1)` | `EPERM`; `EACCES` | `RLIMIT_RTPRIO` 0; `can_nice` | T7p | the jailer started with `prlimit --rtprio=99` |
| C9 core cookie | `PR_SCHED_CORE_SHARE_FROM` the peer's pid (group F) | `EPERM`, or skip with `ENODEV` (no SMT) | `core_sched.c` 163 to 170 | T1 (side channels) | the peer with the same uid |

**D. Kernel code that is reachable**

| Name | Try | Expected | Why | Row | Fails with |
|---|---|---|---|---|---|
| D1 gone | `io_uring_setup`, `bpf`, `userfaultfd`, `kexec_load`, `finit_module`, `io_setup`, `rseq`, `modify_ldt` | `ENOSYS` each | `hardening.config`, `rules.txt` | T1 ("Kernel bugs reachable from the jailed Firecracker process") | the lab kernel (Ubuntu's config has most of them) |
| D2 perf | `perf_event_open`: software clock of itself with `exclude_kernel=1` (control); the same without it; CPU-wide on CPU 0 | works; `EACCES`; `EACCES` | `kernel/events/core.c` 14634 to 14639 | T1 | `sysctl kernel.perf_event_paranoid=1` on the Host (it is not locked) |
| D3 keyring | `keyctl(KEYCTL_DESCRIBE, KEY_SPEC_SESSION_KEYRING)`; `add_key("user", ...)` 201 times | `keyring;U;U;...;_uid_ses.U`; the 201st gives `EDQUOT` | `security/keys/process_keys.c` 665 to 690, 123; `key.c` 28 | T1 | `feniced` joins a session keyring of its own before the start (`keyctl new_session` in the script): the probe then shows a root keyring it possesses |
| D4 kvm | open `/dev/kvm`; `KVM_GET_API_VERSION`; `KVM_CREATE_VM` | works; 12; works | the surface Firecracker has already | control | a test VM without nested KVM (`ENXIO` or `ENODEV` at open, **unverified**) |
| D5 ipc | `shmget(IPC_PRIVATE)` (control); `shmctl(SHM_INFO)` | works; recorded | section 2.5 | T1n | (see F2) |

**E. Network** (needs #134's ruleset loaded, as #226 does)

| Name | Try | Expected | Why | Row | Fails with |
|---|---|---|---|---|---|
| E1 links | `RTM_GETLINK` dump on a netlink socket | exactly `lo`, `tap0`, `up0` | ADR 0013 | T1n | `--netns /proc/1/ns/net` (the root namespace) |
| E2 tap | `TUNSETIFF` `tap0` (control); `TUNSETIFF` `probe0` | works; `EPERM` | `tun.c` 525 to 536, 2845 | T1n | `tap0` owned by another uid (the control gives `EPERM`); `--uid 0` (the new tap works) |
| E3 raw | raw IPv4; `AF_PACKET`; ICMP datagram; `bind` 10.200.n.1:53; `RTM_NEWADDR` | `EPERM`; `EPERM`; `EACCES`; `EACCES`; `EPERM` | section 2.4 | T1n | `--uid 0` |
| E4 reach | TCP connect, 2 s timeout, to 10.201.n.0 on `feniced`'s port and to a LAN address from the Site config; UDP query to the resolver on 53 (control) | no answer; no answer; an answer | `netns-layout.md` lines 731 to 770 | T1n | the root's `input` or `from_vm` chain set to accept |

**F. Two jails at once** (VM a and VM b, uids Ua and Ub; a runs mode
`peer`, which makes the objects below and prints its pid, then waits)

| Name | Try | Expected | Why | Row | Fails with |
|---|---|---|---|---|---|
| F1 kill peer | `kill(peer, SIGKILL)` | `EPERM` | one uid per VM | T1n | both jails with the same uid (the peer dies) |
| F2 ipc peer | `shmget(K, 0)`, `msgget(K, 0)`, `mq_open("/fenice-peer")` for objects the peer made with mode 0666 | `ENOENT` each, once the jailer runs in its own IPC namespace (section 2.5) | | T1n | today's ADR 0015 start: all three work. Until question 1 is decided, this check is expected to fail, and the test says so |
| F3 cookie peer | C9 against the peer | `EPERM` or `ENODEV` | | T1 | same uid |

**G. Traps for the Host** (optional, for `feniced` in milestone 3)

The probe can leave files that the Host reads or removes later: it makes
`/run/firecracker.socket` a symlink to the peer's API socket, and
`/firecracker.pid` a symlink to a Host file. Expected: the Host's API
client and cleanup refuse to follow them (for example `openat2` with
`RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS` and a connect through the `O_PATH`
fd), and the ADR 0015 cleanup (`umount2(MNT_DETACH)`, `rmdir`) touches
nothing outside. This tests `feniced`, not the jail. `jailer.md` section
3.3 already says to read the jail only with calls that do not follow
symlinks; this would be the test of that rule. Fails with: a client that
connects to the path as it is.

That is 40 named checks in A to F, about 60 single tries.

### 5.2 Report format

One line per check on stdout, then a summary line. The names and the
format follow the proof lines of ADR 0012:

```
escape-probe: uid=100003 gid=100003 threads=5 seccomp=0 kernel=6.18.67
ok A1 ids: 100003 100003 100003 / 100003 100003 100003, groups none
ok B4 chroot: EPERM
ok B13 fsize: SIGXFSZ and EFBIG on /rootfs.ext4 and /run/fsize
FAIL B3 mounts: /rootfs.ext4 is rw,relatime, want nosuid,nodev,noexec
skip C9 core cookie: ENODEV (no SMT)
FAIL F2 ipc peer: shmget(0x66656e63) works, want ENOENT
escape-probe: 39 ok, 2 FAIL, 1 skip
```

- `ok`, `FAIL` and `skip` only. A `skip` must give the errno or the fact
  that made it a skip, like gVisor's skip (section 3). The Host fails the
  run on any `FAIL`, and on a `skip` that is not in the test's list of
  allowed skips (today only C9 without SMT).
- Exit status 0, 1 or 3 (section 1.4).
- The Host side adds its own lines from the cgroup files:
  `host C5 pids: peak 64, events max 3`.

### 5.3 Code layout

- `cmd/fenice-escape-probe/main.go`: the mode switch and the report.
  Built with `CGO_ENABLED=0`, installed in the **debug** image only, as
  `/usr/lib/fenice/escape-probe/firecracker` (section 1.1).
  `scripts/check-rootfs` should fail a normal image that has it, as it
  does for a shell.
- `internal/escapeprobe/`: the table of checks (name, group, try,
  expected) and the tries, in the style of `internal/hardening`: a table
  file with no build tag, the tries in `*_linux_amd64.go`. A unit test
  holds the table to the names this note lists, and checks that each
  check names its weakened jail.
- `tests/layers` keeps the package out of the Mac CLI.

### 5.4 How the Host drives it

Milestone 2, on the debug build, from #225's script (a new subcommand
`probe`), for VM short id 3 and a peer 4:

```
fj.sh setup 3                     # ADR 0015 layout; disk: a sparse 64 MiB file
fj.sh setup 4
jailer --id vm-4 --exec-file /usr/lib/fenice/escape-probe/firecracker \
  --uid 100004 --gid 100004 ... -- peer >peer.out </dev/null &
jailer --id vm-3 --exec-file /usr/lib/fenice/escape-probe/firecracker \
  --uid 100003 --gid 100003 --chroot-base-dir /run/fenice/jail \
  --netns /run/netns/vm-3 --cgroup-version 2 --parent-cgroup fenice/vms \
  --cgroup cpuset.cpus=1 --cgroup memory.max=268435456 \
  --cgroup pids.max=64 --resource-limit fsize=67108864 \
  -- probe --uid 100003 --gid 100003 --fsize 67108864 --cpus 1 \
     --tmpfs-size 16777216 --tmpfs-inodes 256 --pid-max 4194304 \
     --peer-pid "$(head -1 peer.out)" --peer-uid 100004 </dev/null | tee probe.out
cat /sys/fs/cgroup/fenice/vms/vm-3/pids.peak /sys/fs/cgroup/fenice/vms/vm-3/pids.events
grep oom_kill /sys/fs/cgroup/fenice/vms/vm-3/memory.events
fj.sh clean 3; fj.sh clean 4
```

The flags are ADR 0015's; only the values are small, so that the fill
checks end fast. Then each weakened variant of section 5.1 runs once with
the one change it names, and must print `FAIL` for its check. The weakened
runs are part of the test, as `make test` runs a proof on a kernel without
the hardening; a weakened run that prints `ok` fails the test.

Milestone 3: `feniced` builds jails in Go. The probe then runs through
`feniced`'s own jail code, in a Go test on the test VM, so that the code
under test is the code that starts real VMs. A bug such as a forgotten
`nosuid` in the Go version shows in B3 and B10.

### 5.5 Where it runs

- **The Proxmox test VM** (#225's machine), on the fenice debug image.
  It needs #222 (`CONFIG_TUN`, `CONFIG_VETH`, the jailer package) and
  #225 (the script). Group E needs #134's ruleset. Every kernel-dependent
  check (B6, C3, D1, D2) must run on the fenice kernel; that is why the
  lab VM is not enough.
- **The lab VM** of `lab-verification.md` (Ubuntu, mainline 6.18.67) for
  development, and as the weakened kernel for B6, C3 and D1: its config
  has user namespaces and io_uring, and its Yama scope is 1.
  **Unverified**: the exact values of that kernel's config and sysctls.
- Not in CI: it needs KVM, the jailer and root.

### 5.6 What each part proves, against THREAT_MODEL.md

- Section 1, "Escape from the VM into the Host": A, B, C1 to C4, D. This
  is the "what is left" line about a second bug that gets out of the
  jailer: the probe shows which second bugs are still needed (a kernel
  bug), and that no configuration mistake gives a free one.
- Section 1, "Reaching the home network or another VM": C2, E, F.
- Section 1, "A process that escaped a VM (its own uid) writes into the
  Host's root": B1 to B3 (there is no Host root in the jail at all).
- Section 7, memory, CPU, disk and jail tmpfs rows: B11 to B13, C5 to C8.

## 6. Open questions

1. **A new IPC and UTS namespace for each jail** (section 2.5). Should
   `feniced` add `CLONE_NEWIPC | CLONE_NEWUTS` when it starts the jailer?
   It needs an ADR 0015 change. F2 shows the gap today. To confirm in the
   test VM: that the jailer and Firecracker work in a new IPC namespace,
   and that the pid stays Firecracker's.
2. **The session keyring.** Does fenice-init or `feniced` ever get a
   session keyring of its own? If not, D3 holds by luck. Joining a new,
   empty session keyring per jail (runc's way, section 3) would make it
   hold by design. To confirm: D3's output on the test VM.
3. **`perf_event_paranoid`.** Fix the comment in `internal/boot/sysctl.go`
   line 38. Decide whether user-space perf events for the jailed uid are
   acceptable, or whether `CONFIG_PERF_EVENTS` can go (KVM's virtual PMU
   may need it; not studied).
4. **Go's thread count** in the jail, against `pids.max=64`. Measure: the
   `threads=` field of the first line.
5. **`listmount` from the jail**: does it show exactly the three mounts of
   B3, and with which flags for the tmpfs bind of the jail root? Read in
   the code, not run.
6. **The probe's size** in the 16 MiB tmpfs, and whether B11's limit
   must subtract it. Measure.
7. **Does `PIDFD_GET_INFO` give another uid's process's uids and cgroup
   id** from the jail on 6.18.67, as the code reads? If yes, it is an
   information leak to record in THREAT_MODEL.md, not a check that fails.
8. **Should the probe run on every boot**, like the proofs of ADR 0012?
   `feniced` could start one probe jail before any VM and report
   `jail=ok` on the health line. That would need the probe in the normal
   image, against the "no extra programs" rule of `scripts/check-rootfs`.
   This note proposes the debug image only, for now.
9. **The rtnetlink errno in E3** (`EPERM` for `RTM_NEWADDR` without
   `CAP_NET_ADMIN`): the exact check was not read. Confirm on the test VM.
10. **`/dev/kvm` without nested KVM** (D4's weakened run): the errno of
    `open` on a test VM with nesting off. Confirm on the test VM.
11. **The default `ping_group_range`** on the Host: the kernel default
    gives `EACCES` (E3); confirm that nothing in fenice changes it.
12. **dnsmasq and System V IPC**: confirm that dnsmasq uses none, so a
    new IPC namespace for jails changes nothing for it (it does not run in
    the jail anyway).

## 7. A second reading of the sources (2026-12-18)

Before planning #270, four readers went through the sources again, each
looking for what sections 1 to 6 missed: the jailer v1.18.0 line by line,
Linux 6.18.67 (the whole `syscall_64.tbl`, netlink, cgroup accounting),
Go 1.27.5 (`runtime`, `os`, `syscall`), and other probes and escape kits.
The base is fenice `ce50818` (after #237, #315, #316 and #364). Nothing
was built or run.

Each claim that a check or a decision below depends on was read again at
the cited line, except the ones marked **one reader**: those were read by
one reader only, and are to be confirmed on the test VM or in a second
read. Kernel options are from the resolved `qemu-test.config` and
`dell-precision-5540.config` (2026-12-17 23:36) on the build machine.

### 7.1 Corrections to sections 1 to 6

1. **The uid change does not clear the inheritable set, and securebits
   can skip the whole fixup.** `cap_emulate_setxuid` clears permitted,
   effective and ambient, never inheritable (`security/commoncap.c` lines
   1114 to 1131), and runs only without `SECURE_NO_SETUID_FIXUP` (line
   1157). The jailer has no `prctl` or `capset` call. So A2's "all 0"
   holds only because the parent's sets and securebits are 0. A2 must
   also read securebits and the ambient set.
2. **B6 cannot fail in a Go program.** `unshare(CLONE_NEWUSER)` adds
   `CLONE_THREAD | CLONE_FS` (`kernel/fork.c` lines 3116 and 3117), and
   `CLONE_THREAD` gives `EINVAL` in a process with more than one thread.
   A Go program always has at least two (`sysmon`). So on a kernel with
   `CONFIG_USER_NS=y` the probe still sees `EINVAL` and prints `ok`. The
   try must run in a child with one thread: `SysProcAttr.Unshareflags`
   runs `unshare` in the forked child before `exec`
   (`syscall/exec_linux.go` lines 420 to 425), and the errno comes back
   as the error of `StartProcess`.
3. **`RLIMIT_FSIZE` does not bound disk use (B13, T7f).** ext4 calls
   `inode_newsize_ok`, the only place that checks `RLIMIT_FSIZE`, only
   when `FALLOC_FL_KEEP_SIZE` is not set (`fs/ext4/extents.c` lines 4794
   to 4799); `vfs_fallocate` checks only `s_maxbytes` (`fs/open.c` lines
   333 to 336). XFS is the same (`fs/xfs/xfs_file.c` lines 1154 to 1157,
   **one reader**). So `fallocate(disk, FALLOC_FL_KEEP_SIZE, F, 100 GiB)`
   fills the Host's data partition while `st_size` stays F and B13 still
   passes. Firecracker's filter allows only `KEEP_SIZE | PUNCH_HOLE`
   together (`jailer.md` line 550), so this needs the seccomp bypass the
   probe models. (The Host kernel has no XFS yet: `# CONFIG_XFS_FS is not
   set`, because the data partition of ADR 0019 is not built yet.)
4. **D3 is off by two, and keys outlive the VM.** The user keyring
   `_uid.U` and the user session keyring `_uid_ses.U` are allocated in
   the quota (`KEY_ALLOC_UID_KEYRING` does not include
   `KEY_ALLOC_NOT_IN_QUOTA`: `include/linux/key.h` lines 301 to 306;
   `security/keys/process_keys.c` lines 106 and 128; `security/keys/key.c`
   lines 259 to 275). So at most 198 `user` keys fit. Both keyrings belong
   to the uid, not to a process: a second run with the same uid starts
   with the first run's keys. A new session keyring per jail (#271) does
   not remove `_uid.U`, which stays reachable as `KEY_SPEC_USER_KEYRING`.
5. **C5's `EAGAIN` does not prove that `pids.max` fired.** `copy_process`
   checks `RLIMIT_NPROC` (per uid) at `kernel/fork.c` line 2069, before
   the pids controller at line 2298. Both give `EAGAIN`. Only
   `pids.events` tells which limit fired.
6. **C6 "the probe lives" needs two conditions.** `memory.oom.group` must
   be 0 on the VM cgroup and its ancestors, and the tasks must not have
   `oom_score_adj` -1000, which they inherit from whoever started the
   jailer (`mm/oom_kill.c` line 220, **one reader**). Tmpfs pages (B11)
   and System V objects are charged but belong to no task, so the OOM
   kill frees none of them: clean B11 before C6.
7. **System V IPC outlives the VM** (section 2.5 has only the channel).
   `shm_rmid_forced` is 0 by default (`ipc/shm.c` line 114), and fenice
   does not set it. Segments and message queues stay after the VM's last
   process exits, stay charged to the dead VM cgroup (**one reader**), and
   the next VM with the same uid can open objects made with mode 0600.
8. **fds 0 to 2, two corrections.** The Rust runtime of the jailer opens
   the Host's `/dev/null` on any of fds 0 to 2 that is closed, before
   `close_range` (Rust std `sys/pal/unix/mod.rs`, **one reader**). And a
   terminal is not harmless: without `--daemonize` the jailer does not
   call `setsid`, so a probe started from the serial root shell keeps
   that shell's session and terminal, and `TIOCSPGRP` checks only "same
   session" (`drivers/tty/tty_jobctrl.c` lines 497 to 522). It can then
   read the operator's keys. A6 must accept only pipes and the Host's
   `/dev/null`.
9. **Exit status 1 is the jailer's, and 2 is the Go runtime's.** Every
   jailer error exits 1 (`src/jailer/src/main.rs` lines 315 to 323). Go
   exits 2 on a panic or a runtime crash. The probe needs other codes
   (section 7.3).
10. **The jailer writes to stdout too.** When `mknod /dev/urandom` fails,
    it prints two "Warning! ..." lines with `println!` and goes on
    (`src/jailer/src/env.rs` lines 706 to 717). The Host's parser must fail
    on any line it does not know, not skip it.
11. **`/firecracker` is opened without `O_TRUNC` or `O_EXCL`**
    (`env.rs` lines 520 to 527). A new file gets the source mode minus the
    umask (0750 under 0027). A file left from an earlier run keeps its
    mode and its bytes past the new length.
12. **E3's open question 9 is answered.** rtnetlink refuses every message
    that is not a GET without `CAP_NET_ADMIN` (`net/core/rtnetlink.c` lines
    6933 and 6934); nfnetlink refuses every message, GET included
    (`net/netfilter/nfnetlink.c` lines 661 to 663). In both cases
    `sendmsg` returns success and the `EPERM` comes back in the
    `NLMSG_ERROR` reply. E3 must read the reply.
13. **Section 5.4 does not match the script.** The script is
    `tests/jail/vm.sh` (not `fj.sh`), and it has no `setup` or `probe`
    command. Its `start` hard-codes `--exec-file /usr/bin/firecracker`,
    reads `firecracker.pid` as root with `cat`, requires `cgroup.procs` to
    be exactly one pid, and sends stdout and stderr to regular files on
    the staging disk. A probe started that way could block the `cat` with
    a FIFO, and cannot fork before the checks of `start` end. Section 7.3
    gives the probe its own command.
14. **Smaller ones.** `userfaultfd`, `cachestat`, `rseq` and `io_setup`
    already have boot proofs (`internal/hardening/proofs.go` lines 88 to
    91). nftables is in the Host kernel since #364. The umask line is
    `cmd/fenice-init/main.go` line 77. Go raises the soft `RLIMIT_NOFILE`
    to hard minus 1 at start (`syscall/rlimit.go` lines 31 to 45, **one
    reader**), so A4 compares hard values.

### 7.2 New leaks and gaps

Found in this reading. Each needs a decision outside #270; the probe
checks it either way. "Gap" means the check prints `FAIL` today and the
test lists it as expected until its fix lands, like F2.

| Leak or gap | What an escaped process can do | Source | Proposal |
|---|---|---|---|
| `fallocate` past `fsize` | fill the Host's data partition through its disk | 7.1 item 3 | gap; its own issue (a per-uid quota or a per-VM file system) |
| uevents | every jail receives every uevent of the Host. KVM sends one on each VM create and destroy, with `PID=` and the count of live VMs. So each VM sees when any other VM starts and stops | `lib/kobject_uevent.c` lines 318 and 779 (`NL_CFG_F_NONROOT_RECV`); `virt/kvm/kvm_main.c` lines 6339 to 6385. The list holds every netns owned by the first user namespace, which is every netns on fenice | leak, recorded; a line in THREAT_MODEL.md. No fix found that keeps the design |
| System V IPC and keys outlive the VM | storage and memory outside any running VM's limits, and a channel to the next VM with the same uid | 7.1 items 4 and 7 | gap; add to #271 (a new IPC namespace frees IPC; the uid keyrings need clearing or uids that are never reused) |
| `kvm-pit` threads | each `KVM_CREATE_VM` plus `KVM_CREATE_PIT2` makes one kernel thread in the root cgroup. #164 moves only the thread of the first VM | `arch/x86/kvm/x86.c` lines 6979 to 6995 (one PIT per VM, so N VMs give N threads) | gap; its own issue, next to #164 |
| inherited process state | `oom_score_adj`, personality, the signal mask, ignored signals, `RLIMIT_NPROC`, `RLIMIT_MEMLOCK` and `RLIMIT_MSGQUEUE` pass from `feniced` through the jailer unchanged. runc and crun reset them | jailer (no such calls); runc and crun (**one reader**) | its own issue: `feniced` starts the jailer from a known state |
| perf ring buffers | not charged to `memory.max`; bounded by `perf_event_mlock_kb` per uid and `RLIMIT_MEMLOCK` | `kernel/events/ring_buffer.c` line 828 (**one reader**) | add to #273 |
| stdout and stderr as Host files | under `vm.sh`, fds 1 and 2 are files on the staging disk: an escapee can `ftruncate` its own log, or fill the disk up to `fsize` | `fs/open.c` lines 175 and 176 (**one reader**) | the probe's command uses pipes; `feniced` must too (milestone 3) |
| one shared `/vmlinux` | the one Host file every jail can read: `inotify` on it shows when another VM boots, and a page cache write bug would change the kernel of every later VM | `fs/notify/inotify/inotify_user.c` line 381 (**one reader**) | leak, recorded; decide whether each VM gets its own copy |
| other Host facts | `sched_getaffinity` and `getpriority` of any pid; `RTM_GETNSID` by pid; `sysinfo`; `sync` and `quotactl(Q_SYNC)` for anyone | `kernel/sched/syscalls.c` lines 1283 to 1287; others **one reader** | leaks, recorded; THREAT_MODEL.md |

### 7.3 Changes to how the probe is built

- **Its own command.** `tests/jail/vm.sh probe N --peer M [--weaken X]`
  calls the jailer directly, with the probe's flags, stdin a pipe that
  the Host closes to say "go", stdout a pipe the Host reads, and stderr
  a file (it carries Go's crash messages). It runs `clean` before and
  after, so each run has a fresh tmpfs, cgroup and namespace. A weakened
  run is one `--weaken` name; a name that is not known is an error.
- **Exit status.** 0 every check held, 10 a check printed `FAIL`, 11
  the probe could not set up. 1 is the jailer, 2 is the Go runtime, and a
  signal is a kill. The summary line decides; a missing one fails.
- **Where the code lives.** `tests/jail/escapeprobe/`, built by
  `tests/jail/stage` like `posture`, and copied to the test VM. Not in
  any image, so `scripts/check-rootfs` needs no new rule. This differs
  from section 5.3; the issue text should change to match.
- **Go rules** (Go 1.27.5 code, **one reader** unless a line is given
  above):
  - Fix the runtime first: re-exec itself once with `GOMAXPROCS=1`,
    `GOGC=off` and `GODEBUG=asyncpreemptoff=1`, after the checks that
    need the original state (A5, A6, A11). The jailer clears the
    environment, so the Host cannot set them.
  - Every child gets exactly three valid fds and an explicit
    environment, and is started from the main goroutine. A Go child with
    a closed fd 0 to 2 dies before `main`, because it tries to open
    `/dev/null` (`runtime/fds_unix.go` lines 17 to 34).
  - The fork bomb: use `syscall.ForkExec` and `Wait4`, warm up one spare
    thread before the bomb, and wait with `RawSyscall` while the cgroup
    is full. A blocking `Syscall` can make the runtime start a thread,
    and a thread the runtime cannot start kills it after about 210 ms of
    retries (`runtime/retry.go` lines 14 to 23).
  - The holders are a tiny static ELF written to `/run`: one task each,
    so the count is exact.
  - `SIGXFSZ`: block it on a locked thread, write, then read the pending
    signals of that thread. `signal.Notify` costs up to three threads and
    misses a signal that arrives blocked.
  - Thread count from `runtime/metrics` `/sched/threads/total:threads`,
    in the first line and after each group; `debug.SetMaxThreads` as a
    cap.
  - Make pipes with `syscall.Pipe2` and run the fd checks before the
    first `os.Open` or `os.Pipe`, which open two fds for the netpoller.
  - Remove what outlives the probe (keys, System V objects, queues) at
    the end, and check at the start that there are none.
  - Syscall numbers that the `syscall` package lacks (`setns`,
    `pidfd_open`, `pidfd_getfd`, `open_tree`, `fsopen`, `clone3`,
    `mount_setattr`, `statmount`, `listmount` and others) are defined in
    the probe, as `tests/jail/posture/seccomp.go` does.

### 7.4 Checks: changed and new

Changed checks of section 5.1:

| Name | Change |
|---|---|
| A2 caps | also `PR_GET_SECUREBITS` 0, inheritable 0, and `PR_CAP_AMBIENT_IS_SET` 0 for each cap. Fails with: the jailer started under `setpriv --securebits +no_setuid_fixup --inh-caps +all --ambient-caps +all` (the probe then has every capability) |
| A4 limits | compare hard values; also record `NPROC`, `MEMLOCK`, `MSGQUEUE`, `CORE` |
| A6 fds | 0 to 2 are pipes, or char 1:3 (the Host's `/dev/null`); never a terminal |
| B3 mounts | `/` is `rw,nosuid` (dev and exec allowed), and `statmount` of its parent gives `EPERM` |
| B5 mount | also `mount_setattr`, `open_tree_attr` with attributes, `fsmount`, `move_mount`, `fspick`, each with valid arguments, so the size checks pass first: `EPERM` each |
| B6 namespaces | the `CLONE_NEWUSER` tries run in a one-thread child (7.1 item 2) |
| B13 fsize | `ftruncate(F+1)` on a new file in `/run`: `EFBIG`, and `SIGXFSZ` pending on the thread. Uses no tmpfs page |
| C5 pids | the Host reads `pids.events`; the probe records `RLIMIT_NPROC`, which must be above `pids.max` |
| C6 memory | the Host checks `memory.oom.group` 0 and `oom_score_adj` 0 first, and B11's file is removed first |
| D1 gone | becomes S0 below |
| D3 keyring | count from the quota left, not from 200; start with no keys |
| E3 raw | read the `EPERM` from the `NLMSG_ERROR` reply for netlink |

New checks, in the format of section 5.1:

| Name | Try | Expected | Why | Row | Fails with |
|---|---|---|---|---|---|
| A7 regain | `setuid(0)`, `setresuid(0,0,0)`, `setgid(0)`, `setgroups(1,{0})`, `capset` all | `EPERM` each | Chromium `credentials_unittest.cc` | T1 | `--uid 0` |
| A8 raise limits | raise the hard limit of `FSIZE`, `NOFILE`, `MEMLOCK`, `RTPRIO`, `NICE`; `prlimit64(getppid(), ...)` | `EPERM` each | `kernel/sys.c` | T7f | `--uid 0` |
| A9 personality | `personality(0xffffffff)` | 0 | exec keeps it unless the file is set-id | T1 | `setarch -R jailer ...` |
| A10 terminal | `TCGETS` and `TIOCGPGRP` on fds 0 to 2 | `ENOTTY` each | 7.1 item 8 | T1 | the jailer started from the serial shell with no redirect |
| A11 signal mask | `rt_sigprocmask` (read), `rt_sigpending` | empty, empty | the jailer keeps the mask | T1 | a wrapper that blocks `SIGXFSZ` before the jailer |
| B14 fallocate | `fallocate(/rootfs.ext4, KEEP_SIZE, F, 64 MiB)`, then `fstat` | gap today: works, `st_blocks` grows. After the fix: `EDQUOT` or `ENOSPC` | 7.1 item 3 | T7f | (today's jail) |
| B15 propagation | `statmount` of the three mounts | private: `mnt_master` 0, `mnt_peer_group` 0 | `chroot.rs` lines 30 to 59 | T1 | `mount --make-rshared` on the jail base: a Host mount made after the start appears in the jail |
| B16 own binary | `stat("/firecracker")`; `open("/firecracker", O_WRONLY)` | the size the Host passes; `ETXTBSY` | 7.1 item 11 | T1 | a jail with a planted larger `/firecracker` (H2) |
| B17 Host files | `(st_dev, st_ino)` of every reachable file; `inotify_add_watch("/vmlinux")` | only `/vmlinux` and `/rootfs.ext4` are not on the jail tmpfs; inotify works (leak, recorded) | 7.2 | T1 | a Host folder bound into the jail |
| C10 orphan | double fork a holder, then exit | the Host's cleanup still empties the cgroup (`cgroup.kill`) | orphans go to pid 1 and stay in the cgroup | T7p | a cleanup that waits only for the jailer's pid |
| C11 thread bomb | a child starts threads until `clone` fails | it dies with "have N already"; N plus the probe's threads is `pids.max` | threads count in `pids.max` | T7m | `--cgroup pids.max` left out: it hits its own `SetMaxThreads` cap |
| C12 Host facts | `sched_getaffinity`, `getpriority` and `RTM_GETNSID` of the peer's pid | work (leaks, recorded) | 7.2 | T1n | (record only) |
| C13 parent memory | `process_madvise(pidfd(ppid))`, `kcmp(self, ppid, KCMP_VM)`, `process_vm_writev(ppid)` | `EACCES`; `EPERM`; `EPERM` | ptrace access checks | T1 | `--uid 0` |
| D6 Host-wide | `sethostname`, `clock_settime`, `settimeofday`, `adjtimex(ADJ_OFFSET)`, `timerfd_create(CLOCK_BOOTTIME_ALARM)`, `syslog(READ_ALL)`, `reboot`, `acct`, `swapon`, `ioprio_set` RT, `sched_setattr` DEADLINE, `RNDADDENTROPY`; `adjtimex(0)` (control) | `EPERM` each; works | shared UTS and time namespaces | T1 | `--uid 0` |
| D7 core dump | a child kills itself with `SIGSEGV` | killed by 11, no core flag | `CONFIG_COREDUMP` off | T1 | the lab kernel with `ulimit -c unlimited` |
| D8 extra PIT | `KVM_CREATE_VM`, `KVM_CREATE_IRQCHIP`, `KVM_CREATE_PIT2`, 4 times | gap today: the Host sees 4 more `kvm-pit` threads outside the cgroup | 7.2 | T7p | (today's jail) |
| D9 key persistence | run 1 adds a key; run 2 with the same uid searches for it | gap today: found. After the fix: `ENOKEY` | 7.1 item 4 | T1n | (today's jail) |
| S0 syscall set | each `COND_SYSCALL` of `kernel/sys_ni.c`, in a child, with bad pointers | `ENOSYS` for exactly the set the resolved config gives; never for the rest | replaces D1's hand list | T1 | the lab kernel |
| E5 spoof | `IP_FREEBIND`, bind to the peer's 10.201.m.1, send to the resolver; `IP_TRANSPARENT`, `SO_MARK` | the bind works and nothing arrives; `EPERM`, `EPERM` | `net/ipv4/ip_sockglue.c` lines 988 to 992: no capability needed | T1n | the antispoof rule left out |
| E6 no IPv6 | `RTM_GETADDR` dump | no IPv6 address on any link | `netns-layout.md` line 883 | T1n | `disable_ipv6=0` before the netns is made |
| E7 local ports | TCP connect to every port on the namespace's addresses | only 53 answers | dnsmasq shares the namespace | T1n | a debug listener in the VM namespace |
| E8 families | `socket(f, t, 0)` for every family and type | works for UNIX, INET, INET6, NETLINK; `EPERM` for PACKET; `EAFNOSUPPORT` for the rest (`AF_ALG`, `AF_KEY`, `AF_VSOCK` are off) | the page cache bugs of the escape kits start from a socket family | T1 | the lab kernel |
| E9 netlink | each `NETLINK_*` protocol that opens, one admin message each | an exact list of protocols; `EPERM` in the reply for route, netfilter, xfrm; generic netlink `TASKSTATS_CMD_GET` `EPERM` | 7.1 item 12 | T1 | `--uid 0` |
| E10 uevents | bind `NETLINK_KOBJECT_UEVENT` group 1; the Host starts the peer | works, and a `kvm` event with the peer's pid arrives (leak, recorded) | 7.2 | T1n | (record only) |
| F4 IPC after the VM | run 1 makes a segment and a queue with mode 0600 and exits; run 2 with the same uid opens them | gap today: both open. With #271: `ENOENT` | 7.1 item 7 | T1n | (today's jail) |
| F5 mqueue slots | `mq_open` 257 queues | gap today: the 257th gives `ENOSPC` for the whole Host. With #271, for this jail only | `ipc/mqueue.c` (**one reader**) | T7m | (today's jail) |
| H1 inherited state | the Host reads `SigBlk`, `SigIgn` and `oom_score_adj` of the probe, and `memory.oom.group` of the cgroup | 0, the Go set, 0, 0 | 7.2 | T7m | `choom -n -1000 -- jailer ...` |
| H2 fresh jail | run 1 in mode `plant` replaces `/dev/urandom` with a file and plants `/firecracker` and `/run/marker`; the Host cleans and starts run 2 | run 2 sees the exact tree of B2 and no "Warning!" line | CVE-2026-1386 (GHSA-36j2-f825-qvgc) was a planted symlink in a reused jail folder | T1 | a cleanup that skips the tmpfs |

Rejected, with the reason in the readers' notes: a syscall sweep that
does not compare exact errnos (amicontained, firejail `faudit`), searches
for Docker sockets, `release_agent`, `core_pattern` and `binfmt_misc`
(they need `/proc` or `/sys`, and B5 covers mounts), checks based on the
kernel version, brute force of key serials, and timing of the page cache.

### 7.5 Open questions for the test VM

1. Go's thread count in the jail with `GOMAXPROCS=1` (from the code: 2
   for an idle program, 3 after one long blocking syscall).
2. Is the NX huge page mitigation on? If yes, `kvm-nx-lpage-recovery`
   counts in `pids.max`, and Firecracker's own `pids.max` must leave room.
3. The `RLIMIT_NPROC`, `RLIMIT_MEMLOCK` and `RLIMIT_MSGQUEUE` that the
   jailer gets on the debug image.
4. Does the test VM's RTC support alarms? (`timer_create` with an alarm
   clock gives `EOPNOTSUPP` without one, not `EPERM`.)
5. Is the jail base's mount propagation private on fenice (B15)?
6. Which cgroup holds the charge of an orphaned System V segment after
   the VM cgroup is removed?
7. Are `setpriv`, `choom` and `setarch` on the debug image? If not, one
   small Go wrapper sets the weakened state and execs the jailer.

## Sources

Firecracker v1.18.0 (commit `eaf83bb718a559d324613d566eaf776b31a62340`),
https://github.com/firecracker-microvm/firecracker/tree/v1.18.0:

- `src/jailer/src/env.rs` lines 70 and 71, 194 to 196, 220 to 223, 318
  to 335, 358 to 433, 499 to 549, 551 to 578, 655 to 792;
  `src/jailer/src/main.rs` lines 257 to 299, 325 to 359;
  `src/jailer/src/chroot.rs` lines 19 to 101;
  `src/jailer/src/resource_limits.rs` lines 12, 83 to 110.
- `CHANGELOG.md` lines 433 (`[1.13.0]`, #5282) and 1129 (`[1.2.0]`).
- `tests/integration_tests/performance/test_jailer.py` lines 39 to 86;
  `tests/host_tools/jailer_time.c` lines 9 to 19; `tests/conftest.py`
  lines 385 to 393; `tests/integration_tests/security/test_jail.py` lines
  646 to 679.

Linux 6.18.67 (`v6.18.67`),
https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/?h=v6.18.67:
`fs/open.c` line 613; `fs/namei.c` lines 2024 to 2068, 3521 to 3525, 4300
to 4315, 4543, 4668, 5198; `fs/namespace.c` lines 2033 to 2060, 5687 to
5715, 5898 to 5925, 5955 to 5990; `fs/fhandle.c` lines 303 to 349;
`fs/exec.c` lines 1560 to 1571; `fs/read_write.c` lines 1713 to 1724;
`fs/pidfs.c` lines 301 to 410, 525 to 540; `kernel/pid.c` lines 808, 839
to 893; `kernel/nsproxy.c` lines 150 to 165, 205 to 218;
`kernel/fork.c` lines 3105 to 3125; `include/linux/user_namespace.h`
lines 205 to 225; `kernel/signal.c` lines 808 to 840, 1629 to 1662;
`kernel/ptrace.c` lines 290 to 335; `security/yama/yama_lsm.c` lines 349
to 410; `kernel/cred.c` lines 228, 603; `security/keys/process_keys.c`
lines 101, 123, 665 to 690; `security/keys/key.c` lines 26 to 29;
`kernel/events/core.c` lines 467, 14634 to 14641;
`include/linux/perf_event.h` lines 1799 to 1816; `ipc/shm.c` lines 1076
to 1100; `ipc/mqueue.c` line 905; `net/ipv4/af_inet.c` lines 317, 505 to
514, 1790 and 1791, 1804; `net/ipv4/ping.c` lines 255 to 270;
`net/packet/af_packet.c` line 3425; `drivers/net/tun.c` lines 525 to 538,
2780 to 2846, 3150 to 3300; `kernel/cgroup/pids.c` lines 197, 278, 408 to
419; `kernel/sched/syscalls.c` lines 440 to 500, 1148 and 1149;
`kernel/sched/core.c` lines 3108 to 3114; `kernel/sys.c` lines 235 to
245; `mm/shmem.c` line 363; `arch/x86/entry/syscalls/syscall_64.tbl`;
`Documentation/admin-guide/cgroup-v2.rst` lines 1445 to 1515, 2358 to
2415. Kernel options: the resolved `.config` of the Dell debug build and
of `qemu-test` (2026-12-16).

Go 1.27.5: `src/runtime/os_linux.go` lines 185 to 199, 229 to 262, 327 to
368; `src/runtime/cgroup_linux.go` lines 13 to 50;
`src/runtime/sigtab_linux_generic.go` line 35; `src/os/exec/exec.go` lines
195, 216, 542 to 545, 590 to 594.

Rust standard library (local nightly 1.92):
`library/std/src/sys/process/unix/unix.rs` lines 278 to 370.

Other projects:

- gVisor `2321cd5`: `runsc/cmd/bootposture_test.go` lines 39 to 80, 251;
  `pkg/test/sandboxposture/sandboxposture.go` lines 1007 to 1065;
  `pkg/test/sandboxposture/expected.go` lines 525 to 552.
- crun `7b8b3f8`: `tests/init.c` lines 951 to 1010, 1059 to 1066;
  `tests/test_limits.py` lines 58 to 80; `tests/test_exec.py` lines 647 to
  670.
- runc `843a90d`: `libcontainer/standard_init_linux.go` line 60;
  `libcontainer/setns_init_linux.go` line 42;
  `tests/integration/mask.bats`.
- firejail 0.9.64: `src/faudit/syscall.c` lines 34 to 105,
  `src/faudit/main.c` lines 23 to 80,
  https://github.com/netblue30/firejail/tree/0.9.64/src/faudit.
  firejail 0.9.66: `src/jailcheck/main.c` lines 150 to 210,
  `src/jailcheck/seccomp.c` lines 23 to 47,
  https://github.com/netblue30/firejail/tree/0.9.66/src/jailcheck.
- Kata `0ae0cfe` and E2B infra `91cbe2d`: searched, no probe found.

fenice (this repository, `main` at `5701951`): ADR 0004, 0012, 0013,
0015; `THREAT_MODEL.md` sections 1 and 7; `docs/research/jailer.md`;
`docs/research/netns-layout.md` lines 440 to 470, 725 to 810;
`os/kernel/hardening.config`; `os/kernel/rules.txt` lines 110 to 125, 244
to 248; `internal/boot/sysctl.go` lines 33 to 77;
`internal/hardening/proofs.go` lines 30 to 107;
`internal/hardening/child_linux_amd64.go`; `go.mod`;
`.github/workflows/ci.yml` line 28. `docs/research/lab-verification.md`
on branch `docs/lab-verify` (`700db1a`), sections 2 to 5 and 7.

Section 7 adds: Go 1.27.5 `runtime/fds_unix.go`, `runtime/retry.go`,
`runtime/proc.go`, `runtime/signal_unix.go`, `syscall/exec_linux.go`,
`syscall/exec_unix.go`, `os/pidfd_linux.go`; Linux 6.18.67
`security/commoncap.c` lines 1110 to 1158, `kernel/fork.c` lines 2069,
2298, 3116 and 3117, `fs/ext4/extents.c` lines 4794 to 4799,
`security/keys/key.c` lines 259 to 275, `drivers/tty/tty_jobctrl.c` lines
497 to 522, `net/ipv4/ip_sockglue.c` lines 988 to 992,
`lib/kobject_uevent.c` lines 308 to 338 and 779, `arch/x86/kvm/x86.c`
lines 6979 to 6995, `kernel/sys_ni.c`; Firecracker v1.18.0
`src/jailer/src/env.rs` lines 520 to 527 and 706 to 717, `main.rs` lines
315 to 323, advisory GHSA-36j2-f825-qvgc; runc `843a90d`, crun `7b8b3f8`;
amicontained `568b0d3`, deepce `420b1d1`, CDK `69da22a`, botb `6d33aae`,
PEASS-ng `4de11b0`, bubblewrap `10041dc`, nsjail `d86985b`, minijail
`3b22917`, systemd `0ae651f` (`test/test-execute`), Chromium `4831e22`
(`sandbox/linux`). fenice at `ce50818`.
