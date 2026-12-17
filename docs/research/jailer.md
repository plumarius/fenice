# The Firecracker jailer, and how feniced should use it

Date: 2026-12-17. Research for #225 (the jailer script), #237 (the posture
proof), #164 (kvm-pit), #134 (the ruleset), #222 (the Firecracker and jailer
packages) and #172 (jails on XFS). It also touches ADR 0002, ADR 0010,
ADR 0013, THREAT_MODEL.md sections 1 and 7, and the notes
`speed-and-efficiency.md`, `vm-density-and-overcommit.md` and
`init-process-design.md`. Twelve notes mention the jailer; this is the
first one that studies it.

## Question

1. What does the jailer do, step by step and in order? What happens when a
   step fails, and what does it leave behind on the disk and in cgroupfs?
2. How do the guest kernel, the root disk and data disks get into the jail:
   copies, hard links or bind mounts? Which one works with reflinked disk
   files on XFS, and with a jail base on a tmpfs?
3. How should `feniced` give out uids and gids, and how should it clean up
   a jail after a crash of Firecracker or of `feniced`?
4. What does Firecracker's default seccomp filter allow, per thread? Which
   syscalls should the SIGSYS proof of #237 try?
5. Can `feniced` pass open file descriptors instead of paths, or run
   Firecracker from a sealed memfd as runc does? Should `feniced` use the
   jailer, or do the same steps itself in Go?
6. What do E2B, Kata Containers and others do?
7. Which kernel options and host files does the jailer need, checked
   against fenice's kernel config?

## How each claim is known

- **[code]**: read in the source at a pinned version.
  - Firecracker **v1.18.0** (commit `eaf83bb7`), the version PLAN.md
    section 7 pins. The `_vendor` clone is `main` at `52eb633`
    (1.20.0-dev); I fetched the `v1.18.0` tag into it and read that tree.
    Paths below are relative to the Firecracker repository and mean
    v1.18.0 unless they say "main".
  - Linux **6.18.67**, the Host kernel, in the build machine's tree
    (`~/.cache/fenice/output/m01b-laptop-prep/dell-precision-5540-debug/build/linux-6.18.67`).
    Kernel options come from that build's resolved `.config`, which is the
    Dell debug image built from `main` after #220.
  - E2B infra `91cbe2d`, Kata Containers `0ae0cfe`, runc `843a90d`, gVisor
    `2321cd5` (the `_vendor` clones, default branch, 2026-12-17). crun
    `7b8b3f8` was available and not needed.
  - The Rust standard library 1.87.0 from the local toolchain, for what
    `std::process::Command` and `std::io::copy` do. Firecracker 1.18 builds
    with Rust 1.97.0 (`rust-toolchain.toml` line 14); I did not check that
    these two parts changed between 1.87 and 1.97.
- **[docs]**: a project's own documentation. Where a doc and the code
  differ, section 1.4 lists it, and the code wins.
- Nothing was built or run for this note. Every claim about behavior is
  from reading code. Section 10 lists what is still open.
  `lab-verification.md` later ran these claims in a lab VM; where a run
  differed, the text here says so.

## Result

1. **The jailer is short and does what it says, but its doc is wrong in
   six places.** The real order is: close fds, clear the environment, copy
   the binary, join the netns, set rlimits, make the cgroup and enter it,
   unshare the mount namespace, `pivot_root`, make device nodes, fork (if
   asked), exec as the VM's uid. Section 1.
2. **It never cleans up, and it cannot start twice in the same jail.**
   `mknod` fails with `EEXIST` on a jail that exists (and the binary copy
   with `ETXTBSY` while the old Firecracker still runs), so `feniced` must
   remove the jail folder and the cgroup before each start (section 1.3).
3. **Bind mounts work; hard links are not needed.** The jailer bind-mounts
   the jail with `MS_BIND | MS_REC`, so files that `feniced` bind-mounts
   into the jail before the start are carried in. Firecracker's own test
   suite tests exactly this. So the jail does not have to be on the XFS
   data partition (#172). Section 2.
4. **Recommended layout: one small tmpfs per VM jail**, with the disk and
   a read-only guest kernel bind-mounted in. It bounds what a jailed
   Firecracker can write, needs one `umount` to clean up, starts empty on
   every boot, and lets the root tmpfs become `nodev`. Section 2.3.
5. **Run the jailer without `--daemonize` and without `--new-pid-ns`.**
   Then the jailer `exec`s Firecracker in place, `feniced` is its parent,
   gets a pidfd at clone time and the real exit status (148 means a
   seccomp violation), and the pid is the one ADR 0010's core scheduling
   cookie and #164's `kvm-pit/<pid>` thread need. With `--new-pid-ns`,
   every VM's PIT thread is named `kvm-pit/1`. Section 3.2.
6. **One uid and one gid per VM, never shared and never 0.** Under
   Firecracker's own seccomp filter a compromised Firecracker can still
   call `tkill(any tid, SIGABRT)`; only a different uid stops it from
   killing another VM. Section 3.1.
7. **The default filter is per thread and is installed late on the main
   thread.** The VMM thread gets its filter only when the VM starts
   (`InstanceStart`), and a violation ends Firecracker with exit code 148
   from its own SIGSYS handler, not with a death by SIGSYS. #237 must
   check every thread, after `InstanceStart`. Section 4.
8. **A debug or glibc build of Firecracker has an empty default filter**,
   silently. #222 must use a release build for
   `x86_64-unknown-linux-musl`. Section 4.4.
9. **File descriptors cannot be passed through the jailer** (it closes
   every fd above 2 before anything else), and Firecracker's API takes
   only paths. A sealed memfd adds nothing here: the jailer already runs a
   private copy, and the jail has no `/proc`. Use the jailer in v1.
   Section 5.
10. **The Host kernel lacks four things the plan needs**: `CONFIG_TUN`,
    `CONFIG_VETH` (both #222), `CONFIG_CFS_BANDWIDTH` (#76, for `cpu.max`)
    and `CONFIG_XFS_FS` (no issue yet). `CONFIG_SECCOMP_FILTER` is on but
    has no rule in `rules.txt`. Section 7.

## Recommendations

For the #225 script, as a shell on the debug build. `feniced` does the same
steps in Go in milestone 3.

```
# once per boot
mkdir -p -m 0700 /run/fenice/jail/firecracker

# per VM (short id 3), all as root
id=vm3; uid=100003; gid=100003
jail=/run/fenice/jail/firecracker/$id
rm -rf "$jail" ; rmdir /sys/fs/cgroup/fenice/vms/$id 2>/dev/null
mkdir -m 0700 "$jail"
mount -t tmpfs -o size=16m,nr_inodes=256,mode=0700,nosuid "jail-$id" "$jail"
mkdir -m 0700 "$jail/root"
touch "$jail/root/vmlinux" "$jail/root/rootfs.ext4"
mount --bind /usr/share/fenice/vmlinux-6.18 "$jail/root/vmlinux"   # in the Host image (PLAN.md section 7); the path is #223's choice
mount -o remount,bind,ro,nosuid,nodev,noexec "$jail/root/vmlinux"
chown $uid:$gid /data/vms/3/rootfs.ext4 && chmod 0600 /data/vms/3/rootfs.ext4
mount --bind /data/vms/3/rootfs.ext4 "$jail/root/rootfs.ext4"
ip -n $id tuntap add dev tap0 mode tap user $uid group $gid

jailer --id $id \
  --exec-file /usr/bin/firecracker \
  --uid $uid --gid $gid \
  --chroot-base-dir /run/fenice/jail \
  --netns /run/netns/$id \
  --cgroup-version 2 --parent-cgroup fenice/vms \
  --cgroup cpuset.cpus=3-5,9-11 \
  --cgroup memory.max=4563402752 \
  --cgroup pids.max=64 \
  --resource-limit fsize=21474836480 \
  -- --api-sock /run/firecracker.socket </dev/null &
fcpid=$!     # the jailer's pid is Firecracker's pid: no --daemonize, no --new-pid-ns
```

- `--uid`/`--gid`: one pair per VM, from a range nothing else uses
  (section 3.1).
- `--chroot-base-dir`: the jail is `<base>/firecracker/<id>/root`
  (`src/jailer/src/env.rs` lines 184 to 196). `feniced` mounts a small
  tmpfs at `<base>/firecracker/<id>` first.
- `--cgroup-version 2` and `--parent-cgroup`: the jailer defaults to cgroup
  v1 and to the parent `firecracker` (`src/jailer/src/main.rs` lines 218 to
  223; `env.rs` lines 220 to 223).
- `memory.max`: guest memory (4 GiB) plus Firecracker's overhead. The
  256 MiB used here is a guess; #225 measures it.
- `cpuset.mems=0` is not needed on cgroup v2: an empty `cpuset.mems` uses
  the parent's nodes (`Documentation/admin-guide/cgroup-v2.rst` lines 2490
  to 2493). It does no harm on this one-node laptop.
- `fsize`: at least the largest disk of the VM, in bytes (section 2.5).
- Never `--daemonize`, `--new-pid-ns`, `--no-seccomp`, `--seccomp-filter`
  or `--enable-pci` (ADR 0002).

To stop and clean up the same VM:

```
echo 1 > /sys/fs/cgroup/fenice/vms/vm3/cgroup.kill
# wait until cgroup.events says "populated 0"
umount -l /run/fenice/jail/firecracker/vm3     # MNT_DETACH: the bind mounts go with it
rmdir /run/fenice/jail/firecracker/vm3 /sys/fs/cgroup/fenice/vms/vm3
```

## 1. What the jailer does

### 1.1 The steps, in the order of the code

`main()` calls `main_exec()`, which builds an `Env` and calls `Env::run()`
(`main.rs` lines 315 to 359; `env.rs` lines 165 to 304 and 655 to 792).

| # | Step | Code | If it fails | Left behind |
|---|---|---|---|---|
| 0 | Close every fd from 3 up with `close_range(3, ~0, CLOSE_RANGE_UNSHARE)`; remove every environment variable | `main.rs` 257 to 299, 326 | Panic (the workspace builds with `panic = "abort"`, `Cargo.toml` lines 35 and 38) | Nothing |
| 1 | Parse arguments; check the id: 1 to 64 characters, alphanumeric or `-` | `main.rs` 329 to 332; `src/utils/src/validators.rs` 19 to 33 | Error, exit 1 | Nothing |
| 2 | `canonicalize` the exec file (must be a regular file) and the chroot base (must be a folder); jail = `<base>/<exec file name>/<id>/root` | `env.rs` 179 to 196, 318 to 335 | Error | Nothing |
| 3 | uid, gid, netns path, flags; check `--parent-cgroup` (no `.`, `..` or leading `/`) | `env.rs` 198 to 229 | Error | Nothing |
| 4 | Only with cgroup v2 and no `--cgroup`: if `<cgroup root>/<parent>` exists, write its own pid to its `cgroup.procs` | `env.rs` 240 to 251 | Error | The jailer moved into that cgroup |
| 5 | Parse each `--cgroup FILE=VALUE`: exactly one `=`, a non-empty value, and the controller must be listed in the root's `cgroup.controllers` | `env.rs` 253 to 276; `cgroup.rs` 406 to 452 | Error | Nothing |
| 6 | Parse `--resource-limit`; read `/proc/misc` for `userfaultfd` and `nitro_enclaves` (errors ignored) | `env.rs` 278 to 284 | Error for a bad limit | Nothing |
| 7 | `create_dir_all(<jail>)` | `main.rs` 354 to 355 | Error | Folders up to the jail |
| 8 | Copy the exec file to `<jail>/firecracker`: open the target with `O_CREAT | O_NOFOLLOW` (no `O_EXCL`, no truncate), refuse it if it has more than one link, `fchown` it to uid:gid, copy the bytes | `env.rs` 499 to 549 | Error | A partial or old binary |
| 9 | `--netns`: `open` the path and `setns(fd, CLONE_NEWNET)` | `env.rs` 551 to 560, 659 to 662 | Error | Same |
| 10 | `setrlimit`: `RLIMIT_NOFILE` always (2048 by default), `RLIMIT_FSIZE` only if given | `resource_limits.rs` 11 to 16, 83 to 102; `env.rs` 665 | Error | Same |
| 11 | cgroup v2: `mkdir -p <cgroup root>/<parent>/<id>`, write `+controller` into `cgroup.subtree_control` of every ancestor, write each value in the order given, then write its own pid into `cgroup.procs` | `cgroup.rs` 384 to 402, 454 to 498; `env.rs` 668 to 670 | Error | The cgroup folder, controllers turned on in the ancestors, some values written |
| 12 | `--daemonize` only: open `/dev/null` | `env.rs` 673 to 680 | Error | Same |
| 13 | `unshare(CLONE_NEWNS)`; `mount("/", MS_SLAVE | MS_REC)`; bind the jail onto itself with `MS_BIND | MS_REC`; `chdir`; `mkdir old_root`; `pivot_root(".", "old_root")`; `chdir("/")`; `umount2(old_root, MNT_DETACH)`; `rmdir old_root` | `chroot.rs` 19 to 101; `env.rs` 687 | Error | Same; an `old_root` folder if `pivot_root` failed |
| 14 | `mkdir -p` `/`, `/dev`, `/dev/net`, `/run` in the jail, `chmod 0700`, `chown` uid:gid | `env.rs` 65 to 71, 485 to 497, 691 to 693 | Error | Same |
| 15 | `mknod` and `chown`: `/dev/net/tun` (10, 200), `/dev/kvm` (10, 232), `/dev/urandom` (1, 9; a failure only prints a warning), `/dev/userfaultfd` and `/dev/nitro_enclaves` if `/proc/misc` lists them | `env.rs` 30 to 63, 453 to 483, 695 to 728 | Error | Some device nodes |
| 16 | `--daemonize` only: `fork`, the parent exits 0; `setsid`; `fork` again, the middle process exits 0; `dup2` `/dev/null` onto fds 0, 1, 2 | `env.rs` 732 to 783 | Error, but to `/dev/null`, after the first parent already exited 0 | Same |
| 17a | `--new-pid-ns`: `clone(CLONE_NEWPID)`; the parent writes the child's pid into `/firecracker.pid` (`O_CREAT | O_EXCL`) and exits 0; the child calls `setsid` if the jailer was a session leader, then step 18 | `env.rs` 358 to 433, 786 to 787 | Error | `firecracker.pid` |
| 17b | Otherwise: write its own pid into `/firecracker.pid`, then step 18 | `env.rs` 788 to 791 | Error | `firecracker.pid` |
| 18 | `exec /firecracker --id <id> --start-time-us .. --start-time-cpu-us .. --parent-cpu-time-us ..` plus the arguments after `--`, with `.uid()` and `.gid()` set, stdio inherited | `env.rs` 562 to 578 | Error `Failed to exec into Firecracker` | Everything above |

How the uid change happens: Rust's `Command` with a uid and no explicit
groups calls `setgroups(0, NULL)`, then `setgid`, then `setuid`, just before
`execve` (Rust std 1.87 `library/std/src/sys/process/unix/unix.rs` lines 298
to 329). So Firecracker starts with no supplementary groups. Going from uid
0 to another uid clears the permitted and effective capabilities. The
jailer never drops the capability bounding set and never sets
`no_new_privs`; a search of `src/jailer` for `CAPBSET`, `capset` and
`NO_NEW_PRIVS` finds nothing. Firecracker sets `no_new_privs` itself, on
each thread, when it installs that thread's seccomp filter
(`src/vmm/src/seccomp.rs` lines 110 to 115).

Every error ends the same way: `main()` prints it to stderr and returns it,
so the exit status is 1 (`main.rs` lines 315 to 323). With `--daemonize`,
an error in steps 16 to 18 goes to `/dev/null`, and the process that
`feniced` started has already exited 0. Kata reads the pid file in a retry
loop for 5 seconds for that reason (`src/runtime/virtcontainers/fc.go`
lines 428 to 452 in Kata).

### 1.2 What the jail looks like

With the flags of the recommendation, and the umask 0027 that fenice-init
sets for itself and its children (`cmd/fenice-init/main.go` line 60), the
modes follow from the code above:

```
/run/fenice/jail/firecracker/vm3/   tmpfs mounted by feniced, root:root 0700
'- root/                            the jail's "/", 100003:100003 0700
   |- firecracker                   copy of /usr/bin/firecracker, 100003:100003 0750
   |- firecracker.pid               root:root 0640
   |- vmlinux                       bind mount, read-only (feniced)
   |- rootfs.ext4                   bind mount of the VM's disk (feniced)
   |- dev/                          100003:100003 0700
   |  |- kvm                        char 10,232, 100003:100003 0600
   |  |- urandom                    char 1,9,    100003:100003 0600
   |  '- net/                       100003:100003 0700
   |     '- tun                     char 10,200, 100003:100003 0600
   '- run/                          100003:100003 0700
      '- firecracker.socket         made by Firecracker (main.rs line 51)
```

No `/proc`, no `/sys` and no `/dev/null` are in the jail. `/dev/userfaultfd`
is missing because the Host kernel has no `CONFIG_USERFAULTFD` (section 7).

And in cgroupfs:

```
/sys/fs/cgroup/fenice/vms/vm3/      made by the jailer; values from --cgroup
```

The jailer also writes `+cpuset`, `+memory`, `+pids` (each controller it
uses) into `cgroup.subtree_control` of `fenice/vms`, `fenice` and the root
(`cgroup.rs` lines 384 to 402, 462 to 471). That write fails with `EBUSY`
when one of those ancestors, other than the root, holds a process (the "no
internal process" rule, `init-process-design.md` section 8 explains it).

### 1.3 Nothing is cleaned up, and a jail cannot be reused

- The jailer exits or `exec`s; it never removes anything. Firecracker
  cannot either: after `pivot_root` it sees only the jail, and its seccomp
  filter has no `unlink`, `rmdir` or `umount2` (section 4).
- A second start in a jail that exists fails. `create_dir_all` is fine with
  existing folders, but `mknod` returns `EEXIST` (`env.rs` lines 466 to
  474), and the pid file is opened with `O_EXCL` (`env.rs` lines 425 to
  429). The error is `Failed to create /dev/net/tun via mknod inside the
  jail: File exists`. The lab run (`lab-verification.md` section 1) shows
  one more case: while the old Firecracker still runs, the jailer fails
  earlier, at step 8, with `Failed to open .../root/firecracker: Text file
  busy (os error 26)`, because that copy is being executed. The pid file
  comes after `mknod`, so it is never reached.
- An existing cgroup folder is reused without an error (`cgroup.rs` lines
  458 to 459). If a stale Firecracker still lives in it, the new one joins
  the same cgroup and shares its limits. If the stale folder is empty, old
  values that the new start does not set stay in force.
- So before each start, `feniced` checks that the VM's cgroup has no
  process (`cgroup.procs` is empty), and removes the jail and the cgroup.
  Section 3.3 has the whole procedure.

### 1.4 Where the doc and the code differ

`docs/jailer.md` (v1.18.0) against the code:

| Doc says | Code does |
|---|---|
| The netns is joined after `mknod`, near the end (lines 145 and 146) | It is joined first, before rlimits, cgroups and the chroot (`env.rs` lines 659 to 670) |
| Mount propagation is set to private, `MS_PRIVATE | MS_REC` (lines 221 to 224) | `MS_SLAVE | MS_REC` (`chroot.rs` lines 27 to 40) |
| The jail is bind-mounted with `MS_BIND` (lines 224 to 226) | `MS_BIND | MS_REC` (`chroot.rs` lines 45 to 59), so mounts inside the jail come along. The main-branch test calls this "the recursive self-bind fix" (`tests/integration_tests/security/test_jail.py` lines 228 to 236) |
| It calls `chroot(".")` after `pivot_root` (lines 139 and 231) | There is no `chroot` call; `pivot_root` and the detached unmount do the job (`chroot.rs` lines 70 to 100) |
| It writes its pid to `tasks` (lines 133 to 135) | That is cgroup v1. On v2 it writes `cgroup.procs` (`cgroup.rs` lines 478 to 485) |
| It closes fds based on `/proc/<pid>/fd` (lines 114 and 115) | `close_range` (`main.rs` lines 257 to 277) |
| It creates `/dev/net/tun` and `/dev/kvm` (lines 140 and 141) | Also `/dev/urandom`, `/dev/userfaultfd` and `/dev/nitro_enclaves` (`env.rs` lines 705 to 728) |
| "Nothing is done if the path already exists" (lines 117 to 119) | True for folders; `mknod` and the pid file fail (section 1.3) |

`docs/prod-host-setup.md` line 139 says that `no-file` defaults to 4096.
The code and `docs/jailer.md` line 126 say 2048
(`resource_limits.rs` line 12).

On `main`, `docs/jailer.md` also names `/dev/nitro_enclaves`, and the
`/proc/misc` parser was fixed for minors below 100 (CHANGELOG `[1.19.0]`,
#6490). In v1.18.0 the parser splits on single spaces
(`env.rs` lines 436 to 451), so a misc device with a minor below 100 is not
found. It does not matter on the Host: `userfaultfd` is not built, and
`kvm` and `tun` have fixed numbers.

## 2. Getting the kernel and the disks into the jail

### 2.1 What Firecracker opens

Firecracker opens every file by a path that it resolves inside the jail:
the kernel (`kernel_image_path`), each drive (`path_on_host`), the log and
metrics paths, the serial output path (`PUT /serial`, `serial_out_path`,
`src/vmm/src/vmm_config/serial.rs` line 15), and vsock sockets. The tap is
opened by name: Firecracker opens `/dev/net/tun` and calls `TUNSETIFF` with
the name (`src/vmm/src/devices/virtio/net/tap.rs` lines 118 to 150). A
symlink in the jail that points outside resolves inside the jail, so it
does not work. (E2B uses symlinks because it has no chroot, section 6.)

### 2.2 The ways to put a file there

| Way | Same file system as the jail? | Works with a reflinked disk on XFS | Works with a jail on tmpfs | Notes |
|---|---|---|---|---|
| Copy | No | A plain copy duplicates the data; a reflink copy (`FICLONE`) is a new inode, so the VM would write to the copy, not to its disk | Yes, but every byte is RAM | Only for small files |
| Hard link | Yes | Yes: a link is one more name for the same inode | No: XFS and tmpfs are different file systems | `chown` on a link changes the one inode, so a shared guest kernel must not be `chown`ed |
| Bind mount, made before the jailer starts | No | Yes | Yes | Carried in by the jailer's `MS_BIND | MS_REC` (`chroot.rs` lines 49 to 59). Firecracker's own test `test_jailer_bind_mount_propagation` bind-mounts the kernel and the root disk into the jail and boots (`test_jail.py` lines 228 to 275). Kata does the same (`fc.go` lines 550 to 563 in Kata) |
| Bind mount, made after the jailer starts | No | Only if the jail base is a shared mount | Same | The jail's namespace is a slave of the Host's (`chroot.rs` line 35). fenice's mounts are private, so a later mount does not reach the jail. Kata makes its jail root `shared` for this (`fc.go` line 535 in Kata) |
| Symlink | | No | No | Resolves inside the jail |

A bind mount keeps the flags of the mount it comes from (`clone_mnt` copies
`mnt_flags`, `fs/namespace.c` lines 1272 and 1273). So a disk file from a
data partition mounted `nosuid,nodev,noexec` stays that way in the jail,
which is right for a disk. The guest kernel can be made read-only with a
second `remount,bind,ro` step.

### 2.3 Where the jail base should live

Three choices, for the 3.7 MiB binary copy and the device nodes:

1. **On the root tmpfs (today's default `/srv/jailer`).** The root has
   64 MiB of headroom (`internal/boot/rootsize.go` line 8), which 17 jails
   fill (`speed-and-efficiency.md`). The root must stay `dev`, because the
   jailer's `mknod` nodes on a `nodev` mount cannot be opened
   (`may_open_dev`, `fs/namei.c` lines 3521 to 3525).
   `internal/boot/switch.go` lines 52 and 53 keep it `dev` for this reason.
2. **On the XFS data partition (#172).** Hard links to the disk then work.
   But the data partition must allow device nodes (step 15) and `exec`
   (step 18 runs the copied binary), while `init-process-design.md` line
   440 plans it `nosuid,nodev,noexec`. Jails also outlive a reboot or a
   crash on the disk, so the Host needs a sweep at boot.
3. **One small tmpfs per VM jail (recommended).** `feniced` mounts
   `tmpfs` with `size=16m,nr_inodes=256,mode=0700,nosuid` at
   `<base>/firecracker/<id>` and bind-mounts the disk and the kernel in.
   - A jailed Firecracker can create and grow files in its jail: `open`
     with any flags and `write` are in its filter (section 4), and the jail
     root is its own. A per-VM `size=` and `nr_inodes=` bound that, and
     the pages are charged to the writer's memory cgroup too.
   - One `umount -l` takes the tmpfs and every bind mount under it away
     (`MNT_DETACH` "disconnect[s] the filesystem and all filesystems
     mounted below it", umount(2)).
   - Each boot starts with no jail at all.
   - The root tmpfs can become `nodev`, which THREAT_MODEL.md section 1
     already names as the goal "once the jail folder gets its own mount".
   - The cost is RAM: about 4 MB per VM for the binary. A VM with 4 GiB
     of guest memory makes that 0.1 percent.
   - The mount must not be `noexec` (step 18). Kata remounts its jail root
     without `noexec` for the same reason (`fc.go` lines 532 to 547 in
     Kata). E2B mounts one tmpfs per sandbox too (`script_builder.go`
     line 65 in E2B infra).

The jailer's copy goes through `std::io::copy`, which tries
`copy_file_range` first (Rust std 1.87 `kernel_copy.rs` lines 15 to 31).
The kernel makes that a reflink when both files are on one file system
that can clone (`fs/read_write.c` lines 1601 to 1605). So on XFS, with the
source binary on the same XFS, the jail's copy would be a reflink: a new
inode with its own page cache, sharing disk blocks. This answers the last
open point of `speed-and-efficiency.md` (line 1368). It does not apply to
fenice's layout: `/usr/bin/firecracker` is on the root tmpfs, so the copy
is a real copy. In the lab (`lab-verification.md` section 8), from ext4 and
from a tmpfs into the per-VM tmpfs, `copy_file_range` returned `EXDEV` and
Rust fell back to `sendfile`; the copy was a new inode on the jail's tmpfs.

### 2.4 The tap device must belong to the VM's uid

Firecracker runs as the VM's uid with no capabilities and attaches to an
existing tap by name. For an existing tap, the kernel allows that only if
the tap's owner is the caller's uid, or its group is one of the caller's
groups, or the caller has `CAP_NET_ADMIN` (`tun_permitted`,
`drivers/net/tun.c` lines 525 to 536, called at line 2814). A new tap is
made with no owner and no group (lines 2327 and 2328). So `feniced` must
make the tap persistent and set its owner and group:

```
ip -n vm3 tuntap add dev tap0 mode tap user 100003 group 100003
```

In Go this is `TUNSETIFF`, `TUNSETOWNER`, `TUNSETGROUP` and `TUNSETPERSIST`
on `/dev/net/tun`, from a thread inside the VM namespace. No fenice
document says this yet. Firecracker's own tests make the tap without an
owner (`tests/host_tools/network.py` line 278). A lab run
(`lab-verification.md` section 3) shows why they pass: older kernels allow
any uid to attach to a tap with neither owner nor group. On Ubuntu's 6.8
that attach works; on 6.18.67 it gives `EPERM`, as the code above says. A
tap owned by another uid gives `EPERM` on both, and a tap with only the
VM's gid as group works on both.

### 2.5 `fsize` and the disks

`RLIMIT_FSIZE` is checked on every write to a regular file: a write at or
past the limit gets `SIGXFSZ` and `EFBIG`, also inside a file that is
already that large (`generic_write_check_limits`, `fs/read_write.c` lines
1713 to 1723). Firecracker catches `SIGXFSZ` and exits with code 151
(`src/vmm/src/signal_handler.rs` lines 78 to 84; `src/vmm/src/lib.rs` line
197). So `fsize` must be at least the size of the VM's largest disk, or a
guest write near the end of its disk kills the VM. Below that size it
still helps: it stops a compromised Firecracker from growing a disk file
past that size on the shared data partition. Firecracker's test
`test_negative_file_size_limit` shows the exit (`test_jail.py` lines 646 to
679). Snapshots (milestone 3c) need `fsize` at least the guest memory size
too.

## 3. uids, pids and cleanup

### 3.1 One uid and one gid per VM

Firecracker's production guide asks for one uid and gid per VM "in the
unlikely case where any one of the jails is broken out of"
(`docs/prod-host-setup.md` lines 105 to 113). The seccomp filter adds a
concrete reason: the VMM thread may call `tkill` with `SIGABRT` on any
thread id (the filter checks only the signal, `x86_64-unknown-linux-musl.json`
lines 498 to 520). Signal permission then depends on the uid: with one uid
per VM, a compromised Firecracker cannot kill another VM's Firecracker.

A proposal:

- Firecracker of VM `n`: uid and gid `100000 + n`.
- The VM's resolver (ADR 0013): uid and gid `200000 + n`.
- `n` is the VM's short id, the one in `vf-3` and `10.200.3.0/30`
  (ADR 0013).
- Not 0 (Kata passes `--uid 0 --gid 0`, `fc.go` lines 220 to 223 and 386
  in Kata; that leaves a jailed Firecracker as root). Not 65531, 65532 or
  65534, which ADR 0012 reserves.
- No `/etc/passwd` entry is needed: the jailer takes numbers.
- A uid comes back into use only after its VM is deleted, its cgroup is
  gone, and no file with that uid is left (its disk is deleted with it).
- `feniced` stores the uid with the VM, and when it adopts a running VM it
  checks the `Uid:` line of `/proc/<pid>/status` against it.

### 3.2 Which pid, and whether to fork

| Flags | Firecracker's pid | `feniced` learns it from | Exit status | Notes |
|---|---|---|---|---|
| none (recommended) | the jailer's pid | `fork`/`clone`, with a pidfd (`SysProcAttr.PidFD`) | `feniced` waits for it | stdio is whatever `feniced` gives |
| `--daemonize` | a grandchild | `firecracker.pid` in the jail | lost; reaped by PID 1 | jailer errors after the fork go to `/dev/null` |
| `--new-pid-ns` | a child; pid 1 inside its namespace | `firecracker.pid` | lost unless `feniced` is a subreaper | `SIGTERM` from the Host is dropped: the kernel ignores a signal without a handler to a namespace's init (`kernel/signal.c` lines 94 to 96), and Firecracker handles only `SIGSYS`, `SIGBUS`, `SIGSEGV`, `SIGXFSZ`, `SIGXCPU`, `SIGPIPE`, `SIGHUP` and `SIGILL` (`signal_handler.rs` lines 157 to 171) |

Two more reasons against `--new-pid-ns` on fenice:

- **#164 needs the pid in the PIT thread's name.** KVM names the thread
  `kvm-pit/<pid>`, with the pid as the caller's own namespace sees it
  (`pid_vnr`, `arch/x86/kvm/i8254.c` lines 749 to 753). Inside a new pid
  namespace that is 1, so every VM's thread would be `kvm-pit/1`.
- **ADR 0010 needs the pid for the core scheduling cookie.** The code in
  `vm-density-and-overcommit.md` (lines 438 to 441) passes the jailer's
  pid. That is Firecracker's pid only without `--daemonize` and without
  `--new-pid-ns`.

What `--new-pid-ns` would add: Firecracker could not name another process
by pid. With one uid per VM, no `/proc` in the jail, and no `kill`,
`ptrace` or `process_vm_*` in its filter, that adds little.

When `feniced` dies, a Firecracker it started keeps running and is
reparented to fenice-init, which reaps it. Its writes to a stdout pipe then
fail with `EPIPE`; Firecracker counts `SIGPIPE` and goes on
(`signal_handler.rs` lines 133 to 151). The serial console and the logs
should therefore go to `PUT /serial` and `--log-path` targets that a
restarted `feniced` can open again, such as FIFOs in the jail that
`feniced` opens before the start.

A restarted `feniced` finds each VM by its cgroup: the pid in
`cgroup.procs`, then `pidfd_open`, then a check that `/proc/<pid>/cgroup`
and the uid still match (the pidfd first, so a reused pid cannot fool the
check).

### 3.3 Cleanup

The procedure, the same after a normal stop, a Firecracker crash, a jailer
failure, or a `feniced` restart:

1. If the VM's cgroup has processes and the VM should not run: write `1`
   to `cgroup.kill` (`cgroup-v2.rst` lines 1053 to 1066), then wait until
   `cgroup.events` says `populated 0`.
2. `umount2(<base>/firecracker/<id>, MNT_DETACH)`, which removes the
   per-VM tmpfs, the binary copy, the device nodes and the bind mounts.
   "Already gone" here is `ENOENT`, or `EINVAL` when the folder still
   exists but is no longer a mount point (`lab-verification.md` section
   1). The other steps give `ENOENT`.
3. `rmdir <base>/firecracker/<id>`.
4. `rmdir` the VM's cgroup. `cgroup.kill` skips kernel threads
   (`kernel/cgroup/cgroup.c` line 4170), so if #164 moved `kvm-pit` into
   the cgroup, the `rmdir` can fail with `EBUSY` until KVM stops that
   thread when the VM's fd closes. Retry for a short time. In the lab
   (`lab-verification.md` section 6), `rmdir` gave `EBUSY` only while
   `cgroup.events` still said `populated 1`, about 20 ms, so the wait in
   step 1 already covers the thread.
5. The netns, tap and veth are `feniced`'s own steps (#225 and ADR 0013).

Every step must accept "already gone", so it can run again after a crash
halfway. If the jail is on a persistent disk instead (#172), add a sweep of
the jail base at boot. Read and remove files in the jail only with calls
that do not follow symlinks, because the jail root belongs to the VM's
uid. Go's `os.RemoveAll` is safe here; `filepath.Walk` with `os.Chown` is
not.

Exit codes that `feniced` sees when it is the parent, from
`src/vmm/src/lib.rs` lines 186 to 209: 0 clean, 1 generic error, 148 a
seccomp violation, 149 `SIGBUS`, 150 `SIGSEGV`, 151 `SIGXFSZ`, 152 bad
configuration, 153 bad arguments. A 148 is a security event: log it and
keep the jail as evidence before step 2.

## 4. Firecracker's default seccomp filter

### 4.1 How and when it is installed

- One filter per thread kind: `vmm` (the main thread), `api` (thread
  `fc_api`) and `vcpu` (threads `fc_vcpu N`)
  (`resources/seccomp/x86_64-unknown-linux-musl.json` lines 2, 893 and
  1192; thread names in `src/firecracker/src/api_server_adapter.rs` line
  205 and `src/vmm/src/vstate/vcpu.rs` line 194). On `main` there is a
  fourth, `blk_worker` (CHANGELOG `[1.19.0]`).
- Each thread installs its own filter with `PR_SET_NO_NEW_PRIVS` and
  `seccomp(SECCOMP_SET_MODE_FILTER, 0, ...)`, without `TSYNC`
  (`src/vmm/src/seccomp.rs` lines 94 to 136).
- The API thread installs its filter when it starts
  (`src/firecracker/src/api_server/mod.rs` lines 74 to 81). Each vCPU
  thread installs its filter at the top of its run loop (`vcpu.rs` lines
  216 to 226).
- **The main thread installs its filter only after the VM is built**, that
  is after `InstanceStart` (`api_server_adapter.rs` lines 250 to 258;
  `src/firecracker/src/main.rs` lines 667 to 673 for `--no-api`). Until
  then it serves the pre-boot API calls with no filter. That is by design:
  no guest code runs before. But a posture check before `InstanceStart`
  sees `Seccomp: 0` on the main thread.
- An empty program is skipped, not installed (`seccomp.rs` lines 95 to
  98). So `Seccomp: 2` on a thread also shows that its filter is not empty.
- The default action is `trap` for every thread (JSON lines 3, 894 and
  1193): the kernel sends `SIGSYS`. Firecracker handles it: it logs
  "Shutting down VM after intercepting a bad syscall (N)" and exits with
  code 148 (`signal_handler.rs` lines 61 to 74 and 110 to 116;
  `lib.rs` line 191). It does not die by `SIGSYS`.

### 4.2 What each thread may call (v1.18.0, x86_64)

Counted from the JSON with a short script. "Any" means no argument check.

| Group | `vmm` (88 rules) | `api` (37) | `vcpu` (50) |
|---|---|---|---|
| Files | `open` (any flags), `read`, `write`, `readv`, `writev`, `stat`, `fstat`, `lseek`, `fsync`, `ftruncate`, `fallocate` (only `KEEP_SIZE | PUNCH_HOLE`), `close` | `open`, `read`, `write`, `fstat`, `close` | `open`, `write`, `fstat`, `close` |
| Memory | `mmap` (seven flag sets, never `PROT_EXEC`), `mprotect` (never `PROT_EXEC`), `mremap`, `munmap`, `madvise` (any), `msync` (`MS_SYNC`), `mincore`, `brk`, `memfd_create` (only `MFD_CLOEXEC | MFD_ALLOW_SEALING`), `fcntl` (`F_ADD_SEALS`, `F_SETFD FD_CLOEXEC`) | `mmap` (no exec), `mremap`, `munmap`, `madvise` (`DONTNEED`), `brk`, `fcntl` (`F_SETFD`) | `mmap` (no exec), `mremap`, `munmap`, `madvise` (`DONTNEED`), `brk` |
| Sockets | `socket` (only `AF_UNIX`, `SOCK_STREAM | SOCK_CLOEXEC`), `connect`, `accept4`, `sendto`, `recvfrom`, `sendmsg`, `recvmsg` | `socket` (same), `accept4`, `sendto`, `recvfrom`, `recvmsg` | `sendmsg` |
| Events and time | `epoll_ctl`, `epoll_pwait`, `eventfd2`, `timerfd_create`, `timerfd_settime`, `clock_gettime` | `epoll_ctl`, `epoll_pwait`, `clock_gettime` | `epoll_ctl`, `eventfd2`, `timerfd_settime`, `clock_gettime` |
| Threads and signals | `futex` (five ops), `rt_sigaction` (`SIGABRT` only), `rt_sigprocmask`, `rt_sigreturn`, `sigaltstack`, `tkill` (`SIGABRT` or the vCPU kick signal 35), `gettid`, `sched_yield`, `restart_syscall`, `exit`, `exit_group` | the same, `tkill` `SIGABRT` only | the same, `tkill` `SIGABRT` only |
| `ioctl` | `FIONBIO`, `TCGETS`, `TCSETS`, `TIOCGWINSZ`, block size queries, `BLKDISCARD`, `TUNSETIFF`, `TUNSETOFFLOAD`, `TUNSETVNETHDRSZ`, a few `KVM_GET_*` and `KVM_SET_USER_MEMORY_REGION`, `KVM_IOEVENTFD`, `KVM_IRQFD`, five Nitro Enclaves calls | `FIONBIO` only | `KVM_RUN`, `KVM_GET_*` state, `KVM_IOEVENTFD`, `KVM_IRQFD`, `KVM_SET_GSI_ROUTING`, `KVM_KVMCLOCK_CTRL`, `KVM_CHECK_EXTENSION` (one cap), `TUNSETOFFLOAD` |
| Other | `getrandom`, `io_uring_setup`, `io_uring_enter`, `io_uring_register` | `getrandom` | `io_uring_enter` |

Not in any list: `execve`, `execveat`, `fork`, `vfork`, `clone`, `clone3`,
`ptrace`, `kill`, `tgkill`, `process_vm_readv`, `process_vm_writev`,
`openat`, `getdents64`, `unlink`, `rename`, `mkdir`, `symlink`, `link`,
`chmod`, `chown`, `mknod`, `mount`, `umount2`, `pivot_root`, `chroot`,
`unshare`, `setns`, the `setuid` family, `capset`, `prctl`, `seccomp`,
`bpf`, `perf_event_open`, `keyctl`, `userfaultfd`, `bind`, `listen`, and
`socket` for any family but `AF_UNIX`.

What a compromised Firecracker can still do, so the jail and the netns must
hold nothing it should not reach:

- **Open any file its uid can open in the jail**, read it, and create or
  grow files in its own jail (`open` with any flags). The per-VM tmpfs and
  `fsize` bound this (section 2).
- **Connect to any Unix stream socket it can name**: by path inside the
  jail, or by an abstract name in its network namespace (abstract names are
  per network namespace). Nothing in a VM namespace may listen on an
  abstract Unix socket. ADR 0013's resolver socket is a path outside the
  jail, so it is not reachable.
- **Pass fds** over such a socket with `sendmsg` and `SCM_RIGHTS`.
- `io_uring_*` is allowed, but the Host kernel has no io_uring, so the
  calls return `ENOSYS` (proof `io_uring_setup -> ENOSYS`,
  `internal/hardening/proofs.go` line 36).

### 4.3 The filter in the binary is built from the JSON

`src/firecracker/build.rs` compiles the JSON at build time, and
`src/firecracker/src/seccomp.rs` line 68 embeds the result with
`include_bytes!`. Firecracker's own test of the filter
(`tests/integration_tests/security/test_seccomp_validate.py` lines 32 to
85) compiles the JSON with `seccompiler-bin --split-output`, which writes
one raw BPF file per thread (`vmm.bpf`, `api.bpf`, `vcpu.bpf`;
`src/seccompiler/src/lib.rs` lines 185 to 198). A small helper
(`tests/host_tools/test_syscalls.c`) loads one file with
`PR_SET_NO_NEW_PRIVS` and `PR_SET_SECCOMP`, then makes one syscall. A
syscall or an argument outside the filter must end the helper by `SIGSYS`,
which the shell shows as exit code 159.

### 4.4 A debug or glibc build has no filter at all

`build.rs` lines 28 to 44: for a debug build, or for a target that has no
JSON file (any glibc target, such as `x86_64-unknown-linux-gnu`), it
compiles `unimplemented.json` instead, an empty filter, and only prints a
cargo warning. `docs/jailer.md` lines 8 to 10 also say only the musl build
is supported. Buildroot's toolchain for the Host is glibc. So if #222
builds Firecracker from source, it must build the release profile for
`x86_64-unknown-linux-musl`; the release binaries from GitHub are that
build. #237's `Seccomp: 2` check on every thread catches a build with the
empty filter, because an empty program is not installed (section 4.1).

### 4.5 What the SIGSYS proof should try (#237)

The running Firecracker cannot be made to call a forbidden syscall, and
its filter cannot be read back: `PTRACE_SECCOMP_GET_FILTER` needs
`CONFIG_CHECKPOINT_RESTORE`, which is off (section 7). So the proof has two
halves:

1. **Posture**, on the running VM after `InstanceStart`, for every thread
   in `/proc/<pid>/task/*/status`: `Seccomp: 2`, `Seccomp_filters: 1`,
   `NoNewPrivs: 1`.
2. **The filter's effect**, with a helper that loads `vmm.bpf`, `api.bpf`
   and `vcpu.bpf` from `seccompiler-bin --split-output` of the same
   v1.18.0 JSON, and tries each syscall below. Each must end in `SIGSYS`.

| Syscall (x86_64 number) | Arguments | Filter | Why it matters |
|---|---|---|---|
| `execve` (59) | `"/firecracker"` | vmm | Run any program |
| `clone` (56) | `SIGCHLD` (a fork) | vmm | A new process |
| `ptrace` (101) | `PTRACE_ATTACH`, any pid | vmm | Another process's memory |
| `process_vm_readv` (310) | | vmm | Same |
| `kill` (62) | pid 1, `SIGKILL` | vmm | Signal the Host |
| `tkill` (200) | own tid, `SIGKILL` | vmm | The argument check: only `SIGABRT` and 35 pass |
| `openat` (257) | | vmm | Only `open` is allowed |
| `getdents64` (217) | | vmm | List folders |
| `socket` (41) | `AF_INET`, `SOCK_STREAM` | vmm | Network outside the tap |
| `bind` (49) | | vmm | Serve a socket |
| `mount` (165), `unshare` (272), `setns` (308) | | vmm | Change namespaces or mounts |
| `prctl` (157) | | vmm | Change its own limits |
| `mmap` (9) | `PROT_READ | PROT_EXEC`, `MAP_PRIVATE | MAP_ANONYMOUS` | vmm | Executable memory |
| `mprotect` (10) | `PROT_READ | PROT_EXEC` | vmm | Same |
| `memfd_create` (319) | flags 0 | vmm | The argument check |
| `ioctl` (16) | `KVM_CREATE_VM` (0xAE01) | vmm | A second VM |
| `ioctl` (16) | `KVM_RUN` (0xAE80) | api | The API thread may not run a vCPU |
| `socket` (41) | `AF_UNIX`, `SOCK_STREAM | SOCK_CLOEXEC` | vcpu | The vCPU thread may not open sockets |

Controls, so that the proof can fail: `getrandom` (318) and `gettid` (186)
under the `vmm` filter must return normally; and the whole list run with
an empty filter must see no `SIGSYS`. The other half fails once with
`--no-seccomp`: then every thread shows `Seccomp: 0`
(`tests/integration_tests/security/test_seccomp.py` lines 165 to 176).

A helper in Go, without cgo, is possible in the style of ADR 0012's proof
children: lock the goroutine to its thread, set `SIGSYS` back to its
default action, call `prctl(PR_SET_NO_NEW_PRIVS)` and
`seccomp(SECCOMP_SET_MODE_FILTER, 0, &prog)` on that thread only (no
`TSYNC`, so the Go runtime's other threads keep working), then make the
one raw syscall. The Go runtime's own `SIGSYS` handler would turn the
signal into a crash with exit status 2, as ADR 0012 found for `SIGSEGV`.
This is a design from the code, not tried.

## 5. File descriptors, sealed binaries, and doing it in Go

**Passing fds through the jailer does not work.** Its first action is
`close_range(3, ~0)` (`main.rs` lines 257 to 287, 326), before it even
parses its arguments. Only fds 0, 1 and 2 reach Firecracker.

**Firecracker's API takes paths, not fds.** The kernel, drives, logs,
metrics, serial output and vsock take paths; the tap takes a name; the API
socket is a path that Firecracker binds itself (`main.rs` line 51;
`api_server_adapter.rs` line 183). A path such as `/proc/self/fd/5` would
need `/proc` in the jail, which would undo much of the jail. So even a
`feniced` that jails Firecracker itself gains nothing from fds with
Firecracker 1.18.

**A sealed memfd adds nothing here.** runc runs its own binary from a
sealed memfd (or a read-only overlay) so that a container cannot rewrite
the host's runc through `/proc/self/exe` (CVE-2019-5736;
`libcontainer/exeseal/cloned_binary_linux.go` lines 41 to 90 and 199 to
222, `libcontainer/container_linux.go` lines 502 to 529 in runc). The
jailer already gives each VM a private copy, and the jail has no `/proc`.
The jailer could not take a memfd anyway: it `canonicalize`s the exec file
path and needs a regular file (`env.rs` lines 318 to 335), and fds are
closed first. The bytes the jailer copies come from the Host image, which
is checked as a whole (PLAN.md decision 21) and lives on a root tmpfs that
only root can write. An attacker who can change `/usr/bin/firecracker`
already has root.

A fresh jail per start matters more: the copy belongs to the VM's uid
(`env.rs` lines 535 to 537), so a compromised Firecracker may be able to
write to it. A copy is never run twice if the jail is new on every start.

**Doing the jailer's job in `feniced`.** Possible without cgo, but not
worth it in v1:

| Step | In Go without cgo |
|---|---|
| New mount and pid namespace, new session, cgroup, pidfd | `SysProcAttr`: `Cloneflags`, `Setsid`, `UseCgroupFD`/`CgroupFD`, `PidFD` |
| Join the netns | `setns` on a locked thread, then fork from it, or in a re-executed helper |
| `pivot_root`, bind mounts, `mknod`, `setrlimit` | Not in `SysProcAttr`. A helper: `feniced` started again as `/proc/self/exe jail-child ...`, the pattern of ADR 0012. `unshare(CLONE_NEWNS)` works in a threaded Go program but changes only the calling thread (`kernel/fork.c` lines 3026 to 3054 and 3132), so the helper must stay on one locked thread until it calls `execve` |
| uid change | `syscall.Setgroups`, `Setgid`, `Setuid` act on all threads since Go 1.16, then `syscall.Exec` |

What it would buy: atomic cgroup placement with `CLONE_INTO_CGROUP` (the
jailer reaches the same result by joining the cgroup before it runs any
Firecracker code), a pidfd, and control of mount flags. What it would
cost: about 300 lines of security code that `feniced` must test itself,
instead of the jailer that Firecracker tests on every change. Firecracker's
guide says to use the jailer or "process constraints equal or more
restrictive" (`docs/prod-host-setup.md` lines 87 to 91). Recommendation:
use the jailer, started directly by `feniced` with `Setsid` and `PidFD`,
and possibly `UseCgroupFD` into the VM's cgroup, which then covers the
jailer's own work too.

## 6. What others do

| Project | Jailer? | uid | Files into the jail | Cgroup | Pid |
|---|---|---|---|---|---|
| **Kata** (Go runtime) | Yes: `--id --exec-file --uid 0 --gid 0 --chroot-base-dir --daemonize`, `--netns`, `-- --config-file` (`fc.go` lines 382 to 394) | 0, "till we create lower privileged kata user" (`fc.go` lines 220 to 223) | Bind mounts for kernel, rootfs, FIFOs and config (`fc.go` lines 550 to 563); the jail root is bind-mounted `shared` and remounted without `noexec` (lines 534 to 547) | Not through the jailer | `firecracker.pid`, read with retries for 5 s (lines 428 to 452) |
| **Kata** (Rust runtime) | Yes, without `--daemonize` or `--netns`; it calls `setns` in `pre_exec` instead (`runtime-rs/crates/hypervisor/src/firecracker/inner.rs` lines 84 to 130) | 0 | | | |
| **E2B** | No. `unshare -m -- bash -c` a script: `mount --make-rprivate /`, a tmpfs per sandbox, symlinks to the rootfs and kernel, then `ip netns exec <ns> firecracker --api-sock ...` (`packages/orchestrator/pkg/sandbox/fc/script_builder.go` lines 54 to 72; `process.go` lines 342 to 349) | root: no uid change | Symlinks (no chroot) | `CLONE_INTO_CGROUP` via `UseCgroupFD` (`process.go` lines 419 to 425) | `Setsid` and a pidfd (`process.go` lines 372 to 375) |
| **gVisor** | n/a | | | | Checks its own sandbox from outside with a posture test: credentials, all capability sets, seccomp per thread, namespaces, file system view, fds, thread consistency, core scheduling tag, sealed binary (`pkg/test/sandboxposture/sandboxposture.go` lines 201 to 239) |

What fenice takes from them: bind mounts (Kata), a tmpfs per VM (E2B),
`Setsid` and a pidfd (E2B), and gVisor's list of posture fields for #237,
including the core scheduling tag. What fenice does not take: uid 0 (Kata),
or no chroot and no uid change (E2B).

## 7. Kernel options and host files

From the resolved `.config` of the Dell debug build (section "How each
claim is known"):

| Option | Value | Needed for | Status |
|---|---|---|---|
| `CONFIG_NAMESPACES`, `CONFIG_NET_NS` | y | `--netns` | OK, no rule |
| `CONFIG_PID_NS` | y | only `--new-pid-ns` | Not needed if section 3.2 is followed |
| mount namespaces | always built | `unshare(CLONE_NEWNS)` | OK |
| `CONFIG_USER_NS` | not set | not used by the jailer | OK, rule in `rules.txt` line 248 |
| `CONFIG_CGROUPS`, `CONFIG_MEMCG`, `CONFIG_CPUSETS`, `CONFIG_CGROUP_PIDS` | y | `memory.max`, `cpuset.cpus`, `pids.max` | OK, rules lines 95 to 97 |
| `CONFIG_CGROUP_SCHED`, `CONFIG_FAIR_GROUP_SCHED` | y | `cpu.weight` | OK, no rule (#76 adds one) |
| `CONFIG_CFS_BANDWIDTH` | **not set** | `cpu.max`, ADR 0010's cap for Shared pool VMs | **Missing**, #76. Without it `--cgroup cpu.max=...` fails: the file does not exist |
| `CONFIG_BLK_DEV_THROTTLING` | not set | `io.max` | Not planned. The jailer could not write `io.max` anyway: its values contain `=` (`rbps=...`), and the jailer refuses a `--cgroup` value with a second `=` (`env.rs` lines 257 to 260) |
| `CONFIG_TUN` | **not set** | `/dev/net/tun`, every tap | **Missing**, #222 |
| `CONFIG_VETH` | **not set** | ADR 0013's link to the root | **Missing**, #222 |
| `CONFIG_KVM`, `CONFIG_KVM_INTEL`, `CONFIG_KVM_IOAPIC` | y | `/dev/kvm`, the PIT | OK, rules lines 83 to 85 |
| `CONFIG_SECCOMP`, `CONFIG_SECCOMP_FILTER` | y | Firecracker's filters | On, **but no rule**: a later change could drop it, and only #237 would notice |
| `CONFIG_EVENTFD`, `CONFIG_EPOLL`, `CONFIG_TIMERFD`, `CONFIG_SIGNALFD` | y | Firecracker's event loop | On, no rule; #195 should not remove them |
| `CONFIG_MEMFD_CREATE`, `CONFIG_SHMEM` | y | `memfd_create` in the `vmm` filter | On |
| `CONFIG_USERFAULTFD` | not set | only snapshot restore with the `Uffd` backend | OK: the jailer skips the node; milestone 3c must use the `File` backend |
| `CONFIG_IO_URING`, `CONFIG_AIO` | not set | only the `Async` block engine | OK (PLAN.md milestone 4) |
| `CONFIG_CHECKPOINT_RESTORE` | not set | `PTRACE_SECCOMP_GET_FILTER` | Off, so #237 cannot read the filter back (section 4.5) |
| `CONFIG_TMPFS` | y | the per-VM jail tmpfs | OK |
| `CONFIG_XFS_FS` | **not set** | the data partition (milestone 4) | **Missing**, no issue yet |
| `CONFIG_TIME_NS`, `CONFIG_UTS_NS`, `CONFIG_IPC_NS` | y | nothing in the jailer | Candidates for #195 |

Host files the jailer reads: `/proc/mounts` (to find the cgroup2 mount,
`cgroup.rs` lines 41 to 91), `/proc/misc` (`env.rs` lines 436 to 451),
`cgroup.controllers` of the cgroup root (`cgroup.rs` lines 406 to 423), the
exec file, and the netns path. It writes `cgroup.subtree_control` of each
ancestor, the VM's cgroup files, and the jail. It does not need `/dev/kvm`
or `/dev/net/tun` on the Host: it makes its own nodes from fixed numbers.
fenice-init already mounts `/proc` and cgroup2 at `/sys/fs/cgroup`
(`internal/boot/boot.go` lines 35 to 40).

## 8. Errors found in fenice documents

- **`speed-and-efficiency.md` lines 1065 to 1068** say the VM's disk "must
  be on the same file system as the jail anyway". It does not have to:
  bind mounts work (section 2.2).
- **`vm-density-and-overcommit.md` lines 430 to 441 and ADR 0010 lines 42
  to 45** set the core scheduling cookie on "the jailer process". That is
  Firecracker's process only without `--daemonize` and `--new-pid-ns`
  (`env.rs` lines 732 to 791). The ADR should say "Firecracker's pid" and
  name the flags.
- **`init-process-design.md` line 440** plans the data partition
  `nosuid,nodev,noexec`; #172 plans jails there, which need `dev` and
  `exec`. One of the two must change; section 2.3 suggests changing #172.
- **#237** asks for "no capabilities". The jailer does not drop the
  bounding set, so `CapBnd` stays full; only `CapInh`, `CapPrm`, `CapEff`
  and `CapAmb` are 0. It also reads `Seccomp: 2` and `NoNewPrivs: 1` from
  `/proc/<pid>/status`, which is the main thread only, and holds only after
  `InstanceStart` (section 4.1). And a violation inside Firecracker ends in
  exit code 148, not in death by `SIGSYS` (section 4.1).
- **THREAT_MODEL.md section 1**, row "Escape from the VM into the Host",
  counts on "default seccomp filters". That holds only for a release musl
  build (section 4.4).
- **ADR 0002** is right that the jailer defaults to cgroup v1 and makes no
  cgroup without a `--cgroup` value (`main.rs` lines 218 to 223; `env.rs`
  lines 238 to 276). It should add `--parent-cgroup`, because the default
  parent is the file name `firecracker`.

## 9. Suggested changes, per issue

**#225 (the jailer script)**

- Use the command lines of the Recommendations: a per-VM tmpfs jail, bind
  mounts for the disk and a read-only kernel, a tap owned by the VM's uid
  and gid, one uid and gid per VM, `--parent-cgroup fenice/vms`, `fsize`,
  no `--daemonize` and no `--new-pid-ns`.
- Before each start, remove the jail and the cgroup (section 1.3); on
  stop, run section 3.3.
- Print the jailer's stderr and both exit codes. A Firecracker exit of 148
  fails the run.
- `cpuset.mems=0` is optional on cgroup v2.
- Measure Firecracker's memory overhead for `memory.max` and its thread
  count for `pids.max`.
- Depends on #222 for `CONFIG_TUN`, `CONFIG_VETH` and a musl release build.

**#237 (posture proof)**

- Check every thread under `/proc/<pid>/task/`, after `InstanceStart`:
  `Seccomp: 2`, `Seccomp_filters: 1`, `NoNewPrivs: 1`; all four `Uid:` and
  `Gid:` fields equal to the VM's; `Groups:` empty; `CapInh`, `CapPrm`,
  `CapEff`, `CapAmb` 0; `CapBnd` recorded, not required to be 0. The task
  list also holds KVM's `kvm-nx-lpage-recovery` thread, which lives in
  Firecracker's thread group and inherits the main thread's filter
  (`lab-verification.md` section 4); do not expect exactly "main,
  `fc_api`, one per vCPU".
- Compare the root by `stat` of `/proc/<pid>/root/` against the jail
  folder (device and inode), not by `readlink`.
- Check fds by `stat` too: each is in the jail, an anonymous inode
  (`kvm-vm`, `kvm-vcpu`, `eventfd`, `timerfd`, `eventpoll`), a socket, or
  one of fds 0 to 2 that `feniced` gave.
- Add gVisor's core scheduling check: `PR_SCHED_CORE_GET` gives a cookie
  that is not 0 and differs from every other VM's (ADR 0010). On a Host
  without SMT, or with SMT off, every `PR_SCHED_CORE` call gives `ENODEV`
  (`kernel/sched/core_sched.c` line 139); the check must skip then.
- The SIGSYS half as in section 4.5, with `seccompiler-bin --split-output`
  from v1.18.0 and the syscall list there.
- Fail once with `--no-seccomp` (`Seccomp: 0`) and once with an empty
  filter in the helper.

**#164 (kvm-pit)**

- Do not use `--new-pid-ns`: every PIT thread would be `kvm-pit/1`
  (section 3.2).
- The thread appears when the VM is built (`KVM_CREATE_PIT2`,
  `src/vmm/src/arch/x86_64/vm.rs` lines 176 to 183), which in API mode is
  at `InstanceStart`.
- Moving it is allowed: the kernel refuses only threads with
  `PF_NO_SETAFFINITY` or `no_cgroup_migration` (`kernel/cgroup/cgroup.c`
  lines 3022 to 3030), and `kthread_run_worker` does not bind the thread.
  Write its tid to the VM cgroup's `cgroup.procs`; `cgroup.threads` gives
  `EOPNOTSUPP` (`lab-verification.md` section 6).
- Cleanup: `cgroup.kill` does not kill it, so `rmdir` may need a retry
  (section 3.3).
- A cookie for the thread: `PR_SCHED_CORE_SHARE_FROM` the Firecracker pid
  on a throwaway locked thread of `feniced`, then `PR_SCHED_CORE_SHARE_TO`
  the PIT thread's pid. The kernel checks only
  `ptrace_may_access(..., PTRACE_MODE_READ_REALCREDS)`
  (`kernel/sched/core_sched.c` lines 163 to 170). Tried in a nested guest
  with SMT on 6.18.67 (`lab-verification.md` section 7): after
  `CREATE` the PIT thread has no cookie, and after `SHARE_FROM` and
  `SHARE_TO` it has Firecracker's.

**#134 (ruleset)**

- Make each tap with an owner and a group (section 2.4), and test that
  Firecracker of another uid cannot attach to it (`EPERM`).
- Add the rule "nothing listens on an abstract Unix socket in a VM
  namespace", and a test that lists `/proc/net/unix` in each VM namespace
  (section 4.2).

**#222 (packages)**

- Use the release binaries, or build the release profile for
  `x86_64-unknown-linux-musl`. A debug or glibc build silently has an empty
  default filter (section 4.4). Say so in the package's comment, and let
  #237's `Seccomp: 2` check catch a wrong build.
- Add rules with reasons for `CONFIG_SECCOMP_FILTER=y` (a hardening item:
  its proof is a child that loads a filter and gets `SIGSYS`), and
  `NotHardening` entries for `CONFIG_NET_NS`, `CONFIG_EVENTFD`,
  `CONFIG_EPOLL` and `CONFIG_TIMERFD`, so the review in #195 cannot drop
  them.
- `seccompiler-bin` from the same tag is needed only by #237's test, not
  in the Host image.

**#172 (jails on XFS)**

- Suggest instead: one tmpfs per VM jail, the disk and the guest kernel
  bind-mounted (section 2.3). The root tmpfs headroom problem goes away,
  the data partition can stay `nosuid,nodev,noexec`, and nothing survives
  a reboot.
- If the jail stays on XFS: the data partition needs `dev` and `exec`;
  a boot-time sweep removes old jails; the shared guest kernel is linked,
  never `chown`ed.
- Keep the test "two jails' Firecracker binaries are different inodes";
  it holds for both layouts.

**Other documents**

- THREAT_MODEL.md section 1: the root tmpfs row can become `nodev` once
  each jail is its own tmpfs; the seccomp row depends on the musl release
  build; "what is left" can add that a compromised Firecracker can open
  any file in its jail and connect to abstract Unix sockets in its
  namespace.
- THREAT_MODEL.md section 7: add the per-VM jail tmpfs (`size=`,
  `nr_inodes=`) and `fsize` as controls for "a VM fills the disk or the
  Host's memory".
- ADR 0010 and `vm-density-and-overcommit.md`: the cookie goes on
  Firecracker's pid (section 8).
- `speed-and-efficiency.md`: the disk does not have to be on the jail's
  file system; its open question about `copy_file_range` is answered in
  section 2.3.

## 10. Open questions

- **How Firecracker's tests attach to a tap with no owner.** Answered by
  `lab-verification.md` section 3: older kernels (Ubuntu's 6.8) allow it;
  6.18.67 gives `EPERM`, as `drivers/net/tun.c` lines 525 to 538 say.
- **Firecracker's memory overhead and thread count** for `memory.max` and
  `pids.max`. Not measured.
- **`readlink /proc/<pid>/root` from the Host** for a process in another
  mount namespace. Not checked; #237 should use `stat` either way.
- **Whether Firecracker can write to its own running binary** in 6.18
  (`ETXTBSY`). Not checked; a fresh jail per start makes it harmless.
- **A cookie for `kvm-pit`** (#164): answered by `lab-verification.md`
  section 7 (it works, as root, in a nested guest with SMT).
- **Where snapshot files go** in milestone 3c: a per-VM tmpfs is too small
  for a memory file, so they need a bind-mounted folder on the data
  partition and an `fsize` at least the guest memory size.
- **A per-VM bound on disk growth.** `fsize` bounds one file; XFS project
  quotas could bound a VM's whole folder. Not studied.
- **Whether the bytes of the filter in the release binary equal the
  output of `seccompiler-bin`** for the same JSON and tag. The map is a
  `BTreeMap`, so the order is fixed (`src/seccompiler/src/lib.rs` line 88),
  and the CHANGELOG says the output is bit-reproducible (`[1.3.0]`
  section, line 1507 on `main`). If it holds, a build check could search
  the binary for those bytes. Not tried.
- **Whether `SIGSYS` traps are logged** by the kernel's audit code on the
  Host, as `rules.txt` lines 228 and 229 expect for a seccomp kill. Not
  checked.

## Sources

Firecracker v1.18.0 (commit `eaf83bb718a559d324613d566eaf776b31a62340`),
https://github.com/firecracker-microvm/firecracker/tree/v1.18.0:

- `src/jailer/src/main.rs` lines 24 to 155, 159 to 234, 257 to 299, 315 to
  359; `src/jailer/src/env.rs` lines 30 to 110, 165 to 335, 358 to 549, 551
  to 578, 655 to 792; `src/jailer/src/chroot.rs` lines 19 to 101;
  `src/jailer/src/cgroup.rs` lines 35 to 130, 384 to 498;
  `src/jailer/src/resource_limits.rs` lines 11 to 16, 83 to 110;
  `src/utils/src/validators.rs` lines 6 and 19 to 33.
- `src/firecracker/src/main.rs` lines 51, 157 to 282, 667 to 673;
  `src/firecracker/src/api_server_adapter.rs` lines 183, 205, 250 to 258;
  `src/firecracker/src/api_server/mod.rs` lines 74 to 81;
  `src/firecracker/src/seccomp.rs` line 68; `src/firecracker/build.rs`
  lines 25 to 53; `src/seccompiler/src/bin.rs` lines 10 to 36;
  `src/seccompiler/src/lib.rs` lines 60 to 72, 88, 185 to 213.
- `src/vmm/src/seccomp.rs` lines 41 to 136; `src/vmm/src/signal_handler.rs`
  lines 61 to 171; `src/vmm/src/lib.rs` lines 186 to 209;
  `src/vmm/src/vstate/vcpu.rs` lines 194, 216 to 226;
  `src/vmm/src/devices/virtio/net/tap.rs` lines 118 to 150;
  `src/vmm/src/arch/x86_64/vm.rs` lines 176 to 183;
  `src/vmm/src/vmm_config/serial.rs` line 15.
- `resources/seccomp/x86_64-unknown-linux-musl.json` (whole file; lines
  2 to 4, 23, 46, 70, 90, 429, 468, 498 to 520, 867, 879, 893 to 895,
  1192 to 1194 cited).
- `docs/jailer.md` lines 8 to 10, 32 to 34, 52 to 74, 109 to 160, 199 to
  203, 221 to 231, 264 to 322; `docs/prod-host-setup.md` lines 13 to 35,
  85 to 113, 135 to 141, 176 to 195.
- `tests/integration_tests/security/test_jail.py` lines 155 to 207, 228 to
  275, 646 to 679, 717 to 748; `test_seccomp.py` lines 165 to 188;
  `test_seccomp_validate.py` lines 32 to 85;
  `tests/host_tools/test_syscalls.c`; `tests/host_tools/network.py` line
  278; `tests/framework/jailer.py` lines 42 to 50, 146 to 236;
  `tests/framework/utils.py` lines 383 to 394.
- Firecracker `main` at `52eb633`: `CHANGELOG.md` sections `[1.19.0]`
  (`blk_worker`, #6490) and line 1507; `resources/seccomp/x86_64-unknown-linux-musl.json`
  (117, 38, 57 and 40 rules for `vmm`, `api`, `vcpu`, `blk_worker`).

Linux 6.18.67 (`v6.18.67`),
https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/?h=v6.18.67:
`drivers/net/tun.c` lines 525 to 536, 2327 and 2328, 2780 to 2815, 2845;
`fs/read_write.c` lines 1590 to 1610, 1713 to 1723; `fs/namespace.c` lines
1262 to 1273; `fs/namei.c` lines 3521 to 3525; `kernel/signal.c` lines 85 to
96; `kernel/fork.c` lines 3026 to 3054, 3132; `kernel/cgroup/cgroup.c` lines
3005 to 3030, 4156 to 4177; `kernel/sched/core_sched.c` lines 135 to 215;
`arch/x86/kvm/i8254.c` lines 745 to 757;
`Documentation/admin-guide/cgroup-v2.rst` lines 1053 to 1066, 2475 to
2497, 2579 to 2610.

umount(2), `MNT_DETACH`: https://man7.org/linux/man-pages/man2/umount.2.html

Rust standard library 1.87.0 (local toolchain): `library/std/src/sys/process/unix/unix.rs`
lines 298 to 329; `library/std/src/sys/pal/unix/kernel_copy.rs` lines 15 to
31.

Other projects (the `_vendor` clones, 2026-12-17):

- Kata Containers `0ae0cfe`: `src/runtime/virtcontainers/fc.go` lines 220
  to 223, 370 to 452, 460, 514 to 563, 912 to 943;
  `src/runtime-rs/crates/hypervisor/src/firecracker/inner.rs` lines 80 to
  130.
- E2B infra `91cbe2d`: `packages/orchestrator/pkg/sandbox/fc/script_builder.go`
  lines 54 to 72; `packages/orchestrator/pkg/sandbox/fc/process.go` lines
  342 to 375, 419 to 425.
- runc `843a90d`: `libcontainer/exeseal/cloned_binary_linux.go` lines 41
  to 90, 199 to 260; `libcontainer/container_linux.go` lines 502 to 529.
- gVisor `2321cd5`: `pkg/test/sandboxposture/sandboxposture.go` lines 201
  to 239; `pkg/test/sandboxposture/expected.go` lines 250 to 262.

fenice (this repository, `main` at `99ac093`): `PLAN.md` sections 4 and 7;
`THREAT_MODEL.md` sections 1 and 7; ADRs 0002, 0010, 0012, 0013;
`os/kernel/rules.txt` lines 83 to 112, 228 to 248;
`internal/boot/boot.go` lines 35 to 40; `internal/boot/rootsize.go` line
8; `internal/boot/switch.go` lines 52 and 53; `cmd/fenice-init/main.go`
line 60; `internal/hardening/proofs.go` line 36;
`docs/research/speed-and-efficiency.md` lines 1053 to 1075 and 1368;
`docs/research/vm-density-and-overcommit.md` lines 430 to 441;
`docs/research/init-process-design.md` line 440.
