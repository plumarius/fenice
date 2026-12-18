# How feniced runs the jailer: no fork, one uid per VM, a tmpfs per jail

ADR 0002 says every VM runs under Firecracker's jailer, but not with which
flags, where the jail lives, or who cleans it up. Other decisions rest on
those choices: ADR 0010 puts the core scheduling cookie on "the jailer
PID", #164 needs the pid in the `kvm-pit/<pid>` thread name, and #237
checks the posture of the process. This ADR records them. The research
behind it is `docs/research/jailer.md` (Firecracker v1.18.0).

This ADR supersedes ADR 0010 in one point: the cookie goes on
Firecracker's pid, which is the jailer's pid only because of the first
decision below (#249). The rest of ADR 0010 stands.

## Decision

- **No `--daemonize` and no `--new-pid-ns`.** The jailer then `exec`s
  Firecracker in place, so the pid `feniced` gets from `clone` (with a
  pidfd) is Firecracker's pid. `feniced` is its parent and gets its exit
  status. Exit code 148 is a seccomp violation: `feniced` logs it as a
  security event and keeps the jail for inspection before it cleans up.
  With `--new-pid-ns`, every VM's PIT thread would be named `kvm-pit/1`,
  and a `SIGTERM` from the Host would be dropped.
- **One uid and one gid per VM.** Firecracker of the VM with short id `n`
  (ADR 0013) runs as uid and gid `100000 + n`; the VM's resolver as
  `200000 + n`. Never 0, and never the ids ADR 0012 reserves. Firecracker's
  own filter allows `tkill(any tid, SIGABRT)`, so only a different uid
  stops one Firecracker from killing another. A uid, like the short id it
  comes from, is free again only after its VM's cgroup is gone and its
  disk is deleted (and, as ADR 0014 says, its conntrack entries).
- **Each jail is its own small tmpfs.** `feniced` mounts a tmpfs (for
  example `size=16m,nr_inodes=256,mode=0700,nosuid`) at
  `/run/fenice/jail/firecracker/<id>`, where `<id>` is `vm-` and the
  short id, such as `vm-3`, and bind-mounts the VM's disk and a read-only
  guest kernel into it before the jailer starts. The jailer binds the jail with `MS_BIND|MS_REC`, so
  those mounts reach the jail; Firecracker tests this in
  `tests/integration_tests/security/test_jail.py`. The jail does not live
  on the XFS data partition, and the disk is not hard linked (#172). The
  data partition stays `nosuid,nodev,noexec`.
- **The tap belongs to the VM.** `feniced` makes `tap0` with the VM's uid
  and gid as owner, so another VM's Firecracker cannot attach to it.
- **Fixed flags.** `--cgroup-version 2`, `--parent-cgroup fenice/vms`
  (the default parent is `firecracker`), `--cgroup` values for
  `cpuset.cpus`, `memory.max` and `pids.max`, and
  `--resource-limit fsize=` at least the size of the VM's largest disk.
  Never `--daemonize`, `--new-pid-ns`, `--no-seccomp`, `--seccomp-filter`
  or `--enable-pci`.
- **`feniced` cleans up, before each start and after each stop.** The
  jailer never does, and it fails on a jail that exists: while the old
  Firecracker still runs, with `ETXTBSY` on its copy of the binary; after
  it died, with `EEXIST` at `mknod` (`lab-verification.md` section 1).
  The steps, each of which accepts "already
  gone": write `1` to `cgroup.kill` and wait for `populated 0`;
  `umount2(<jail>, MNT_DETACH)`; `rmdir` the jail folder; `rmdir` the
  cgroup, with a short retry (the `kvm-pit` thread of #164 is not killed
  by `cgroup.kill` and leaves when the VM's fd closes).
- **Firecracker is a release build for `x86_64-unknown-linux-musl`.** A
  debug or glibc build silently has an empty default filter (#222, #250).

Example, the VM with short id 3 (its network namespace is also named `vm-3`):

```
mount -t tmpfs -o size=16m,nr_inodes=256,mode=0700,nosuid jail-vm-3 /run/fenice/jail/firecracker/vm-3
# bind-mount the disk and the read-only kernel into .../vm-3/root
ip -n vm-3 tuntap add dev tap0 mode tap user 100003 group 100003
jailer --id vm-3 --exec-file /usr/bin/firecracker \
  --uid 100003 --gid 100003 --chroot-base-dir /run/fenice/jail \
  --netns /run/netns/vm-3 \
  --cgroup-version 2 --parent-cgroup fenice/vms \
  --cgroup cpuset.cpus=3-5,9-11 --cgroup memory.max=4563402752 \
  --cgroup pids.max=64 --resource-limit fsize=21474836480 \
  -- --api-sock /run/firecracker.socket
```

## Considered options

- **Do the jailer's steps in Go, in `feniced`.** Rejected for v1. The
  jailer is short and tested upstream. Passing open file descriptors
  instead of paths would be the gain, but Firecracker's API takes only
  paths, so nothing is gained without changing Firecracker too.
- **Jails on the XFS data partition, with hard links (#172 as first
  written).** Rejected: the data partition would need `dev` and `exec`,
  old jails would survive a reboot and need a sweep, and the disk would
  have to be on the jail's file system. A tmpfs per jail needs none of
  that.
- **`--new-pid-ns`.** Rejected: see the first decision. It would only stop
  Firecracker from naming another process by pid, which one uid per VM,
  no `/proc` in the jail, and no `kill` or `ptrace` in the filter already
  do.

## Consequences

- #225 uses these flags and this layout; M03 does the same steps in Go.
- #237 checks every thread of the pid `feniced` holds; ADR 0010's cookie
  and #164's thread move use that same pid.
- A restarted `feniced` finds each VM by its cgroup: the pid in
  `cgroup.procs` that is not a kernel thread, then `pidfd_open`, then a
  check that the uid and the cgroup still match. A booted VM's cgroup
  also holds its `kvm-pit` kernel thread (#164).
- Each jail costs up to 16 MiB of RAM, counted against the Host's memory
  (THREAT_MODEL.md section 7, #250).
- Open: Firecracker's own tests make the tap with no owner, while the
  kernel's `tun_permitted` says an attach without `CAP_NET_ADMIN` then
  fails. Owning the tap is right either way; #225's first run shows which
  is true.
