# Designing fenice-init, the Host's PID 1

Date: 2026-12-15. Issues #39 to #44, decisions 3, 20 and 25 in PLAN.md,
ADR 0008 (on the `feat/fenice-init` branch).

## Question

`fenice-init` is a static Go program (`CGO_ENABLED=0`, Go 1.27) that runs as
`/init` from the initramfs built into a Linux 6.18 EFI-stub kernel. Today it
mounts `devtmpfs`, `proc` and `sysfs`, catches every signal with
`signal.Notify`, reaps children with `Wait4(-1, WNOHANG)` on `SIGCHLD`, and
never exits. Later it must start `feniced` (which starts the jailer and
Firecracker), `dnsmasq` and a time daemon.

What must a PID 1 do on Linux, what is special about writing it in Go, and
which features does `fenice-init` need now, soon, or never?

Kernel facts were checked in the Linux 6.18.67 tree, Go facts in the
`go1.27.4` tag, Firecracker facts in the `v1.18.0` tag. Each claim has its
link in the text; "Sources" at the end lists the files.

## Summary

1. **One gap and one bug for later in today's code.** `signal.Notify(c)`
   with no signal list also delivers `SIGURG`, which the Go runtime sends to
   itself for goroutine preemption. In theory the 16-slot channel can fill
   with `SIGURG`, and then a `SIGCHLD` is dropped, because Notify never
   blocks. A test did not show this causing harm (see section 2). Second, the
   global `Wait4(-1)` steals the exit status from any `exec.Cmd.Wait` in the
   program (it fails with `ECHILD`). Before `fenice-init` starts its first
   service, one reaper must own all waiting and hand each exit status to
   whoever started the process (the Talos model).
2. **A Go PID 1 without `Notify` for `SIGTERM` exits, and the kernel
   panics.** The Go runtime has code for exactly this case: it calls
   `exit(128+sig)` when it is "PID 1 immune to signals". ADR 0008's "catch
   everything" is right.
3. **Any panic in `fenice-init` panics the kernel** ("Attempted to kill
   init!"). That is acceptable only with `panic=10` and, later, the
   watchdog. Keep PID 1 small and put logic that can fail into supervised
   children (mainly `feniced`).
4. **switch_root (#40) is the right plan.** `pivot_root(2)` returns `EINVAL`
   on rootfs, and the jailer uses `pivot_root`. Steps: mount a tmpfs, copy,
   move `/dev`, `/proc`, `/sys`, delete the old files, `MS_MOVE` the tmpfs
   onto `/`, `chroot(".")`, and `exec` the same binary again.
5. **The cgroup layout matters for the jailer.** The jailer writes
   `+cpuset`, `+memory` and so on into `cgroup.subtree_control` of every
   parent of its cgroup, up to the root. So no host process may live in
   `/sys/fs/cgroup/firecracker`. Put host services in leaf cgroups under
   `/sys/fs/cgroup/host/`.
6. **Supervision can stay tiny:** a fixed, ordered list of about three
   services, restart with a capped exponential backoff, `SIGTERM` then
   `SIGKILL` after a timeout, and a shutdown that kills everything, syncs
   and calls `reboot(2)`. No dependency graph and no readiness protocol in
   M01.

## 1. PID 1 in the kernel

### Which signals reach PID 1

- "The only signals that can be sent to process ID 1, the init process,
  are those for which init has explicitly installed signal handlers"
  ([kill(2)](https://man7.org/linux/man-pages/man2/kill.2.html)).
- `SIGKILL` and `SIGSTOP` never reach the global init:
  `sig_task_ignored()` drops them for `is_global_init()`
  ([signal.c lines 90 to 92](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/signal.c?h=v6.18.67#n84)).
- A Go program installs a handler for almost every signal at start
  (`initsig()`,
  [signal_unix.go line 115](https://github.com/golang/go/blob/go1.27.4/src/runtime/signal_unix.go#L115)).
  So for a Go PID 1, `SIGTERM`, `SIGINT`, `SIGHUP` and the others do arrive.

### Orphans, reaping and subreapers

- When a process exits, its children go to another thread of the same
  process, else to the nearest ancestor that set `PR_SET_CHILD_SUBREAPER`,
  else to PID 1
  ([exit.c lines 640 to 680](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/exit.c?h=v6.18.67#n640);
  [PR_SET_CHILD_SUBREAPER(2const)](https://man7.org/linux/man-pages/man2/PR_SET_CHILD_SUBREAPER.2const.html)).
  An exited process stays a zombie until its parent waits for it.
- For fenice this is normal, not rare. The jailer with `--new-pid-ns`
  clones Firecracker and writes the child's PID into a file
  ([jailer.md lines 96 to 100](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/jailer.md#L96)).
  When `feniced` dies, its VMs keep running (PLAN.md) and are reparented to
  PID 1. A restarted `feniced` is not their parent and cannot `wait` for
  them. It can watch them with `pidfd_open(2)`: the pidfd becomes readable
  when the process exits, also for a process that is not a child
  ([pidfd_open(2)](https://man7.org/linux/man-pages/man2/pidfd_open.2.html)).
  PID 1 then reaps the zombie.

### When PID 1 exits or dies

- When the last thread of the global init exits, the kernel calls
  `panic("Attempted to kill init! exitcode=0x%08x\n", ...)`
  ([exit.c line 941](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/exit.c?h=v6.18.67#n935)).
- If `/init` cannot run, the kernel tries `/sbin/init`, `/etc/init`,
  `/bin/init` and `/bin/sh`, then panics with "No working init found"
  ([main.c lines 1468 to 1507](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/init/main.c?h=v6.18.67#n1468)).
  With no shell (#41), a broken `/init` means a panic, which is what we want.
- The OOM killer never picks PID 1 (`oom_unkillable_task()`,
  [oom_kill.c line 165](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/mm/oom_kill.c?h=v6.18.67#n163)).
- After a panic, `panic=N` reboots after N seconds; `0` waits forever
  ([kernel-parameters.txt line 4724](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/kernel-parameters.txt?h=v6.18.67#n4724)).
  Decision 20 already plans `panic=10`.

### Ctrl-Alt-Del, SIGPWR and the power button

- By default Ctrl-Alt-Del reboots at once, without a sync. After
  `reboot(LINUX_REBOOT_CMD_CAD_OFF)` (or sysctl `kernel.ctrl-alt-del=0`),
  the kernel sends `SIGINT` to PID 1 instead
  ([reboot.c lines 780 to 786 and 838 to 846](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/reboot.c?h=v6.18.67#n838);
  [reboot(2)](https://man7.org/linux/man-pages/man2/reboot.2.html)).
- `SIGPWR` comes from UPS daemons, not from the kernel. fenice has no UPS.
- The ACPI power button sends a `KEY_POWER` input event, not a signal
  ([acpi/button.c line 488](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/acpi/button.c?h=v6.18.67#n488)).
  To react, a program must read `/dev/input/event*`. QEMU's
  `system_powerdown` uses the same path.
- The kernel itself sometimes asks for a power off (`orderly_poweroff()`,
  for example at a critical temperature). It runs `/sbin/poweroff`; if that
  fails and `force` is set, it syncs and powers off by itself
  ([reboot.c lines 849 to 930](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/reboot.c?h=v6.18.67#n849)).
  With no `/sbin/poweroff` on the Host, the forced path runs. Acceptable.

### Reboot, power off, and the shutdown order

`reboot(2)` needs `CAP_SYS_BOOT` and acts at once: "If not preceded by a
sync(2), data will be lost"
([reboot(2)](https://man7.org/linux/man-pages/man2/reboot.2.html)). So PID 1
does the clean part itself. runit, s6, systemd, gokrazy and Talos all use
the same order (section 3):

1. Stop the services in reverse start order: `feniced` first (it pauses or
   stops VMs and closes SQLite), then `dnsmasq`, then the time daemon.
   Each gets `SIGTERM`, then `SIGKILL` after a timeout.
2. `SIGTERM` to every other process (`kill(-1, ...)` skips PID 1), wait a
   few seconds while reaping, then `SIGKILL` and reap again.
3. `sync()`.
4. Unmount, or remount read-only, every disk file system.
5. `reboot(LINUX_REBOOT_CMD_RESTART)` or `POWER_OFF`.

```go
syscall.Kill(-1, syscall.SIGTERM)
reapFor(5 * time.Second) // reap until ECHILD or the timeout
syscall.Kill(-1, syscall.SIGKILL)
reapFor(2 * time.Second)
syscall.Sync()
_ = syscall.Mount("", "/data", "", syscall.MS_REMOUNT|syscall.MS_RDONLY, "")
syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART)
```

## 2. Go as PID 1

### Signals

- Without `Notify`, a Go program exits on `SIGHUP`, `SIGINT` and `SIGTERM`
  ([doc.go line 38](https://github.com/golang/go/blob/go1.27.4/src/os/signal/doc.go#L38)).
  The runtime re-raises the signal with the default action; for PID 1 the
  kernel drops it, so the runtime falls back to an exit:

  ```go
  // If we are still somehow running, this probably means we're PID 1
  // immune to signals with default-terminate. Use a shell convention
  // of exit(128+sig) to mimic the "terminated by signal".
  exit(128 + int32(sig))
  ```

  ([signal_unix.go lines 969 to 996](https://github.com/golang/go/blob/go1.27.4/src/runtime/signal_unix.go#L969)).
  The exit panics the kernel. So `Notify` must run first, as today.
- Notify never blocks: "the caller must ensure that c has sufficient buffer
  space" ([signal.go lines 114 to 117](https://github.com/golang/go/blob/go1.27.4/src/os/signal/signal.go#L114)).
- `Notify(c)` with no list includes `SIGURG`
  ([doc.go line 70](https://github.com/golang/go/blob/go1.27.4/src/os/signal/doc.go#L70)).
  The runtime uses `SIGURG` to preempt goroutines, and "even if this was
  definitely a preemption signal ... we still let it through to the
  application" ([signal_unix.go lines 691 to 697](https://github.com/golang/go/blob/go1.27.4/src/runtime/signal_unix.go#L691)).
  So in theory today's one channel of 16 slots can be full of `SIGURG`
  when a `SIGCHLD` comes, and that `SIGCHLD` is lost.
- A test on the build machine (2026-12-15, arm64, go1.27) used the same
  signal and reap code as `fenice-init`. It started 1000 short children in
  50 bursts of 20, with and without 8 busy goroutines. `SIGURG` reached the
  channel 55 times when idle and more than 1000 times when busy, but no
  child was left as a zombie. The loop reads the channel all the time, and
  each `SIGCHLD` reaps every dead child, so only a lost *last* `SIGCHLD` of
  a burst would leave a zombie. It is a gap, not an observed bug. The fix
  below is cheap insurance, planned for #40:

  ```go
  chld := make(chan os.Signal, 1) // one slot is enough for one signal
  signal.Notify(chld, syscall.SIGCHLD)
  other := make(chan os.Signal, 16)
  signal.Notify(other) // everything else, so nothing kills PID 1
  // loop: on <-chld reap until Wait4 returns 0; on <-other drop SIGURG,
  // treat SIGTERM and SIGINT as "shut down"; also reap every 5 s.
  ```

- Caught signals are reset to the default in children by `execve`; ignored
  signals stay ignored. ADR 0008 already relies on this.

### The Wait4(-1) race with exec.Cmd.Wait

- On Linux, `os.Process` holds a pidfd, and `Wait` calls
  `waitid(P_PIDFD, ...)`
  ([pidfd_linux.go lines 83 to 123](https://github.com/golang/go/blob/go1.27.4/src/os/pidfd_linux.go#L83)).
  If the global `Wait4(-1)` reaped the child first, `waitid` returns
  `ECHILD` and the exit status is gone. The pidfd removes the PID-reuse
  danger, not this race.
- Solutions in use:
  1. **One owner of all waiting** (Talos, u-root; section 3). Register a
     channel for the PID under a mutex that is held across `cmd.Start()`,
     so the child cannot exit before it is registered. The single
     `Wait4(-1)` loop sends each status to its channel; PIDs not in the map
     are orphans and are dropped. Never trust `cmd.Wait()`'s result.
  2. **No global reaper** (gokrazy): each service is waited with
     `cmd.Wait()`, then its process group with `Wait4(-pgid)`. Orphans
     that leave the group are never reaped, and fenice's VMs do leave it
     (the jailer calls `setsid` with `--daemonize`,
     [jailer.md line 94](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/jailer.md#L94)).
     So not for fenice.
  3. **Peek with `WNOWAIT`** (`waitid(P_ALL, ..., WNOWAIT)`): it returns
     the same first zombie each time, so one unclaimed child hides the
     others. Not usable.
  4. **Reap only after the boot steps** (ADR 0008 today): fails as soon as
     PID 1 starts a child later (a restart, the shutdown).
- Recommendation: solution 1, in `internal/boot`, about 60 lines.

### Threads and LockOSThread

- The runtime makes threads with `CLONE_VM | CLONE_FS | ...`
  ([os_linux.go line 156](https://github.com/golang/go/blob/go1.27.4/src/runtime/os_linux.go#L156)),
  so `chdir`, `chroot` and `umask` apply to the whole process. switch_root
  works from any goroutine.
- Per-thread state needs `runtime.LockOSThread()`: `unshare(2)` and
  `setns(2)`, `prctl` options, credentials. "If the calling goroutine exits
  without unlocking the thread, the thread will be terminated"
  ([proc.go line 5663](https://github.com/golang/go/blob/go1.27.4/src/runtime/proc.go#L5663)),
  which is a safe way to throw away a changed thread.
- For a setting every thread needs, `syscall.AllThreadsSyscall` works, but
  only without cgo
  ([syscall_linux.go lines 1101 to 1125](https://github.com/golang/go/blob/go1.27.4/src/syscall/syscall_linux.go#L1101)),
  which is our case:

  ```go
  syscall.AllThreadsSyscall(syscall.SYS_PRCTL, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0)
  ```

### Panics and fatal errors

- An unrecovered panic in any goroutine ends the program, so in PID 1 it
  panics the kernel. `recover` works only in the goroutine that panicked.
  Fatal errors (`throw`: concurrent map writes, runtime out of memory)
  cannot be recovered at all.
- `debug.SetTraceback("all")` prints every goroutine on the console before
  the kernel panic message
  ([extern.go lines 246 to 262](https://github.com/golang/go/blob/go1.27.4/src/runtime/extern.go#L246)).
  `crash` adds nothing for PID 1: its `SIGABRT` is dropped by the kernel.
- So: wrap each boot step in `recover`, and put long-running logic in
  `feniced`, which can crash and restart.

### Memory, GOMAXPROCS, GODEBUG, environment

- `GOMAXPROCS` follows the CPU affinity mask and, since Go 1.25, the cgroup
  CPU limit (`containermaxprocs`,
  [godebugs table line 30](https://github.com/golang/go/blob/go1.27.4/src/internal/godebugs/table.go#L30)).
  PID 1 in the root cgroup pinned to core 0 gets 2. Fine.
- `debug.SetMemoryLimit`
  ([garbage.go line 234](https://github.com/golang/go/blob/go1.27.4/src/runtime/debug/garbage.go#L234))
  is not needed for a PID 1 that holds no large data.
- The kernel starts init with `HOME=/` and `TERM=linux`, plus unknown
  `name=value` words from the command line
  ([main.c line 195](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/init/main.c?h=v6.18.67#n195)).
  With the built-in line there are none, so `GODEBUG` and `GOTRACEBACK`
  are never set from outside. Set them in code or with `//go:debug` lines
  in `main.go` ([go.dev/doc/godebug](https://go.dev/doc/godebug)).
- At start, `os` raises the soft `RLIMIT_NOFILE` to the hard limit and
  restores the old value in the children it starts
  ([rlimit.go lines 13 to 53](https://github.com/golang/go/blob/go1.27.4/src/syscall/rlimit.go#L13)).

### Before the runtime, and fd 0, 1, 2

- No Go code runs before the runtime, so the kernel and the cpio must
  provide what the runtime needs.
- The kernel opens `/dev/console` as fd 0, 1 and 2 before it runs `/init`
  ([main.c lines 1510 to 1520](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/init/main.c?h=v6.18.67#n1510)).
  If the cpio has no `/dev/console`, the fds stay closed.
- The Go runtime then opens `/dev/null` for each closed fd and throws
  "cannot open standard fds" if it cannot
  ([fds_unix.go lines 9 to 42](https://github.com/golang/go/blob/go1.27.4/src/runtime/fds_unix.go#L9),
  [proc.go line 905](https://github.com/golang/go/blob/go1.27.4/src/runtime/proc.go#L905)).
  Before `devtmpfs` is mounted there is no `/dev/null`, so a cpio without
  `/dev/console` panics the kernel before `main` runs.
- Buildroot adds `/dev/console` to the cpio (`mknod -m 0622 ... c 5 1` in
  [fs/cpio/cpio.mk](https://gitlab.com/buildroot.org/buildroot/-/blob/master/fs/cpio/cpio.mk)),
  so today this works. #41's check of `rootfs.cpio` can also require
  `dev/console`.
- Writes to the serial console can be slow, so PID 1 should log little.

## 3. Supervision

### What other projects do

| Project | Readiness | Restart | Stop | Reaping and shutdown |
|---|---|---|---|---|
| systemd | `READY=1` on `$NOTIFY_SOCKET` ([sd_notify(3)](https://www.freedesktop.org/software/systemd/man/latest/sd_notify.html)) | `RestartSec` 100 ms, optional backoff with `RestartSteps` ([systemd.service(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html)); limit 5 starts in 10 s ([systemd-system.conf(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd-system.conf.html)) | 90 s, then `SIGKILL` to the whole cgroup ([systemd.kill(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.kill.html)) | `systemd-shutdown` kills the rest, unmounts or remounts read-only, reboots ([systemd-shutdown(8)](https://www.freedesktop.org/software/systemd/man/latest/systemd-shutdown.html)) |
| runit | polled `./check` ([sv(8)](https://smarden.org/runit/sv.8)) | 1 s wait if `./run` exits at once ([runsv(8)](https://smarden.org/runit/runsv.8)) | `sv` waits 7 s | stage 3, then sync and reboot ([runit(8)](https://smarden.org/runit/runit.8)) |
| s6 | newline on `notification-fd` ([notifywhenup](https://skarnet.org/software/s6/notifywhenup.html)) | at least 1 s apart ([s6-supervise](https://skarnet.org/software/s6/s6-supervise.html)) | `SIGTERM`, `SIGKILL` after `timeout-kill` ([servicedir](https://skarnet.org/software/s6/servicedir.html)) | TERM all, KILL after 3 s, unmount, reboot ([s6-linux-init-shutdownd](https://skarnet.org/software/s6-linux-init/s6-linux-init-shutdownd.html)) |
| tini, dumb-init, catatonit | none | none (one child) | forward signals | reap and forward only; subreaper when not PID 1 ([tini](https://github.com/krallin/tini/blob/master/README.md), [dumb-init](https://github.com/Yelp/dumb-init/blob/master/README.md), [catatonit](https://github.com/openSUSE/catatonit/blob/main/README.md)) |
| u-root init (Go) | none | none | none | never calls `cmd.Wait`; loops on `Wait4(-1)` until the PID matches ([proc_linux.go](https://github.com/u-root/u-root/blob/aca3375e54d86cfd673b660667f3593aa531130b/pkg/libinit/proc_linux.go#L332-L353)) |
| gokrazy (Go) | none | fixed 1 s; exit 0 = done, 125 = do not supervise | `SIGTERM` to the group, `SIGKILL` after 100 s ([supervise.go](https://github.com/gokrazy/gokrazy/blob/451ecf75b67a0e8e3e1f3a6331da4b6f70bf7cb8/supervise.go#L605-L643)) | `cmd.Wait`, then `Wait4(-pgid)` ([supervise.go](https://github.com/gokrazy/gokrazy/blob/451ecf75b67a0e8e3e1f3a6331da4b6f70bf7cb8/supervise.go#L553-L572)); before reboot, kill services, unmount `/perm`, `Sync` ([update.go](https://github.com/gokrazy/gokrazy/blob/451ecf75b67a0e8e3e1f3a6331da4b6f70bf7cb8/update.go#L407-L421)) |
| Talos machined (Go) | per-service health checks | fixed 5 s ([restart.go](https://github.com/siderolabs/talos/blob/996103cfc3be4b52710bb88cb85db25ddbd2708a/internal/app/machined/pkg/system/runner/restart/restart.go#L72-L76)) | 10 s, then `SIGKILL` ([runner.go](https://github.com/siderolabs/talos/blob/996103cfc3be4b52710bb88cb85db25ddbd2708a/internal/app/machined/pkg/system/runner/runner.go#L150)) | one reaper with subscribers (below); TERM all, KILL after 10 s, unmount, sync, reboot ([main.go](https://github.com/siderolabs/talos/blob/996103cfc3be4b52710bb88cb85db25ddbd2708a/internal/app/machined/main.go#L205-L226)) |
| LinuxKit | none | containerd services, order undefined ([yaml.md](https://github.com/linuxkit/linuxkit/blob/544500516d62d21f98e74654c78cdb12524783fb/docs/yaml.md)) | containerd | Go `/init` copies root to tmpfs, then execs BusyBox init ([init.go](https://github.com/linuxkit/linuxkit/blob/544500516d62d21f98e74654c78cdb12524783fb/pkg/init/cmd/init/init.go#L220)) |
| Bottlerocket, Flatcar | systemd | systemd | systemd | Bottlerocket: read-only dm-verity root ([SECURITY_FEATURES.md](https://github.com/bottlerocket-os/bottlerocket/blob/develop/SECURITY_FEATURES.md)); Flatcar: Ignition in the initramfs on first boot ([rationale](https://github.com/coreos/ignition/blob/main/docs/rationale.md)) |

The "Readiness" cell for Talos is unconfirmed (from memory, not checked in
source). Flatcar's own docs could not be fetched; its read-only `/usr` with
A/B partitions is unconfirmed here.

Talos solves the race of section 2 like this. The reaper does
`Wait4(-1, WNOHANG)` on every `SIGCHLD` and sends `{Pid, Status}` to
subscribed channels
([hunter.go lines 105 to 157](https://github.com/siderolabs/go-cmd/blob/a2a31d3b9eab40a8bc43d5810e7a1fa45cf5800f/pkg/cmd/proc/reaper/hunter.go#L105-L157)).
A runner subscribes before `Start`
([process.go](https://github.com/siderolabs/talos/blob/996103cfc3be4b52710bb88cb85db25ddbd2708a/internal/app/machined/pkg/system/runner/process/process.go#L431-L474)),
then waits like this
([wait.go lines 24 to 37](https://github.com/siderolabs/go-cmd/blob/a2a31d3b9eab40a8bc43d5810e7a1fa45cf5800f/pkg/cmd/proc/reaper/wait.go#L24-L37)):

```go
for info = range notifyCh {
    if info.Pid == cmd.Process.Pid && (info.Status.Exited() || info.Status.Signaled()) {
        break
    }
}
err := convertWaitStatus(info.Status)
// still do cmd.Wait() to release any resources
waitErr := cmd.Wait()
if err == nil && waitErr != nil && waitErr.Error() != "waitid: no child processes" {
    err = waitErr
}
```

Also worth copying: gokrazy installs its signal handlers before any
service starts, because an early `SIGHUP` from the DHCP client would kill
PID 1
([gokrazy.go lines 487 to 491](https://github.com/gokrazy/gokrazy/blob/451ecf75b67a0e8e3e1f3a6331da4b6f70bf7cb8/gokrazy.go#L487-L491)).
LinuxKit's `service` tool (not PID 1) sets `PR_SET_CHILD_SUBREAPER` to wait
for runc
([runc.go](https://github.com/linuxkit/linuxkit/blob/544500516d62d21f98e74654c78cdb12524783fb/pkg/init/cmd/service/runc.go#L51-L54));
`feniced` could do the same for the jailer's children.

### What is small enough for fenice

`fenice-init` supervises about three programs: `dnsmasq`, the time daemon
and `feniced`. `feniced` starts the jailers itself.

- **Ordering:** a fixed list in Go, started in order, `feniced` last. No
  dependency graph.
- **Readiness:** not in M01. Later, copy s6's `notification-fd` (the child
  writes `"\n"` to fd 3), or poll (port 53 answers for `dnsmasq`).
- **Waiting:** the Talos model, with the reaper map of section 2.
- **Killing:** each service in its own cgroup (section 8), stopped with
  `SIGTERM` to the main process, then `cgroup.kill` after the timeout,
  like systemd's `KillMode=control-group`.
- **Restart with backoff:** 1 s after the first failure, doubled up to
  60 s, reset to 1 s after 60 s of uptime. Exit 0 means "finished" (gokrazy).
- **Crash loop:** after 5 failures in 5 minutes, report the service as
  failed on the console (later on the health line), and keep retrying at
  the 60 s cap. A Host nobody looks after must heal by itself.
- **Stop timeout:** 10 s; 30 s for `feniced`, which may pause VMs.
- **Logs:** a pipe per service into a fixed-size ring (section 6).

That is about 300 lines of Go plus tests, standard library only (ADR 0008).

## 4. switch_root from the initramfs

### Why pivot_root fails

- "The rootfs (initial ramfs) cannot be pivot_root()ed"
  ([pivot_root(2)](https://man7.org/linux/man-pages/man2/pivot_root.2.html)).
  The kernel check is `if (!mnt_has_parent(root_mnt)) return -EINVAL; /*
  absolute root */`
  ([namespace.c lines 4708 to 4709](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/fs/namespace.c?h=v6.18.67#n4708)).
- The jailer calls `unshare()` into a new mount namespace and then
  `pivot_root()` into its chroot
  ([jailer.md line 136](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/jailer.md#L136)).
  The new namespace's root is still rootfs, so it fails. This is decision 3.
- rootfs is tmpfs when `CONFIG_TMPFS=y` and no `root=` is given
  ([do_mounts.c lines 498 to 521](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/init/do_mounts.c?h=v6.18.67#n498)),
  but it is still the mount without a parent.
- Unconfirmed: mainline work after 6.18 may change this. Not in 6.18.67.

### The steps

The kernel document: "delete everything out of rootfs ..., overmount rootfs
with the new root (cd /newmount; mount --move . /; chroot .), attach
stdin/stdout/stderr to the new /dev/console, and exec the new init"
([ramfs-rootfs-initramfs.rst lines 123 to 128](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/filesystems/ramfs-rootfs-initramfs.rst?h=v6.18.67#n123)).
util-linux `switch_root` moves `/dev`, `/proc`, `/sys` and `/run` with
`MS_MOVE`, does `mount(newroot, "/", MS_MOVE)` and `chroot(".")`, deletes
the old files only on the same device and only on ramfs or tmpfs, and execs
init ([switch_root.c lines 126 to 202](https://github.com/util-linux/util-linux/blob/master/sys-utils/switch_root.c#L126)).
u-root has the same in Go
([switch_root_linux.go](https://github.com/u-root/u-root/blob/main/pkg/mount/switch_root_linux.go)).

For #40 ("copy the initramfs to tmpfs"):

```
1. mount tmpfs on /newroot (mode=0755, a fixed size=)
2. copy every file of / into /newroot, staying on the rootfs device
3. MS_MOVE /dev, /proc, /sys into /newroot/dev, /newroot/proc, /newroot/sys
4. delete the files of the old root (same device only)   <- frees the RAM
5. chdir("/newroot"); mount("/newroot", "/", "", MS_MOVE, "")
6. chroot("."); chdir("/")
7. reopen fd 0, 1, 2 on the new /dev/console
8. syscall.Exec("/init", []string{"/init", "stage2"}, os.Environ())
```

- Step 4 frees the cpio's RAM. Before step 5 is simplest; afterwards the
  old files are hidden under the new mount.
- Step 8 keeps PID 1. Between `execve` and the new `Notify`, signals have
  the default action, which the kernel drops for PID 1, so the gap is
  safe. Switch before starting any child: children survive `execve`, but
  the reaper map does not.

### Other choices

- **Stay in the initramfs:** not possible because of the jailer.
- **Root on dm-verity:** Bottlerocket does this. fenice's root is inside
  the signed EFI file (decision 2), so the signature covers it already.
  Remounting the new tmpfs read-only after boot, with `/run`, `/var` and
  `/tmp` as their own small tmpfs mounts, gets most of the benefit.

## 5. Early boot hardening

### Mounts, umask, limits, no_new_privs

| Mount | Flags | Note |
|---|---|---|
| `/dev` devtmpfs | `nosuid,noexec`, `mode=0755` | As today |
| `/proc` | `nosuid,nodev,noexec` | `hidepid` adds little: only root runs on the Host |
| `/sys` | `nosuid,nodev,noexec` | As today |
| `/sys/fs/cgroup` cgroup2 | `nosuid,nodev,noexec`, `nsdelegate,memory_recursiveprot` | Section 8 |
| `/run`, `/tmp` tmpfs | `nosuid,nodev` (`/tmp` also `noexec`), `size=` | Bounded |
| data partition (XFS) | `nosuid,nodev,noexec` | VM disks are files, not programs. The jails are not on it (ADR 0015), so it needs no `dev` or `exec` |

- `umask(0o027)` first thing; in Go it is process-wide.
- Per-service limits: cgroup limits (section 8) are simpler than
  `setrlimit`, which is process-wide in Go. The jailer has its own
  `--resource-limit` flag
  ([jailer.md line 91](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/jailer.md#L91)).
- `PR_SET_NO_NEW_PRIVS` on every thread of PID 1 is inherited by every
  process and blocks privilege gain through `execve`
  ([PR_SET_NO_NEW_PRIVS(2const)](https://man7.org/linux/man-pages/man2/PR_SET_NO_NEW_PRIVS.2const.html)).
  The jailer and `dnsmasq` drop privileges with `setuid(2)`, which it
  allows. Cheap, but test it with the jailer first.
- Lockdown (`lockdown=integrity`,
  [kernel-parameters.txt line 3434](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/kernel-parameters.txt?h=v6.18.67#n3434))
  is Kconfig work for #45, not init work.

### sysctls

PID 1 writes these early from one Go table. The built-in line could carry
them instead (`sysctl.*=`, "right before loading the init process",
[kernel-parameters.txt line 7374](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/kernel-parameters.txt?h=v6.18.67#n7374)),
but Go gives an error per write and a test. Line numbers are in
[sysctl/kernel.rst](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/sysctl/kernel.rst?h=v6.18.67)
unless another file is named.

| sysctl | Value | Why |
|---|---|---|
| `kernel.kptr_restrict` | 2 | Hide kernel pointers (line 551) |
| `kernel.dmesg_restrict` | 1 | `dmesg` needs `CAP_SYSLOG` (line 253) |
| `kernel.unprivileged_bpf_disabled` | 1 | Cannot be cleared later (line 1636) |
| `kernel.yama.ptrace_scope` | 2; 3 later | 3 "cannot be changed" ([Yama.rst](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/LSM/Yama.rst?h=v6.18.67)); debug builds may want 1 |
| `kernel.perf_event_paranoid` | 2 (the default) or higher | Line 968 |
| `kernel.io_uring_disabled` | 2 | The `Async` engine is not used (PLAN.md milestone 4) (line 489) |
| `kernel.kexec_load_disabled` | 1 | One-way (line 518) |
| `kernel.modules_disabled` | 1, after the last module load | One-way (line 612) |
| `kernel.sysrq` | 0 | A serial BREAK should not reboot the Host |
| `kernel.panic`, `kernel.panic_on_oops` | 10, 1 | Reboot instead of hang (lines 801, 831) |
| `kernel.ctrl-alt-del` | 0 | `SIGINT` to PID 1 instead of an instant reboot (line 237) |
| `vm.unprivileged_userfaultfd` | 0 | [vm.rst line 984](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/sysctl/vm.rst?h=v6.18.67#n984) |
| `vm.panic_on_oom` | 0 | Let the OOM killer pick a process; do not reboot the Host |
| `fs.protected_symlinks`, `_hardlinks` = 1; `_fifos`, `_regular` = 2 | | Kernel default is 0 ([namei.c line 1098](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/fs/namei.c?h=v6.18.67#n1098)) |
| `fs.suid_dumpable` | 0 | No core dumps of privileged programs |
| `net.ipv4.ip_forward` | 1 | NAT for VMs (milestone 2) |
| `net.ipv4.conf.all.rp_filter` | 1 | Drops faked sources (milestone 2) |
| `net.ipv4.conf.all.accept_redirects`, `send_redirects`, `accept_source_route` | 0 | Router hygiene (milestone 2) |

### Random numbers

`getrandom(2)` blocks only until the kernel's generator is ready, and the
kernel creates entropy from timer jitter while it waits
(`try_to_generate_entropy()`,
[random.c lines 136 to 150 and 1282](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/char/random.c?h=v6.18.67#n136)).
RDRAND and a boot loader seed are trusted by default (lines 813 and 814),
and the EFI stub passes a seed from `EFI_RNG_PROTOCOL`
([libstub/random.c](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/firmware/efi/libstub/random.c?h=v6.18.67#n53)).
A seed file adds little on this hardware. Nothing to do.

### Hardware watchdog

- Opening `/dev/watchdog` starts the timer; each write or
  `WDIOC_KEEPALIVE` resets it. Closing stops it, unless "Magic Close" is
  supported and `V` was not written last, or the kernel has
  `CONFIG_WATCHDOG_NOWAYOUT`
  ([watchdog-api.rst lines 50 to 86](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/watchdog/watchdog-api.rst?h=v6.18.67#n50)).
- `WDIOC_SETTIMEOUT` sets the timeout; `WDIOC_GETBOOTSTATUS` reports
  `WDIOF_CARDRESET` when the last reset came from the watchdog (same file,
  lines 96 to 249). `iTCO_wdt` defaults to 30 s
  ([watchdog-parameters.rst line 202](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/watchdog/watchdog-parameters.rst?h=v6.18.67#n202)).
- PID 1 should own it, and ping only while `feniced` reports healthy, so a
  hung `feniced` also leads to a reset. With `NOWAYOUT`, never close it;
  keep pinging through shutdown until `reboot(2)`, as systemd's
  `RebootWatchdogSec` does
  ([systemd-system.conf(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd-system.conf.html)).

## 6. Logging

- **The console** (fd 1, `console=ttyS0`) is what `make test` reads and
  where the health line goes (#44).
- **`/dev/kmsg`.** Each `write()` is one kernel log record; a `<N>` prefix
  sets priority and facility, else the facility is `LOG_USER`
  ([dev-kmsg](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/ABI/testing/dev-kmsg?h=v6.18.67)).
  Writes are rate-limited per open file unless `printk.devkmsg=on`
  ([printk.c lines 737 to 760](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/printk/printk.c?h=v6.18.67#n737)),
  to 10 records per 5 s
  ([ratelimit_types.h lines 9 and 10](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/include/linux/ratelimit_types.h?h=v6.18.67#n9)).
  Example: `fmt.Fprint(kmsg, "<14>fenice-init: uplink=eth0\n")` (14 = user
  facility, info). This gives one ordered, time-stamped log of kernel and
  init messages. The kernel buffer (`CONFIG_LOG_BUF_SHIFT`) is small, so it
  is not for service logs.
- **Service logs.** Each child's stdout and stderr go to a pipe. A
  goroutine adds a prefix (`dnsmasq: ...`) and keeps the lines in a
  fixed-size ring per service (for example 1 MiB). Past a rate limit, lines
  are counted and dropped, with one "dropped N lines" line. `fenice host
  logs` reads the rings through `feniced` later. This is PLAN.md's "capped,
  rate-limited logs". gokrazy does the same (ring per service).
- PID 1 never blocks on a log write: it drops instead.

## 7. Time

- With `CONFIG_RTC_HCTOSYS=y` (default) the kernel sets the clock from the
  RTC at boot; with `CONFIG_RTC_SYSTOHC=y` it writes the clock back about
  every 11 minutes once userspace reports NTP sync
  ([drivers/rtc/Kconfig lines 25 and 74](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/rtc/Kconfig?h=v6.18.67#n25)).
- Correction (#43): on x86 the kernel reads the CMOS clock at boot even with
  `CONFIG_RTC_HCTOSYS` off. A boot with `-rtc base=2000-01-01` starts in
  2000. See section 2 of `docs/research/clock-floor-and-sntp.md`.
- Why it matters: TLS checks certificate times, `feniced` warns about token
  and login expiry, and backups run on a schedule. With a clock in 2000,
  every certificate is "not yet valid".
- #43 sets a floor (the build's commit time) and then starts a time daemon.
  Outcome: #43 chose the SNTP step in Go for M01, with
  `docs/research/clock-floor-and-sntp.md`; chrony with NTS comes later.
  BusyBox `ntpd` goes away with BusyBox (#41). Options:
  - **chrony** (a Buildroot package): good clock control and NTS
    (authenticated time). NTS needs TLS, which needs a rough clock;
    `nocerttimecheck 1` solves that first-boot loop
    ([chrony.conf](https://chrony-project.org/doc/4.6/chrony.conf.html)).
  - **An SNTP step in Go:** one UDP query and `settimeofday`. Simple, but
    unauthenticated and no slewing.
  - Recommendation: chrony as a supervised service. A Go SNTP step is fine
    for M01 if chrony is not packaged yet.
- `feniced` should treat expiry checks as unknown until the clock is synced
  (`adjtimex` with `STA_UNSYNC` clear).

## 8. cgroup v2 at boot

### Mounting

```go
syscall.Mount("cgroup2", "/sys/fs/cgroup", "cgroup2",
    syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC,
    "nsdelegate,memory_recursiveprot")
```

`nsdelegate` makes cgroup namespaces delegation boundaries and can only be
set from the init namespace; `memory_recursiveprot` makes `memory.min` and
`memory.low` protect whole subtrees
([cgroup-v2.rst lines 186 to 216](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/cgroup-v2.rst?h=v6.18.67#n186)).
The jailer finds the mount through `/proc/mounts`
([cgroup.rs lines 40 to 70](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/jailer/src/cgroup.rs#L40)).

### The "no internal processes" rule

"Non-root cgroups can distribute domain resources to their children only
when they don't have any processes of their own. ... The root cgroup is
exempt from this restriction"
([cgroup-v2.rst, "No Internal Process Constraint"](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/cgroup-v2.rst?h=v6.18.67#n34)).
So processes live in leaves, or in the root.

### What the jailer does

- With any `--cgroup` flag, it creates `<cgroup root>/<parent-cgroup>/<id>`;
  `--parent-cgroup` defaults to the exec file name, `firecracker`
  ([jailer.md lines 52 to 74](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/jailer.md#L52)).
- For each controller it uses, it writes `+controller` to
  `cgroup.subtree_control` of every parent, starting at the root
  (`write_all_subtree_control()`,
  [cgroup.rs lines 380 to 402 and 455 to 475](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/jailer/src/cgroup.rs#L380)),
  then writes its PID into `<id>/cgroup.procs`.
- So if any process sits in `firecracker/`, or in a non-root cgroup above
  it, the write fails with `EBUSY`. `feniced`'s cgroup must not be an
  ancestor of `firecracker/`.

### A layout for fenice

```
/sys/fs/cgroup/            root: PID 1 stays here (exempt)
|- host/                   +cpuset +memory +pids; cpuset.cpus=0
|   |- feniced/            memory.max
|   |- dnsmasq/            memory.max small
|   '- chronyd/
'- firecracker/            made by fenice-init, no processes
    '- <vm id>/            made by the jailer: cpuset.cpus, memory.max
```

- PID 1 creates `host/` and `firecracker/` and enables controllers in the
  root. Go can start a child directly in its cgroup with
  `SysProcAttr{UseCgroupFD: true, CgroupFD: fd}` (`clone3` with
  `CLONE_INTO_CGROUP`,
  [exec_linux.go](https://github.com/golang/go/blob/go1.27.4/src/syscall/exec_linux.go)),
  so there is no moment in the root.
- `cpuset.cpus=0` on `host/` keeps host services on core 0 (decision 26).
  Later, `cpuset.cpus.partition=root` on `firecracker/` can make VM cores
  exclusive (cgroup-v2.rst, "Cpuset").
- `memory.max` on `host/dnsmasq` helps the isolation test "a DNS flood
  does not grow host memory".
- No delegation to non-root users is needed: the jailer runs as root.

## Features for fenice-init

"Now" means M01 (#39 to #44). "Soon" names a later issue or milestone.

| Feature | When | Reason |
|---|---|---|
| `SIGCHLD` on its own channel (buffer 1), other signals on a second channel, `SIGURG` dropped | now (#40) | In theory `SIGURG` can fill the channel and a `SIGCHLD` is lost; a test saw no harm |
| Reap every 5 s as a safety net | now | Costs nothing; catches a lost `SIGCHLD` |
| One reaper owns all waiting (PID -> channel map, Talos model) | now (#40, before the first child) | `exec.Cmd.Wait` fails with `ECHILD` under a global `Wait4(-1)` |
| `recover` around each boot step, reported as a failed check | now (#44) | A panic in PID 1 is a kernel panic |
| `debug.SetTraceback("all")` | now | Full crash output on the serial console |
| switch_root: tmpfs copy, delete old files, `MS_MOVE`, `chroot`, re-exec | now (#40) | The jailer's `pivot_root` fails on rootfs |
| Reopen fd 0 to 2 on the new `/dev/console` | now (#40) | The kernel document's step |
| `rootfs.cpio` must hold `dev/console` | now (#41) | Without it the Go runtime throws before `main` |
| cgroup2 with `nsdelegate,memory_recursiveprot` | now (#40) | Matches systemd; options are system-wide |
| Mount flags of section 5, `size=` on tmpfs mounts | now (#40) | The mounts are made there anyway |
| `umask(0o027)` | now (#40) | One line |
| sysctl table in Go, an error per write | now (#45 or a new small issue) | Cheap; one-way switches set early |
| Time floor, then chrony or a Go SNTP step | now (#43) | TLS breaks with a clock in the past |
| `host/` and `firecracker/` cgroups, controllers enabled in the root | soon (milestone 2) | The jailer writes every parent's `subtree_control` |
| Start services in their cgroup with `UseCgroupFD` | soon (milestone 2/3) | No moment in the root cgroup |
| `PR_SET_NO_NEW_PRIVS` on all threads | soon (milestone 2, test with the jailer) | Cheap, but must be proven with the jailer |
| Supervisor: ordered list, backoff 1 s to 60 s, reset after 60 s up | soon (milestone 2/3, with dnsmasq and `feniced`) | Enough for three services |
| Stop: `SIGTERM`, then `cgroup.kill` after 10 s (30 s for `feniced`) | soon (with the supervisor) | `feniced` needs time to pause VMs |
| Crash loop: 5 failures in 5 min -> report, keep retrying at 60 s | soon (with the supervisor) | No restart storm, but still self-healing |
| Per-service log ring with a rate limit | soon (milestone 3/4, "capped logs") | Guests cannot grow host memory through logs |
| Init messages also to `/dev/kmsg` | soon | One ordered log with the kernel |
| Clean shutdown: reverse stop, `kill(-1)` TERM then KILL, sync, remount read-only, `reboot(2)` | soon (milestone 3, with the data partition) | In M01 everything is in RAM; nothing to flush |
| `CAD_OFF`, `SIGINT` -> clean reboot | soon (with the shutdown) | Two lines once a shutdown exists |
| `feniced` as subreaper, or pidfd watching of VMs | soon (milestone 3) | `feniced` must see VM exits after its own restart |
| Hardware watchdog in PID 1, pinged while `feniced` is healthy | soon (milestone 7, after 1b proves `iTCO_wdt`) | Decision 20 |
| Watchdog boot status on the health line | soon (milestone 7) | Shows that the last reset came from the watchdog |
| Readiness protocol (s6 `notification-fd`) | later | Start order is enough for three services |
| Power button (`/dev/input`) -> clean power off | later | Nobody presses it; QEMU tests might |
| Read-only root (remount the tmpfs) | later (milestone 10) | The signed EFI file already covers the root |
| `/sbin/poweroff` helper for `orderly_poweroff` | never | The kernel's forced path is enough |
| Random seed file | never | RDRAND, the EFI seed and jitter entropy suffice |
| dm-verity root image | never | The root is inside the signed EFI file |
| Dependency graph, unit files, socket activation | never | systemd-sized; not needed for three services |

## Sources

Every claim links to its source in the text. Kernel links point to the
`v6.18.67` stable tree on git.kernel.org, Go links to the `go1.27.4` tag,
Firecracker links to the `v1.18.0` tag, and other projects to pinned
commits where one was available. Man pages are from man7.org.
