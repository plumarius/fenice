# The proofs run in fenice-init, on every boot

ADR 0011 says that every hardening item needs a **Proof**. This ADR says how
the proofs run. fenice-init runs them on every boot of every image, after it
writes the sysctls, and reports them on the health line as `hardening=ok`. A
try that could harm PID 1 runs in a child: fenice-init started again with the
argument `proof-child` and the name of the proof.

```
fenice-init: hardening: 71 proofs; kernel lines about a fault, lockdown or ptrace in exe or fenice-proof are expected
traps: exe[76] general protection fault ip:54a605 sp:8407eb49d48 error:402 in init[14a605,400000+15e000]
exe[82] vsyscall attempted with vsyscall=none ip:ffffffffff600400 cs:33 sp:83850859d38 ax:ffffffffff600400 si:0 di:0
exe[82]: segfault at ffffffffff600400 ip ffffffffff600400 sp 0000083850859d38 error 15 likely on CPU 0 (core 0, socket 0)
Lockdown: exe: raw io port access is restricted; see man kernel_lockdown.7
Lockdown: exe: raw MSR access is restricted; see man kernel_lockdown.7
Lockdown: exe: direct PCI access is restricted; see man kernel_lockdown.7
Lockdown: exe: unsafe use of perf is restricted; see man kernel_lockdown.7
Lockdown: exe: unsafe module parameters is restricted; see man kernel_lockdown.7
ptrace attach of "/proc/self/exe proof-child ptrace target"[113] was attempted by "fenice-proof proof-child ptrace attach to own child as non-root -> EPERM"[109]
fenice-init: hardening: every proof holds
fenice: HEALTHY root=tmpfs cgroup2=ok sysctl=ok hardening=ok uplink=eth0 ...

# on a kernel with a module loader
fenice-init: error: hardening: finit_module -> ENOSYS: got bad file descriptor
fenice: FAILED hardening: finit_module -> ENOSYS: got bad file descriptor
```

Each try has a place:

| Place | Where | Example |
|---|---|---|
| `inInit` | in PID 1: one system call, or reads such as a stat or a file in `/proc`, that cannot block and change nothing when they work by mistake | `finit_module(-1, "", 0)` |
| `asRoot` | a child that stays root | `iopl(3)` |
| `asNobody` | a child with uid and gid 65532, no groups, no capabilities, `no_new_privs` | `syslog(SYSLOG_ACTION_READ_ALL)` |
| `mustCrash` | a child that the kernel must kill with `SIGSEGV` | `int $0x80` |

A try that needs files only root can make, such as the `fs.protected_*` tries, runs `asRoot`: the root child makes the files in a new folder, starts an `asNobody` child in that folder for the check, passes on its result, and removes the folder.

## Considered options

- **fenice-init starts itself again** (chosen), as `/proc/self/exe`. It needs
  no path and no second program in the image, so no Buildroot package, no
  `check-rootfs` rule and no second program in the layer rules. In a test,
  `/proc/self/exe` is the test binary, so the tests start real children.
- **A small helper program in the image.** Simpler to read, but a second
  program to build, check and keep in step.
- **Proofs only in tests, not on the laptop.** The laptop is the machine
  that matters, and the code that runs in QEMU must be the code that runs
  there. A proof costs some milliseconds.
- **A failed proof stops the boot.** The Host has no shell, so a halt or a
  reboot loop would hide the message, and nobody could fix the Host over the
  network. A failed proof only fails the health line; #96 decides whether
  feniced then refuses to start VMs.

## Consequences

- The proofs run after `WriteSysctls`, because some prove a sysctl, and in
  their own goroutine: a child gives its exit status only to the reaper loop
  at the end of stage 2 (`exec.Cmd.Wait` cannot work in PID 1, ADR 0008). A
  deadline of 60 s makes the health line print even when a proof hangs; each
  child has 10 s.
- A child never acts as PID 1: child mode is the first statement of `main`,
  and `IsChild` refuses pid 1.
- A non-root child checks its own `/proc/self/status` and refuses to run its
  try when any privilege is left. A try such as `TIOCSTI` would type into the
  console as root.
- A crash child sets `SIGSEGV` back to the default action first. Go turns a
  `SIGSEGV` into a panic or `fatal error: fault`, with exit status 2, like
  any other crash. The child prints `armed` just before the try, so a crash
  of its own never counts as a pass.
- uid and gid 65532 are the proof child's, and 65531 owns the test files of
  the file proofs. Nothing else on the Host may use them. No resolver runs as
  65534 (`nobody`): each VM's resolver (`feniced dns-worker`) has its own uid,
  `200000 + n` (ADR 0013, ADR 0015).
- The kernel prints a line for each refused try that it logs, such as the
  `traps:` line of a crash child, a `Lockdown:` line, or Yama's
  `ptrace attach of ... was attempted by ...` line. These lines are
  expected on every boot. The kernel limits how many `Lockdown:` lines it
  prints, so not every refused try has one.
- A try must not hurt the kernel when the hardening holds. A tracefs mount
  did: under lockdown the kernel never pins tracefs, and the unmount oopses
  in `tracefs_destroy_inode` (Linux 6.18). So no try mounts tracefs; the
  proof that tracing is off reads `/proc/filesystems` instead.
- After the first non-root child, PID 1 is not dumpable: Go starts a child
  with `CLONE_VM`, and the uid change in the child marks the shared memory.
  This is harmless, and it hides PID 1's memory better.
- The run code is x86-64 only (`linux && amd64`): some tries are system call
  numbers that the `syscall` package lacks, and assembly. So is
  `cmd/fenice-init`.
- A proof must be able to fail. The judges are tested with the answers of a
  kernel without the hardening; a CI test runs each try on the stock Ubuntu
  kernel and wants it to fail there (which also catches a wrong system call
  number); and when CI cannot show it, the pull request shows one boot with
  the hardening removed.
- Some items only a boot loader can try: a command line or an initrd given
  from outside the kernel. fenice-init cannot try them, so they are
  `NoProof`, and `make test` boots once the way a boot loader would, with a
  parameter and an initrd of its own. It rejects the lines the kernel prints
  when it takes either one (`CMDLINE_OVERRIDE`, `noinitrd`).
