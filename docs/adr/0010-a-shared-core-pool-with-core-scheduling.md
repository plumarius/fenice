# A shared core pool with core scheduling, and dedicated cores on request

Decision 26 pinned every VM to whole cores, so at most 5 VMs could run at
once on the laptop, whatever their size. Most VMs are coding VMs that sit
idle most of the time, so those 5 cores were mostly unused. Now the cores the
Host does not use form a **Shared pool**. By default a VM runs in the Shared
pool, and its vCPUs may run on any thread of the pool. A VM created with
`--cores N` gets N **Dedicated cores** instead: whole cores that no other VM
uses. Every VM gets its own core scheduling cookie (`CONFIG_SCHED_CORE`), so
the kernel never runs two different VMs on the two threads of one core at the
same moment. The rule of decision 26, "two VMs never share a core", becomes
"two VMs never run on the same core at the same time". The research behind
this is in `docs/research/vm-density-and-overcommit.md`.

```
core 0       threads 0,6         Host: feniced, DNS workers, interrupts
cores 1-5    threads 1-5,7-11    Shared pool, minus any Dedicated cores

$ fenice create fowl                     # Shared pool, 4 vCPUs, 4G
$ fenice create fuzz --cores 2 --mem 12G # cores 4-5 (threads 4,5,10,11) are Dedicated
                                         # the Shared pool is now cores 1-3
```

## Considered options

- **Keep whole-core pinning for every VM** (decision 26 as it was): the best
  isolation, but 5 running VMs at most, and an idle coding VM holds a whole
  core that nothing else can use.
- **Turn SMT off, and share cores in time only**: Firecracker's own advice,
  and the strongest choice on a CPU with MDS or L1TF. The laptop was measured
  on 2026-12-15: it is stepping 13 (906ED), with no MDS and no L1TF, and TSX
  is off. SMT off would halve the threads for VMs to buy protection that core
  scheduling already gives between VMs.
- **Share cores with `cpu.weight` and `cpu.max` only**: these limit how much
  time a VM gets, not who runs beside whom. Two guests would run on sibling
  threads, which is the side channel decision 26 closed.

## Consequences

- The Host kernel needs `CONFIG_SCHED_CORE=y` and `CONFIG_CFS_BANDWIDTH=y`,
  with rules in `os/kernel/rules.txt`.
- `feniced` gives each VM a new cookie right after it starts the jailer, and
  before `InstanceStart` creates the vCPU threads. Threads and `exec` inherit
  the cookie. In Go: `unix.Prctl(PR_SCHED_CORE, PR_SCHED_CORE_CREATE, pid,
  PR_SCHED_CORE_SCOPE_THREAD_GROUP, 0)`. VMs with Dedicated cores get a
  cookie too, so the Host's own tasks do not run beside them either.
- A Shared pool VM gets `cpuset.cpus` set to the pool's threads and
  `cpu.weight` for fairness. A VM with Dedicated cores gets an exclusive
  cpuset partition (`cpuset.cpus.partition=root`), as before. Its parent
  cgroup, `fenice/vms` (ADR 0015), is not a partition root, so this is what
  the kernel calls a remote partition
  (`Documentation/admin-guide/cgroup-v2.rst`). `feniced` must first write
  the cores to `cpuset.cpus.exclusive` of every cgroup on the path, from the
  top down:

  ```
  4-5,10-11 -> fenice/cpuset.cpus.exclusive
  4-5,10-11 -> fenice/vms/cpuset.cpus.exclusive
  4-5,10-11 -> fenice/vms/vm-3/cpuset.cpus.exclusive
  root      -> fenice/vms/vm-3/cpuset.cpus.partition
  ```

  The first two files hold the cores of all Dedicated VMs together. A bad
  partition gives no write error, so `feniced` reads the last file back and
  fails the start when it says `root invalid (...)`.
- Creating or starting a VM with Dedicated cores fails if the Shared pool
  would keep fewer than 1 core. The Shared pool shrinks and grows as
  Dedicated VMs start and stop, so `feniced` rewrites the cpuset of the pool's
  VMs when that happens.
- A Spec says either "Shared pool, N vCPUs" or "N Dedicated cores". This
  changes must have 3 and 9 and the CLI example in PLAN.md section 2.
- Core scheduling stops guest-to-guest attacks on sibling threads. It does not
  stop a guest from attacking the Host through interrupts or kernel code that
  runs on the sibling thread, and it does not help against side channels that
  work on one thread. Two are open on this CPU:
  - **GDS (Downfall)**: the Proxmox kernel reports it as "Vulnerable", and
    the reason is not known yet. It must be mitigated under the fenice kernel
    before the Shared pool is used for VMs that hold secrets.
  - **MMIO Stale Data** ("SMT vulnerable"): a guest needs MMIO access to a
    real device, and Firecracker has no device passthrough.
- Intel's Baseline Servicing for this CPU ended on 2026-06-30. If a new side
  channel between sibling threads appears and gets no microcode fix, the
  answer is SMT off (`nosmt` on the built-in command line). Then a Shared pool
  VM keeps its vCPU count, and a Dedicated core gives 1 vCPU instead of 2.
- Core scheduling can be slower than SMT off when there are fewer busy tasks
  than cores, because the sibling thread is forced idle. That has to be
  measured with a real build and a real fuzzer on the laptop.
- **MVP default on the Dell Board (updated 2026-12-18):** the Dell Precision
  5540 Board defaults to `nosmt` for the MVP — core 0 for the Host and 5
  physical cores in the Shared pool — avoiding sibling-thread side channels
  and EOL-microcode risk on the i7-9850H without losing much build speed on
  mostly-idle coding VMs. `CONFIG_SCHED_CORE=y` stays in the Host kernel so
  Boards with newer CPUs (or the Dell, if M1b confirms GDS is mitigated and
  builds need the extra threads) can turn SMT + core scheduling on cleanly.
  The Dell Board's command line does not have `nosmt` yet; #78 adds it. With
  SMT off, the core scheduling calls return `ENODEV`, and `feniced` then
  starts the VM without a cookie.
