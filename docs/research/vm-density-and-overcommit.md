# VM density and overcommit on the laptop

Date: 2026-12-15. PLAN.md section 8 (Hardware), section 11 (Risks),
decisions 18, 26 and 27, must have 9 and 10, and THREAT_MODEL.md sections 1
and 7.

## Question

The Host should run more VMs than its physical resources: many coding VMs
(one per project, idle most of the time) plus heavier VMs such as fuzzing.
It must stay fast, efficient and secure. How can fenice do that, and what
should it do and not do, in four areas:

1. suspending idle VMs with Firecracker snapshots;
2. sharing CPU cores versus exclusive pinning;
3. memory overcommit;
4. disk overcommit?

All Firecracker facts were checked in the v1.18.0 tag, the latest release
(published 2026-11-09, the version PLAN.md section 7 pins). All kernel facts
were checked in the Linux 6.18.67 tree, the Host kernel.

## Result

The limit today is not memory. It is CPU pinning. With core 0 for the Host
and whole cores per VM, at most 5 VMs can run at the same time, whatever
their size (PLAN.md section 8). 5 VMs of 4 GiB use only 20 GiB of the
31 GB. So the first gains come from CPU and from suspending idle VMs, and
memory overcommit comes second.

The main findings:

- **Snapshots are production-supported** since Firecracker 1.13.0, but diff
  (incremental) snapshots and the balloon's free page hinting are still
  developer preview. Full snapshots, loaded with the `File` backend, are
  lazy already: memory pages come from the snapshot file only when the
  guest touches them.
- **A suspended VM must be restored exactly once.** Restoring the same
  snapshot twice repeats random numbers and keys. Snapshot files are
  only valid for the same Firecracker version, the same host kernel and the
  same CPU. The snapshot format changed its major version in 1.16 and 1.17.
- **Snapshot memory files hold every secret in guest RAM** on the
  unencrypted data partition, including secrets that never touch the guest
  disk. Firecracker trusts snapshot files completely.
- **The laptop's CPU is affected by cross-thread side channels**, and Intel's
  Baseline Servicing for it ended on 2026-06-30. The laptop is stepping 13
  (906ED), the best of the three possible steppings: no L1TF and no MDS.
  MMIO Stale Data and GDS remain (see "Measured on the laptop").
  Firecracker recommends turning SMT off. Whole-core pinning protects VMs from
  each other, but not the Host from a VM on the sibling thread.
- **Core scheduling** (`CONFIG_SCHED_CORE`) lets idle VMs share a pool of
  cores in turn, while two different VMs still never run on the two threads of
  one core at the same moment. That keeps the guest-to-guest property of
  decision 26 and removes the "5 running VMs" limit.
- **Firecracker maps guest memory lazily** (`MAP_PRIVATE | MAP_ANONYMOUS |
  MAP_NORESERVE`). A guest's page cache still fills its memory over time, and
  only the balloon (free page reporting, or inflation) gives it back. The
  balloon works only with a cooperating guest driver, so it is never a
  security limit.
- **With overcommit, `memory.max` per VM no longer protects the Host**,
  because the sum of the limits is larger than RAM. The Host needs admission
  control, OOM priorities and pressure monitoring.
- **KSM: never.** Hugetlbfs pages: not for overcommitted VMs. Swap on disk:
  never. zram (compressed swap in RAM) is a later option.
- **Disk:** reflink clones and sparse files already overcommit the disk.
  When XFS is full, every VM gets write errors at the same time. The
  free-space floor must also cover the memory files of suspended VMs.

Several of these change existing decisions. They are listed in
"Changes to current decisions" at the end.

## The laptop's CPU: what is known and what is not

The i7-9850H is Coffee Lake H, family 6, model 0x9E. Intel's documents do
not agree on its stepping:

- Intel's End of Servicing page lists "i7-9750H, i7-9750HF, i7-9850H" with
  CPUID 906EA, and End of Servicing Updates (ESU) on 2026-06-30
  ([Intel, End of Servicing Updates][intel-eos]).
- Intel's microcode guidance documents list the i7-9850H with 906EC
  ([SA-00270 guidance][intel-sa270]) or 906ED
  ([IPU 2019.2 guidance][intel-ipu192]). Several 9th-gen mobile parts shipped
  in more than one stepping.

Intel's table of affected processors
([Intel, affected processors][intel-affected]) gives, for the three steppings:

| Issue | 906EA (stepping A) | 906EC (stepping C) | 906ED (stepping D) |
|---|---|---|---|
| L1TF | MCU + Software | Not affected | Not affected |
| MDS (MFBDS, MSBDS, MLPDS) | MCU + Software | MCU + Software | Not affected |
| Meltdown | Software | Not affected | Not affected |
| TSX Asynchronous Abort (TAA) | MCU + Software | MCU + Software | MCU + Software |
| MMIO Stale Data (DRPW, SBDS, SBDR) | MCU + Software | MCU + Software | MCU + Software |
| Gather Data Sampling (GDS) | MCU | MCU | MCU |
| SRBDS | MCU + Software | MCU + Software | MCU + Software |
| RSBA (CVE-2022-29901) | Software | Software | Not affected (RRSBA: Software) |
| ITS (CVE-2024-28956) | Not affected | Not affected | MCU / Software |

The Linux 6.18 kernel marks model 0x9E (`INTEL_KABYLAKE`) as affected by
MMIO, RETBLEED, GDS, SRBDS and VMSCAPE, and stepping 0xD and above also by
ITS ([`arch/x86/kernel/cpu/common.c` lines 1258 and 1259][k-common]). L1TF
and MDS are decided at boot from the `IA32_ARCH_CAPABILITIES` bits.

Two things follow:

- On 906EA or 906EC, MDS can leak data between the two threads of a core. On
  906EA, L1TF can too. Both attacks work from a guest.
- Intel ended Baseline Servicing for this CPU on 2026-06-30. Intel's page says
  "Intel concludes Baseline Servicing to the broad market as of this date"
  ([Intel, End of Servicing Updates][intel-eos]). So a side channel found
  after that date may get no microcode fix for this laptop. Unverified:
  whether a late fix would still reach it through Dell.

### Measured on the laptop

Read on 2026-12-15 over SSH, under Proxmox (kernel `7.0.14-28-pve`), not
under the fenice kernel:

```
$ grep -m1 -E 'model name|stepping|microcode' /proc/cpuinfo
model name	: Intel(R) Core(TM) i7-9850H CPU @ 2.60GHz
stepping	: 13
microcode	: 0x104
$ dmesg | grep microcode
microcode: Current revision: 0x00000104
microcode: Updated early from: 0x000000ea
$ grep . /sys/devices/system/cpu/vulnerabilities/*   (the ones that matter here)
l1tf:Not affected
mds:Not affected
meltdown:Not affected
tsx_async_abort:Mitigation: TSX disabled
mmio_stale_data:Mitigation: Clear CPU buffers; SMT vulnerable
gather_data_sampling:Vulnerable
retbleed:Mitigation: Enhanced IBRS
itlb_multihit:KVM: Mitigation: Split huge pages
srbds:Mitigation: Microcode
$ cat /sys/devices/system/cpu/cpu{0..5}/topology/thread_siblings_list
0,6  1,7  2,8  3,9  4,10  5,11
```

What this means:

- The CPU is 906ED. L1TF and MDS do not apply, so the strongest reasons to
  turn SMT off are gone. Core scheduling is a sound choice here.
- TSX is off (no `rtm` or `hle` flag), so TAA is closed for guests too.
- MMIO Stale Data says "SMT vulnerable". A guest needs MMIO access to a real
  device for it, and Firecracker has no device passthrough (see section 2).
- GDS says "Vulnerable", with no "No microcode" suffix and no option on the
  command line that turns it off. The reason is not known. The BIOS
  microcode (0xea) is older than the one the Proxmox kernel loaded (0x104).
  GDS can leak on one thread too, so core scheduling does not cover it. This
  must be checked under the fenice kernel on the laptop before the shared
  pool is trusted.
- Siblings are CPU n and CPU n+6, as the layout in section 2 assumes.

The commands, for the fenice kernel later:

```
$ grep -m1 -E 'model|stepping|microcode' /proc/cpuinfo
$ grep . /sys/devices/system/cpu/vulnerabilities/*
$ cat /sys/devices/system/cpu/cpu1/topology/thread_siblings_list
```

## 1. Suspending idle VMs with snapshots

### How it works

Suspending a VM is four API calls, then the Firecracker process exits:

```
PATCH /vm             {"state": "Paused"}
PUT /snapshot/create  {"snapshot_type": "Full",
                       "snapshot_path": "snap/vmstate",
                       "mem_file_path": "snap/memory"}
(kill the Firecracker process; never resume it)
```

Resuming starts a new jailed Firecracker process for the same VM and loads
the files before any other configuration
([snapshot-support.md lines 413 to 431][fc-snap-413]):

```
PUT /snapshot/load {"snapshot_path": "snap/vmstate",
                    "mem_backend": {"backend_type": "File",
                                    "backend_path": "snap/memory"},
                    "resume_vm": true}
```

The disk files, the TAP device and the vsock socket must be at the same
paths as before ([snapshot-support.md lines 480 to 485][fc-snap-480]). Since
1.12.0 the TAP name can be changed with `network_overrides`
([CHANGELOG.md line 492][fc-cl-492]). fenice puts each VM in its own network
namespace, so the TAP name never has to change.

### Production status

- Firecracker 1.13.0 moved snapshots "from developer preview to generally
  available. Incremental snapshots remain in developer preview"
  ([CHANGELOG.md lines 429 to 432][fc-cl-429]).
- In 1.18.0, diff snapshots are still developer preview
  ([snapshot-support.md lines 115 to 118][fc-snap-115]). Firecracker may not
  ship security fixes for developer preview features
  ([RELEASE_POLICY.md lines 143 to 145][fc-rel]).

### Restore time

- Loading is fast because it does not read the memory file. Firecracker maps
  it `MAP_PRIVATE`, pages load on demand, and writes go to anonymous
  copy-on-write memory. The cost: the memory file must stay for the whole
  life of the resumed VM ([snapshot-support.md lines 78 to 86][fc-snap-78]).
  The memory file must not be changed while the VM runs
  ([lines 496 to 500][fc-snap-496]).
- One measured example from Firecracker: a restore took 3 ms on aarch64, and
  8.5 ms after console logging was turned on, because creating the TAP device
  wrote kernel log lines ([prod-host-setup.md lines 63 to 67][fc-prod-58]).
  Firecracker publishes no table of restore times by memory size. Its CI
  measures restores from 128 MiB to 12 GiB
  ([`test_snapshot.py` lines 96 to 103][fc-test-snap]), but the results are
  not in the repository.
- After the load, the guest pays one page fault per first touch of a page.
  A coding VM that wakes up touches its working set (shell, editor, git),
  not all 4 GiB.
- Taking a full snapshot writes all of guest memory and faults all of it in
  ([snapshot-support.md lines 144 to 148][fc-snap-141]). For a 4 GiB VM that
  is up to 4 GiB written to the NVMe disk. Estimate, not measured: 2 to 4
  seconds. The files are `fsync`'d by default; the disk files are always
  `fsync`'d ([lines 377 to 389][fc-snap-377]).
- Diff snapshots write only changed pages into a sparse file. Without
  `track_dirty_pages`, Firecracker uses `mincore(2)`, which works only with
  swap disabled. A diff snapshot of a VM that was booted (not restored) can
  be resumed directly ([lines 210 to 242 and 319 to 329][fc-snap-210]). They
  are developer preview.
- `Uffd` instead of `File` lets our own process serve page faults, for
  example to prefetch pages. It needs a handler process inside the jail. If
  the handler dies, Firecracker hangs forever on the next fault
  ([handling-page-faults-on-snapshot-resume.md lines 72 to 74 and 139 to
  147][fc-uffd]). Hugetlbfs (`2M`) restores need `Uffd`
  ([hugepages.md lines 65 to 67][fc-huge]).

### The guest clock

- By default the guest clock (kvmclock) continues from the moment of the
  snapshot. The guest's wall clock is then behind by the time the VM was
  suspended. The guest must correct it
  ([snapshot-support.md lines 515 to 524][fc-snap-515]).
- `clock_realtime: true` in `PUT /snapshot/load` advances kvmclock by the
  elapsed time (host Linux 5.16 or later). Firecracker warns that the clock
  "will appear to suddenly jump" ([same lines][fc-snap-515]). Since 1.16.0
  the default no longer moves the monotonic clock ([CHANGELOG.md lines 248
  to 252][fc-cl-248]).
- Firecracker's answer to drift is chrony with the KVM PTP clock as a
  reference ([FAQ.md lines 142 to 170][fc-faq]):
  `refclock PHC /dev/ptp0 poll 3 dpoll -2 offset 0`. The guest config that
  fenice uses already has `CONFIG_PTP_1588_CLOCK_KVM=y`
  ([microvm-kernel-ci-x86_64-6.18.config line 2212][fc-gcfg]).
- chrony only slews by default. A VM suspended for a day needs a step, so
  the guest needs `makestep 1 -1` ([chrony.conf, `makestep`][chrony]).
  Until the clock is stepped, TLS certificate checks and token expiry inside
  the guest see the past.

### Network connections and the TAP device

- Network connections are not guaranteed to survive, and packets can be
  lost. Open vsock connections are closed; vsock listen sockets stay
  ([snapshot-support.md lines 56 to 61][fc-snap-56]).
- The guest's address and routes do not change (it is the same VM), so new
  connections work at once. The Mac's `ssh` session to a suspended VM times
  out. This is why the base image has tmux.
- Before the load, `feniced` must create the TAP device in the VM's network
  namespace with the same name and settings
  ([versioning.md lines 104 to 120][fc-ver-104]).

### Random numbers and VMGenID

- Restoring the same state more than once is insecure: identifiers, random
  numbers, the entropy pool and cryptographic tokens are repeated
  ([snapshot-support.md lines 541 to 595][fc-snap-541]). Example 1 in that
  document (snapshot, terminate, load once) is the only "secure" case.
  Resuming the original VM after the snapshot and then also loading the
  snapshot is already the insecure example 2.
- Firecracker always adds a VMGenID device. Guests with Linux 5.18 or later
  reseed the kernel CSPRNG when the ID changes. User-space state (cached
  random numbers, keys, UUIDs) is not reseeded
  ([lines 597 to 621][fc-snap-597]). There is a race window between vCPU
  resume and the reseed ([random-for-clones.md lines 127 to 130][fc-rand]).
  Our guest config has `CONFIG_VMGENID=y`
  ([line 2512][fc-gcfg]).
- The VMClock `vm_generation_counter`, which tells user space about a
  restore, needs Linux 7.0 or backported patches
  ([snapshot-support.md lines 652 to 665][fc-snap-652]). The 6.18 guest does
  not have it upstream.
- The AWS paper on snapshot uniqueness says the same for TCP and TLS
  sessions, which assume a single client identity
  ([Brooker et al., "Restoring Uniqueness in MicroVM Snapshots", section
  1.1][paper-unique]). The `MADV_WIPEONSUSPEND` flag it proposes is not in
  Linux 6.18 (`include/uapi/asm-generic/mman-common.h` has only
  `MADV_WIPEONFORK`, [line 69][k-mman]).
- For suspend and resume of one VM (no clones), uniqueness is kept as long as
  the snapshot is loaded exactly once and the original never runs again.

### Secrets in snapshot files

- The memory file is a copy of guest RAM. It holds secrets that never reach
  the guest disk: keys in `ssh-agent`, kernel keyrings, the guest's `/tmp` if
  it is a tmpfs, decrypted tokens in process memory. The AWS paper calls
  this out: snapshots "turn data in RAM into data on storage"
  ([paper-unique, section 1.1][paper-unique]).
- Firecracker trusts snapshot files. It checks only a CRC64 of the state
  file. Users must protect the files themselves
  ([snapshot-support.md lines 93 to 107][fc-snap-93]).
- The data partition is not encrypted in v1 (THREAT_MODEL.md section 6). A
  memory file adds to what a thief gets.
- Firecracker's advice against swap is about the same risk, "data remanence
  issues related to having guest memory contents on microVM storage devices"
  ([prod-host-setup.md lines 274 to 279][fc-prod-274]). A memory file on
  the NVMe disk has the same problem.

### Version compatibility

- Each Firecracker binary supports one snapshot format version. Bitcode
  does not allow backward-compatible changes, so nearly every state change
  bumps the major version ([versioning.md lines 9 to 15 and 56 to
  64][fc-ver]). The format was 9.0.0 in 1.15, 10.0.0 in 1.16, and 12.0.0 in
  1.17 and 1.18 (`SNAPSHOT_VERSION` in
  [`src/vmm/src/persist.rs` line 166][fc-persist]).
- Snapshots across host kernel versions are "unstable"
  ([versioning.md lines 86 to 94][fc-ver-86]). Firecracker does not
  recommend it in production ([snapshot-support.md lines 691 to
  707][fc-snap-691]).
- Snapshots work only when the CPU features shown to the guest are the same
  ([versioning.md lines 122 to 138][fc-ver-122]). Unverified: whether a
  microcode update that changes CPUID bits (for example TSX) breaks a
  restore on this laptop.

### Do

- Use **full** snapshots with the **`File`** backend. They are generally
  available, and the load is already lazy.
- Make "suspended" a real VM state in the Spec and Status (the reconcile
  loop owns it). Start with an explicit `fenice suspend fowl` and
  `fenice resume fowl`; automatic suspend after N idle hours comes later.
- Mark the snapshot as used in SQLite **before** `PUT /snapshot/load`. A
  snapshot is never loaded twice. If the load fails before the vCPUs ran,
  the safe fallback is a cold boot from the disk.
- Always keep the cold boot as the fallback. `PUT /snapshot/create` drains
  and `fsync`s the disks ([snapshot-support.md lines 279 to
  284][fc-snap-273]), so throwing a snapshot away is like a clean power cut.
- Record the Firecracker version, the host kernel version and the microcode
  revision with each snapshot. After a Host update, if any differs, delete
  the snapshot and cold-boot the VM. Better still: before
  `fenice host update`, resume or stop every suspended VM.
- Keep the snapshot files inside the VM's jail, owned by the VM's uid, mode
  0600, on the XFS data partition, never on the Host's tmpfs root. Only a
  Firecracker process for the same VM may load them. `feniced` never parses
  them.
- Delete the memory file when the restored VM stops, and run `fstrim` on
  the data partition afterwards.
- Leave snapshot files out of restic backups. A suspended VM's disk is
  already consistent, so the nightly backup can reflink the disk without a
  resume.
- In the base image: chrony with the PTP reference and `makestep 1 -1`, and
  delete `/var/lib/systemd/random-seed` (Firecracker's advice for clones,
  [random-for-clones.md lines 157 to 160][fc-rand-157], harmless here).
- Count the memory files in the free-space floor (see section 4).

### Do not

- Do not resume the original VM after taking a snapshot, and do not load a
  snapshot twice. No templates or clones from memory snapshots in v1.
- Do not use diff snapshots or free page hinting in v1 (developer preview).
- Do not use the `Uffd` backend in v1. It adds a process that can hang
  Firecracker, for a speed-up we have not measured as needed.
- Do not restore across a Firecracker update, a host kernel update or onto
  another machine.
- Do not take snapshots during early guest boot. The VMGenID interrupt can
  crash the guest ([snapshot-support.md lines 681 to 689][fc-snap-681]).
- Do not copy memory files to the NAS or anywhere off the Host.

## 2. CPU: sharing cores or pinning them

### What the documents say

- Firecracker: "our recommendation is to disable SMT in production
  scenarios that require tenant separation"
  ([prod-host-setup.md lines 327 to 333][fc-prod-327]). Firecracker's own
  performance numbers are measured with hyperthreading disabled
  ([SPECIFICATION.md line 8][fc-spec]).
- The NSDI 2020 paper: "We disable SMT on the Firecracker fleet as a
  sidechannel mitigation. On the legacy fleet the same threats are mitigated
  by pinning VMs to cores" ([Agache et al., footnote 6][paper-nsdi]). The
  same paper reports CPU and memory oversubscription "as high as 10x" in
  production.
- Linux L1TF document: pinning a guest to whole cores with exclusive cpusets
  means it "can only attack [its] own memory and restricted parts of the host
  memory". Host memory is still attackable when one thread runs host code
  (interrupts, soft interrupts, kernel threads) and the sibling runs the
  guest ([`hw-vuln/l1tf.rst` lines 213 to 243][k-l1tf-213]).
- Linux MDS document: "it is necessary to disable SMT for full protection"
  on CPUs with MFBDS or MLPDS ([`hw-vuln/mds.rst` lines 220 to
  234][k-mds-220]). With the MDS mitigation on and SMT off, "guest to host and
  guest to guest attacks are prevented" ([lines 282 to 289][k-mds-277]).
- Time sharing is different from sibling sharing. When one CPU thread
  switches from one guest to another, the kernel flushes on VM entry: the L1D
  flush for L1TF ([`l1tf.rst` lines 165 to 211][k-l1tf-165]) and the CPU
  buffer clear for MDS ([`mds.rst` lines 160 to 200][k-mds-160]). Those
  flushes do not help against the sibling thread: "L1D flush does not
  prevent the SMT problem" ([`l1tf.rst` line 205][k-l1tf-165]).
- MMIO Stale Data needs a guest with MMIO access to a real device. On CPUs
  not affected by MDS and TAA, a guest without such access "cannot extract
  secrets" ([`processor_mmio_stale_data.rst` lines 184 to
  189][k-mmio]). Firecracker has no device passthrough (ADR 0002).
- TAA: if TSX is disabled on the host by microcode, attacks are prevented
  for guests too ([`tsx_async_abort.rst` lines 251 to 259][k-taa]).
  Unverified: whether the laptop's microcode has TSX off. Read
  `/sys/devices/system/cpu/vulnerabilities/tsx_async_abort`.

### Core scheduling

Core scheduling (`CONFIG_SCHED_CORE`, off by default) gives each
group of tasks a cookie. Tasks with different cookies never run on the two
threads of one core at the same time; the scheduler forces the sibling idle
instead ([`hw-vuln/core-scheduling.rst` lines 14 to 40 and 119 to
130][k-cs]). It does not protect against MDS between user and kernel mode
or against an L1TF guest attacking the host. It does stop guest-to-guest
attacks when each VM has its own cookie ([lines 181 to 197][k-cs-181]).
That is the same guest-to-guest protection as whole-core pinning, without
reserving the core.

`feniced` can tag a VM right after it starts the jailer, before
`InstanceStart` creates the vCPU threads. The cookie is inherited across
`exec` and new threads ([lines 76 to 82][k-cs]). The constants are in
`include/uapi/linux/prctl.h` (`PR_SCHED_CORE` = 62, `PR_SCHED_CORE_CREATE`
= 1, `PR_SCHED_CORE_SCOPE_THREAD_GROUP` = 1, [lines 285 to 293][k-prctl]).
In Go without cgo:

```go
// One new cookie for Firecracker and every thread it creates later.
// The jailer runs without --daemonize and --new-pid-ns (ADR 0015), so
// the pid feniced got from clone is Firecracker's pid.
err := unix.Prctl(62 /* PR_SCHED_CORE */, 1 /* CREATE */,
	uintptr(firecrackerPID), 1 /* SCOPE_THREAD_GROUP */, 0)
```

`feniced` needs `PTRACE_MODE_READ_REALCREDS` access to the process
([lines 66 to 67][k-cs]); as root it has it. The kernel document warns that
core scheduling can be slower than SMT off when there are fewer busy tasks
than cores ([lines 26 to 30][k-cs]).

### The cgroup v2 controls

From `cgroup-v2.rst` ([cpu files][k-cg-cpu], [cpuset files][k-cg-cpuset]):

- `cpu.weight` (1 to 10000, default 100): share of CPU when cores are busy.
- `cpu.max` (`$MAX $PERIOD`, default `max 100000`): a hard cap.
  `200000 100000` means at most two CPUs' worth of time.
- `cpu.idle` = 1: the group runs only when nothing else wants the CPU
  (SCHED_IDLE). Good for fuzzing that should use only spare cycles.
- `cpuset.cpus`: which CPU threads the group may use.
  `cpuset.cpus.partition` = `root` gives a group exclusive CPUs that no
  other cgroup can use ([lines 2579 to 2610][k-cg-part]).

`cpu.weight`, `cpu.max` and `cpu.idle` need `CONFIG_FAIR_GROUP_SCHED`, and
`cpu.max` needs `CONFIG_CFS_BANDWIDTH` (the earlier note,
`kernel-cmdline-kvm-cgroups.md`, left that for M2 or M4).

### The cost of turning SMT off

- Threads for VMs go from 10 to 5 (core 0 stays the Host's). With
  `--cores 1` a VM gets 1 vCPU instead of 2.
- The kernel says the impact "depends on the type of workloads"
  ([`mds.rst` line 230][k-mds-220]). Common estimates of 10 to 30 percent of
  throughput for builds and fuzzing are unverified; measure a real build
  and a real fuzzer on the laptop with SMT on and off.

### A concrete layout for this laptop

Thread numbers below assume that CPU n and CPU n+6 are siblings; read
`thread_siblings_list` on the laptop first.

```
core 0  (threads 0,6)     Host: feniced, dnsmasq, interrupts (irqaffinity=0,6)
cores 1-2 (1,7,2,8)       "dedicated" pool: the fuzz VM, exclusive partition
cores 3-5 (3,9,4,10,5,11) "shared" pool: all coding VMs, one core-scheduling
                          cookie per VM
```

A coding VM in the shared pool, as jailer arguments:

```
--cgroup cpuset.cpus=3-5,9-11 --cgroup cpuset.mems=0
--cgroup cpu.weight=100 --cgroup cpu.max="200000 100000"
```

Ten idle coding VMs with 2 vCPUs each fit in 6 threads, because an idle
guest halts and uses almost no CPU. When two get busy, they share the three
cores in turn, never at the same moment on one core.

### Do

- Read the stepping and the `vulnerabilities` files on the laptop first. The
  answer decides between "SMT on with core scheduling" and "SMT off".
- Keep whole, exclusive cores (a cpuset partition) for heavy VMs that need
  steady speed, such as fuzzing.
- Put light VMs in a shared pool, with one core-scheduling cookie per VM,
  `cpu.weight` for fairness and `cpu.max` as a cap.
- Use `cpu.idle=1` for batch VMs that should only use spare cycles.
- Keep interrupts and Host work on core 0 (`irqaffinity=`, as the earlier
  note says), so that a guest's sibling thread runs Host code less often.
- Keep the mitigations at their defaults (`mitigations=auto`, L1D flush
  `cond`, which the kernel enables on affected CPUs,
  [`l1tf.rst` line 444][k-l1tf-444]).
- Move each VM's `kvm-pit` kernel thread into the VM's cgroup, as
  Firecracker suggests ([prod-host-setup.md lines 177 to 192][fc-prod-177]).

### Do not

- Do not let two VMs share a core without core scheduling. Then a guest can
  run on the sibling thread of another guest (MDS, and L1TF on 906EA).
- Do not use `cpu.max` alone as isolation. It limits time, not who runs
  beside whom.
- Do not turn the mitigations off for speed (`mitigations=off`,
  `kvm-intel.vmentry_l1d_flush=never`).
- Do not count on new microcode for this CPU. Plan for SMT off if a new
  cross-thread issue appears.

## 3. Memory overcommit

### What Firecracker does

- Guest memory is mapped `MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE`
  ([`src/vmm/src/vstate/memory.rs` lines 885 to 955][fc-mem]). The Host
  gives a page only when the guest first touches it. A fresh 4 GiB VM uses
  far less than 4 GiB at first.
- But Linux uses free memory as page cache. After builds and `git`
  operations, an idle guest still holds most of its 4 GiB. Only the guest
  can give it back.
- Firecracker's design says microVMs "can oversubscribe host CPU and
  memory", with the degree chosen by the operator
  ([design.md lines 23 to 25][fc-design]). The VMM itself uses about 5 MiB
  ([SPECIFICATION.md lines 24 to 32][fc-spec]).

### The balloon

All from [ballooning.md][fc-balloon] in 1.18.0:

- The balloon must be added before boot. Its options cannot change later;
  only the target size can ([lines 5 to 11 and 118 to 124][fc-balloon]).
  So the choice belongs in VM creation now, even if fenice uses it later.
- `deflate_on_oom`: the guest takes pages back from the balloon instead of
  killing a process. It is a safety net, not a way to free memory
  continuously ([lines 22 to 38 and 478 to 483][fc-balloon-478]).
- Statistics (`stats_polling_interval_s` > 0) come from the guest driver and
  are "an indication rather than a guarantee"
  ([lines 90 to 93][fc-balloon-54]). Guest kernels 6.12 and later add OOM
  kill and reclaim counters ([lines 257 to 267][fc-balloon-204]).
- Free page reporting: the guest reports free memory and Firecracker
  `madvise`s it away, lowering the VM's RSS. It runs all the time, starts
  about 2 seconds after pages are freed, and needs `PAGE_REPORTING` in the
  guest ([lines 307 to 347][fc-balloon-307]). Our guest config has it
  ([line 1039][fc-gcfg]). Note: the 1.14.0 CHANGELOG calls free page
  *reporting* developer preview ([CHANGELOG.md lines 345 to
  348][fc-cl-345]), but `ballooning.md` from 1.14.0 to 1.18.0 marks only
  free page *hinting* as developer preview. Treat reporting as supported
  only after asking upstream; until then it is a small risk.
- Free page hinting: developer preview. It has a race that can corrupt
  guest memory ([lines 349 to 466][fc-balloon-349]).
- Security: a compromised guest driver can ignore the balloon. "Users should
  always ensure the host is prepared to handle a situation in which the
  Firecracker process uses all of the memory it was given at boot"
  ([lines 54 to 81][fc-balloon-54]). The balloon cannot leak memory between
  VMs ([lines 95 to 109][fc-balloon-54]).
- Inflating the balloon (`PATCH /balloon {"amount_mib": 3072}`) makes the
  guest drop page cache and give memory back. Without a guest agent this is
  the only way to shrink an idle guest that holds cache.

A balloon for a coding VM, at creation:

```
PUT /balloon {"amount_mib": 0, "deflate_on_oom": true,
              "stats_polling_interval_s": 10,
              "free_page_reporting": true}
```

`virtio-mem` (memory hotplug, added in 1.14.0) is the other way: boot with
little memory and plug more on demand. Unplugged memory is removed from KVM
and `mprotect`ed, so a hostile guest cannot use it
([memory-hotplug.md, "Security Considerations"][fc-hotplug]). 1.17.0
fixed three `virtio-mem` bugs ([CHANGELOG.md lines 98 to 121][fc-cl-98]). It
is a later option.

### cgroup limits

From `cgroup-v2.rst` ([memory files][k-cg-mem], [usage
guidelines][k-cg-guide]):

- `memory.max`: the hard limit. When the cgroup cannot reclaim below it,
  the OOM killer runs inside the cgroup.
- `memory.high`: a throttle. Above it, the cgroup is slowed and reclaimed,
  and the OOM killer never runs. The kernel calls it "the main mechanism to
  control memory usage" and says that "over-committing on high limit (sum of
  high limits > available memory) ... is a viable strategy", with an agent
  that watches and acts.
- `memory.min` and `memory.low`: protection from reclaim.
- `memory.oom.group` = 1: the OOM killer kills the whole cgroup or nothing
  ([line 1455][k-cg-oom]). For a VM, killing one thread is never useful.
- `memory.swap.max` and `memory.zswap.max`: per-cgroup swap limits.

Without swap, guest memory is anonymous and cannot be reclaimed. Then
`memory.high` below the guest's real use only stalls the VM. `memory.high`
is useful only with zram, or for a VM restored from a snapshot, whose
untouched pages are clean file pages.

Under the Firecracker `Sync` IO engine, the guest's disk I/O goes through
the host page cache, and those pages are charged to the VM's cgroup
(inference from how memcg charges page cache; not stated in the Firecracker
documents). Clean cache is reclaimed first, so it does not cause OOM, but
`memory.max` needs a margin above the guest size.

### What happens on Host OOM

If the sum of all VMs' real use passes the Host's RAM, the global OOM killer
picks a process by size, and `oom_score_adj` = -1000 makes a process
unkillable ([`filesystems/proc.rst` lines 1754 to 1758][k-proc]). Without
care, it may kill `feniced` or dnsmasq. Most likely it kills the largest VM,
which is the fuzz VM.

`vm.overcommit_memory` = 2 is no help: it counts address space, so it would
refuse VMs that never touch their memory, and Firecracker's mapping uses
`MAP_NORESERVE` ([`mm/overcommit-accounting.rst`][k-oc]).

### KSM

Firecracker: "Users should disable Kernel Samepage Merging to mitigate side
channel issues that rely on page deduplication"
([prod-host-setup.md lines 335 to 341][fc-prod-335]). KSM only merges pages
marked `MADV_MERGEABLE` ([`admin-guide/mm/ksm.rst` lines 1 to
40][k-ksm]). Firecracker does not mark guest memory, but a forced
process-wide setting could. The NSDI paper lists "disabling swap and
samepage merging" among the production mitigations
([paper-nsdi, section 2][paper-nsdi]).

### Swap and zram

- Firecracker: disable swap, "or enabling secure swap", because of guest
  memory on storage ([prod-host-setup.md lines 274 to 286][fc-prod-274]).
  The balloon document lists "enable swap" as one answer to a guest that
  uses all its memory ([ballooning.md lines 84 to 88][fc-balloon-54]).
- zram is a compressed block device in RAM, usable as swap
  ([`admin-guide/blockdev/zram.rst`][k-zram]). Nothing is written to disk, so
  the data remanence concern does not apply (inference). It costs CPU, and
  a compressed page still uses some RAM.
- zswap is a compressed cache in front of a real swap device
  ([`admin-guide/mm/zswap.rst`][k-zswap]). It needs a disk swap device, so
  it brings back the disk problem.
- Any swap breaks `mincore`-based diff snapshots
  ([snapshot-support.md lines 319 to 329][fc-snap-210]).

### Huge pages

- `2M` (hugetlbfs) needs a pre-allocated pool. That memory is reserved, so
  it cannot be overcommitted; a pool that is too small gives `SIGBUS`
  ([hugepages.md lines 49 to 55][fc-huge]). Restores need `Uffd`.
- The balloon reports free pages at 4K, so it cannot shrink huge-page backed
  memory ([lines 81 to 84][fc-huge-74]).
- `Transparent` (new in 1.17.0) does not work with `Uffd` restores, and
  dirty page tracking undoes its benefit ([lines 34 to 35 and 76 to
  79][fc-huge]).
- So: 4K pages (`None`, the default) for coding VMs. A fuzz VM that is never
  overcommitted could try `Transparent`.

### Numbers for this laptop

Estimates, to be measured:

- RAM: 31 GB. Host reserve: about 3 GiB (the tmpfs root, `feniced`,
  dnsmasq, logs, page cache for the data partition). VM budget: about
  27 GiB.
- Today, worst case: 5 running VMs times 4 GiB = 20 GiB. Memory is not the
  limit.
- With a shared CPU pool: 1 fuzz VM of 8 GiB plus 8 coding VMs of 4 GiB is
  40 GiB promised, about 1.5 times the budget. This works only if idle coding
  VMs stay near 1 to 2 GiB of real use each. That number is not measured.

### Do

- Set `memory.max` per VM to guest memory plus a margin (for example
  4 GiB + 256 MiB), and `memory.oom.group=1`.
- Give `feniced`, `fenice-init` and dnsmasq `oom_score_adj` -1000. Give
  heavy, restartable VMs (fuzzing) a high `oom_score_adj`, so they are
  killed first.
- Add admission control in `feniced`: refuse to start or resume a VM when
  the promised memory would pass a set ratio of the VM budget (start at
  1.0, raise to 1.5 only after measuring).
- Add the balloon to every new VM, with `deflate_on_oom`, statistics and
  free page reporting. It cannot be added to a VM after boot.
- Turn on `CONFIG_PSI` and watch `memory.pressure` per VM and
  `/proc/pressure/memory` for the Host. Act before the OOM killer does:
  inflate balloons of idle VMs, then suspend the idlest VM to disk.
- Keep `CONFIG_KSM` off with a rule in `os/kernel/rules.txt`.
- Treat the balloon and its statistics as hints from an untrusted guest.

### Do not

- Do not enable KSM.
- Do not add swap on the NVMe disk, plain or encrypted, in v1.
- Do not set `memory.max` below the guest's memory size to "save" memory.
  The guest does not know about the limit; the VM gets killed instead.
- Do not rely on the balloon to enforce a limit.
- Do not use free page hinting (developer preview, can corrupt memory).
- Do not use hugetlbfs pages for overcommitted VMs.
- Do not set `vm.overcommit_memory=2`.
- Do not put snapshot memory files on the Host's tmpfs root.

## 4. Disk

### Facts

- XFS reflinks are on by default in `mkfs.xfs`. A write to a shared block is
  "redirected to a new block" (copy on write) ([mkfs.xfs(8),
  `reflink`][man-mkfs]). So a clone of a 2 GiB base image costs almost
  nothing at first, and every changed block costs new space later, even a
  block the guest only overwrites ([ioctl_ficlone(2)][man-ficlone]).
- A VM disk is a sparse file: its size is the disk size the guest sees, but
  only written blocks use space.
- With `"discard": true` and the `Sync` engine, the guest's `fstrim` punches
  holes in the file and gives space back ([block-discard.md][fc-discard]).
  The base image has the `fstrim` timer (PLAN.md section 7).
- Snapshot memory files are as large as guest memory. Firecracker:
  integrators "must ensure that the provisioned disk space is sufficient"
  ([snapshot-support.md lines 526 to 533][fc-snap-526]). Unplugged
  `virtio-mem` areas are holes in the file
  ([memory-hotplug.md, "Snapshots"][fc-hotplug]). Unverified: whether
  untouched memory of a full snapshot is written as zeros or as holes; check
  with `du` on the laptop.
- When XFS is full, a guest write fails, Firecracker returns an I/O error to
  the guest, and the guest file system may turn read-only. With shared space,
  every VM hits this at the same moment (inference; the error path for a
  failed backend write is `VIRTIO_BLK_S_IOERR`, see
  [block-discard.md][fc-discard]).

### Do

- Keep reflink clones and sparse disks; they are the cheap part of
  overcommit.
- Make the free-space floor cover three things: a fixed reserve (for
  example 10 percent of the partition, about 90 GiB on the 1 TB disk),
  the memory of every running VM that could be suspended, and one nightly
  backup copy. Check it before `create`, `start`, `suspend` and `backup`.
- Watch free space all the time, not only at those commands. Below the
  floor: warn in every command; below half the floor: pause the VM that grew
  most since the last check.
- Consider XFS project quotas per VM directory, so one VM's disk plus its
  snapshot cannot take more than its share ([xfs_quota(8)][man-xfsquota]).
- Keep `discard` on and the guest `fstrim` timer on.

### Do not

- Do not let the promised disk sizes grow without a limit. Show the total
  promised size against the partition size in `fenice list`.
- Do not copy VM disks without keeping them sparse (`cp --reflink` or
  `--sparse=always`).
- Do not keep snapshot files of VMs that are deleted or already resumed.

## Recommendation for fenice

### First (milestones 1b to 4)

1. **Check GDS under the fenice kernel** on the laptop. The CPU itself was
   measured on 2026-12-15 (906ED, see "Measured on the laptop"), and that
   settles SMT on with core scheduling, unless GDS cannot be mitigated.
2. **Memory basics with no overcommit yet:** `memory.max` with a margin,
   `memory.oom.group=1`, OOM priorities for the Host processes, `CONFIG_PSI`,
   a KSM rule, and admission control at ratio 1.0.
3. **Add the balloon at creation** (`deflate_on_oom`, statistics, free page
   reporting), unused at first. Measure an idle coding VM's RSS over a week
   with and without reporting.
4. **Free-space floor** with the formula from section 4.

### Next (after milestone 4, before many projects move over)

5. **Shared CPU pool with core scheduling** for light VMs; dedicated cores
   for heavy VMs. `CONFIG_SCHED_CORE` and `CONFIG_CFS_BANDWIDTH` in the
   kernel. This is the change that removes the 5-VM limit.
6. **Suspend to disk** with full snapshots and the `File` backend, by
   command first. One restore per snapshot, version checks, cold boot as
   the fallback, chrony with PTP in the base image.
7. **Pressure-driven actions:** inflate balloons of idle VMs, then suspend
   the idlest VM, before the OOM killer runs. Raise the admission ratio
   only after measuring.

### Later, maybe

8. zram swap with `memory.swap.max` per VM, if the measurements show that
   idle VMs still use too much.
9. `virtio-mem` instead of a large fixed memory size.
10. Automatic suspend after idle time, and diff snapshots once they leave
    developer preview.

### Never

- KSM. Swap on the NVMe disk. Restoring a snapshot more than once.
  Developer preview memory features in production (free page hinting, diff
  snapshots today). Two VMs on the sibling threads of one core at the same
  time. Turning mitigations off for density.

### Changes to current decisions

- **Decision 26 and must have 9** ("two VMs never share a core"). Step 5
  changes the rule to "two VMs never run on the same core at the same time",
  enforced by core scheduling, for VMs in the shared pool. The laptop is
  906ED (no MDS, no L1TF), so SMT stays on. ADR 0010 records this.
- **PLAN.md section 8 and section 11 (Capacity).** "The running VMs together
  use at most 5 cores" no longer holds with a shared pool.
- **THREAT_MODEL.md section 1, "Side channels between VMs on one CPU core".**
  The control becomes core scheduling for shared VMs. The row should also
  say that whole-core pinning does not protect the Host from a guest on the
  sibling thread, and that this CPU no longer gets Baseline Servicing
  updates.
- **THREAT_MODEL.md section 7, "A VM takes all memory".** With overcommit,
  `memory.max` per VM is not enough; add admission control, OOM priorities
  and pressure monitoring.
- **THREAT_MODEL.md section 6 (stolen laptop).** Add snapshot memory files:
  they hold guest RAM, including secrets that are never on the guest disk.
  The milestone 10 ADR on disk encryption should cover them.
- **PLAN.md "no swap" (section 8 facts).** Unchanged for v1. zram would be a
  later, deliberate change.
- **Kernel config.** New options: `CONFIG_SCHED_CORE`, `CONFIG_PSI`,
  `CONFIG_CFS_BANDWIDTH`, and a rule `# CONFIG_KSM is not set`. zram later
  would need `CONFIG_SWAP` and `CONFIG_ZRAM` built in, because the Host has
  no modules (ADR 0009).

## Open questions to test on the laptop

1. Answered 2026-12-15: 906ED, microcode 0x104, TSX off. Still open: why
   GDS is "Vulnerable", and what the fenice kernel reports.
2. Answered 2026-12-15: CPU n and CPU n+6 are siblings.
3. How much slower are a real build and a real fuzzer with SMT off, and with
   SMT on plus core scheduling?
4. How much RSS does an idle coding VM hold after a day of work, with and
   without free page reporting, and after a balloon inflate?
5. How long do suspend and resume take for a 4 GiB VM on this NVMe disk,
   and how long until the shell answers after resume?
6. Is the memory file of a full snapshot sparse (`du` against `ls -l`)?
7. Does chrony with the PTP reference and `makestep 1 -1` fix the wall clock
   within a few seconds after a resume of one day?
8. Does a snapshot still load after a microcode update alone?
9. Is free page reporting supported or developer preview in 1.18.0? Ask
   upstream, because the CHANGELOG and `ballooning.md` disagree.
10. What does a full Host OOM look like on the laptop: which process dies,
    and does `feniced` notice and report it?

## Sources

Firecracker v1.18.0 (tag, published 2026-11-09):

- [fc-prod-58]: `docs/prod-host-setup.md` lines 58 to 67: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/prod-host-setup.md#L58-L67
- [fc-prod-177]: lines 177 to 192: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/prod-host-setup.md#L177-L192
- [fc-prod-274]: lines 274 to 286: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/prod-host-setup.md#L274-L286
- [fc-prod-327]: lines 327 to 333: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/prod-host-setup.md#L327-L333
- [fc-prod-335]: lines 335 to 341: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/prod-host-setup.md#L335-L341
- `docs/snapshotting/snapshot-support.md`, by line range:
- [fc-snap-56]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L56-L61
- [fc-snap-78]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L78-L86
- [fc-snap-93]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L93-L107
- [fc-snap-115]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L115-L137
- [fc-snap-141]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L141-L148
- [fc-snap-210]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L210-L329
- [fc-snap-273]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L273-L289
- [fc-snap-377]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L377-L389
- [fc-snap-413]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L413-L431
- [fc-snap-480]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L480-L485
- [fc-snap-496]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L496-L500
- [fc-snap-515]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L515-L524
- [fc-snap-526]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L526-L533
- [fc-snap-541]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L541-L595
- [fc-snap-597]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L597-L621
- [fc-snap-652]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L652-L665
- [fc-snap-681]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L681-L689
- [fc-snap-691]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L691-L707
- [fc-rand]: `docs/snapshotting/random-for-clones.md` lines 127 to 130: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/random-for-clones.md#L127-L130
- [fc-rand-157]: lines 157 to 185: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/random-for-clones.md#L157-L185
- [fc-uffd]: `docs/snapshotting/handling-page-faults-on-snapshot-resume.md`: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/handling-page-faults-on-snapshot-resume.md#L139-L147
- [fc-ver]: `docs/snapshotting/versioning.md` lines 9 to 64: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/versioning.md#L9-L64
- [fc-ver-86]: lines 86 to 94: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/versioning.md#L86-L94
- [fc-ver-104]: lines 104 to 120: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/versioning.md#L104-L120
- [fc-ver-122]: lines 122 to 138: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/versioning.md#L122-L138
- [fc-persist]: `src/vmm/src/persist.rs` line 166 (and the same line in v1.15.0, v1.16.0, v1.17.0): https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/persist.rs#L166
- [fc-balloon]: `docs/ballooning.md`: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/ballooning.md#L1-L52
- [fc-balloon-54]: lines 54 to 109: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/ballooning.md#L54-L109
- [fc-balloon-204]: lines 204 to 305: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/ballooning.md#L204-L305
- [fc-balloon-307]: lines 307 to 347: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/ballooning.md#L307-L347
- [fc-balloon-349]: lines 349 to 466: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/ballooning.md#L349-L466
- [fc-balloon-478]: lines 468 to 483: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/ballooning.md#L468-L483
- [fc-hotplug]: `docs/memory-hotplug.md`: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/memory-hotplug.md
- [fc-huge]: `docs/hugepages.md` lines 1 to 72: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/hugepages.md
- [fc-huge-74]: lines 74 to 84: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/hugepages.md#L74-L84
- [fc-mem]: `src/vmm/src/vstate/memory.rs` lines 885 to 955: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/vstate/memory.rs#L885-L955
- [fc-design]: `docs/design.md` lines 23 to 25: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/design.md#L23-L25
- [fc-spec]: `SPECIFICATION.md`: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/SPECIFICATION.md
- [fc-faq]: `FAQ.md` lines 142 to 170: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/FAQ.md#L142-L170
- [fc-discard]: `docs/api_requests/block-discard.md`: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/api_requests/block-discard.md
- [fc-rel]: `docs/RELEASE_POLICY.md` lines 136 to 149: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/RELEASE_POLICY.md#L136-L149
- [fc-gcfg]: `resources/guest_configs/microvm-kernel-ci-x86_64-6.18.config` (lines 1039, 2212, 2512): https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/resources/guest_configs/microvm-kernel-ci-x86_64-6.18.config
- [fc-test-snap]: `tests/integration_tests/performance/test_snapshot.py` lines 96 to 103: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/tests/integration_tests/performance/test_snapshot.py#L96-L103
- `CHANGELOG.md`: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/CHANGELOG.md
  - [fc-cl-98]: lines 98 to 121 (1.17.0 virtio-mem fixes): https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/CHANGELOG.md#L98-L121
  - [fc-cl-248]: lines 248 to 252 (1.16.0 clock fix): https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/CHANGELOG.md#L248-L252
  - [fc-cl-345]: lines 345 to 348 (1.14 balloon features): https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/CHANGELOG.md#L345-L348
  - [fc-cl-429]: lines 429 to 432 (1.13 snapshots GA): https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/CHANGELOG.md#L429-L432
  - [fc-cl-492]: line 492 (1.12 TAP name override): https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/CHANGELOG.md#L492-L493
- Latest release check: https://github.com/firecracker-microvm/firecracker/releases/tag/v1.18.0

Linux 6.18.67:

- [k-cg-cpu]: `Documentation/admin-guide/cgroup-v2.rst` lines 1165 to 1267: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/cgroup-v2.rst?h=v6.18.67#n1165
- [k-cg-mem]: lines 1306 to 1400: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/cgroup-v2.rst?h=v6.18.67#n1306
- [k-cg-oom]: line 1455: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/cgroup-v2.rst?h=v6.18.67#n1455
- [k-cg-guide]: lines 1914 to 1935: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/cgroup-v2.rst?h=v6.18.67#n1914
- [k-cg-cpuset]: lines 2436 to 2578: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/cgroup-v2.rst?h=v6.18.67#n2436
- [k-cg-part]: lines 2579 to 2610: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/cgroup-v2.rst?h=v6.18.67#n2579
- [k-l1tf-165]: `Documentation/admin-guide/hw-vuln/l1tf.rst` lines 165 to 211: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/l1tf.rst?h=v6.18.67#n165
- [k-l1tf-213]: lines 213 to 243: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/l1tf.rst?h=v6.18.67#n213
- [k-l1tf-444]: line 444: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/l1tf.rst?h=v6.18.67#n444
- [k-mds-160]: `Documentation/admin-guide/hw-vuln/mds.rst` lines 160 to 200: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/mds.rst?h=v6.18.67#n160
- [k-mds-220]: lines 220 to 234: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/mds.rst?h=v6.18.67#n220
- [k-mds-277]: lines 277 to 302: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/mds.rst?h=v6.18.67#n277
- [k-taa]: `Documentation/admin-guide/hw-vuln/tsx_async_abort.rst` lines 243 to 259: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/tsx_async_abort.rst?h=v6.18.67#n243
- [k-mmio]: `Documentation/admin-guide/hw-vuln/processor_mmio_stale_data.rst` lines 184 to 189: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/processor_mmio_stale_data.rst?h=v6.18.67#n184
- [k-cs]: `Documentation/admin-guide/hw-vuln/core-scheduling.rst`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/core-scheduling.rst?h=v6.18.67
- [k-cs-181]: lines 181 to 197: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/core-scheduling.rst?h=v6.18.67#n181
- [k-prctl]: `include/uapi/linux/prctl.h` lines 285 to 293: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/include/uapi/linux/prctl.h?h=v6.18.67#n285
- `kernel/Kconfig.preempt` line 148 (`SCHED_CORE`, default off): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/Kconfig.preempt?h=v6.18.67#n148
- [k-common]: `arch/x86/kernel/cpu/common.c` lines 1256 to 1259: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/cpu/common.c?h=v6.18.67#n1256
- [k-ksm]: `Documentation/admin-guide/mm/ksm.rst`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/mm/ksm.rst?h=v6.18.67
- `Documentation/mm/free_page_reporting.rst`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/mm/free_page_reporting.rst?h=v6.18.67
- [k-zram]: `Documentation/admin-guide/blockdev/zram.rst`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/blockdev/zram.rst?h=v6.18.67
- [k-zswap]: `Documentation/admin-guide/mm/zswap.rst`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/mm/zswap.rst?h=v6.18.67
- [k-oc]: `Documentation/mm/overcommit-accounting.rst`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/mm/overcommit-accounting.rst?h=v6.18.67
- [k-proc]: `Documentation/filesystems/proc.rst` lines 1754 to 1758: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/filesystems/proc.rst?h=v6.18.67#n1754
- [k-mman]: `include/uapi/asm-generic/mman-common.h` line 69: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/include/uapi/asm-generic/mman-common.h?h=v6.18.67#n69

Intel:

- [intel-affected]: Affected Processors: Transient Execution Attacks and Related Security Issues by CPU (rows 906EA, 906EC, 906ED, read 2026-12-15): https://www.intel.com/content/www/us/en/developer/topic-technology/software-security-guidance/processors-affected-consolidated-product-cpu-model.html
- [intel-eos]: End of Servicing Updates (row "i7-9750H, i7-9750HF, i7-9850H", read 2026-12-15): https://www.intel.com/content/www/us/en/support/topics/support-and-servicing-for-processors.html
- [intel-sa270]: SA-00270 microcode update guidance: https://www.intel.com/content/dam/www/public/us/en/documents/corporate-information/SA00270-microcode-update-guidance.pdf
- [intel-ipu192]: IPU 2019.2 microcode update guidance: https://www.intel.com/content/dam/www/public/us/en/security-advisory/documents/ipu-2019-2-microcode-update-guidance.pdf

Papers:

- [paper-nsdi]: Agache et al., "Firecracker: Lightweight Virtualization for Serverless Applications", NSDI 2020 (section 2, section 4 footnote 6, section 6 "Soft Allocation"): https://www.usenix.org/system/files/nsdi20-paper-agache.pdf
- [paper-unique]: Brooker et al., "Restoring Uniqueness in MicroVM Snapshots", arXiv 2102.12892 (sections 1.1 and 3.2): https://arxiv.org/abs/2102.12892
- Brooker et al., "On-demand Container Loading in AWS Lambda", USENIX ATC 2023. It is about loading container images; its only snapshot content is that Lambda SnapStart uses the same chunk store for memory snapshots and is moving from FUSE to userfaultfd (section 6). No fact in this note depends on it: https://www.usenix.org/system/files/atc23-brooker.pdf

Other:

- [chrony]: chrony.conf, `makestep` and `refclock`: https://chrony-project.org/doc/4.6/chrony.conf.html
- [man-mkfs]: mkfs.xfs(8), `reflink`: https://man7.org/linux/man-pages/man8/mkfs.xfs.8.html
- [man-ficlone]: ioctl_ficlone(2): https://man7.org/linux/man-pages/man2/ioctl_ficlone.2.html
- [man-xfsquota]: xfs_quota(8), project quotas: https://man7.org/linux/man-pages/man8/xfs_quota.8.html

[fc-prod-58]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/prod-host-setup.md#L58-L67
[fc-prod-177]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/prod-host-setup.md#L177-L192
[fc-prod-274]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/prod-host-setup.md#L274-L286
[fc-prod-327]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/prod-host-setup.md#L327-L333
[fc-prod-335]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/prod-host-setup.md#L335-L341
[fc-snap-56]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L56-L61
[fc-snap-78]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L78-L86
[fc-snap-93]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L93-L107
[fc-snap-115]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L115-L137
[fc-snap-141]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L141-L148
[fc-snap-210]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L210-L329
[fc-snap-273]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L273-L289
[fc-snap-377]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L377-L389
[fc-snap-413]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L413-L431
[fc-snap-480]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L480-L485
[fc-snap-496]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L496-L500
[fc-snap-515]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L515-L524
[fc-snap-526]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L526-L533
[fc-snap-541]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L541-L595
[fc-snap-597]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L597-L621
[fc-snap-652]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L652-L665
[fc-snap-681]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L681-L689
[fc-snap-691]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L691-L707
[fc-rand]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/random-for-clones.md#L127-L130
[fc-rand-157]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/random-for-clones.md#L157-L185
[fc-uffd]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/handling-page-faults-on-snapshot-resume.md#L139-L147
[fc-ver]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/versioning.md#L9-L64
[fc-ver-86]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/versioning.md#L86-L94
[fc-ver-104]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/versioning.md#L104-L120
[fc-ver-122]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/versioning.md#L122-L138
[fc-persist]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/persist.rs#L166
[fc-balloon]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/ballooning.md#L1-L52
[fc-balloon-54]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/ballooning.md#L54-L109
[fc-balloon-204]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/ballooning.md#L204-L305
[fc-balloon-307]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/ballooning.md#L307-L347
[fc-balloon-349]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/ballooning.md#L349-L466
[fc-balloon-478]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/ballooning.md#L468-L483
[fc-hotplug]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/memory-hotplug.md
[fc-huge]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/hugepages.md
[fc-huge-74]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/hugepages.md#L74-L84
[fc-mem]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/vstate/memory.rs#L885-L955
[fc-design]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/design.md#L23-L25
[fc-spec]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/SPECIFICATION.md
[fc-faq]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/FAQ.md#L142-L170
[fc-discard]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/api_requests/block-discard.md
[fc-rel]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/RELEASE_POLICY.md#L136-L149
[fc-gcfg]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/resources/guest_configs/microvm-kernel-ci-x86_64-6.18.config
[fc-test-snap]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/tests/integration_tests/performance/test_snapshot.py#L96-L103
[fc-cl-98]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/CHANGELOG.md#L98-L121
[fc-cl-248]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/CHANGELOG.md#L248-L252
[fc-cl-345]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/CHANGELOG.md#L345-L348
[fc-cl-429]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/CHANGELOG.md#L429-L432
[fc-cl-492]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/CHANGELOG.md#L492-L493
[k-cg-cpu]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/cgroup-v2.rst?h=v6.18.67#n1165
[k-cg-mem]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/cgroup-v2.rst?h=v6.18.67#n1306
[k-cg-oom]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/cgroup-v2.rst?h=v6.18.67#n1455
[k-cg-guide]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/cgroup-v2.rst?h=v6.18.67#n1914
[k-cg-cpuset]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/cgroup-v2.rst?h=v6.18.67#n2436
[k-cg-part]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/cgroup-v2.rst?h=v6.18.67#n2579
[k-l1tf-165]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/l1tf.rst?h=v6.18.67#n165
[k-l1tf-213]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/l1tf.rst?h=v6.18.67#n213
[k-l1tf-444]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/l1tf.rst?h=v6.18.67#n444
[k-mds-160]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/mds.rst?h=v6.18.67#n160
[k-mds-220]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/mds.rst?h=v6.18.67#n220
[k-mds-277]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/mds.rst?h=v6.18.67#n277
[k-taa]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/tsx_async_abort.rst?h=v6.18.67#n243
[k-mmio]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/processor_mmio_stale_data.rst?h=v6.18.67#n184
[k-cs]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/core-scheduling.rst?h=v6.18.67
[k-cs-181]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/core-scheduling.rst?h=v6.18.67#n181
[k-prctl]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/include/uapi/linux/prctl.h?h=v6.18.67#n285
[k-common]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/cpu/common.c?h=v6.18.67#n1256
[k-ksm]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/mm/ksm.rst?h=v6.18.67
[k-zram]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/blockdev/zram.rst?h=v6.18.67
[k-zswap]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/mm/zswap.rst?h=v6.18.67
[k-oc]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/mm/overcommit-accounting.rst?h=v6.18.67
[k-proc]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/filesystems/proc.rst?h=v6.18.67#n1754
[k-mman]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/include/uapi/asm-generic/mman-common.h?h=v6.18.67#n69
[intel-affected]: https://www.intel.com/content/www/us/en/developer/topic-technology/software-security-guidance/processors-affected-consolidated-product-cpu-model.html
[intel-eos]: https://www.intel.com/content/www/us/en/support/topics/support-and-servicing-for-processors.html
[intel-sa270]: https://www.intel.com/content/dam/www/public/us/en/documents/corporate-information/SA00270-microcode-update-guidance.pdf
[intel-ipu192]: https://www.intel.com/content/dam/www/public/us/en/security-advisory/documents/ipu-2019-2-microcode-update-guidance.pdf
[paper-nsdi]: https://www.usenix.org/system/files/nsdi20-paper-agache.pdf
[paper-unique]: https://arxiv.org/abs/2102.12892
[chrony]: https://chrony-project.org/doc/4.6/chrony.conf.html
[man-mkfs]: https://man7.org/linux/man-pages/man8/mkfs.xfs.8.html
[man-ficlone]: https://man7.org/linux/man-pages/man2/ioctl_ficlone.2.html
[man-xfsquota]: https://man7.org/linux/man-pages/man8/xfs_quota.8.html
