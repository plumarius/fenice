# Review of the Host kernel hardening fragment

Date: 2026-12-15. Issue #45, PR #82.

## Question

PR #82 adds `os/kernel/hardening.config` and its rules. Is each choice right
for a KVM Host that runs untrusted guests with Firecracker 1.18.0 and the
jailer? Does any choice cost speed, memory or a feature, or limit KVM,
Firecracker, the jailer or the guests? What did we miss, and does anything in
the PR break a later milestone?

Kernel facts were read in the Linux 6.18.67 tree on the build machine
(`~/.cache/fenice/kernel-config/linux-6.18.67`) and in the resolved
`qemu-test.config` there, which already contains the PR's fragment.
Firecracker facts were read in the v1.18.0 tag (commit `eaf83bb7`). Other
Host OSes were read in their own repositories at the commits named in
section 7. No build was started.

Status: PR #82 took `CONFIG_IRQ_REMAP=y`, `ACPI_TABLE_UPGRADE` off and the
reworded IOMMU reason. `DEFAULT_MMAP_MIN_ADDR` and `SECURITY_DMESG_RESTRICT`
went to #29 instead, with the other options left for review. The notes for
other issues were posted on them. `os/kernel/rules.txt` is the current
state; this note is the research as it was written.

Each finding says **fact** (read in a source, cited) or **judgement** (our
own reading or advice).

## Summary of recommendations

| Item | Recommendation | Where | Fact or judgement |
|---|---|---|---|
| `CONFIG_IRQ_REMAP` | Turn on (it is off today). DMA remapping alone does not stop a device from sending interrupts (section 2) | PR #82 now | Off: fact. Advice: judgement |
| Reason for the IOMMU options | Reword: the RTL8153 is a USB device and cannot do DMA itself. The risk is any PCIe device plugged into the Thunderbolt port. Such "untrusted" devices are always strict, whatever the default (section 2) | PR #82 now (text only) | Fact |
| `IOMMU_DEFAULT_DMA_STRICT` | Keep for now. Its extra effect is on internal devices such as the NVMe disk, so measure it there | #84 | Judgement |
| Thunderbolt security level in the Dell firmware | Set it to "USB and DisplayPort only" (or turn PCIe tunnelling off), if the adapter still works | Milestone 1b | Judgement |
| `CONFIG_ACPI_TABLE_UPGRADE` | Turn off. Its lockdown check runs before lockdown starts on x86 (section 4) | PR #82 now | Order: fact. Advice: judgement |
| `CONFIG_DEFAULT_MMAP_MIN_ADDR=65536`, `CONFIG_SECURITY_DMESG_RESTRICT=y` | Set in Kconfig, like the other sysctls the PR moved. #54 keeps its lines as a second check | PR #82 now, or #54 | Judgement |
| `CONFIG_EXPERT` | Keep. Note one side effect: `ITCO_WDT` no longer selects `I2C_I801`, which starts the watchdog on this chipset (section 5) | Milestone 1b / 7b (watchdog Board) | Fact |
| Lockdown, confidentiality | Keep. It does not touch KVM, the microcode loader, efivarfs or the IOMMU. For perf it only blocks `PERF_SAMPLE_REGS_INTR` (section 3) | no change; fix the table in #84 | Fact |
| #84 "perf in the guest" test | Expect no PMU in the guest: Firecracker 1.18 clears CPUID leaf 0xA on Intel. This is not caused by lockdown | #84 | Fact |
| `INIT_ON_FREE_DEFAULT_ON` | Keep. Guest memory is zeroed once (at free, not at fault), but every page cache page is zeroed at free, and all RAM is cleared at boot (section 6) | #84 (also measure boot time) | Code: fact. Cost: judgement |
| `HARDENED_USERCOPY` | Keep. Measured cost 2 to 10%, up to 14% for localhost TCP (section 6); add it to the network test | #84 | Cost: fact. Advice: judgement |
| `PANIC_ON_OOPS`, `PANIC_TIMEOUT=10` | Keep. A guest that can cause an oops can now reboot the Host; autostart must not turn that into a loop (section 8) | Milestone 3 or 7 (autostart) | Judgement |
| `SWAP` off | Keep. It also removes zram as swap, which the density research lists as a later option | no change; note in #79 | Fact |
| `IO_URING` off | Keep. Firecracker's seccomp filter allows `io_uring_setup`, so this removes real kernel code reachable from a jailed Firecracker | no change | Fact |
| `IA32_EMULATION` off, vsyscall none | Keep. KVM does not depend on them; guests run their own kernel | no change | Fact |
| `EFI_DISABLE_PCI_DMA` | Keep, but test it on the test VM and the laptop before merge or right after. It also disconnects firmware drivers from every PCI device not on bus 0 (section 2) | #49, #77 | Fact |
| `kvm.nx_huge_pages` | Leave the default. This CPU is affected by iTLB multihit, so Firecracker's 6.1 tip `nx_huge_pages=never` does not apply | no change; note in milestone 2 | Fact |
| `kvm-pit` thread, `kvm.min_timer_period_us`, `favordynmods` | Move each VM's `kvm-pit/<pid>` thread into its cgroup; consider `CGROUP_FAVOR_DYNMODS` if `KVM_CREATE_VM` is slow | Milestone 2 / 3 | Judgement (Firecracker advice) |
| Side channels | Keep `mitigations=auto`. Report `gather_data_sampling` and `old_microcode` on the health line. In 6.18, GDS "Vulnerable" means the mitigation was turned off, not that microcode is missing (section 9) | #44, ADR 0010 | Fact |
| SELinux built in with no policy | Turn off | #29 | Judgement |
| `MODULE_SIG_ALL` with a key made at build time | Goes away with `MODULES=n`. Until then it blocks reproducible builds | #58 | Fact |
| `USERFAULTFD` off | Fine for full snapshots with the `File` backend (#81). Needed only for the `Uffd` backend or `2M` huge pages | #81 | Fact |
| `DEVMEM`, `DEVPORT`, `PROC_KCORE`, `KEXEC*`, `CRASH_DUMP`, `HIBERNATION`, `DEBUG_FS`, `BLK_DEV_IO_TRACE`, `EFI_HANDOVER_PROTOCOL`, `EFI_MIXED`, `EFI_RUNTIME_MAP`, `INIT_ON_ALLOC_DEFAULT_ON`, `SLAB_MERGE_DEFAULT`, `RANDOMIZE_KSTACK_OFFSET_DEFAULT`, `SECURITY_YAMA`, `MAGIC_SYSRQ_*`, `LDISC_AUTOLOAD`, `LEGACY_TIOCSTI`, the cgroup v1 controllers | Checked, reason right, no effect on KVM, Firecracker or the jailer | no change | Fact |
| `kernel.perf_event_paranoid=3` in #54 | Mainline has no level 3; 3 acts like 2 | #54 | Fact |
| `MODIFY_LDT_SYSCALL`, `X86_IOPL_IOPERM`, `X86_16BIT`, `BINFMT_MISC`, `KPROBES`, `FTRACE`, `ZERO_CALL_USED_REGS`, `SUSPEND`, lockup detectors | Review | #29 | Judgement |

So the PR would gain these lines (and the same rules in `rules.txt`):

```
CONFIG_IRQ_REMAP=y
# CONFIG_ACPI_TABLE_UPGRADE is not set
CONFIG_DEFAULT_MMAP_MIN_ADDR=65536
CONFIG_SECURITY_DMESG_RESTRICT=y
```

## 1. Where a hostile guest meets the Host kernel

This frames the rest. A guest reaches the Host kernel in two ways:

1. Through KVM itself (VM exits, emulated instructions, MSRs, the in-kernel
   PIT, IOAPIC and PIC). The PR does not change this code, but
   `PANIC_ON_OOPS` changes what a KVM bug does (section 8).
2. After an escape into the Firecracker process, through the system calls
   that process may still make. Firecracker's default x86_64 seccomp filter
   allows `io_uring_setup`, `io_uring_enter` and `io_uring_register`
   (`resources/seccomp/x86_64-unknown-linux-musl.json` lines 66 to 74). It
   has no entry for `perf_event_open`, `bpf`, `modify_ldt`, `iopl`, `ioperm`
   or `userfaultfd` (fact, grep of the same file).

So, fact: `IO_URING=n` removes code that a jailed Firecracker can call
today. Judgement: options such as `IA32_EMULATION=n`, `X86_IOPL_IOPERM` and
`MODIFY_LDT_SYSCALL` protect against a later step (a process without the
seccomp filter, such as `feniced` or dnsmasq after a second bug), not against
Firecracker itself.

Firecracker's own docs say it uses io_uring only for the `Async` block
engine, which is in developer preview (`docs/api_requests/block-io-engine.md`
lines 10 to 16). In the source, the only `IoUring::new` call is in
`src/vmm/src/devices/virtio/block/virtio/io/async_io.rs` line 77 (fact).

## 2. IOMMU, interrupt remapping and the Thunderbolt port

### The network adapter cannot do DMA

PLAN.md section 8 says the uplink is a Realtek RTL8153 on `r8152`. That is a
USB driver: `config USB_RTL8152 ... "Realtek RTL8152/RTL8153 Based USB
Ethernet Adapters"` (`drivers/net/usb/Kconfig` lines 99 to 106). A USB device
does not master the PCIe bus; the USB host controller does the DMA (fact).
The DMA risk is any **PCIe** device someone plugs into the Thunderbolt port,
because Thunderbolt tunnels PCIe. The PR's reason ("the network adapter is on
Thunderbolt, which can do DMA") should say that instead.

### Untrusted devices are always strict

The kernel marks devices behind a firmware "external facing" port as
untrusted. For an untrusted device the IOMMU core forces a strict DMA domain
(`IOMMU_DOMAIN_DMA`, not the lazy `IOMMU_DOMAIN_DMA_FQ`), and refuses to
probe if a driver asks for anything else (`drivers/iommu/iommu.c` lines 1861
to 1893). It also bounces such a device's DMA through swiotlb
(`drivers/iommu/dma-iommu.c` lines 590 to 600). The Kconfig help says the
same: "Untrusted devices always use this mode, with an additional layer of
bounce-buffering" (`drivers/iommu/Kconfig` lines 117 to 119).

So `IOMMU_DEFAULT_DMA_STRICT` changes only **trusted** (internal) devices,
for example the NVMe disk that holds every VM disk (fact). Judgement: that is
where its cost shows, so #84 should measure VM disk throughput, as it
already plans. Whether the Dell's port is marked external facing is read on
the laptop:

```
$ cat /sys/bus/thunderbolt/devices/domain0/iommu_dma_protection
1
$ cat /sys/bus/thunderbolt/devices/domain0/security
user
```

`iommu_dma_protection` is 1 only when the firmware reports the port as
external facing and the IOMMU reports pre-boot protection
(`drivers/thunderbolt/nhi.c` lines 1193 to 1229). The admin guide describes
both files (`Documentation/admin-guide/thunderbolt.rst` lines 87 to 94 and
179 to 193). Note: the qemu-test config has `# CONFIG_USB4 is not set`, so
the Thunderbolt driver and these files exist only on the Dell Board.

The firmware also has security levels. `dponly` and `usbonly` create USB and
DisplayPort tunnels but no PCIe tunnels (`thunderbolt.rst` lines 73 to 82).
Judgement: on a Host whose only Thunderbolt use is a USB adapter, setting the
Dell firmware to that level removes the DMA path at the source. Check in
milestone 1b that the adapter still works and still reconnects.

### Interrupt remapping is off

The resolved config has `# CONFIG_IRQ_REMAP is not set` (fact). The option
has no default (`drivers/iommu/Kconfig` lines 200 to 207), and the x86
default config does not set it. DMA remapping does not cover the interrupt
window: "Interrupt ranges are not address translated, (0xfee00000 -
0xfeefffff)" (`Documentation/arch/x86/iommu.rst` line 74). A device that can
do DMA can therefore write to that range and send interrupts with any vector
unless interrupt remapping is on. Judgement: turn on `CONFIG_IRQ_REMAP=y` in
this PR. It costs nothing on hardware that supports it, and the IOMMU
protection the PR adds is incomplete without it. It also lets the kernel use
x2APIC on bare metal (`arch/x86/Kconfig` line 464: `X86_X2APIC` depends on
`IRQ_REMAP || HYPERVISOR_GUEST`; today it is on only because of
`HYPERVISOR_GUEST`). Check the boot log on the laptop for
`DMAR-IR: Enabled IRQ remapping`.

### `EFI_DISABLE_PCI_DMA`

The Kconfig help warns: "This option will cause failures with some poorly
behaved hardware and should not be enabled without testing"
(`drivers/firmware/efi/Kconfig` lines 214 to 217). The stub does more than
clear bus master bits on bridges. First it disconnects the firmware drivers
from every PCI device that is not on bus 0, except VGA devices
(`drivers/firmware/efi/libstub/pci.c` lines 41 to 66). Then it clears
`PCI_COMMAND_MASTER` on every PCI-to-PCI bridge (lines 68 to 93). Fact: on
the Dell, the NVMe disk and the Thunderbolt controller sit behind root ports,
so both are disconnected just before `ExitBootServices()`. Judgement: that is
harmless once the stub has read everything, but it is the step most likely
to differ between QEMU and the laptop, so the PR's plan to check it in #49
and #77 is right. If it fails, `efi=no_disable_early_pci_dma` is not an
option, because the command line is built in; the fix is a Board-level
`# CONFIG_EFI_DISABLE_PCI_DMA is not set` and a rule exception.

Known failures (facts): the commit that added the option already warned
that it "may cause failures with some poorly behaved hardware" (commit
`4444f8541dad`, Matthew Garrett, 2020). Arch Linux turned it on in its 5.6
kernel and turned it off again three days later (5.6.2.arch1-2), after
machines such as a MacBookAir7,2 failed with "exit_boot() failed!"; the
boot parameter `efi=no_disable_early_pci_dma` fixed them (Arch bug
FS#66076, kernel bugzilla 206789). Fedora, Arch, Arch `linux-hardened`,
Debian and the ChromeOS 6.6 configs do not turn it on. KSPP recommends it.

## 3. Lockdown in confidentiality mode

What it blocks is a fixed list (`include/linux/security.h` lines 127 to
157). Reasons up to `LOCKDOWN_INTEGRITY_MAX` are blocked in integrity mode;
`KCORE`, `KPROBES`, `BPF_READ_KERNEL`, `DBG_READ_KERNEL`, `PERF`, `TRACEFS`,
`XMON_RW` and `XFRM_SECRET` are added in confidentiality mode. The level can
only go up: `lock_kernel_down()` returns `-EPERM` if the current level is
already higher (`security/lockdown/lockdown.c` lines 27 to 36), and the
Kconfig level is set in `lockdown_lsm_init()` (lines 83 to 92). Facts
checked by grep of the whole tree for `security_locked_down`:

- **KVM:** no lockdown check in `arch/x86/kvm` or `virt/kvm`.
- **perf:** the only `LOCKDOWN_PERF` check is in the `perf_event_open`
  system call, and only for `PERF_SAMPLE_REGS_INTR`
  (`kernel/events/core.c` lines 13809 to 13814, inside
  `SYSCALL_DEFINE5(perf_event_open` at line 13750). Kernel profiling by
  root still works. KVM's virtual PMU creates its counters with
  `perf_event_create_kernel_counter()` (`arch/x86/kvm/pmu.c` line 272,
  `arch/x86/kvm/vmx/pmu_intel.c` line 288), which has no lockdown check. So
  the #84 table row "Blocks perf on kernel events on the Host" is wrong.
- **MSR:** writes to `/dev/cpu/*/msr` are blocked (`arch/x86/kernel/msr.c`
  lines 118 and 181). Firecracker sets guest MSRs through KVM ioctls, not
  through this device (no `/dev/cpu` use in the Firecracker source).
- **Microcode:** no lockdown check in `arch/x86/kernel/cpu/microcode`. The
  early loader from the built-in firmware is not affected. Late loading is
  off anyway (`# CONFIG_MICROCODE_LATE_LOADING is not set`).
- **efivarfs:** no lockdown check in `fs/efivarfs`. Milestone 7 can write
  `BootNext` and boot entries under lockdown. (Today `CONFIG_EFIVAR_FS=m`,
  so loading it needs a signed module; #58 makes it built in.)
- **IOMMU:** no lockdown check in `drivers/iommu`.
- **Module parameters:** only parameters marked unsafe are blocked
  (`kernel/params.c` line 105). `kvm.*` parameters in sysfs stay writable.

Firecracker and the jailer do not use any blocked interface. The jailer
creates `/dev/kvm`, `/dev/net/tun`, `/dev/urandom` and, if the Host has it,
`/dev/userfaultfd` with `mknod` (`src/jailer/src/env.rs` lines 695 to 727).
`/dev/urandom` does not depend on `CONFIG_DEVMEM` (fact). No `perf_event_open`,
`/proc/kcore`, debugfs or `/dev/mem` use was found in `src/vmm`,
`src/jailer` or `src/firecracker`.

**Guest PMU (for #84).** Firecracker 1.18 clears CPUID leaf 0xA on Intel:
`update_performance_monitoring_entry()` sets all four registers to 0
(`src/vmm/src/cpu_config/x86_64/cpuid/intel/normalize.rs` lines 241 to 253,
called at line 75). So `perf stat -e cycles` in the guest finds no hardware
PMU, with or without lockdown (fact). #84 should expect this and say so.

**Secure Boot (milestone 10).** Forced confidentiality is stricter than what
Secure Boot would add, and it holds without Secure Boot. No conflict (fact
from the code above). The other Host OSes in section 7 choose integrity or
nothing; Bottlerocket's guidance says confidentiality "will break BPF,
perf" (judgement: neither matters here, because `BPF_SYSCALL` is off and the
Host runs no profiler).

## 4. The ACPI table upgrade runs before lockdown

`CONFIG_ACPI_TABLE_UPGRADE=y` is on (x86 default). It reads ACPI tables
from the boot loader's initrd and refuses only if the kernel is locked down
(`drivers/acpi/tables.c` lines 421 to 436 and 489 to 492). On x86 in 6.18,
`acpi_table_upgrade()` runs inside `setup_arch()`
(`arch/x86/kernel/setup.c` line 1179), and `start_kernel()` calls
`early_security_init()`, which starts the lockdown LSM, only after
`setup_arch()` returns (`init/main.c` lines 892 to 896). So the check sees
"not locked down" even with `SECURITY_LOCKDOWN_LSM_EARLY` (fact from the
code order; not tested).

Today `noinitrd` stops the EFI stub from loading an initrd, so nothing feeds
this path. Judgement: turn the option off anyway. A replaced ACPI table can
change how the kernel sees the hardware, including the DMAR table that sets
up the IOMMU. Nothing on the Host needs it.

## 5. `CONFIG_EXPERT`

The PR compared configs and found only `EFI_RUNTIME_MAP`. On the build
machine, `qemu-test.before-expert` and `qemu-test.config` differ (set values
only) in the options the PR turns off, plus `ARCH_HAS_ZONE_DMA_SET=y`
(selected `if EXPERT`, `arch/x86/Kconfig` line 114, harmless) and
`PCIE_BUS_DEFAULT=y` (the existing default of a choice that became visible).
Fact: no other value changed.

Kconfig lines whose default depends on `EXPERT` (grep of every `Kconfig` for
x86 and generic code): `drivers/media/Kconfig` lines 27 and 250,
`drivers/pcmcia/Kconfig` line 76, `net/rfkill/Kconfig` line 25 and
`drivers/watchdog/Kconfig` lines 1404 and 1405:

```
config ITCO_WDT
	...
	select LPC_ICH if !EXPERT
	select I2C_I801 if !EXPERT && I2C
```

On this laptop's chipset (Cannon Lake PCH) the iTCO watchdog device is
created by the `i2c-i801` driver (`drivers/i2c/busses/i2c-i801.c` lines 63
and 1398, `i801_add_tco_cnl`). Fact: with `EXPERT=y`, turning on `ITCO_WDT`
no longer pulls in `I2C_I801`. Today `CONFIG_I2C_I801=y` comes from the x86
default config, so nothing breaks now. Judgement: the Board that adds the
watchdog (decision 20, milestone 1b) and the Board generator (ADR 0009)
should set `CONFIG_I2C_I801=y` explicitly, with a rule.

## 6. Cost of zeroing memory

The Kconfig help gives the numbers: `init_on_alloc` "most cases see <1%
impact. Some synthetic workloads have measured as high as 7%"
(`security/Kconfig.hardening` lines 168 to 170); `init_on_free` "Most cases
see 3-5% impact. Some synthetic workloads have measured as high as 8%"
(lines 185 to 188).

The measured numbers in the commit that added both options (`6471384af2a6`,
Alexander Potapenko, 2019): hackbench +7.62% system time with
`init_on_free=1` and +7.75% with `init_on_alloc=1`; a kernel build with
`-j12` +8.38% wall time and +24.42% system time with `init_on_free=1`, but
-0.13% wall time with `init_on_alloc=1`. The same message: "init_on_free is
rather costly, there are paranoid use-cases where in-memory data lifetime is
desired to be minimized." KSPP recommends both, but says "init_on_free is
only needed if there is concern about minimizing stale data lifetime".
Fedora and Arch turn on only `init_on_alloc`.

Large exits: commit `e61abd449068` (David Hildenbrand, 2024) says that with
`init_on_free`, "page freeing time then depends on the actual memory size we
are freeing" and could cause soft lockups; it adds `cond_resched()` calls. It
gives no time. No measured number for the teardown of a large process or VM
was found.

`HARDENED_USERCOPY` also has a cost that the PR does not mention. Mel
Gorman measured "2-10% of overhead depending on the workload", and "2-14%
overhead for netperf TCP_STREAM running over localhost", when it is on by
default (patch series "Allow default HARDENED_USERCOPY to be set at compile
time", 2025). The original 2016 cover letter found no measurable change.
Judgement: keep it, and let #84 include it in the network throughput test.
`RANDOMIZE_KSTACK_OFFSET` costs "roughly 0.9%" on a null system call (commit
`39218ff4c625`).

How the two interact in 6.18 (facts from the code):

- With `init_on_free` on, the page allocator does not zero again at
  allocation: `init = !want_init_on_free() && want_init_on_alloc(gfp_flags)
  && ...` (`mm/page_alloc.c` line 1875). Freed pages are zeroed in
  `__free_pages_prepare()` (lines 1372 and 1486 to 1487).
- An anonymous page for a guest is allocated with `__GFP_ZERO`
  (`arch/x86/include/asm/page.h` lines 37 to 38). With both options on,
  it is not zeroed at fault, because it was zeroed when it was freed.
- At boot the kernel prints "mem auto-init: clearing system memory may take
  some time..." (`mm/mm_init.c` lines 2640 to 2641): all free RAM goes
  through the free path once. `CONFIG_DEFERRED_STRUCT_PAGE_INIT` is off.

Judgement: for guest memory the cost moves from page fault to VM exit; it is
not paid twice. The extra cost is on page cache pages (VM disk I/O through
the Host page cache) and on Host boot time with 31 GB. #84 measures VM stop
time; it should also time the Host boot to `HEALTHY` with and without
`init_on_free=0` on a test build. Talos turns `init_on_free` off for speed
(section 7).

## 7. What other Host OSes do

Read from their repositories (commits in Sources). In short (facts):

| | Lockdown | IOMMU DMA | `EFI_DISABLE_PCI_DMA` | init_on_alloc / free | Swap | io_uring | IA32 | `PANIC_ON_OOPS` |
|---|---|---|---|---|---|---|---|---|
| Bottlerocket (6.18) | integrity at run time | lazy | off | off / off | on (zswap) | on | on | on (panic 10 by sysctl) |
| Talos (7.3) | none, integrity under Secure Boot | lazy | off | on / off | on | on | on | on, reboot at once |
| Flatcar (6.18) | none, integrity under Secure Boot | not listed, so the Kconfig default (lazy) | off | not listed (off) | on | on | on | on, 60 s |
| Google COS (6.18) | none | lazy | off | off / off | on | on | on | on, reboot at once |
| fenice (PR #82) | confidentiality | strict | on | on / on | off | off | off | on, 10 s |

Other points:

- Talos refuses to boot without `slab_nomerge` and `pti=on`, and says
  `init_on_free` is off because of a "significant performance impact"
  (`pkg/kernel/kspp/kspp.go` lines 19 to 28). It sets
  `perf_event_paranoid=3` and `vm.unprivileged_userfaultfd=0` (lines 53 to
  122).
- Flatcar sets `BOOTPARAM_SOFTLOCKUP_PANIC=y` and
  `BOOTPARAM_HARDLOCKUP_PANIC=y` (commonconfig line 49, amd64 line 19).
- Bottlerocket and COS have `KSM` off. Bottlerocket and Talos build
  `SCHED_CORE=y`. None puts `nosmt` on the command line.
- None sets a KVM module parameter. Firecracker's CI tool sets
  `nx_huge_pages=never` only on host 6.1 and only on CPUs not affected by
  iTLB multihit (`tools/devtool` lines 802 to 855). Its `checkenv` warns on
  KSM, swap, EPT off and any "Vulnerable" CPU entry (lines 1363 to 1416).
- Firecracker publishes no host kernel config. Kata documents no host
  hardening beyond "do not use VM templating or KSM".

Judgement: fenice's fragment is stricter than all of them. Nobody else
forces confidentiality, strict IOMMU, `EFI_DISABLE_PCI_DMA` or
`init_on_free`. That is consistent with a single-purpose Host with no
shell, but it means fewer people have hit the bugs these options cause on
real hardware. That is another reason to boot the laptop early (#77).

## 8. `PANIC_ON_OOPS` and `PANIC_TIMEOUT=10`

The Kconfig help: "useful to ensure that the kernel does not do anything
erroneous after an oops" (`lib/Kconfig.debug` lines 1057 to 1068).

KSPP recommends `CONFIG_PANIC_ON_OOPS=y` and `CONFIG_PANIC_TIMEOUT=-1`
("Reboot devices immediately if kernel experiences an Oops"), and
`kernel.oops_limit = 1`, `kernel.warn_limit = 1`. Jann Horn's commit
`d4ccd54d28d3` (2022) explains the risk of not panicking: "allowing an
attacker to oops the system **really** often can make even bugs that look
completely unexploitable exploitable", because each oops can leak a
reference count until it overflows ("around 8-12 days to overflow a 32-bit
counter"). Without `PANIC_ON_OOPS`, `oops_limit` (default 10000) is the
backstop. Bottlerocket, Talos, Flatcar and COS all panic on oops (section 7).

Judgement on the trade-off for fenice: without it, an oops in KVM code
reached from a guest kills that VM's Firecracker thread and may leave locks
held or memory corrupt, while the other VMs keep running on a kernel that is
no longer trusted. With it, the whole Host reboots in 10 s and every VM
stops. For a Host whose main threat is a hostile guest, rebooting is the
safer choice. But a guest that can trigger an oops at will can now stop the
Host again and again. Milestone 3 (`autostart`) should not restart a VM
automatically after a Host panic if that VM was the one running on the core
that panicked, or at least should stop autostarting after a few panics in a
row. The panic message on the serial console names the task.

## 9. KVM parameters and CPU side channels

Facts for this CPU (i7-9850H, stepping 13, measured under Proxmox in
`docs/research/vm-density-and-overcommit.md`, PR #75): `itlb_multihit` is
"KVM: Mitigation: Split huge pages", `retbleed` is "Mitigation: Enhanced
IBRS", `mmio_stale_data` is "Mitigation: Clear CPU buffers; SMT vulnerable",
`gather_data_sampling` is "Vulnerable", L1TF and MDS are "Not affected".

- **`kvm.nx_huge_pages`.** The CPU is affected, so the default (split huge
  pages) must stay. Firecracker's tip `nx_huge_pages=never`
  (`docs/prod-host-setup.md` lines 448 to 462) is only for CPUs that are not
  affected (lines 425 to 429). The multihit document says an untrusted guest
  needs the mitigation (`Documentation/admin-guide/hw-vuln/multihit.rst`
  lines 125 to 167).
- **GDS.** In 6.18, "Vulnerable" with no suffix is `GDS_MITIGATION_OFF`
  (`arch/x86/kernel/cpu/bugs.c` line 1023). Missing microcode prints
  "Vulnerable: No microcode" instead (lines 1024 and 1096 to 1100). With
  `CONFIG_MITIGATION_GDS=y` (on) and default attack vectors,
  `should_mitigate_vuln(X86_BUG_GDS)` is true (lines 428 to 433), so the
  fenice kernel should print "Mitigation: Microcode" if the microcode has
  the control bit. The Proxmox result therefore points at a Proxmox setting
  or kernel config, not at the CPU (judgement). Check it under fenice before
  the Shared pool holds secrets, as ADR 0010 says.
- **Old microcode.** 6.18 has a table of the newest known microcode and
  reports older microcode in `/sys/devices/system/cpu/vulnerabilities/old_microcode`
  (`Documentation/admin-guide/hw-vuln/old_microcode.rst` lines 7 to 21). For
  family 6, model 0x9E, stepping 13 the table says 0x104
  (`arch/x86/kernel/cpu/microcode/intel-ucode-defs.h` line 111), which is
  what the laptop runs. Judgement: the health line (#44) should report any
  "Vulnerable" entry in that directory, as Firecracker's `checkenv` does.
  This also catches a built-in microcode that falls behind.
- **VMSCAPE.** The mitigation is an IBPB before the first return to user
  space after a VM exit (`Documentation/admin-guide/hw-vuln/vmscape.rst`
  lines 35 to 46). For SMT it needs STIBP, which eIBRS implies (lines 52 to
  64). This CPU has eIBRS (the `retbleed` line). Fact.
- **MMIO Stale Data.** VERW at VM entry is needed only for guests with MMIO
  access to a real device (`processor_mmio_stale_data.rst` lines 163 to
  189). Firecracker has no device passthrough, and `VFIO` is off. Fact.
- **Core scheduling (ADR 0010).** "Kernel threads are assumed trusted"
  (`core-scheduling.rst` line 101), and it "does not protect kernel contexts
  running on sibling hyperthreads from one another" (lines 211 to 215).
  The `kvm-pit/<pid>` worker of each VM is a kernel thread
  (`arch/x86/kvm/i8254.c` line 753). Judgement: no change to the kernel
  config; ADR 0010 already keeps the Host's work on core 0.
- **`kvm-pit` and timers.** Firecracker recommends moving each
  `kvm-pit/<pid>` thread into the VM's cgroup, because it starts in the root
  cgroup, and optionally lowering `kvm.min_timer_period_us` (default 200,
  `arch/x86/kvm/x86.c` line 155) (`docs/prod-host-setup.md` lines 177 to
  203). This is `feniced` work for milestone 2 or 3 (judgement).
- **Halt polling.** `halt_poll_ns` defaults to 200000 ns
  (`arch/x86/include/asm/kvm_host.h` line 73). On the Shared pool, polling
  vCPUs burn time that another VM could use. Judgement: leave the default
  and measure in the density work.
- **`favordynmods`.** `CONFIG_CGROUP_FAVOR_DYNMODS` (`init/Kconfig` lines
  1024 to 1032) or the cgroup2 mount option makes task moves between
  cgroups faster, at a cost to fork and exit. Firecracker suggests it when
  `KVM_CREATE_VM` is slow on affected CPUs (`docs/prod-host-setup.md` lines
  431 to 446). Judgement: measure in milestone 2 first.

## 10. Later milestones

- **Snapshots (#81).** `CONFIG_USERFAULTFD` is off (#54). Firecracker uses
  userfaultfd only for the `Uffd` memory backend
  (`src/vmm/src/persist.rs` lines 455 to 487), and `2M` huge pages restore
  only with `Uffd` (`docs/hugepages.md` lines 64 to 66). The density research
  chooses full snapshots with the `File` backend. Fact: nothing breaks.
- **Balloon (#80).** No Host option is needed for the balloon or free page
  reporting. Each page the guest gives back is zeroed at free
  (`init_on_free`), which #84 measures.
- **zram (#79 and the density research).** `swapon` exists only with
  `CONFIG_SWAP` (`mm/Makefile` line 78, `kernel/sys_ni.c` line 177), and
  `ZSWAP` depends on `SWAP` (`mm/Kconfig` lines 22 to 24). zram as swap
  needs `SWAP` back. Fact.
- **Huge pages.** `TRANSPARENT_HUGEPAGE` is off, so Firecracker's
  `Transparent` mode has no effect; `HUGETLBFS=y`. Fact; no change needed
  now.
- **Boot entries (milestone 7).** efivarfs is not blocked by lockdown
  (section 3).
- **Reproducible builds (milestone 10).** `MODULE_SIG_KEY` is the default
  `certs/signing_key.pem`, which the build generates (`certs/Kconfig`, help
  of `MODULE_SIG_KEY`). A new key each build makes two builds differ. `#58`
  (`MODULES=n`) removes this.
- **Secure Boot (milestone 10).** No conflict with forced confidentiality
  (section 3).

## 11. Smaller points

- **`DEFAULT_MMAP_MIN_ADDR`.** It is 4096. SELinux is built in with
  `LSM_MMAP_MIN_ADDR=65536`, but the SELinux check for the range from 4096
  to 65535 is an AVC permission (`security/selinux/hooks.c` lines 4119 to
  4127), and no policy is loaded. So the low 64 KiB are protected only after
  #54 writes `vm.mmap_min_addr`. The Kconfig help says 65536 "is reasonable
  and should cause no problems" on x86 (`mm/Kconfig` lines 735 to 737). Fact;
  setting it in Kconfig is judgement.
- **`SECURITY_DMESG_RESTRICT`.** A Kconfig option for `kernel.dmesg_restrict`
  (`security/Kconfig` lines 10 to 20). Talos and COS set it.
- **`perf_event_paranoid=3`.** Mainline documents levels -1 to 2 only
  (`Documentation/admin-guide/sysctl/kernel.rst` line 968 and after),
  and every check tests `> 1` or lower (`include/linux/perf_event.h` lines
  1799 to 1814, `kernel/events/core.c` line 14636). Level 3 is a Debian and
  Android patch. `PERF_EVENTS` cannot be turned off, because KVM selects it
  (`arch/x86/kvm/Kconfig` line 38). The jailed Firecracker cannot call
  `perf_event_open` (section 1).
- **SELinux.** Built in and first in the boot log's `lsm=` line, with no
  policy. It adds hooks and per-object data for nothing. Judgement: turn off
  in #29.
- **Logging.** Firecracker recommends `quiet loglevel=1` on the Host
  command line, because console output slowed snapshot restore
  (`docs/prod-host-setup.md` lines 58 to 67). The Host uses `console=ttyS0`
  for the health line. Judgement: revisit when snapshots arrive (#81).

## Sources

Linux 6.18.67 (read in the build machine tree; links pinned to the tag):

- `security/lockdown/lockdown.c`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/security/lockdown/lockdown.c?h=v6.18.67
- `include/linux/security.h`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/include/linux/security.h?h=v6.18.67
- `kernel/events/core.c`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/events/core.c?h=v6.18.67
- `arch/x86/kernel/msr.c`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/msr.c?h=v6.18.67
- `drivers/iommu/Kconfig`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/iommu/Kconfig?h=v6.18.67
- `drivers/iommu/iommu.c`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/iommu/iommu.c?h=v6.18.67
- `drivers/iommu/dma-iommu.c`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/iommu/dma-iommu.c?h=v6.18.67
- `Documentation/arch/x86/iommu.rst`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/arch/x86/iommu.rst?h=v6.18.67
- `Documentation/admin-guide/thunderbolt.rst`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/thunderbolt.rst?h=v6.18.67
- `drivers/thunderbolt/nhi.c`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/thunderbolt/nhi.c?h=v6.18.67
- `drivers/firmware/efi/Kconfig`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/firmware/efi/Kconfig?h=v6.18.67
- `drivers/firmware/efi/libstub/pci.c`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/firmware/efi/libstub/pci.c?h=v6.18.67
- `drivers/acpi/tables.c`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/acpi/tables.c?h=v6.18.67
- `init/main.c`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/init/main.c?h=v6.18.67
- `arch/x86/kernel/setup.c`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/setup.c?h=v6.18.67
- `drivers/watchdog/Kconfig`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/watchdog/Kconfig?h=v6.18.67
- `drivers/i2c/busses/i2c-i801.c`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/i2c/busses/i2c-i801.c?h=v6.18.67
- `security/Kconfig.hardening`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/security/Kconfig.hardening?h=v6.18.67
- `mm/page_alloc.c`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/mm/page_alloc.c?h=v6.18.67
- `mm/mm_init.c`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/mm/mm_init.c?h=v6.18.67
- `mm/Kconfig`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/mm/Kconfig?h=v6.18.67
- `lib/Kconfig.debug`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/lib/Kconfig.debug?h=v6.18.67
- `arch/x86/kernel/cpu/bugs.c`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/cpu/bugs.c?h=v6.18.67
- `arch/x86/kernel/cpu/microcode/intel-ucode-defs.h`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/cpu/microcode/intel-ucode-defs.h?h=v6.18.67
- `Documentation/admin-guide/hw-vuln/`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln?h=v6.18.67
- `arch/x86/kvm/Kconfig`, `arch/x86/kvm/i8254.c`, `arch/x86/kvm/x86.c`, `arch/x86/kvm/pmu.c`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm?h=v6.18.67
- `kernel/configs/hardening.config`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/configs/hardening.config?h=v6.18.67

Firecracker v1.18.0:

- `docs/prod-host-setup.md`: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/prod-host-setup.md
- `docs/hugepages.md`: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/hugepages.md
- `docs/api_requests/block-io-engine.md`: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/api_requests/block-io-engine.md
- `resources/seccomp/x86_64-unknown-linux-musl.json`: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/resources/seccomp/x86_64-unknown-linux-musl.json
- `src/jailer/src/env.rs`: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/jailer/src/env.rs
- `src/vmm/src/persist.rs`: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/persist.rs
- `src/vmm/src/cpu_config/x86_64/cpuid/intel/normalize.rs`: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/cpu_config/x86_64/cpuid/intel/normalize.rs
- `src/vmm/src/devices/virtio/block/virtio/io/async_io.rs`: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/devices/virtio/block/virtio/io/async_io.rs
- `tools/devtool`: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/tools/devtool

Other Host OSes:

- Bottlerocket kernel kit, `config-bottlerocket` (6.18): https://github.com/bottlerocket-os/bottlerocket-kernel-kit/blob/bb57dd7d9bbc0b9a6f0837c8de8fec6aa04d86cb/packages/kernel-6.18-shared-configs/config-bottlerocket
- Bottlerocket resolved config: https://github.com/bottlerocket-os/bottlerocket-kernel-kit/blob/bb57dd7d9bbc0b9a6f0837c8de8fec6aa04d86cb/packages/kernel-6.18/config-full-bottlerocket-x86_64-on-x86_64
- Bottlerocket `SECURITY_GUIDANCE.md`: https://github.com/bottlerocket-os/bottlerocket/blob/c4b09d5398d618e8881a3c423894086aa5b9a7b3/SECURITY_GUIDANCE.md
- Talos kernel config: https://github.com/siderolabs/pkgs/blob/f62f40e7aa9def07f43bc5204ee8de1fcc032816/kernel/build/config-amd64
- Talos `kspp.go`: https://github.com/siderolabs/talos/blob/bde9450fd354d9422b936cb7cdac3a5e37d22a89/pkg/kernel/kspp/kspp.go
- Talos `kernel.go`: https://github.com/siderolabs/talos/blob/bde9450fd354d9422b936cb7cdac3a5e37d22a89/pkg/machinery/kernel/kernel.go
- Flatcar `commonconfig-6.18`: https://github.com/flatcar/scripts/blob/ab7e936b7fbe679fd9847ae13e00db00b6be2d6d/sdk_container/src/third_party/coreos-overlay/sys-kernel/coreos-modules/files/commonconfig-6.18
- Google COS `lakitu_defconfig` (cos-6.18): https://cos.googlesource.com/third_party/kernel/+/d02d0f129a92296bb8c140f5469c64e90811f514/arch/x86/configs/lakitu_defconfig
- Kata Containers VM templating: https://github.com/kata-containers/kata-containers/blob/a69eaa65b9f4ef12621c409f787cf864b66c5d9a/docs/how-to/what-is-vm-templating-and-how-do-I-use-it.md

Commits, mailing lists and other primary sources:

- `6471384af2a6`, init_on_alloc and init_on_free: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=6471384af2a6530696fc0203bafe4de41a23c9ef
- `e61abd449068`, page freeing with init_on_free: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=e61abd449068
- `82c3cefb9f16`, no lazy flush for untrusted devices: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=82c3cefb9f16
- `c208916fe6c7`, DMA strictness as a domain type: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=c208916fe6c7
- `4444f8541dad`, EFI_DISABLE_PCI_DMA: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=4444f8541dad
- `d4ccd54d28d3`, oops_limit: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=d4ccd54d28d3
- `39218ff4c625`, kernel stack offset: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=39218ff4c625
- Mel Gorman, HARDENED_USERCOPY cost (2025-01-23): https://www.mail-archive.com/linux-hardening@vger.kernel.org/msg07100.html
- Arch Linux bug FS#66076: https://bugs.archlinux.org/task/66076 and https://bugzilla.kernel.org/show_bug.cgi?id=206789
- KSPP Recommended Settings: https://kspp.github.io/Recommended_Settings
- LWN, "Lockdown as a security module" (2019): https://lwn.net/Articles/791863/

Project documents: PR #82, PR #75 (ADR 0010 and
`docs/research/vm-density-and-overcommit.md`), issues #29, #45, #54, #58,
#76, #79, #80, #81, #84, and `docs/research/kernel-cmdline-kvm-cgroups.md`.
