# Kernel command line, KVM and cgroup options for the host

Date: 2026-12-14. Issue #36. Decisions 24, 26 and 27 in PLAN.md.

## Question

Issue #36 plans a built-in command line (`CONFIG_CMDLINE_OVERRIDE`), KVM
built in, and the cgroup options the jailer needs. Is that plan right for
Linux 6.18 and Firecracker 1.18.0? What else belongs on the command line and
in the KVM and cgroup fragments, and what belongs in the hardening fragment
(#45) instead?

All kernel facts were checked in the Linux 6.18.67 source tree (the tree that
`scripts/resolve-kernel-config` extracts on the build machine) and in the
resolved `qemu-test` config made from today's fragments. Firecracker facts
were checked in the v1.18.0 tag (commit `eaf83bb7`).

## Summary of recommendations

Note: #36 took these recommendations with two changes. It puts `noinitrd`
on the command line now, not in milestone 10, because it costs nothing. It
also adds the rule `# CONFIG_CGROUP_DEBUG is not set`, which the rules block
below leaves out. `os/kernel/rules.txt` and the fragments are the current
state; this note is the research as it was written.

| Option | Set to | Where | Why |
|---|---|---|---|
| `CONFIG_CMDLINE_BOOL`, `CONFIG_CMDLINE_OVERRIDE` | `y` | #36 (Board fragment, rule) | As planned. The firmware's load options are ignored, with one small gap (Q1) |
| `CONFIG_CMDLINE` | `"console=ttyS0 kvm_intel.nested=0"` | #36 (Board fragment) | As planned. Nothing else is needed on the line now |
| `CONFIG_BOOT_CONFIG` | not set (rule) | #36 | Bootconfig is a second way to add kernel parameters |
| `CONFIG_KVM`, `CONFIG_KVM_INTEL` | `y` | #36 | As planned. Built in, `nested` cannot be changed after boot |
| `CONFIG_KVM_IOAPIC` | `y` (rule) | #36 | New option, default `y`. Firecracker needs the in-kernel IOAPIC, PIC and PIT |
| `CONFIG_KVM_AMD` | not set | #36 | Intel only (the laptop and the Proxmox test VM are Intel) |
| `CONFIG_KVM_SMM` | not set | #36 | Default `y`. A guest can send itself an SMI and reach this code. Firecracker never uses SMM |
| `CONFIG_KVM_HYPERV` | not set | #36 | Default `y`. Firecracker does not use Hyper-V emulation |
| `CONFIG_KVM_XEN` | not set (rule) | #36 | Default `n` already. The rule keeps it off |
| `CONFIG_CPU_MITIGATIONS`, `CONFIG_MITIGATION_VMSCAPE` | `y` (rule) | #36 | VMSCAPE appears only with KVM. It protects the Firecracker process from its guest |
| `CONFIG_MEMCG` | `y` | #36 | Off today. Needed for `memory.max` |
| `CONFIG_CPUSETS`, `CONFIG_CGROUP_PIDS` | `y` | #36 | Already `y` from the x86 default config; the fragment pins them |
| `CONFIG_MEMCG_V1`, `CONFIG_CPUSETS_V1` | not set | #36 | Keep cgroup v2 only. Both default to `n` |
| `CONFIG_CGROUP_DEBUG` | not set | #36 | The x86 default config turns it on |
| `kvm.nx_huge_pages`, `kvm_intel.vmentry_l1d_flush`, `kvm.enable_vmware_backdoor` | leave the default | none | The defaults are already the safe values |
| `mitigations=` | leave the default (`auto`) | none | `auto,nosmt` turns SMT off and contradicts decision 26 |
| `INIT_ON_ALLOC_DEFAULT_ON`, `INIT_ON_FREE_DEFAULT_ON`, `SLAB_MERGE_DEFAULT=n`, `RANDOMIZE_KSTACK_OFFSET_DEFAULT`, `LEGACY_VSYSCALL_NONE`, `INTEL_IOMMU_DEFAULT_ON`, `IOMMU_DEFAULT_DMA_STRICT`, `EFI_DISABLE_PCI_DMA`, lockdown, module signing | Kconfig, not the command line | #45 | Each has a Kconfig option in 6.18, so no command line token is needed |
| `EFI_HANDOVER_PROTOCOL`, `EFI_MIXED` | not set | #45 | Only boot loaders use them; we have none |
| `page_alloc.shuffle=1` | on the line | #45 (every Board's line) | No Kconfig option turns it on by default |
| `noinitrd` | on the line | milestone 10 | Stops the EFI stub from loading an extra initrd. Matters once Secure Boot is on |
| `CONFIG_BLK_DEV_THROTTLING`, `CONFIG_CFS_BANDWIDTH`, `CONFIG_PSI` | decide later | M2 or M4 | Only needed if we write `io.max`, `cpu.max` or read pressure files |
| Boot entry load options are empty | a check | M1b or M7 | The early microcode loader still reads them (Q1) |

So the fragments for #36 would be:

```
# os/board/qemu-test/linux.config
CONFIG_CMDLINE_BOOL=y
CONFIG_CMDLINE_OVERRIDE=y
CONFIG_CMDLINE="console=ttyS0 kvm_intel.nested=0"

# os/kernel/kvm.config
CONFIG_KVM=y
CONFIG_KVM_INTEL=y
# CONFIG_KVM_AMD is not set
# CONFIG_KVM_SMM is not set
# CONFIG_KVM_HYPERV is not set
# CONFIG_KVM_XEN is not set

# os/kernel/cgroups.config
CONFIG_MEMCG=y
CONFIG_CPUSETS=y
CONFIG_CGROUP_PIDS=y
# CONFIG_MEMCG_V1 is not set
# CONFIG_CPUSETS_V1 is not set
# CONFIG_CGROUP_DEBUG is not set
```

and the new lines in `os/kernel/rules.txt`:

```
CONFIG_CMDLINE_BOOL=y
CONFIG_CMDLINE_OVERRIDE=y
# CONFIG_BOOT_CONFIG is not set
CONFIG_KVM=y
CONFIG_KVM_INTEL=y
CONFIG_KVM_IOAPIC=y
# CONFIG_KVM_AMD is not set
# CONFIG_KVM_SMM is not set
# CONFIG_KVM_HYPERV is not set
# CONFIG_KVM_XEN is not set
CONFIG_CPU_MITIGATIONS=y
CONFIG_MITIGATION_VMSCAPE=y
CONFIG_MEMCG=y
CONFIG_CPUSETS=y
CONFIG_CGROUP_PIDS=y
# CONFIG_MEMCG_V1 is not set
# CONFIG_CPUSETS_V1 is not set
```

The Board fragment line `CONFIG_CMDLINE="..."` is already checked exactly by
`scripts/check-kernel-config`, because every fragment line must be in the
final config. So the content of the line is enforced per Board, even though
`rules.txt` does not name it.

## 1. The built-in command line on an EFI-stub kernel

### What `CONFIG_CMDLINE_OVERRIDE` does on x86 in 6.18

On x86 there are only three options: `CMDLINE_BOOL`, `CMDLINE` and
`CMDLINE_OVERRIDE` (arch/x86/Kconfig, lines 2266, 2282 and 2299).
`CMDLINE_EXTEND` and `CMDLINE_FORCE` exist only on other architectures.
`CMDLINE_OVERRIDE` needs a non-empty `CMDLINE`:

```
config CMDLINE_OVERRIDE
	bool "Built-in command line overrides boot loader arguments"
	depends on CMDLINE_BOOL && CMDLINE != ""
```

The firmware gives the command line to the EFI stub as the image's
`LoadOptions` (the optional data of the `Boot####` entry). Four places use
it. With `CMDLINE_OVERRIDE=y`:

1. The stub's own options (`efi=`, `nokaslr`, `noinitrd`, `quiet`,
   `mem_encrypt=`): the x86 stub parses `CONFIG_CMDLINE` and skips the load
   options (`x86-stub.c` lines 857 to 871). So `efi=no_disable_early_pci_dma`
   or `nokaslr` from the firmware has no effect.
2. `initrd=` from the load options: `handle_cmdline_files()` uses only the
   built-in line when `CMDLINE_OVERRIDE` is set (`file.c` lines 198 to 226).
3. The kernel proper: `setup_arch()` copies the built-in line over
   `boot_command_line` (`setup.c` lines 915 to 926). `/proc/cmdline`, all
   `early_param` and `__setup` handlers, and module parameters such as
   `kvm_intel.nested` see only the built-in line.
4. The early microcode loader: **this one is not covered.** See below.

### The gap: the early microcode loader reads the firmware's line

The stub always copies the load options into `boot_params.cmd_line_ptr`,
whatever the config (`efi_allocate_bootparams()` in `x86-stub.c` lines 437
to 444). The kernel then copies that line into `boot_command_line` in
`copy_bootdata()` and calls `load_ucode_bsp()` right after
(`head64.c` lines 281 to 286). That happens before `setup_arch()` replaces
the line. `load_ucode_bsp()` looks for `dis_ucode_ldr` and
`microcode=dis_ucode_ldr` (`microcode/core.c`, `early_parse_cmdline()`).
The helper it uses checks the firmware's line first and the built-in line
only as a fallback (`arch/x86/lib/cmdline.c` lines 208 to 235).

Example: a `Boot####` entry with the optional data `dis_ucode_ldr` boots our
EFI file with no early microcode update, even with `CMDLINE_OVERRIDE=y`.
`/proc/cmdline` will not show it.

Who can do this? Anyone who can write EFI variables: someone at the firmware
setup screen, or root on the Host (the update flow writes `BootNext`, so
`efivarfs` is in use). Both can already do worse while Secure Boot is off.
But it is a quiet way to keep the Host weaker across reboots. Two cheap
checks close it, for later milestones:

- create every `Boot####` entry with empty optional data, and
- have the health check compare the microcode revision in `/proc/cpuinfo`
  with the one built in (PLAN.md open question 2 already asks for this
  check), or check that the current boot entry has no optional data.

I found no other code that reads the firmware's line before the override on
an Intel host. `cpu_parse_early_param()` (for `clearcpuid=`, `noxsave` and
others) runs in `early_cpu_init()`, after the override.

### Other ways to change the boot-time line

- **Bootconfig.** `CONFIG_BOOT_CONFIG` reads extra parameters from data
  appended to the initrd, or embedded with `BOOT_CONFIG_EMBED`. Without
  `BOOT_CONFIG_FORCE` it acts only when `bootconfig` is on the command line
  (`init/main.c` lines 391 to 400). It is off today. Forbid it in
  `rules.txt` so it stays off.
- **An extra initrd.** `CMDLINE_OVERRIDE` stops `initrd=` from the load
  options. It does not stop the `LINUX_EFI_INITRD_MEDIA_GUID` device path
  (`efi_load_initrd()`, `efi-stub-helper.c` lines 608 to 640). An EFI
  program that runs before us (a chain loader such as shim or GRUB) can
  offer an initrd that way. The kernel unpacks it on top of our built-in
  initramfs (`init/initramfs.c` lines 718 to 733), so it can replace `/init`.
  `CONFIG_INITRAMFS_FORCE` would ignore it, but it depends on
  `CMDLINE_EXTEND || CMDLINE_FORCE`, which x86 does not have (`usr/Kconfig`
  line 25). The x86 way is the stub option `noinitrd` in the built-in line:
  the stub then loads no initrd at all (`efi-stub-helper.c` line 617). Our
  initramfs is built in, so `noinitrd` costs nothing. It matters only once
  Secure Boot is on (milestone 10), because until then anyone with firmware
  access can boot any program anyway. The same applies to the deprecated
  EFI handover entry point (`CONFIG_EFI_HANDOVER_PROTOCOL`, default `y`),
  which lets a boot loader pass its own `boot_params` with a ramdisk. We
  have no boot loader, so #45 can turn it off together with `EFI_MIXED`.
  Check that the boot test (#37) still boots after that.
- **EFI variables.** The 6.18 stub reads only `RandomSeed`,
  `SecureBoot`/`SetupMode`/`MokSBState` and `MemoryOverwriteRequest`
  (`libstub/random.c`, `secureboot.c`, `tpm.c`). None of them is a command
  line. `CONFIG_EFI_CUSTOM_SSDT_OVERLAYS` (on today) loads an ACPI table from
  an EFI variable, but only if `efivar_ssdt=` is on the command line, which
  we control.
- **`efi=` options.** With the override, the stub and the kernel see only
  the built-in `efi=` value, so none can be added at boot.

### Is there a better mechanism?

No. A UKI `.cmdline` section is read by systemd-stub, a separate EFI
program; the kernel's own stub has no such section. It would add a program
to the boot chain and give us nothing that `CMDLINE_OVERRIDE` does not. I did
not check systemd-stub's own rules for load options. Mainline today
(7.4-rc7) still has the same three x86 options, so there is no newer kernel
mechanism to move to.

### Recommendation

Set the three options as #36 plans. Add `# CONFIG_BOOT_CONFIG is not set` to
`rules.txt`. Keep `noinitrd` and `EFI_HANDOVER_PROTOCOL=n` in mind for
milestone 10 and #45. Note the microcode gap in decision 24.

## 2. Other parameters for the command line

### Prefer Kconfig

Most hardening parameters have a Kconfig option in 6.18 that sets the same
default. Kconfig is better for us: it is checked by `rules.txt` for every
Board, while the command line is one string per Board. The upstream
fragments `kernel/configs/hardening.config` and
`arch/x86/configs/hardening.config` in the 6.18 tree list most of them.

| Parameter (KSPP or kernel-hardening-checker) | Kconfig in 6.18 | Today | Where |
|---|---|---|---|
| `init_on_alloc=1` | `INIT_ON_ALLOC_DEFAULT_ON=y` | off | #45 |
| `init_on_free=1` | `INIT_ON_FREE_DEFAULT_ON=y` | off | #45 |
| `slab_nomerge` | `# CONFIG_SLAB_MERGE_DEFAULT is not set` | merging on | #45 |
| `randomize_kstack_offset=on` | `RANDOMIZE_KSTACK_OFFSET_DEFAULT=y` | off | #45 |
| `vsyscall=none` | `LEGACY_VSYSCALL_NONE=y` or `# CONFIG_X86_VSYSCALL_EMULATION is not set` | xonly | #45 |
| `ia32_emulation=0` | `# CONFIG_IA32_EMULATION is not set` | on | #45 |
| `intel_iommu=on` | `INTEL_IOMMU_DEFAULT_ON=y` | **off**: `x86_64_defconfig` line 232 turns it off | #45 |
| `iommu.strict=1 iommu.passthrough=0` | `IOMMU_DEFAULT_DMA_STRICT=y` | lazy | #45 |
| `efi=disable_early_pci_dma` | `EFI_DISABLE_PCI_DMA=y` | off | #45, test on the Dell (the help text warns that some hardware fails) |
| `lockdown=confidentiality` | `SECURITY_LOCKDOWN_LSM=y`, `LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY=y` | off | #45 |
| `module.sig_enforce=1` | `MODULE_SIG_FORCE=y`, or `# CONFIG_MODULES is not set` | modules on, unsigned | #45 or #29 |
| `debugfs=off` | `# CONFIG_DEBUG_FS is not set` | on | #45 or #29 |
| `hardened_usercopy=1` | `HARDENED_USERCOPY=y` | off | #45 |
| `kfence.sample_interval=100` | `KFENCE_SAMPLE_INTERVAL=100` | not checked | #29 |
| `tsx=off` | `X86_INTEL_TSX_MODE_OFF=y` | already `y` | none |
| `proc_mem.force_override=never` | `PROC_MEM_NO_FORCE=y` | not checked | #29 |

The IOMMU matters on the laptop: the network adapter sits on the
Thunderbolt 3 port, and Thunderbolt devices can do DMA.

Parameters with no Kconfig default:

- `page_alloc.shuffle=1`. `SHUFFLE_PAGE_ALLOCATOR=y` only makes shuffling
  possible; it stays off unless this parameter is given (`mm/Kconfig`
  line 280). If #45 wants it, it must go on every Board's line.
- `hash_pointers=always`. The default `auto` already hashes pointers unless
  `slab_debug` is on. We do not use `slab_debug`, so skip it.
- `pti=on`. It forces page table isolation even when the CPU says it is not
  affected by Meltdown. Decide in #29 after reading the laptop's
  `/sys/devices/system/cpu/vulnerabilities/meltdown`.
- `cfi=kcfi` needs a Clang build with `CFI_CLANG`. We build with GCC, so it
  does not apply.
- `cgroup_no_v1=all,named` stops all cgroup v1 mounts (see Q4). Optional.

### `mitigations=`

Leave the default. In 6.18 the default is `auto`: every mitigation is on,
SMT stays on (`kernel-parameters.txt` line 3946). The
`mitigations=` value also takes attack vectors
(`hw-vuln/attack_vector_controls.rst`), and the guest-to-host and
guest-to-guest vectors default to on when `CONFIG_KVM` is set
(`kernel/cpu.c` lines 3188 and 3189). So building KVM in is enough; no token
is needed.

KSPP and kernel-hardening-checker ask for `mitigations=auto,nosmt` and
`nosmt` (checker `checks.py` lines 775 and 805). That turns SMT off on CPUs
with L1TF, MDS, TAA or MMIO Stale Data. Decision 26 keeps SMT on and pins
each VM to whole cores. The kernel's L1TF document supports that design: if
only one guest runs on the sibling threads of a core, it "can only attack
[its] own memory and restricted parts of the host memory"
(`hw-vuln/l1tf.rst`, line 213 onwards). Firecracker still recommends turning
SMT off (`prod-host-setup.md` lines 327 to 333). So #29 should record
`nosmt` as a deliberate skip, with decision 26 as the reason.

What is left with SMT on: host work that runs on a VM's core (interrupts,
kernel threads, VM exit handling) shares the core with that guest. The L1TF
document says to use exclusive cpusets and to move interrupts away from the
guests' cores (`l1tf.rst`, sections 2 and 3). For milestone 2 that means a
cpuset partition for the VM cores and `irqaffinity=` set to the Host core's
two threads on each Board's line. Read
`/sys/devices/system/cpu/vulnerabilities/*` on the laptop in milestone 1b to
see which of these issues the i7-9850H has at all.

### Other candidates

- `spec_rstack_overflow=` (SRSO) and `kvm.mitigate_smt_rsb` are for AMD and
  Hygon CPUs only (`cpu/common.c` lines 1295 and 1296). Not needed.
- `quiet loglevel=1`: Firecracker suggests it for speed
  (`prod-host-setup.md` line 58). Our health line is written by user space,
  so it is not affected. Measure before adding it.
- `panic=10` is milestone 7, as planned.

## 3. `kvm_intel.nested=0` and the KVM options

### Nested virtualization

`kvm_intel.nested=0` is still right in 6.18. Nesting is on by default
(`vmx.c` lines 127 and 128: `static bool __read_mostly nested = 1;`), and
there is no Kconfig option to build it out or to change its default:
`vmx/nested.o` is always part of `kvm-intel` (`arch/x86/kvm/Makefile`
lines 17 and 18). The parameter is read-only after boot (mode `0444`), and
with `CONFIG_KVM_INTEL=y` the module cannot be reloaded, so the value from
the built-in line holds until the next boot. The kernel's documentation
spells it `kvm-intel.nested`; dashes and underscores are equal in parameter
names (`kernel/params.c` lines 79 to 95), so `kvm_intel.nested=0` works.

A test can check it after boot: `/sys/module/kvm_intel/parameters/nested`
should read `N`. I did not check whether this file exists when KVM cannot
start (QEMU without VT-x on the Mac).

### Other KVM parameters

| Parameter | Default in 6.18 | Recommendation |
|---|---|---|
| `kvm.nx_huge_pages` | `auto`: on if the CPU has the iTLB multihit bug and mitigations are on (`mmu.c` lines 7467 to 7471) | Leave it. Do not use Firecracker's `never` advice (below) |
| `kvm_intel.vmentry_l1d_flush` | `cond` | Leave it. Revisit only if the laptop shows L1TF as affected |
| `kvm.enable_vmware_backdoor` | `false` (`x86.c` line 164) | Leave it |
| `kvm.mitigate_smt_rsb` | `false`, AMD only | Not needed |
| `kvm.min_timer_period_us` | 200 | Firecracker mentions it for the `kvm-pit` CPU cost (`prod-host-setup.md` lines 177 to 203). Look at it in milestone 2 only if needed |

Firecracker's prod-host-setup suggests `kvm.nx_huge_pages=never` against a
slow `KVM_CREATE_VM` in Linux 6.1 (lines 389 to 462). The cause was a
`cgroup_attach_task_all()` call when KVM started its huge page recovery
thread. In 6.18 that thread is a `vhost_task` started on the first vCPU run
(`mmu.c` lines 7828 to 7854), and `cgroup_attach_task_all` no longer appears
in KVM. The thread is a child of the Firecracker process, so it also lands
in the VM's cgroup. Keep the default.

### KVM Kconfig in 6.18

From `arch/x86/kvm/Kconfig` (6.18.67) and what Firecracker 1.18.0 needs:

| Option | Default | Firecracker needs it? | Set to |
|---|---|---|---|
| `KVM`, `KVM_INTEL` | n | yes | `y`. `KVM_INTEL` selects `X86_FRED`; that is expected |
| `KVM_AMD` | n | no (Intel host) | not set |
| `KVM_IOAPIC` (line 173) | y | yes: Firecracker requires `KVM_CAP_IRQCHIP`, `KVM_CAP_PIT2`, `KVM_CAP_PIT_STATE2` (`src/vmm/src/arch/x86_64/kvm.rs` lines 32 to 45) | `y`, as a rule |
| `KVM_SMM` (line 183) | y | no | not set |
| `KVM_HYPERV` (line 194) | y | no | not set |
| `KVM_XEN` (line 208) | n | no | not set |
| `KVM_SW_PROTECTED_VM`, `KVM_PROVE_MMU`, `KVM_INTEL_PROVE_VE` | n, need `EXPERT` | no | off already, because `EXPERT` is off |
| `X86_SGX_KVM` | n, needs `X86_SGX` | no | off already |
| `KVM_INTEL_TDX` | y if `INTEL_TDX_HOST` | no | off already |
| `KVM_WERROR` | selected by `WERROR` | build only | no change |
| `KVM_MAX_NR_VCPUS` | 1024, range 1024 to 4096 | no | cannot go lower; leave it |

Why `KVM_SMM` off: with it on, a guest can send itself an SMI through its
local APIC, and KVM then emulates SMM entry and `RSM` for it
(`lapic.c` line 1459 calls `kvm_inject_smi()`). With it off,
`kvm_inject_smi()` returns `-ENOTTY` (`smm.h` lines 143 to 162). SMM is used
by guest firmware for UEFI Secure Boot; Firecracker boots Linux directly and
has no firmware. A search for "smm" in `src/vmm/src` at v1.18.0 found
nothing.

Why `KVM_HYPERV` off: Firecracker does not offer Hyper-V features. Its MSR
list says "Firecracker doesn't work with Hyper-V" and leaves those MSRs out
(`src/vmm/src/arch/x86_64/msr.rs` line 322). Inside KVM, a guest reaches the
Hyper-V MSR code only if the VMM put the Hyper-V signature in the guest's
CPUID (`hyperv.c` line 1769), so this is mostly code the Firecracker process
could reach through ioctls. It is still about 3500 lines (`hyperv.c` and `vmx/hyperv*.c`) that we do not need.

Both changes must be proven by milestone 2: a VM must start and run.

Firecracker's own host documents name no host Kconfig options. Its kernel
policy lists 6.18 as a supported host kernel since Firecracker 1.16.0
(`docs/kernel-policy.md` line 30). The configs in `resources/guest_configs`
are for guests only.

### VMSCAPE

`CONFIG_MITIGATION_VMSCAPE` (arch/x86/Kconfig line 2709) depends on `KVM`
and defaults to `y`, so it appears when #36 turns KVM on. VMSCAPE (2025) lets
a guest steer branch prediction in the host's user-space VMM, here the
Firecracker process (`hw-vuln/vmscape.rst`). Require it in `rules.txt`
together with `CONFIG_CPU_MITIGATIONS=y`. Whether the i7-9850H is affected
can be read from `/sys/devices/system/cpu/vulnerabilities/vmscape` in
milestone 1b.

## 4. cgroup v2 options for the jailer

### What the jailer writes

The jailer has no fixed list of controllers. For each `--cgroup FILE=VALUE`
it takes the controller name from the part before the first dot, checks that
the name is in `cgroup.controllers` of the cgroup2 mount, writes
`+controller` into `cgroup.subtree_control` of every parent, and writes the
value (`src/jailer/src/cgroup.rs` lines 384 to 402 and 442 to 452). It finds
the cgroup2 mount in `/proc/mounts` (lines 35 to 90). It does not use BPF,
and it has no device control: it makes `/dev/kvm`, `/dev/net/tun`,
`/dev/urandom` (and `/dev/userfaultfd` when present) with `mknod` inside the
chroot and gives them to the VM's uid (`src/jailer/src/env.rs` lines 702 to
727).

So the Kconfig options follow from the files we pass. Milestone 2 plans
`cpuset.cpus`, `cpuset.mems` and `memory.max`.

| File we write | Controller | Kconfig in 6.18 | Today |
|---|---|---|---|
| `cpuset.cpus`, `cpuset.mems`, `cpuset.cpus.partition` | cpuset | `CPUSETS` (init/Kconfig line 1254) | `y` |
| `memory.max`, `memory.high` | memory | `MEMCG` (line 1034) | **off** |
| `pids.max` | pids | `CGROUP_PIDS` (line 1191) | `y` |
| `cpu.weight` | cpu | `CGROUP_SCHED` and `FAIR_GROUP_SCHED` | `y` |
| `cpu.max` | cpu | also `CFS_BANDWIDTH` (line 1122) | off; not needed with whole-core pinning |
| `io.max` | io | `BLK_CGROUP` and `BLK_DEV_THROTTLING` (block/Kconfig line 106) | `BLK_CGROUP=y`, throttling off; decide in milestone 4 |
| `*.pressure` | none | `PSI` (line 697) | off; optional |
| `cgroup.freeze`, `cgroup.kill` | core | none: the v2 freezer is always built (`kernel/cgroup/Makefile`) | always there |

I also recommend `pids.max` for each VM in milestone 2. A Firecracker process
taken over by a guest could otherwise fork until the Host runs out of
processes. Guest memory and most KVM allocations are charged to the
Firecracker process's memory cgroup, so `memory.max` covers both.

### Device control and BPF

cgroup v2 has no devices controller; device rules are BPF programs, which
need `CGROUP_BPF` and `BPF_SYSCALL` (`init/Kconfig` line 1308). The jailer
does not use them, and both are off today. Keep them off; #45 can forbid
`BPF_SYSCALL`. `CGROUP_DEVICE=y` (from the x86 default config) is the v1
device controller only; it does nothing for us. #45 can turn it off together
with the other v1-only controllers (`CGROUP_FREEZER`, `CGROUP_NET_CLASSID`,
`CGROUP_NET_PRIO`).

### Keeping v2 only

`MEMCG_V1` (line 1057) and `CPUSETS_V1` (line 1266) exist in 6.18 and
default to `n`. Put them in the fragment as "not set" so they stay off. The
cgroup v1 core cannot be built out: `cgroup-v1.o` is always built
(`kernel/cgroup/Makefile` line 2). If we want no v1 hierarchy at all,
`cgroup_no_v1=all,named` on the command line does it
(`kernel-parameters.txt` line 743). User namespaces are off on the Host
(`CONFIG_USER_NS` is not set), so only root could mount v1 anyway. This is
optional.

`CGROUP_DEBUG=y` comes from `x86_64_defconfig` (line 26). It depends on
`DEBUG_KERNEL` and adds a debug controller with unstable interfaces. Turn it
off in `cgroups.config`.

`CGROUP_FAVOR_DYNMODS` is not needed: the 6.1 slowdown that it worked around
does not happen in 6.18 (see Q3).

### Firecracker's host recommendations that touch Kconfig

- Swap: "disable swap" (`prod-host-setup.md` lines 274 to 286). The Host runs
  from RAM with no swap device. `CONFIG_SWAP=y` today; #45 may turn it off.
- KSM: "disable Kernel Samepage Merging" (lines 335 to 341). `CONFIG_KSM` is
  off today. #45 can add `# CONFIG_KSM is not set` as a rule.
- Transparent huge pages: Firecracker says nothing. `CONFIG_TRANSPARENT_HUGEPAGE`
  is off today.
- Not part of #36, but milestone 2 needs `CONFIG_TUN` (off today).
  Firecracker needs `/dev/net/tun`.

## 5. Newer options and renames, 2025 to 2026

- **Attack vector controls** (in the 6.18 docs): `mitigations=auto,no_user_user` style
  values. Not needed: the defaults already mitigate guest-to-host and
  guest-to-guest when KVM is built in.
- **`CONFIG_MITIGATION_VMSCAPE`** (2025): see Q3. Require it.
- **`CONFIG_KVM_IOAPIC`**: a separate switch for the in-kernel IOAPIC, PIC
  and PIT in the 6.18 tree. I did not check in which release it first
  appeared. Firecracker needs it on.
- **`CONFIG_KSTACK_ERASE`** replaced `GCC_PLUGIN_STACKLEAK` in 6.17 (KSPP
  page). For #45.
- **Address Space Isolation (ASI)**, Google's work to unmap other VMs' and
  the host's memory while a guest runs: **not merged.** There is no ASI
  option in 6.18.67, and none in mainline `arch/x86/Kconfig` on 2026-12-14
  (7.4-rc7). Nothing to plan for.
- Nothing in #36 is renamed between 6.12 and 6.18.

## Sources

Linux 6.18.67 (all `?h=v6.18.67`, base URL
`https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/`):

- `arch/x86/Kconfig`, lines 1940 (`EFI_HANDOVER_PROTOCOL`), 1957 (`EFI_MIXED`), 2266 to 2306 (`CMDLINE_*`), 2709 (`MITIGATION_VMSCAPE`): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/Kconfig?h=v6.18.67#n2266
- `arch/x86/kernel/setup.c`, lines 915 to 926: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/setup.c?h=v6.18.67#n915
- `arch/x86/kernel/head64.c`, lines 194 to 210 and 281 to 286: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/head64.c?h=v6.18.67#n194
- `arch/x86/kernel/cpu/microcode/core.c`, `early_parse_cmdline()`, lines 139 to 165: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/cpu/microcode/core.c?h=v6.18.67#n139
- `arch/x86/lib/cmdline.c`, lines 208 to 235: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/lib/cmdline.c?h=v6.18.67#n208
- `drivers/firmware/efi/libstub/x86-stub.c`, lines 437 to 444, 857 to 871, 884 to 893: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/firmware/efi/libstub/x86-stub.c?h=v6.18.67#n857
- `drivers/firmware/efi/libstub/file.c`, lines 198 to 226: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/firmware/efi/libstub/file.c?h=v6.18.67#n198
- `drivers/firmware/efi/libstub/efi-stub-helper.c`, lines 78 (`noinitrd`), 329 (`efi_convert_cmdline`), 586 to 640 (`efi_load_initrd`): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/firmware/efi/libstub/efi-stub-helper.c?h=v6.18.67#n608
- `drivers/firmware/efi/Kconfig`, line 197 (`EFI_DISABLE_PCI_DMA`): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/firmware/efi/Kconfig?h=v6.18.67#n197
- `init/initramfs.c`, lines 718 to 733: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/init/initramfs.c?h=v6.18.67#n718
- `init/main.c`, lines 391 to 400 (bootconfig): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/init/main.c?h=v6.18.67#n391
- `init/Kconfig`, lines 697 (`PSI`), 1034 to 1335 (cgroup options), 1479 to 1513 (`BOOT_CONFIG*`): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/init/Kconfig?h=v6.18.67#n1034
- `usr/Kconfig`, line 25 (`INITRAMFS_FORCE`): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/usr/Kconfig?h=v6.18.67#n25
- `block/Kconfig`, line 106: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/block/Kconfig?h=v6.18.67#n106
- `kernel/cgroup/Makefile`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/cgroup/Makefile?h=v6.18.67
- `kernel/cpu.c`, lines 3188 and 3189: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/cpu.c?h=v6.18.67#n3188
- `kernel/params.c`, lines 79 to 95: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/params.c?h=v6.18.67#n79
- `arch/x86/kvm/Kconfig`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/Kconfig?h=v6.18.67
- `arch/x86/kvm/Makefile`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/Makefile?h=v6.18.67
- `arch/x86/kvm/vmx/vmx.c`, lines 127 and 128: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/vmx/vmx.c?h=v6.18.67#n127
- `arch/x86/kvm/x86.c`, lines 164 to 190: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/x86.c?h=v6.18.67#n164
- `arch/x86/kvm/mmu/mmu.c`, lines 87, 7467 to 7471, 7828 to 7854: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/mmu/mmu.c?h=v6.18.67#n7828
- `arch/x86/kvm/lapic.c`, line 1459, and `arch/x86/kvm/smm.h`, lines 143 to 162: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/smm.h?h=v6.18.67#n143
- `arch/x86/kvm/hyperv.c`, line 1769: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/hyperv.c?h=v6.18.67#n1765
- `arch/x86/kernel/cpu/common.c`, lines 1295 and 1296: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/cpu/common.c?h=v6.18.67#n1295
- `arch/x86/configs/x86_64_defconfig`, lines 26 and 232: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/configs/x86_64_defconfig?h=v6.18.67
- `kernel/configs/hardening.config` and `arch/x86/configs/hardening.config`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/configs/hardening.config?h=v6.18.67
- `mm/Kconfig`, line 280 (`SHUFFLE_PAGE_ALLOCATOR`): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/mm/Kconfig?h=v6.18.67#n280
- `Documentation/admin-guide/kernel-parameters.txt`, lines 743, 3047, 3187, 3197, 3946: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/kernel-parameters.txt?h=v6.18.67#n3946
- `Documentation/admin-guide/hw-vuln/attack_vector_controls.rst`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/attack_vector_controls.rst?h=v6.18.67
- `Documentation/admin-guide/hw-vuln/l1tf.rst`, line 213: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/l1tf.rst?h=v6.18.67#n213
- `Documentation/admin-guide/hw-vuln/vmscape.rst`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/vmscape.rst?h=v6.18.67
- `Documentation/admin-guide/hw-vuln/cross-thread-rsb.rst`: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/cross-thread-rsb.rst?h=v6.18.67
- Mainline `arch/x86/Kconfig` (7.4-rc7, read 2026-12-14, no ASI option): https://github.com/torvalds/linux/blob/master/arch/x86/Kconfig

Firecracker v1.18.0:

- `docs/prod-host-setup.md`, lines 58, 177 to 203, 274 to 286, 327 to 341, 389 to 462: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/prod-host-setup.md
- `docs/kernel-policy.md`, line 30: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/kernel-policy.md#L30
- `docs/jailer.md`, lines 39 to 74: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/jailer.md#L39-L74
- `src/jailer/src/cgroup.rs`, lines 35 to 90, 384 to 402, 442 to 452: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/jailer/src/cgroup.rs#L384-L452
- `src/jailer/src/env.rs`, lines 702 to 727: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/jailer/src/env.rs#L702-L727
- `src/vmm/src/arch/x86_64/kvm.rs`, lines 32 to 45: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/arch/x86_64/kvm.rs#L32-L45
- `src/vmm/src/arch/x86_64/msr.rs`, line 322: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/arch/x86_64/msr.rs#L322

Hardening lists:

- KSPP Recommended Settings, "kernel command line options" and "x86_64" sections: https://kspp.github.io/Recommended_Settings
- kernel-hardening-checker at commit `b2acfd4f` (2026-09-19), `checks.py` lines 646 to 840: https://github.com/a13xp0p0v/kernel-hardening-checker/blob/b2acfd4f8fba4e91996224b29c992cf83be30904/kernel_hardening_checker/checks.py#L646-L840
