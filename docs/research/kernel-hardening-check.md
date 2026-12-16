# kernel-hardening-checker on the Host kernel

Date: 2026-12-16. Issue #29.

## How it ran

- Tool: [kernel-hardening-checker](https://github.com/a13xp0p0v/kernel-hardening-checker)
  0.6.17.1, commit `b2acfd4f8fba4e91996224b29c992cf83be30904` (2026-09-19).
  It has no releases; the commit is the pin.
- Input: the resolved config of each Board from `make kernel-config`
  (Linux 6.18.67, main at `f992664`), its `CONFIG_CMDLINE` as the command
  line, and the 23 sysctls that fenice-init writes (`internal/boot/sysctl.go`)
  as the sysctl file. The Host has no shell, so there is no `sysctl -a`
  output; a sysctl that fenice-init does not write shows as "is not found",
  and this note gives the kernel default for each.
- Command, on the Mac:

  ```
  kernel-hardening-checker -c dell-precision-5540.config -l dell.cmdline -s host.sysctl
  ```

- Result: 265 OK, 101 FAIL, the same 101 for `dell-precision-5540` and
  `qemu-test`.

Kernel facts were read in the 6.18.67 tree on the build machine. Each
decision is **adopt** (a fragment change, with a rule and a proof or a
`NoProof` reason, ADR 0011), **skip** (with the reason), **already** (the
Host already has it another way) or **decide** (a choice for the owner,
listed first).

## Choices for the owner

The owner took each proposal on 2026-12-16.

| Item | Decision | Why it was a choice |
|---|---|---|
| `kernel.yama.ptrace_scope` 3 (we write 2) | adopt | 3 refuses ptrace to everyone, root too, until reboot. No debugger or `strace` on the Host, ever. Nothing on the Host needs ptrace; Firecracker's seccomp filter has no ptrace either. A proof: ptrace attach as root gives EPERM (at 2 root can attach). |
| `CONFIG_COREDUMP` off | adopt | A core dump of Firecracker holds guest memory. With it off, no process can write one. Cost: no core dump for debugging a crash on the Host. `fs.suid_dumpable` stays (it is in `fs/exec.c`). Proof: `/proc/sys/kernel/core_pattern` is gone (it is in `fs/coredump.c`). |
| `pti=on` | decide after #84 | The i7-9850H (stepping 13) is not affected by Meltdown, so the kernel leaves PTI off. Forcing it on hides the kernel's address from prefetch side channels (EntryBleed), at a cost on every system call and VM exit. Measure in #84 first. |
| `CONFIG_DEBUG_VIRTUAL`, `CONFIG_PAGE_TABLE_CHECK` (+ `_ENFORCED`) | adopt, then measure | Checks at run time that catch memory corruption early. They cost CPU time; #84 measures. |
| `CONFIG_VT` off | decide with the laptop console (milestone 1b) | The laptop has no serial port. Without VT the screen shows no kernel messages and no health line, and Ctrl-Alt-Del from the keyboard goes away. Which console the laptop uses is not settled yet (`os/board/dell-precision-5540/linux.config`). |

## Memory and allocator hardening: adopt

All cost little, and none limits KVM or Firecracker. They only matter when a
kernel bug corrupts memory, so each gets `NoProof("... only matters when a
kernel bug ...")`, held by `check-kernel-config`; where the kernel prints a
state line, a proof reads it, as for `INIT_ON_*` (#146).

| Item | Decision |
|---|---|
| `SLAB_FREELIST_HARDENED`, `SLAB_FREELIST_RANDOM` | adopt (upstream `kernel/configs/hardening.config`) |
| `RANDOM_KMALLOC_CACHES`, `SLAB_BUCKETS` | adopt |
| `SHUFFLE_PAGE_ALLOCATOR` | adopt, with `page_alloc.shuffle=1` on each Board's command line (it has no Kconfig default) |
| `LIST_HARDENED`, `BUG_ON_DATA_CORRUPTION` | adopt; with `PANIC_ON_OOPS` a detected corruption reboots the Host |
| `FORTIFY_SOURCE` | adopt |
| `ZERO_CALL_USED_REGS` | adopt (GCC supports it: `CC_HAS_ZERO_CALL_USED_REGS=y`) |
| `KFENCE`, `KFENCE_SAMPLE_INTERVAL=100` | adopt; the sample interval in Kconfig also covers the `kfence.sample_interval` command line check |
| `DEBUG_SG`, `DEBUG_NOTIFIERS` | adopt |
| `MITIGATION_SLS` | adopt; mostly for AMD, small size cost |
| `RESET_ATTACK_MITIGATION` | adopt: asks the firmware to clear RAM after an unclean reboot, so guest memory does not survive a forced restart |

## Cut attack surface: adopt

Each removes a system call, a device or a file that nothing on the Host uses.
Most can get a real proof in the pattern of #87.

| Item | Decision | Proof idea |
|---|---|---|
| `AIO` | adopt: Firecracker's block device uses sync I/O or io_uring (off), not Linux AIO | `io_setup -> ENOSYS` |
| `RSEQ` | adopt: Go and Firecracker (musl) do not register rseq; glibc would fall back | `rseq -> ENOSYS` |
| `CACHESTAT_SYSCALL` | adopt | `cachestat -> ENOSYS` |
| `MODIFY_LDT_SYSCALL` | adopt (also in #86) | `modify_ldt -> ENOSYS` |
| `X86_16BIT` | adopt: without an LDT, no 16-bit segment can be made | `NoProof`, covered by the modify_ldt proof |
| `X86_IOPL_IOPERM` | adopt | `iopl(3) as root` changes from EPERM (lockdown) to ENOSYS; the proof changes with it |
| `X86_MSR` | adopt (also in #87's notes) | `/dev/cpu/0/msr -> ENOENT`; the "MSR write as root -> EPERM" proof changes with it |
| `X86_CPUID` | adopt | `/dev/cpu/0/cpuid -> ENOENT` |
| `BINFMT_MISC` | adopt | `/proc/filesystems` lists no `binfmt_misc` |
| `KPROBES` | adopt (also in #29's notes; dead code since #104) | `/proc/sys/debug/kprobes-optimization` is gone (found while doing it) |
| `EFI_CUSTOM_SSDT_OVERLAYS` | adopt: it loads ACPI tables named on the command line, which `CMDLINE_OVERRIDE` already fixes | `NoProof`, check-kernel-config |
| `PROVIDE_OHCI1394_DMA_INIT` | adopt: FireWire DMA at boot; the laptop has no FireWire | `NoProof`, check-kernel-config |
| `BLK_DEV_WRITE_MOUNTED` off | adopt: no writes to a mounted block device (also covers `bdev_allow_write_mounted=0`) | a mounted loop device does not open for writing (found while doing it: loop and FAT are built in) |
| `PROC_MEM_NO_FORCE` | adopt (also covers `proc_mem.force_override=never`) | a write through `/proc/self/mem` into a read-only mapping fails |
| `ARCH_MMAP_RND_BITS=32` | adopt: move `vm.mmap_rnd_bits=32` into Kconfig, as #45 did for others | `NoProof` as today |
| `SECURITY_DMESG_RESTRICT` | adopt: move `kernel.dmesg_restrict` into Kconfig (#86) | the syslog proof covers it |
| `SCHED_CORE` | adopt: ADR 0010 (the Shared pool) needs core scheduling | `prctl(PR_SCHED_CORE, PR_SCHED_CORE_GET)` works |

## Skip

| Item | Reason |
|---|---|
| `KCMP` | `DRM` selects it, and the laptop needs `DRM_I915` for its screen (`drivers/gpu/drm/Kconfig`) |
| `PROC_PAGE_MONITOR` | `/proc/pid/pagemap` and `smaps`; decide when Firecracker snapshots come (M02), which may read them |
| `KALLSYMS` | an oops without symbols cannot be read; `kernel.kptr_restrict=2` already hides the addresses (proved) |
| `X86_USER_SHADOW_STACK` | the i7-9850H has no CET (Tiger Lake and later) |
| `INTEL_IOMMU_SVM` | shared virtual addressing for devices; nothing on the Host uses it, and it adds code |
| `SECURITY_LANDLOCK`, `LSM` with landlock | nothing on the Host uses Landlock; revisit if fenice sandboxes itself with it |
| `SECURITY_SELINUX`, `LSM` with selinux | turned off on purpose (#106) |
| `LSM_MMAP_MIN_ADDR` | depends on `SECURITY_SELINUX` (`security/Kconfig`); `DEFAULT_MMAP_MIN_ADDR=65536` is proved |
| `CFI_CLANG`, `CFI_PERMISSIVE`, `CFI_AUTO_DEFAULT`, `cfi=kcfi` | need Clang; the Buildroot toolchain is GCC |
| `HW_RANDOM_TPM` | needs the TPM driver, which the Host does not build; revisit with measured boot |
| `iommu=force` | for GART and swiotlb; the Intel IOMMU is on from boot (proved) |
| `hash_pointers=always` | it forbids `no_hash_pointers`, which `CMDLINE_OVERRIDE` already keeps off the command line |
| `mitigations=auto,nosmt`, `nosmt` | decision 26 keeps SMT on. In return the kernel's L1TF document asks that each VM is pinned to whole cores, with interrupts and host threads kept off those cores (ADR 0010) |
| `kernel.oops_limit` | `kernel.panic_on_oops=1`: the first oops reboots |

## To investigate

| Item | Why |
|---|---|
| `RANDSTRUCT_FULL`, `GCC_PLUGIN_LATENT_ENTROPY`, `KSTACK_ERASE` (+ `_METRICS`, `_RUNTIME_DISABLE`) | need `GCC_PLUGINS`. The Buildroot toolchain has the plugin headers (`host/lib/gcc/x86_64-buildroot-linux-gnu/*/plugin/include`), but `make kernel-config` resolves with the build machine's own compiler. Try `GCC_PLUGINS` in a real build. RANDSTRUCT also changes the layout of every kernel struct, so any out-of-tree code breaks; the Host has none. |
| `UBSAN`, `UBSAN_BOUNDS`, `UBSAN_LOCAL_BOUNDS`, `UBSAN_TRAP`, `UBSAN_SANITIZE_ALL` | bounds checks that trap; cost to measure in #84 |

## Already there

| Item | How |
|---|---|
| `spectre_v2`, `spectre_v2_user`, `spectre_bhi`, `spec_store_bypass_disable`, `l1tf`, `mds`, `tsx_async_abort`, `srbds`, `mmio_stale_data`, `retbleed`, `spec_rstack_overflow`, `gather_data_sampling`, `reg_file_data_sampling`, `tsa`, `indirect_target_selection`, `vmscape` | the tool wants each "not off"; none is on the command line, so each is at its default, which is on. The spectre_v1 proof shows that mitigations are on (#146) |
| `net.ipv4.icmp_ignore_bogus_error_responses`, `net.ipv4.icmp_echo_ignore_broadcasts`, `net.ipv4.tcp_syncookies` | the kernel default is 1 (`net/ipv4/icmp.c`, `net/ipv4/tcp_ipv4.c`). Adopt: write them in fenice-init too, so a changed default shows as `sysctl=FAILED` |
| `net.ipv4.conf.all.accept_source_route`, `net.ipv4.conf.default.accept_source_route` | `all` defaults to 0 and `default` to 1 (`net/ipv4/devinet.c`); the kernel takes a source route only when both are 1, so none is taken. Adopt: write both as 0 in fenice-init |
| `net.ipv6.conf.*.accept_redirects`, `accept_source_route`, `accept_ra` | IPv6 has no address on any device (`ipv6.disable_ipv6=1`, proved, #118); skip |
| `kernel.warn_limit` | not set (0, no limit). Adopt 100: a kernel that warns that often is not trusted |

## Candidates from earlier work (not in the tool)

Notes on #29 from #45, #86 and #87:

| Item | Decision |
|---|---|
| `UPROBES` | adopt with `KPROBES`: dead code since #104 |
| `IPV6_SIT` | adopt: makes `sit0` in every network namespace; proof: `/sys/class/net/sit0` gone, control `/sys/class/net/lo` |
| `AMD_IOMMU` | adopt: dead code on an Intel CPU |
| `PCCARD`, `CARDBUS`, `YENTA` | adopt: the laptop has no PC Card socket |
| `SUSPEND`, lockup detectors | review in the implementing PR: `SUSPEND` turns on `PM`, which a proof uses as a control (`/sys/power/state`) |

## Next

The adopted items land in later pull requests, each with a rule in
`os/kernel/rules.txt` and a proof or a `NoProof` reason:

1. Attack surface with system call proofs: `AIO`, `RSEQ`, `CACHESTAT_SYSCALL`,
   `MODIFY_LDT_SYSCALL`, `X86_16BIT`, `X86_IOPL_IOPERM`, `X86_MSR`,
   `X86_CPUID`, `BINFMT_MISC`, `IPV6_SIT`, `COREDUMP`, `PROC_MEM_NO_FORCE`.
2. Dead code: `KPROBES`, `UPROBES`, `AMD_IOMMU`, `PCCARD`, `CARDBUS`, `YENTA`,
   `EFI_CUSTOM_SSDT_OVERLAYS`, `PROVIDE_OHCI1394_DMA_INIT`,
   `BLK_DEV_WRITE_MOUNTED`.
3. Memory hardening: the allocator options, `KFENCE`, `FORTIFY_SOURCE`,
   `ZERO_CALL_USED_REGS`, `DEBUG_*`, `PAGE_TABLE_CHECK`, `MITIGATION_SLS`,
   `RESET_ATTACK_MITIGATION`, `page_alloc.shuffle=1`.
4. Sysctls and moves into Kconfig: `ptrace_scope=3`, `kernel.warn_limit`,
   the IPv4 network sysctls, `ARCH_MMAP_RND_BITS=32`,
   `SECURITY_DMESG_RESTRICT`, `SCHED_CORE`.
