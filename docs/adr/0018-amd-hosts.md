# AMD hosts: one CPU vendor per Board, with its own kernel rules

The Host kernel is Intel only today. `os/kernel/rules.txt` forbids
`CONFIG_KVM_AMD` ("guest-reachable code that Firecracker does not use")
and `CONFIG_AMD_IOMMU` ("the AMD IOMMU driver on an Intel CPU"). The
Boards set `kvm_intel.nested=0` and decision 27 builds in Intel
microcode.

The cloud research (`docs/research/cloud-boards.md` and
`cloud-providers.md`, PR #332) found that most cheap dedicated servers are
AMD: Hetzner's AX line and many OVHcloud servers use Ryzen or EPYC CPUs.
The maintainer decided that AMD support is a must. AWS nested
virtualization is Intel only, so AMD matters for dedicated servers and
for people who run fenice on their own AMD machine.

## Decision

- **A Board has exactly one CPU vendor.** A Board is one machine model
  (ADR 0009), so it never needs both. The Hardware report already names
  the CPU; `make board-config` writes the vendor into the Board. While
  milestone 7b is on ice (ADR 0009), a person writes the vendor in the
  Board by hand.
- **The kernel rules split by vendor.** `os/kernel/rules.txt` keeps the
  rules for every Board. Two new files hold the rest, and
  `scripts/check-kernel-config` adds the one for the Board's vendor:

  ```
  os/kernel/rules.txt          every Board
  os/kernel/rules-intel.txt    KVM_INTEL=y, INTEL_IOMMU=y, no KVM_AMD, no AMD_IOMMU
  os/kernel/rules-amd.txt      KVM_AMD=y, AMD_IOMMU=y, no KVM_INTEL, no INTEL_IOMMU
  ```

  Each Board's kernel stays free of the other vendor's KVM and IOMMU
  code, as ADR 0009 asks ("only drivers on a role's path").
- **An AMD Board's kernel has:**
  - `CONFIG_KVM_AMD=y` and `# CONFIG_KVM_AMD_SEV is not set`. Firecracker
    does not use SEV, and SEV code is reachable from the guest.
  - `CONFIG_AMD_IOMMU=y`, with the same strict DMA rule as Intel
    (`CONFIG_IOMMU_DEFAULT_DMA_STRICT=y`).
  - `CONFIG_SP5100_TCO=y`, the AMD chipset watchdog, where the Hardware
    report finds it (decision 20).
  - The AMD mitigations next to the shared ones: `MITIGATION_RETHUNK`,
    `MITIGATION_UNRET_ENTRY`, `MITIGATION_IBPB_ENTRY`, `MITIGATION_SRSO`
    and `MITIGATION_TSA`. Their names were checked in the pinned kernel
    source (`_vendor/linux`, v6.18.67, `arch/x86/Kconfig`).
  - AMD microcode in `CONFIG_EXTRA_FIRMWARE`, the family file for the
    Board's CPU, such as `amd-ucode/microcode_amd_fam19h.bin`
    (decision 27).
- **`kvm_amd.nested=0` on the command line.** This matters more than on
  Intel: `kvm_amd` turns nesting on by default
  (`arch/x86/kvm/svm/svm.c` line 140, `static int nested = true;`). The
  existing proof that no guest gets VMX (`internal/hardening`,
  `judgeNoNested`) gets an AMD case: no guest gets SVM.
- **Decision 26 holds per Board.** SMT stays on with core scheduling
  (ADR 0010) when the Board's CPU has no vulnerability that crosses SMT
  threads and is left unmitigated. The Board's Hardware report holds the
  files in `/sys/devices/system/cpu/vulnerabilities/`, and the Board's
  notes say why SMT stays on or goes off.

## Considered options

- **Stay Intel only.** Simpler and less code, but it leaves out most
  cheap dedicated servers and many home machines. The maintainer ruled
  it out.
- **One kernel for both vendors.** Fewer images, but every Host would
  carry the other vendor's KVM, IOMMU and microcode code. That goes
  against ADR 0009, and each vendor still needs its own boot test.

## Consequences

- The proofs in `internal/hardening` that read Intel names (VMX, the
  Intel IOMMU) get AMD cases, each with a test that shows the dangerous
  thing fails.
- CI checks the kernel config of an AMD Board against `rules.txt` plus
  `rules-amd.txt`. The first AMD Board can be a `qemu-test-amd` Board
  for the config check only.
- No machine we own today is AMD, and QEMU on the Mac has no KVM. So an
  AMD Board counts as supported only after it boots and runs a VM on a
  real AMD server, such as a rented Hetzner AX, with the isolation test
  passing.
- The confidential computing path (SEV-SNP with Cloud Hypervisor,
  `docs/research/remote-attestation.md`) would turn on `KVM_AMD_SEV`
  later. That needs its own ADR.
