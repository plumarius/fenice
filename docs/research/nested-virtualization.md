# Nested virtualization: the Host as a guest, and nested KVM for guests

Date: 2026-12-16. Issue #137. PLAN.md decisions 9, 20, 26 and 27 and
section 9 (milestones 1, 2 and 3c), and THREAT_MODEL.md section 1.

## Question

Two questions, one in each direction:

1. **The Host as a guest.** The Host could run inside a VM of another
   hypervisor: a cloud instance with nested virtualization, or ESXi,
   Hyper-V, Proxmox or Nutanix AHV. The Proxmox test VM already does this.
   What does each platform support, how fast is Firecracker there, what must
   the Host image change, and which controls of THREAT_MODEL.md section 1
   still hold?
2. **Nested KVM for chosen guests.** Some guests want their own KVM: the
   Android emulator, snapshot fuzzers, hypervisor research. Today the Host
   has `kvm_intel.nested=0`. Can Firecracker 1.18 give a guest VMX, what
   KVM code does the guest then reach, which CPU bugs were found in that
   code, and what can fenice offer instead?

All Firecracker facts were checked in the v1.18.0 tag (commit `eaf83bb7`).
All kernel facts were checked in the Linux 6.18.67 tree, the Host kernel.
Vendor facts come from the vendor's own documentation, read on 2026-12-16.
Nothing was measured: there is no Firecracker on the Host until milestone
2. The measurements milestone 2 should make are listed in "Measurements
for milestone 2".

## Result

Part 1, the Host as a guest:

- **It works on every platform checked, but only Proxmox (KVM) and the
  clouds support a KVM hypervisor inside the VM.** AWS (since 2026-02-16)
  and Google Cloud support KVM as the inner hypervisor. Microsoft says a
  hypervisor other than Hyper-V inside a Hyper-V VM "isn't supported".
  Broadcom's KB says nested hypervisors on ESXi are unsupported except
  Hyper-V for Windows; the KB itself needs a login, so this is checked only
  in its search text. Nutanix offers `cpu_passthrough`, which turns off
  live migration.
- **The Host's side-channel controls stop being the Host's own.** Core
  scheduling in the Host keeps two VMs off two vCPUs that the Host thinks
  are siblings. Whether those vCPUs are sibling threads of a real core
  depends on how the outer hypervisor places them, and the Host cannot see
  that. The kernel says so itself: in a guest, the vulnerability files print
  "SMT Host state unknown" or "Unknown: Dependent on hypervisor status".
  The Host cannot load microcode in a guest, and the kernel does not turn on
  the VMSCAPE mitigation in a guest.
- **Every exit of a fenice VM goes to the outer hypervisor's nested code
  first.** A bug there (CVE-2026-53359 was one, in KVM's shadow MMU) is an
  escape into the outer host, not into fenice. On the laptop that host is
  the Proxmox install.
- **The outer administrator can read every VM's memory.** On a cloud, the
  provider joins the trusted parties of THREAT_MODEL.md.
- **Firecracker under nesting is "not supported, but not blocked"**, in a
  maintainer's words (2022). The only published numbers come from two
  companies' blogs: a 179 ms p50 snapshot-restore create (PandaStack, no
  method given) and a 1.38 s median cold boot to a healthy agent (plori,
  305 boots, Firecracker 1.17.0). Neither was measured by us.

Part 2, nested KVM for guests:

- **On today's Host no guest can get VMX, whatever its CPU template.** With
  `nested=0`, KVM drops VMX from the guest's CPU capabilities even if the
  VMM sets it in CPUID, refuses `CR4.VMXE`, and answers every VMX
  instruction with `#UD`.
- **With `nested=1`, Firecracker 1.18 gives VMX to every guest by default.**
  Firecracker copies CPUID from `KVM_GET_SUPPORTED_CPUID` and does not clear
  the VMX bit. Only the deprecated static templates (T2, T2S, C3, T2CL)
  clear it. A custom CPU template can clear or set it per VM.
- **Firecracker snapshots do not save nested state.** `save_state` never
  calls `KVM_GET_NESTED_STATE`, so a snapshot of a VM that runs its own VM
  loses that VM's state.
- **A guest with VMX reaches about 7,600 lines of `vmx/nested.c` plus the
  shadow EPT code.** At least 10 nVMX CVEs were published from 2024 to 2026,
  and the shadow MMU bug CVE-2026-53359 was used as a 0-day escape in
  Google's kvmCTF. One of them, CVE-2026-89931, hit only kernels built with
  `CONFIG_KVM_HYPERV=n`, which is exactly fenice's config.
- **`nested` is one switch for the whole Host.** It is a read-only
  parameter of the built-in `kvm_intel`, so it is set only on the built-in
  command line, for all VMs of that Host at once.

Recommendations:

- **Part 1:** run the Host as a guest for testing only, as the Proxmox test
  VM does today. Do not make "the Host in a cloud VM or under ESXi" a
  supported target in version 1. If a cloud Host comes later, it gets its
  own Board, a health line that says `hypervisor=` and does not claim the
  side-channel controls, and a THREAT_MODEL.md section that names the
  outer provider as trusted.
- **Part 2:** keep `kvm_intel.nested=0` on every Host that runs other VMs
  (decision 27 stays). Add a custom CPU template that clears VMX for every
  VM, so that a later `nested=1` by mistake still gives no guest VMX. For
  guests that need VMs of their own, design a sibling-VM API later instead
  of nesting. If nesting is ever needed, it goes on a separate Host that
  runs only those guests.

## Part 1: the Host runs as a guest

### What each platform supports

| Platform | Inner KVM supported? | How it is turned on | Limits stated by the vendor |
|---|---|---|---|
| AWS EC2 | Yes: "KVM and Hyper-V are the supported L1 hypervisors" | `aws ec2 run-instances ... --cpu-options "NestedVirtualization=enabled"`; or `modify-instance-cpu-options --nested-virtualization enabled` on a stopped instance | Intel only. C8i, M8i and R8i from 2026-02-16; more 7th and 8th generation Intel types from 2026-06-18. For performance-sensitive work, AWS says to evaluate bare metal |
| Google Cloud | Yes: "The only hypervisor supported in an L1 VM is Linux KVM" | `gcloud compute instances create VM_NAME --enable-nested-virtualization` | Not E2, not Arm, not AMD except N4D, not memory-optimized except M4 and M4N. "10% or greater decrease in performance for workloads that are CPU-bound", possibly more for I/O-bound work. No VT-d or vIOMMU for L2 |
| Azure | No. "Non-Microsoft virtualization on Hyper-V virtualization isn't supported" | Per size: the size page's "Feature support" table must say "Nested Virtualization: Supported" (for example Fsv2) | Security type must be "Standard" |
| Hyper-V (on premises) | No, same statement as Azure | `Set-VMProcessor -VMName <VMName> -ExposeVirtualizationExtensions $true`, with the VM off | Nested L2 networking needs MAC address spoofing or NAT in the L1 |
| ESXi | No, except Hyper-V for Windows guests (Broadcom KB 2009916, now 313547; see "Claims from earlier research") | `vhv.enable` (not checked in a primary source) | |
| Proxmox VE | No formal statement | On the host: `options kvm-intel nested=Y` in `/etc/modprobe.d/kvm-intel.conf`; on the VM: `qm set <vmid> --cpu host` | "VMs with nesting active (vmx/svm flag) cannot be live-migrated!" |
| Nutanix AHV | Not checked (a support KB is cited in the community, but was not read) | `acli vm.update <VM_NAME> cpu_passthrough=true`; in the v4 API, `is_cpu_passthrough_enabled` or the `HardwareVirtualization` CPU feature | "Enabling this will make VM incapable of live migration" |

So the platforms that support what fenice needs, KVM inside the VM, are
AWS, Google Cloud and Proxmox (as the community setup the test VM uses).
On Azure, Hyper-V and ESXi it may work, but the vendor does not test it.

### Firecracker under nesting

Firecracker has no code for nesting and no check against it. The
maintainers said so on GitHub:

> "nested virtualization is not supported for Firecracker. With that said,
> it is also not validated/blocked against by Firecracker"
> (Firecracker issue #751, 2022-10-14)

In 2020 another maintainer added, about VMs inside a Firecracker VM, that
"any 2 VMs running inside of Firecracker in this way are *not* to be
considered isolated from each-other" (issue #1721). Firecracker's own
`docs/dev-machine-setup.md` explains how to set up a development machine in
a GCE VM with nested KVM.

Known problems from Firecracker's issues: on one AMD EPYC 9754 nested setup
the guest stopped at once with `KVM_EXIT_SHUTDOWN`, and worked only after
the reporter turned off NPT and VLS in the outer hypervisor (issue #5437,
2025). On VirtualBox the guest failed with `KVM_EXIT_FAIL_ENTRY` (issue #751).

Published numbers, both from company blogs and not from a controlled test:

| Source | What | Result | What is known about the setup |
|---|---|---|---|
| PandaStack, "Best Bare Metal Providers for Firecracker (2026)", 2026-10-06 | Snapshot-restore create | p50 179 ms, p99 about 203 ms, "measured on nested hosts" | No method, cloud, instance type or Firecracker version given |
| plori, "Firecracker sandboxes on nested virtualization", data from 2026-09-25 to 2026-09-27 | Cold boot, from the create request to a healthy agent | median 1.38 s, p95 1.76 s; Firecracker's own part (config to `InstanceStart`) median 10 ms | 305 production boots. Nodes are KVM guests with 2 vCPUs and 8 GB, Ubuntu 24.04, kernel 6.8; Firecracker v1.17.0; guest 2 vCPUs and 1024 MiB. At most 5 VMs at once; "We have not measured boot time under higher concurrency" |

The plori numbers say almost nothing about nesting itself: 1.34 s of the
1.38 s is the wait for the agent's health check, inside the guest.

### What the Host image must change

**Boards.** A Host in a VM needs the drivers of the virtual devices, built
in. These are the Kconfig options in Linux 6.18 for each platform's uplink
and disk:

| Platform | Uplink | Disk |
|---|---|---|
| Proxmox, libvirt | `CONFIG_VIRTIO_NET` | `CONFIG_SCSI_VIRTIO` or `CONFIG_VIRTIO_BLK` |
| AWS (Nitro) | `CONFIG_ENA_ETHERNET` | `CONFIG_BLK_DEV_NVME` |
| Google Cloud | `CONFIG_GVE` or `CONFIG_VIRTIO_NET` | `CONFIG_BLK_DEV_NVME` or `CONFIG_SCSI_VIRTIO` |
| Azure, Hyper-V | `CONFIG_HYPERV_NET`, `CONFIG_MICROSOFT_MANA` | `CONFIG_HYPERV_STORAGE` |
| ESXi | `CONFIG_VMXNET3` | `CONFIG_VMWARE_PVSCSI` |

Which device a given instance type uses was not checked here. The Rescue
image and its Hardware report (ADR 0009) are the right way to find it: boot
the Rescue image in the VM and generate the Board.

**CPU features the outer hypervisor hides.** Firecracker builds the guest's
CPUID from `KVM_GET_SUPPORTED_CPUID` of the Host kernel, so a guest sees
only what both the outer hypervisor and the Host's KVM offer. Two things
follow. A snapshot is valid only on the same CPU, so a snapshot made in the
test VM cannot be restored on the laptop, and the reverse. And a feature
that the outer hypervisor hides may make Firecracker refuse to start; the
AMD case above shows this can happen.

**Core scheduling and the side-channel checks (decision 26, ADR 0010).**
Core scheduling makes sure two VMs never run on two threads that the Host
sees as siblings (`thread_siblings_list`). In a VM, that topology is
whatever the outer hypervisor reports, and the outer scheduler decides
where each vCPU really runs. Proxmox, for example, has an `affinity`
option, a "List of host cores used to execute guest processes", for the
whole VM; it does not pin one vCPU to one thread. So two Host vCPUs that
the Host thinks are separate cores can run on the two threads of one
physical core at the same moment, and core scheduling in the Host cannot
stop that. The outer hypervisor would have to pin each Host vCPU to one
physical thread and report the real sibling pairs, and the Host has no way
to check that it does.

The kernel knows this. When CPUID bit 31 ("hypervisor") is set, Linux 6.18:

- prints "SMT Host state unknown" for MDS, TAA and MMIO Stale Data
  (`arch/x86/kernel/cpu/bugs.c` lines 3483 to 3525);
- prints "Unknown: Dependent on hypervisor status" for GDS and SRBDS (lines
  884 and 1028), and does not set up those mitigations itself (lines 896 and
  1083);
- prints "Unknown: running under hypervisor" for old microcode (line 3536);
- does not mark the CPU as affected by VMSCAPE at all
  (`arch/x86/kernel/cpu/common.c` lines 1573 to 1578), so the VMSCAPE
  mitigation that `os/kernel/rules.txt` requires is compiled in but never
  runs. `Documentation/admin-guide/hw-vuln/vmscape.rst` line 48: "Vulnerability
  enumeration and mitigation is not applied inside a guest."

So in a VM, a `vulnerabilities/vmscape` file that says "Not affected" means
"not checked". A health check that reads these files must treat them as
unknown when the hypervisor bit is set.

**Microcode (decision 27).** The early loader turns itself off when CPUID
bit 31 is set (`arch/x86/kernel/cpu/microcode/core.c` lines 130 to 134). The
built-in microcode does nothing in a VM, and the health line shows
`ucode=none`, as it does in the test VM today
(`docs/research/proxmox-test-vm.md`). Microcode is the outer host's job.

**The watchdog (decision 20).** A VM has no `iTCO_wdt`. Each platform
offers a different virtual watchdog, or none:

- Proxmox: `watchdog: model=i6300esb,action=reset` in the VM config; the
  Linux driver is `CONFIG_I6300ESB_WDT`. This would let the test VM test the
  watchdog path of milestone 7 before the laptop does.
- ESXi (vSphere 7 and later): a "Watchdog Timer" device with the ACPI WDAT
  table; the Linux driver is `CONFIG_WDAT_WDT`.
- AWS, Google Cloud, Azure: no virtual watchdog device was found in their
  documentation. Decision 20 then rests on `panic=10` alone.

**The clock (decision 25).** In a VM, the Host kernel often uses
`kvm-clock` instead of the TSC, for example when the outer hypervisor does
not offer an invariant TSC. That changes two things for Firecracker guests:

- `clock_realtime: true` on snapshot load needs the Host's KVM to return
  `KVM_CLOCK_REALTIME` from `KVM_GET_CLOCK`. KVM sets that flag only when
  the Host's own clock source is the TSC or the Hyper-V clock
  (`arch/x86/kvm/x86.c` lines 2257 to 2260 and 2871 to 2878).
- The guest's `ptp_kvm` clock uses the `KVM_HC_CLOCK_PAIRING` hypercall,
  which fails with `-KVM_EOPNOTSUPP` under the same condition (lines 9887 to
  9906).

plori saw exactly this: their nodes had no invariant TSC, so `clock_realtime`
and KVM PTP were unavailable, and they set restored guests' clocks over NTP.
The Host's own clock (the clock floor, then SNTP) is not affected.

### Which THREAT_MODEL.md section 1 controls still hold

| Control (section 1) | On a Host that is a VM |
|---|---|
| KVM, Firecracker and the jailer contain an escape | Holds inside the Host. But every exit and EPT fault of a fenice VM goes first to the outer hypervisor's nested code. A bug there lets a fenice VM attack the outer host, not the Host. That is the outer owner's risk, and on the laptop the outer owner is us (the Proxmox install) |
| Core scheduling cookies keep VMs off sibling threads | Does not hold by itself. It holds only if the outer hypervisor pins each vCPU to one thread and reports the real siblings. The Host cannot check this |
| No MDS or L1TF, TSX off (the 906ED facts) | Not known. The CPU is the outer host's, and the kernel reports "Unknown" or "SMT Host state unknown" |
| Microcode built into the kernel | Does not apply. The loader is off in a VM; the outer host must load microcode |
| `kvm_intel.nested=0` | Holds. It is the Host's own KVM parameter |
| SMM, Hyper-V and Xen emulation not built in | Holds for the Host's KVM. The outer hypervisor's own choices are outside fenice's control |
| Kernel hardening against the jailed process | Holds |
| Lockdown against root on the Host | Holds inside the Host. The outer administrator can still read all Host memory, and with it every VM's memory and every secret on the Host |
| IOMMU against DMA from a Thunderbolt device | Does not apply: there is no physical device. If the outer hypervisor offers no vIOMMU, the IOMMU options do nothing |
| Root tmpfs `mode=0755` | Holds |
| Network rules (decision 9) | Hold inside the Host. "The home network" becomes the outer network, and the drop rules must list its ranges too (for example a cloud's metadata address `169.254.169.254`, which the link-local drop already covers) |
| Pinned kernel and Firecracker versions | Hold for fenice. The outer hypervisor is patched on someone else's schedule |

## Part 2: nested KVM for chosen guests

### Can Firecracker 1.18 expose VMX?

**On today's Host: no, whatever Firecracker does.** The Host kernel has
`kvm_intel.nested=0` on its built-in command line. Then:

- `vmx_set_cpu_caps` does not add VMX to KVM's capabilities
  (`arch/x86/kvm/vmx/vmx.c` lines 7945 and 7946), so
  `KVM_GET_SUPPORTED_CPUID` does not report it.
- If a VMM sets the VMX bit in the guest's CPUID anyway, KVM ANDs the
  guest's CPUID with its own capabilities (`arch/x86/kvm/cpuid.c` lines 400
  to 408). The guest has no VMX capability.
- Without that capability, `CR4.VMXE` is a reserved bit
  (`arch/x86/kvm/x86.h` lines 695 and 696), so the guest cannot enable VMX.
- The nested exit handlers are installed only when `nested` is on
  (`vmx.c` lines 8619 to 8625). Otherwise every VMX instruction goes to
  `handle_vmx_instruction`, which injects `#UD` (`vmx.c` lines 6030 to 6034).
- The parameter is read-only after boot (`module_param(nested, bool, 0444)`,
  `vmx.c` line 128), and with `kvm_intel` built in it comes only from the
  command line, which `CONFIG_CMDLINE_OVERRIDE` fixes in the image.

**On a Host with `nested=1`: yes, and by default.** Firecracker starts from
`KVM_GET_SUPPORTED_CPUID` (`src/vmm/src/arch/x86_64/kvm.rs` lines 55 to 57)
and its leaf 1 normalization changes the CLFLUSH size, the APIC ids, PDCM,
TSC-deadline, the hypervisor bit and HTT, but not bit 5, VMX
(`src/vmm/src/cpu_config/x86_64/cpuid/normalize.rs` lines 207 to 260). So
without a CPU template, a guest on a `nested=1` Host sees `vmx` in
`/proc/cpuinfo` and can load `kvm_intel`. This matches issue #1721, where a
user reported KVM working inside a Firecracker guest after building the
guest kernel with KVM.

The static templates T2, T2S, C3 and T2CL clear bit 5 (for example
`static_cpu_templates/t2s.rs` lines 41 to 59), but they are "deprecated
starting from v1.5.0" (`docs/cpu_templates/cpu-templates.md` line 41) and
are meant for Skylake, Cascade Lake and Ice Lake, not the laptop's Coffee
Lake. A custom CPU template works on any CPU. To hide VMX from a VM, put
this into `PUT /cpu-config`:

```json
{
  "cpuid_modifiers": [
    {
      "leaf": "0x1",
      "subleaf": "0x0",
      "flags": 0,
      "modifiers": [
        { "register": "ecx", "bitmap": "0bxxxxxxxxxxxxxxxxxxxxxxxxxx0xxxxx" }
      ]
    }
  ]
}
```

The `0` is bit 5; every `x` keeps the bit KVM reported. With a `1` in
that place, the template would ask for VMX instead; on a `nested=0` Host
KVM drops it again, as shown above.

Two more Firecracker facts matter if nesting were ever on:

- The VMX capability MSRs (`0x480` to `0x491`) are in Firecracker's list of
  MSRs it never dumps, with the comment "Firecracker is not tested with
  nested virtualization" (`src/vmm/src/arch/x86_64/msr.rs` lines 298 to
  321). A CPU template cannot change them.
- A snapshot saves registers, MSRs, the LAPIC and the vCPU events
  (`src/vmm/src/arch/x86_64/vcpu.rs` lines 591 to 645), but never calls
  `KVM_GET_NESTED_STATE`. A snapshot of a guest that is running its own VM
  loses that VM's state (the VMCS of the inner VM and whether the vCPU was
  inside it). Suspend, reset and fork (milestone 3c) would break such a
  guest.

### What a guest with VMX reaches

With `nested=1` and VMX in its CPUID, a guest reaches:

- the VMX instruction handlers `handle_vmxon`, `handle_vmlaunch`,
  `handle_vmread`, `handle_vmwrite`, `handle_vmptrld`, `handle_invept`,
  `handle_invvpid` and the others (`arch/x86/kvm/vmx/nested.c` lines 7535
  to 7546), and through VMLAUNCH and VMRESUME the checks and the merge of
  the guest's VMCS (vmcs12) into the real one (vmcs02);
- the reflection of every exit of the inner VM, and the nested state code;
- the shadow EPT code: KVM builds the inner VM's page tables from the
  guest's EPT tables with the shadow MMU (`arch/x86/kvm/mmu/mmu.c` and
  `paging_tmpl.h` built as `ept_*`). Today's guests use only the TDP MMU.

`nested.c` alone is 7,566 lines. `Documentation/admin-guide/hw-vuln/multihit.rst`
lines 116 to 120 also notes that shadow EPT is open to iTLB multihit, so KVM
marks large pages non-executable in that mode.

### CVEs in nested KVM, 2024 to 2026

An NVD keyword search on 2026-12-16 for the kernel's commit prefixes found,
published from 2024 to 2026, at least: 10 "KVM: nVMX" entries, 13 "KVM:
nSVM" entries and 12 "KVM: arm64: nv" entries. That is a lower bound: a
nested fix with another subject line is not counted. The Host is Intel only
(`# CONFIG_KVM_AMD is not set`), so only nVMX and the shared x86 code apply.

The four CVEs that the earlier research named, each checked against its NVD
entry, its fix commits and, where one exists, its oss-security post:

| CVE | Primary source | What it is | Reached from | Fixed in the Host's 6.18.67? |
|---|---|---|---|---|
| CVE-2026-89931 | NVD, published 2026-09-16; fix commits on git.kernel.org (stable `11722439`, `674a3244`, `80aea2ba`, `ae190f24`, `bbec4adc`). No CVSS score yet | "KVM: nVMX: Ensure KVM_REQ_GET_NESTED_STATE_PAGES is cleared on VM-Exit". It hit kernels built with `CONFIG_KVM_HYPERV=n`, where the vmcs12 pages could be mapped twice | An L1 guest with VMX (Intel) | Yes: `nested.c` line 5168 now checks and clears the request outside the `#ifdef CONFIG_KVM_HYPERV` |
| CVE-2026-99312 | NVD, published 2026-11-18; CVSS 8.8 from kernel.org; seven stable fix commits | "KVM: x86: Unconditionally reset MMU context when emulating INIT". The text says: "this bug only affects nested SVM as INIT is an unconditional intercept on VMX". So the earlier label "AMD nSVM" is right, though the fix is in shared x86 code | An L1 guest with SVM (AMD) | Yes: `kvm_vcpu_reset` resets the MMU unconditionally (`x86.c` line 12297). It never applied to the Intel Host |
| CVE-2026-89775 | NVD, published 2026-09-16, CVSS 9.3; oss-security 2026/09/16/14 | "KVM: arm64: Handle negative S1 walk levels in VNCR TLB size evaluation". A guest-to-host escape on arm64 hosts "where nested virtualization is enabled" | An arm64 guest with NV | Not relevant: the Host is x86 |
| CVE-2026-53359 ("Januscape") | NVD, CVSS 8.8, CWE-416; oss-security 2026/07/06/7; fix `81ccda30` | "KVM: x86: Fix shadow paging use-after-free due to unexpected role". A guest-to-host escape in the shadow MMU, on Intel and AMD, "successfully used as a 0-day exploit in Google kvmCTF". The post warns hosts that "expose nested virtualization"; its proof of concept is a guest kernel module that runs VMX with EPT, so it needs nesting | An L1 guest with VMX or SVM | Yes: NVD lists 6.18 as fixed in 6.18.38 |

So all four have a primary source. All three x86 ones are fixed in the
Host's kernel, and none of them is reachable while `nested=0`. Three more
from the search show how severe nVMX bugs are rated: CVE-2026-89930 (9.3,
"Service local TLB flushes on failed nested VM-Enter"), CVE-2026-89932 (8.8,
"Always flush vpid02 on first use") and CVE-2026-64562 (8.8, "Hide shadow
VMCS right after VMCLEAR").

Note that CVE-2026-89931 hit only `CONFIG_KVM_HYPERV=n` builds. fenice turns
`KVM_HYPERV` off to remove code (`os/kernel/rules.txt`), and so would have
been in the affected group if it had nesting on. Removing code changes which
paths run; it does not remove the nested code itself.

### Options that avoid nesting

| Option | What the guest gets | What it costs |
|---|---|---|
| **A. Nothing (today)** | No VMX. Tools that need `/dev/kvm` fail at start | Those workloads do not run on fenice |
| **B. A sibling-VM API** | The guest asks `feniced` to start a target VM next to it, and gets a connection to it (for example over vsock). The target is a normal Firecracker VM with its own jailer, cookie and network | A new API that a guest can call, which today only the Mac can. It needs its own threat model: limits on how many VMs a guest may start, which images, and no path from one target to another. Tools that bring their own VMM (the Android emulator, snapshot fuzzers that open `/dev/kvm`) must be changed to use it. A Firecracker snapshot restore is slower than an in-process reset of a fuzzer's VM; by how much must be measured |
| **C. A separate Host with `nested=1`** | Full KVM in the guest, on a Host (another machine, or a cloud instance) that runs only these guests | Another machine to run. The nested code from the CVE section is reachable from every guest there, so it must hold no secrets of other projects. Its snapshots would need to refuse VMs with VMX |
| **D. `nested=1` on the laptop Host, VMX only for chosen VMs by CPU template** | Full KVM in chosen guests | Every guest can still reach the VMX exit path, and a template mistake gives VMX to a coding VM. One bug in nested code reaches the Host that holds every project. Not recommended |
| **E. Emulation inside the guest (QEMU TCG)** | A slow VM inside the guest, no KVM | Too slow for fuzzing; nothing changes on the Host |

## Measurements for milestone 2

The Proxmox test VM runs the Host with nested KVM on, so Firecracker VMs
there are nested guests. Milestone 2 should record, for 20 runs each,
p50 and p95, with the Firecracker and kernel versions:

1. **The CPU as the Host sees it.** From the debug build: `grep .
   /sys/devices/system/cpu/vulnerabilities/*`,
   `thread_siblings_list` for every CPU, the `flags` line of
   `/proc/cpuinfo` (look for `hypervisor`, `vmx`, `constant_tsc`,
   `nonstop_tsc`), and `/sys/devices/system/clocksource/clocksource0/current_clocksource`.
   Also the Proxmox side: the VM's `cores`, `sockets` and `affinity`
   settings.
2. **Cold boot.** Firecracker with `--boot-timer`, a guest init that writes
   `123` to the boot timer device, and the `Guest-boot-time` log line. One
   VM at a time, then 2 and 4 at the same moment (the test VM has 3 GB).
3. **Snapshot.** `full_create_snapshot`, `load_snapshot` and `resume_vm`
   from Firecracker's metrics, for a 1 GiB guest, with the `File` backend.
4. **Clock.** Whether `KVM_GET_CLOCK` returns `KVM_CLOCK_REALTIME`, and the
   guest's offset from the Host right after a restore.
5. **Disk and network.** `fio` in the guest (4 KiB random read and write,
   1 MiB sequential) with the `Sync` engine, and `iperf3` through the TAP
   and NAT path to the Mac.
6. **VMX is hidden.** In a guest: `grep -c vmx /proc/cpuinfo` must print
   `0`, with and without the custom CPU template from Part 2.

The same list, run on the laptop in milestone 8, gives the cost of nesting
by comparison.

## Claims from earlier research

| Claim | Result |
|---|---|
| CVE-2026-89931 is an Intel nVMX bug | Verified (NVD and fix commits) |
| CVE-2026-99312 is an AMD nSVM bug | Verified. The fix is in shared x86 code, but the text says only nested SVM is affected |
| CVE-2026-89775 is an arm64 nested bug | Verified (NVD and oss-security) |
| CVE-2026-53359 is a nested bug | Verified: a shadow MMU escape whose proof of concept needs VMX or SVM in the guest. Fixed in 6.18.38 |
| AWS added nested virtualization on C8i, M8i and R8i on 2026-02-16 | Verified ("What's New", posted 2026-02-16). More types followed on 2026-06-18 |
| GCP supports it on most Intel series, with 10% or more CPU overhead | Verified: all except E2, Arm, memory-optimized (but M4 and M4N) and AMD (but N4D); "10% or greater decrease" for CPU-bound work |
| Azure says KVM in a guest is untested | Verified in a better source than the earlier one. The earlier quote ("not having tested it and not officially supported") is from an MVP on Microsoft Q&A, not from Microsoft. Microsoft's own page says "Microsoft doesn't test this scenario. Non-Microsoft virtualization on Hyper-V virtualization isn't supported" |
| Broadcom KB 2009916 says nested hypervisors other than Hyper-V are unsupported | Not verified in the article itself: it redirects to a login page. The search engine's text of the KB (now number 313547) says the same. Treat as unverified |
| A Firecracker maintainer said nesting is not supported but not blocked | Verified (issue #751, 2022-10-14) |
| Nested snapshot restore p50 of 179 ms (PandaStack) | The vendor says it, for a snapshot-restore create "measured on nested hosts". No method, platform or version is given, so it is a vendor claim, not a measurement |
| Nested cold boot median of 1.38 s (plori) | Verified as published: 305 boots, from create request to healthy agent, Firecracker 1.17.0. Most of it is the guest's agent start |

## Follow-up issues

1. **Hide VMX from every VM with a custom CPU template.** `feniced` sends a
   `/cpu-config` that clears CPUID leaf 1 ECX bit 5, so a `nested=1` by
   mistake still gives no guest VMX (milestone 3).
2. **Measure Firecracker under nesting in the test VM.** The six
   measurements above, written to `docs/research/` (milestone 2).
3. **Health line: report a Host that runs under a hypervisor.** Add
   `hypervisor=yes|no` from CPUID bit 31, and treat "Unknown" and "SMT Host
   state unknown" in the vulnerability files as not proven (milestone 1).
4. **THREAT_MODEL.md: a Host that is a VM.** Write down which section 1
   controls depend on the outer hypervisor, as in the table above, and that
   fenice VMs reach the outer host's nested code.
5. **A virtual watchdog in the test VM.** Add `i6300esb` to the test VM and
   `CONFIG_I6300ESB_WDT` to `qemu-test`, so the decision 20 watchdog path
   can be tested before the laptop (milestone 7).
6. **Design: a sibling-VM API for guests that need VMs.** Option B above,
   with its threat model; not before version 1 is done ("later" row of
   section 9).

The proof that `kvm_intel.nested=0` holds is already tracked as #87
(`internal/hardening/proofs.go`). Item 6 of the measurements gives it a
guest-side check.

## Sources

Linux 6.18.67:

- `arch/x86/kvm/vmx/vmx.c`, lines 127 to 128, 6030 to 6034, 7940 to 7946, 8615 to 8625: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/vmx/vmx.c?h=v6.18.67#n7940
- `arch/x86/kvm/vmx/nested.c`, lines 5165 to 5177, 5581 to 5605, 7512 to 7546: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/vmx/nested.c?h=v6.18.67#n7512
- `arch/x86/kvm/cpuid.c`, lines 376 to 408: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/cpuid.c?h=v6.18.67#n376
- `arch/x86/kvm/x86.h`, lines 695 to 696: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/x86.h?h=v6.18.67#n695
- `arch/x86/kvm/x86.c`, lines 2257 to 2260, 2718 to 2726, 2870 to 2878, 9887 to 9906, 12285 to 12297: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/x86.c?h=v6.18.67#n2870
- `arch/x86/kvm/mmu/paging_tmpl.h`, line 54: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/mmu/paging_tmpl.h?h=v6.18.67#n54
- `arch/x86/kernel/cpu/bugs.c`, lines 884, 896, 1028, 1083, 3483 to 3540: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/cpu/bugs.c?h=v6.18.67#n3483
- `arch/x86/kernel/cpu/common.c`, lines 1573 to 1578: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/cpu/common.c?h=v6.18.67#n1573
- `arch/x86/kernel/cpu/microcode/core.c`, lines 111 to 137: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/cpu/microcode/core.c?h=v6.18.67#n111
- `Documentation/admin-guide/hw-vuln/vmscape.rst`, lines 48 to 50: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/vmscape.rst?h=v6.18.67#n48
- `Documentation/admin-guide/hw-vuln/multihit.rst`, lines 114 to 120: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/multihit.rst?h=v6.18.67#n114
- `Documentation/admin-guide/hw-vuln/l1tf.rst`, section 3.4, line 553: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/hw-vuln/l1tf.rst?h=v6.18.67#n553
- `Documentation/virt/kvm/x86/running-nested-guests.rst`, lines 184 to 200: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/virt/kvm/x86/running-nested-guests.rst?h=v6.18.67#n184
- `Documentation/virt/kvm/api.rst`, section 4.114 `KVM_GET_NESTED_STATE`, line 4901: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/virt/kvm/api.rst?h=v6.18.67#n4901
- `drivers/watchdog/Kconfig`, lines 315 and 1349: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/watchdog/Kconfig?h=v6.18.67#n315
- Driver Kconfig files for the Boards table: `drivers/net/ethernet/amazon/Kconfig` line 19, `drivers/net/ethernet/google/Kconfig` line 18, `drivers/net/ethernet/microsoft/Kconfig` line 18, `drivers/net/hyperv/Kconfig` line 2, `drivers/net/Kconfig` lines 448 and 593, `drivers/scsi/Kconfig` lines 572, 590 and 1512, `drivers/nvme/host/Kconfig` line 5: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers?h=v6.18.67

Firecracker v1.18.0:

- `src/vmm/src/arch/x86_64/kvm.rs`, lines 55 to 57: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/arch/x86_64/kvm.rs#L55-L57
- `src/vmm/src/cpu_config/x86_64/cpuid/normalize.rs`, lines 207 to 260: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/cpu_config/x86_64/cpuid/normalize.rs#L207-L260
- `src/vmm/src/cpu_config/x86_64/static_cpu_templates/t2s.rs`, lines 41 to 59: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/cpu_config/x86_64/static_cpu_templates/t2s.rs#L41-L59
- `src/vmm/src/arch/x86_64/msr.rs`, lines 298 to 321: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/arch/x86_64/msr.rs#L298-L321
- `src/vmm/src/arch/x86_64/vcpu.rs`, lines 591 to 645: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/arch/x86_64/vcpu.rs#L591-L645
- `src/vmm/src/devices/pseudo/boot_timer.rs`, lines 11 and 32: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/devices/pseudo/boot_timer.rs
- `src/vmm/src/logger/metrics.rs`, lines 667 to 688: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/logger/metrics.rs#L667-L688
- `docs/cpu_templates/cpu-templates.md`, lines 41, 60 to 95, 150 to 195: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/cpu_templates/cpu-templates.md
- `docs/snapshotting/snapshot-support.md`, lines 520 to 524: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md#L520-L524
- `docs/design.md`, line 127: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/design.md#L127
- `docs/dev-machine-setup.md`, lines 114 to 191: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/dev-machine-setup.md#L114-L191
- Issue #751, maintainer comment of 2022-10-14: https://github.com/firecracker-microvm/firecracker/issues/751#issuecomment-1279040345
- Issue #1721, maintainer comment of 2020-03-29: https://github.com/firecracker-microvm/firecracker/issues/1721#issuecomment-605684369
- Issue #5437: https://github.com/firecracker-microvm/firecracker/issues/5437

CVEs:

- CVE-2026-89931: https://nvd.nist.gov/vuln/detail/CVE-2026-89931 and https://git.kernel.org/stable/c/ae190f2439ca30067927077bf570d4c5edf07a0f
- CVE-2026-99312: https://nvd.nist.gov/vuln/detail/CVE-2026-99312 and https://git.kernel.org/stable/c/1c59317eba381503abdf38251a687d0e772abbec
- CVE-2026-89775: https://nvd.nist.gov/vuln/detail/CVE-2026-89775 and https://www.openwall.com/lists/oss-security/2026/09/16/14
- CVE-2026-53359: https://nvd.nist.gov/vuln/detail/CVE-2026-53359, https://www.openwall.com/lists/oss-security/2026/07/06/7 and https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=81ccda30b4e83d8f5cc4fd50503c44e3a33abfeb
- CVE-2026-89930, CVE-2026-89932, CVE-2026-64562: https://nvd.nist.gov/vuln/detail/CVE-2026-89930, https://nvd.nist.gov/vuln/detail/CVE-2026-89932, https://nvd.nist.gov/vuln/detail/CVE-2026-64562
- The counts come from the NVD API: `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=KVM:%20nVMX&keywordExactMatch`, and the same for `KVM: nSVM` and `KVM: arm64: nv`

Vendors:

- AWS, "Use nested virtualization to run hypervisors in Amazon EC2 instances": https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nested-virtualization.html
- AWS What's New, 2026-02-16: https://aws.amazon.com/about-aws/whats-new/2026/02/amazon-ec2-nested-virtualization-on-virtual/
- AWS What's New, 2026-06-18: https://aws.amazon.com/about-aws/whats-new/2026/06/nested-virtualization-intel-us-gov-cloud/
- Google Cloud, nested virtualization overview: https://docs.cloud.google.com/compute/docs/instances/nested-virtualization/overview
- Google Cloud, enabling nested virtualization: https://docs.cloud.google.com/compute/docs/instances/nested-virtualization/enabling
- Microsoft Learn, "What is Nested Virtualization for Hyper-V?": https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/nested-virtualization
- Microsoft Learn, "Run Hyper-V in a Virtual Machine with Nested Virtualization": https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/enable-nested-virtualization
- Microsoft Learn, Fsv2-series sizes (Feature support table): https://learn.microsoft.com/en-us/azure/virtual-machines/sizes/compute-optimized/fsv2-series
- Microsoft Q&A, the MVP answer of 2024-10-03 (not a Microsoft statement): https://learn.microsoft.com/en-us/answers/questions/2086756/about-nested-vms-when-building-a-kvm-environment-i
- Broadcom KB 2009916 / 313547 (login required, not read): https://knowledge.broadcom.com/external/article?legacyId=2009916
- Broadcom TechDocs, "Add a Virtual Watchdog Timer Device to a Virtual Machine" (vSphere 9.1): https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/9-1/vsphere-virtual-machine-administration/configuring-virtual-machine-hardware/other-virtual-machine-device-configuration/using-virtual-watchdog-timer/add-a-virtual-watchdog-timer-device-to-a-vm.html
- Proxmox VE wiki, Nested Virtualization: https://pve.proxmox.com/wiki/Nested_Virtualization
- Proxmox VE, `qm` manual, `watchdog` option: https://pve.proxmox.com/pve-docs/qm.1.html
- Nutanix v4 VMM SDK, `Vm` model (`is_cpu_passthrough_enabled`, `HardwareVirtualization`): https://developers.nutanix.com/api/v1/sdk/namespaces/main/vmm/versions/v4.0/languages/python/ntnx_vmm_py_client.models.vmm.v4.ahv.config.Vm.html

Published numbers (company blogs, not measurements of ours):

- PandaStack, "Best Bare Metal Providers for Firecracker (2026)", 2026-10-06: https://www.pandastack.ai/blog/best-bare-metal-providers-for-firecracker-2026/
- plori, "Firecracker sandboxes on nested virtualization": https://plori.ai/blog/firecracker-sandboxes-nested-virtualization
