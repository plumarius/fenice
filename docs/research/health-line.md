# Issue #44: the health line (microcode, KVM, panics, uplink deadline)

Date: 2026-12-15. Issue #44. This note adds detail to the "Panics and
fatal errors" part of `docs/research/init-process-design.md` (section 2) and
corrects one assumption in #44 about the microcode value in QEMU (section 1).

Versions checked: Linux `v6.18.67` (the source and the resolved `.config`
on the build machine), Go `go1.27.4` (the Buildroot `host-go-bin-1.27.4`
tree on the build machine), QEMU `v10.0.13` (the version Debian 13 ships on
the build machine; source read at the upstream tag), Firecracker `v1.18.0`
with `kvm-ioctls` 0.25.0 (the version in its `Cargo.lock`), systemd at
commit `c8a2b3b1` (main, version 263~rc3), NetworkManager at commit
`afc4f181` (main), dhcpcd `v10.5.3`. "Unverified" marks every claim that I
did not read in a primary source or test.

Tests ran on the build machine under QEMU TCG (no KVM there): the debug
image (`qemu-test-debug`) booted with OVMF and a few `-cpu` models, and a
throwaway Go program booted as `/init` with our kernel (`-kernel fenice.efi
-initrd init.cpio`) to watch PID 1 die in different ways.

Status: the PR for #44 follows this note with three choices. The KVM check
stops after `KVM_CREATE_VM`: Firecracker proves the rest in milestone 2, so
the API version check (the kernel is pinned), the 14 capabilities, the
`HLT` run and the `EINTR` retry are left out (an `EINTR` gives `kvm=no`,
which is not a failure). Only the long-running steps and stage 1 run under
a guard; the short checks cannot panic in practice. `clock=ok` means the
clock is at or after the floor, so a boot without a network fails only on
`uplink`. `panic=10` goes on the built-in command line now; the
`kernel.panic` sysctl and `CONFIG_PANIC_TIMEOUT` stay with #45 and #54.

## Summary

1. **Microcode: read the `microcode` line of `/proc/cpuinfo`, and print
   `ucode=none` when the field is missing or when the `flags` line has
   `hypervisor`.** The kernel reads MSR 0x8B (`IA32_BIOS_SIGN_ID`) into
   `cpuinfo_x86.microcode` and prints the line only when the value is not
   0. In any VM the value is chosen by the hypervisor, and the kernel never
   loads microcode there. `make test` uses QEMU's default CPU, which is an
   AMD model, so it shows `microcode : 0x1000065`, not `0x1` (tested). A
   rule "0x1 means none" would print `ucode=0x1000065` in `make test`. With
   `-cpu host` under KVM (Proxmox), QEMU copies the host's real revision
   into the guest, so the value looks real but says nothing about the
   fenice image. Do not use `/sys/devices/system/cpu/cpu0/microcode/version`:
   it does not exist in a VM or with `dis_ucode_ldr` (tested in QEMU).
   `dis_ucode_ldr` does not hide the `/proc/cpuinfo` line; the line then
   shows the revision the firmware loaded, which is what makes a skipped
   update visible.
2. **KVM: in Go with only `syscall`, open `/dev/kvm`, check
   `KVM_GET_API_VERSION == 12`, check Firecracker's 14 capabilities with
   `KVM_CHECK_EXTENSION`, create a VM with `KVM_CREATE_VM`, and run one
   vCPU until it executes `HLT`.** The first four steps are exactly what
   Firecracker 1.18 does before it builds a VM. Only the `HLT` run proves
   that a VM entry works. The whole check is about 130 lines (section 2.5),
   was compiled and vetted, but could not be run on a working KVM (there is
   none on the build machine). Print `kvm=yes` or `kvm=no` in the health
   line, and the reason (`open /dev/kvm: no such file or directory`) on a
   separate `fenice-init:` line. Close every file descriptor; then the VM is
   gone and nothing stays behind. KVM is built in (`CONFIG_KVM=y`,
   `CONFIG_KVM_INTEL=y`), so when VMX is missing, `/dev/kvm` does not exist
   at all (tested in QEMU).
3. **Panics: `recover` covers only a panic in the same goroutine. A long
   list of runtime errors call `fatal` or `throw` and cannot be recovered**
   (concurrent map writes, out of memory, stack overflow, deadlock, thread
   exhaustion, unlock of an unlocked mutex). All of them, an unrecovered
   panic in any goroutine, and a return from `main` end PID 1, and the
   kernel panics with "Attempted to kill init!" (tested, section 3.2). Our
   kernel has `CONFIG_PANIC_TIMEOUT=0` and no `panic=` on the built-in
   line, so today the machine then hangs forever. Writing `10` to
   `/proc/sys/kernel/panic` early in stage 2 makes it reboot (tested with 3
   seconds). `GOTRACEBACK=crash` does not help PID 1: the kernel drops the
   `SIGABRT`, and the runtime exits with 134 instead of 2 (tested). Keep
   `debug.SetTraceback("all")`. Run every long-running goroutine through a
   small `supervise` wrapper: it recovers a panic, prints the stack, records
   a FAILED check, and starts the step again after a pause (section 3.5).
   Protect the shared check results with a mutex, because a data race on a
   map is one of the errors that `recover` cannot catch.
4. **Uplink deadline: 30 seconds.** dhcpcd gives up after 30 seconds by
   default, NetworkManager's wait-online after 60, and
   systemd-networkd-wait-online after 120. The health line should wait at
   most 30 seconds from the start of stage 2 for the uplink, then print
   `fenice: FAILED uplink: ...`. `KeepUplink` keeps trying in the
   background.

## 1. The microcode revision

### 1.1 Where the value comes from

`/proc/cpuinfo` prints the field only when it is not zero
([`arch/x86/kernel/cpu/proc.c` lines 85 to 86](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/cpu/proc.c?h=v6.18.67#n85)):

```c
if (c->microcode)
	seq_printf(m, "microcode\t: 0x%x\n", c->microcode);
```

On Intel, `early_init_intel()` fills `c->microcode` for family 6 and later
([`arch/x86/kernel/cpu/intel.c` line 207](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/cpu/intel.c?h=v6.18.67#n202)).
It uses the sequence from the Intel SDM: write 0 to MSR 0x8B, run `CPUID`
leaf 1, then read MSR 0x8B; the revision is the high 32 bits (EDX)
([`arch/x86/include/asm/microcode.h` lines 64 to 77](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/include/asm/microcode.h?h=v6.18.67#n64);
`MSR_IA32_UCODE_REV` is `0x8b` in
[`msr-index.h` line 939](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/include/asm/msr-index.h?h=v6.18.67#n939)).
On AMD the kernel reads `MSR_AMD64_PATCH_LEVEL`, which has the same number
0x8B, and keeps the low 32 bits
([`amd.c` line 627](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/cpu/amd.c?h=v6.18.67#n627)).

After an early or late load the loader writes the new revision back into
`cpu_data(cpu).microcode`
([`microcode/intel.c` line 477](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/cpu/microcode/intel.c?h=v6.18.67#n477),
[`microcode/core.c` lines 836 to 838](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/cpu/microcode/core.c?h=v6.18.67#n836)).
So `/proc/cpuinfo` shows the revision that is running now, per CPU.

### 1.2 When the loader is off, and the sysfs file

`microcode_loader_disabled()` returns true when `dis_ucode_ldr` was given,
and also when CPUID leaf 1 has bit 31 of ECX set, which is the "running
under a hypervisor" bit
([`microcode/core.c` lines 111 to 136](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/cpu/microcode/core.c?h=v6.18.67#n111)).
`dis_ucode_ldr` is read from `boot_command_line` in
`early_parse_cmdline()` (lines 139 to 165); #36 and
`docs/research/kernel-cmdline-kvm-cgroups.md` explain why the firmware's
line still reaches it.

When the loader is off, `microcode_init()` returns `-EINVAL` before it
creates the sysfs group (lines 872 to 873). So
`/sys/devices/system/cpu/cpu0/microcode/version` (lines 765 to 781) is
missing in every VM and with `dis_ucode_ldr`. It also prints the same MSR
value as `/proc/cpuinfo` when it exists. It is not a better source.

`dis_ucode_ldr` only stops the kernel from loading an update. The revision
is still read in `early_init_intel()`, so `/proc/cpuinfo` shows what the
firmware loaded. Example: firmware loads 0x129, the image carries 0x12b, a
boot entry adds `dis_ucode_ldr`; the health line then says `ucode=0x129`.
Milestone 7 compares this with the image's revision.

The kernel itself does not trust the value in a VM. From
`cpu_has_old_microcode()`
([`common.c` lines 1402 to 1405](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/cpu/common.c?h=v6.18.67#n1402)):

```c
/*
 * Hosts usually lie to guests with a super high microcode
 * version. Just ignore what hosts tell guests:
 */
if (boot_cpu_has(X86_FEATURE_HYPERVISOR))
	return false;
```

### 1.3 The value under QEMU TCG

QEMU's TCG returns the CPU property `ucode-rev` for a read of MSR 0x8B
([`tcg/system/misc_helper.c` lines 467 to 468](https://gitlab.com/qemu-project/qemu/-/blob/v10.0.13/target/i386/tcg/system/misc_helper.c#L467)).
The property defaults to 0
([`cpu.c` line 8885](https://gitlab.com/qemu-project/qemu/-/blob/v10.0.13/target/i386/cpu.c#L8885)),
and then realize sets a default that depends on the vendor
([`cpu.c` lines 8241 to 8251](https://gitlab.com/qemu-project/qemu/-/blob/v10.0.13/target/i386/cpu.c#L8241)):

```c
if (cpu->ucode_rev == 0) {
    /* The default is the same as KVM's. ... */
    if (IS_AMD_CPU(env)) {
        cpu->ucode_rev = 0x01000065;
    } else {
        cpu->ucode_rev = 0x100000000ULL;
    }
}
```

For Intel models the revision is the high half, so the guest sees `0x1`.
For AMD models it is the low half, `0x1000065`. QEMU's default CPU model
(`qemu64`) and `-cpu max` under TCG report `AuthenticAMD`. `make test`
(`tests/boot/run.sh` line 77) gives no `-cpu`, so it gets the AMD value.

Tested on the build machine with the debug image (`-machine q35 -accel
tcg`, OVMF):

| `-cpu` | `vendor_id` | `microcode` line | sysfs `microcode/` |
|---|---|---|---|
| (none, as in `make test`) | `AuthenticAMD` | `0x1000065` | missing |
| `max` | `AuthenticAMD` | `0x1000065` | missing |
| `Skylake-Client-v4` | `GenuineIntel` | `0x1` | missing |
| `Skylake-Client-v4,ucode-rev=0x12b00000000` | `GenuineIntel` | `0x12b` | missing |

With `-smp 2`, both CPUs had a `microcode` line and the `flags` line of
both had `hypervisor`. `dmesg` had no `microcode: Current revision` line,
which matches `microcode_init()` stopping early.

### 1.4 The value under KVM with `-cpu host` (Proxmox)

- KVM keeps a per-vCPU `microcode_version`. A guest read of MSR 0x8B
  returns it; a guest write is ignored; only the VMM (host-initiated
  write) can set it
  ([`x86.c` lines 3614 to 3617 and 4076 to 4078](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/x86.c?h=v6.18.67#n3614)).
  The default at vCPU creation is `0x100000000`, so `0x1`
  ([`vmx.c` lines 4838 to 4839](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/vmx/vmx.c?h=v6.18.67#n4838)).
- KVM offers MSR 0x8B as a "feature MSR" on `/dev/kvm`. Reading it there
  returns the host's real MSR
  ([`x86.c` lines 1364 to 1366](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/x86.c?h=v6.18.67#n1364)):
  `rdmsrq_safe(index, data)`.
- QEMU's `host` model (and `max` under KVM) copies that value into
  `ucode_rev` when the user gave none
  ([`kvm/kvm-cpu.c` lines 78 to 82](https://gitlab.com/qemu-project/qemu/-/blob/v10.0.13/target/i386/kvm/kvm-cpu.c#L78)),
  and writes it into every vCPU
  ([`kvm/kvm.c` lines 3900 to 3902](https://gitlab.com/qemu-project/qemu/-/blob/v10.0.13/target/i386/kvm/kvm.c#L3900),
  called from `kvm_init_msrs()` at vCPU init, line 2366).

So the Proxmox test VM with `--cpu host` shows the Proxmox host's real
revision (unverified: no KVM machine to test on). With a named model, for
example Proxmox's default type, it shows `0x1`. Either way it is not the
fenice image's revision, because the guest kernel never loads microcode.

### 1.5 Real Intel hardware

The value is the running revision, for example `0x12b`. The line is
missing only if MSR 0x8B reads 0. Modern Intel platforms load an update
from firmware before the OS starts, so I expect the field to always be
there on the laptop (unverified).

### 1.6 What the health line should print

```
flags contains "hypervisor"     -> ucode=none
no "microcode" line (value 0)   -> ucode=none
otherwise                       -> ucode=<value as the kernel prints it>, e.g. ucode=0x12b
```

Take the value of the first `processor` block. Print the raw value on its
own line for debugging, for example
`fenice-init: ucode: vm, cpuinfo says 0x1000065`. None of these cases is a
failure in M01. A later check could also compare the value across CPUs:
after a good early load all CPUs match.

## 2. A correct "KVM works" check

### 2.1 What Firecracker 1.18 checks

`Kvm::new()` in
[`src/vmm/src/vstate/kvm.rs` lines 29 to 44](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/vstate/kvm.rs#L29):

1. Open `/dev/kvm` with `O_RDWR | O_CLOEXEC`
   ([kvm-ioctls 0.25.0 `system.rs` lines 97 to 135](https://docs.rs/crate/kvm-ioctls/0.25.0/source/src/ioctls/system.rs)).
   On failure the error says: "Make sure the user launching the
   firecracker process is configured on the /dev/kvm file's ACL."
2. `KVM_GET_API_VERSION` must equal `KVM_API_VERSION` (12).
3. Every capability in `DEFAULT_CAPABILITIES` must give a non-zero
   `KVM_CHECK_EXTENSION` (`check_capabilities()`, lines 65 to 72). On
   x86_64 the list has 14 entries
   ([`arch/x86_64/kvm.rs` lines 31 to 46](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/arch/x86_64/kvm.rs#L31)):
   `IRQCHIP`, `IOEVENTFD`, `IRQFD`, `USER_MEMORY`, `SET_TSS_ADDR`, `PIT2`,
   `PIT_STATE2`, `ADJUST_CLOCK`, `DEBUGREGS`, `MP_STATE`, `VCPU_EVENTS`,
   `XCRS`, `XSAVE`, `EXT_CPUID`. A CPU template can add or remove
   capabilities.
4. `init_arch()` asks for dynamic XSTATE features and calls
   `KVM_GET_SUPPORTED_CPUID`.
5. Later, `create_common()` calls `KVM_CREATE_VM` with type 0 and retries
   up to 5 times on `EINTR`
   ([`vstate/vm.rs` lines 174 to 208](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/vstate/vm.rs#L174)).
   The comment explains that the create path takes `mm_take_all_locks()`,
   which is slow and checks for pending signals.

### 2.2 The ioctl numbers

All `/dev/kvm` and VM ioctls use `KVMIO = 0xAE`
([`include/uapi/linux/kvm.h` line 663](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/include/uapi/linux/kvm.h?h=v6.18.67#n663)).
On x86, `_IO(t, nr)` is `t<<8 | nr`, and `_IOW` adds `1<<30` and
`size<<16` (`include/uapi/asm-generic/ioctl.h` lines 44 to 85).

| Name | Definition (`kvm.h` line) | Number |
|---|---|---|
| `KVM_GET_API_VERSION` | `_IO(KVMIO, 0x00)` (691) | `0xAE00` |
| `KVM_CREATE_VM` | `_IO(KVMIO, 0x01)` (692) | `0xAE01` |
| `KVM_CHECK_EXTENSION` | `_IO(KVMIO, 0x03)` (700) | `0xAE03` |
| `KVM_GET_VCPU_MMAP_SIZE` | `_IO(KVMIO, 0x04)` (704) | `0xAE04` |
| `KVM_CREATE_VCPU` | `_IO(KVMIO, 0x41)` (1220) | `0xAE41` |
| `KVM_SET_USER_MEMORY_REGION` | `_IOW(KVMIO, 0x46, 32-byte struct)` (1224) | `0x4020AE46` |
| `KVM_SET_TSS_ADDR` | `_IO(KVMIO, 0x47)` (1226) | `0xAE47` |
| `KVM_RUN` | `_IO(KVMIO, 0x80)` (1312) | `0xAE80` |

`KVM_API_VERSION` is 12 (line 22). `KVM_EXIT_HLT` is 5 (line 151). The
capability numbers are on lines 711 to 781, for example `KVM_CAP_IRQCHIP`
0, `KVM_CAP_USER_MEMORY` 3, `KVM_CAP_IRQFD` 32, `KVM_CAP_IOEVENTFD` 36,
`KVM_CAP_XSAVE` 55. The kernel side is `kvm_dev_ioctl()`
([`virt/kvm/kvm_main.c` lines 5579 to 5600](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/virt/kvm/kvm_main.c?h=v6.18.67#n5579)).

### 2.3 Failure cases

| Case | What happens | Seen as |
|---|---|---|
| CPU has no VMX: QEMU TCG, or Proxmox with nested KVM off | `kvm_intel` init fails with "VMX not supported by CPU N" ([`vmx.c` line 2794](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/vmx/vmx.c?h=v6.18.67#n2789)); KVM is built in, so `/dev/kvm` is never registered | `open`: `ENOENT` (tested in QEMU; the Proxmox case is unverified) |
| VMX turned off in firmware | `feat_ctl.c` prints "VMX (outside TXT) disabled by BIOS" ([line 180](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kernel/cpu/feat_ctl.c?h=v6.18.67#n176)) and clears the feature; `vmx.c` line 2799 prints "VMX not enabled (by BIOS) in MSR_IA32_FEAT_CTL" | `open`: `ENOENT` |
| `/dev` not mounted (devtmpfs) | no node | `open`: `ENOENT` |
| Not root | `kvm_dev` sets no mode ([`kvm_main.c` lines 5620 to 5624](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/virt/kvm/kvm_main.c?h=v6.18.67#n5620)), so devtmpfs makes it `0600 root:root` | `open`: `EACCES`. PID 1 is root; this matters later for the jailer's user. |
| A capability is missing | e.g. `CONFIG_KVM_IOAPIC` off (our `rules.txt` requires it on) | `KVM_CHECK_EXTENSION` returns 0 |
| `KVM_CREATE_VM` fails | `ENOMEM`; `EINTR` under load; or `kvm_enable_virtualization()` fails ([`kvm_main.c` line 1196](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/virt/kvm/kvm_main.c?h=v6.18.67#n1196)) | an errno |
| VM entry fails (rare; nested bugs) | `KVM_RUN` returns with `KVM_EXIT_FAIL_ENTRY` (9) or `KVM_EXIT_INTERNAL_ERROR` (17) | exit reason other than 5 |

Our command line has `kvm_intel.nested=0`. That only stops guests of
fenice from using VMX themselves. It does not change whether `/dev/kvm`
works in fenice.

The kernel config builds KVM in: `os/kernel/kvm.config` and
`os/kernel/rules.txt` have `CONFIG_KVM=y`, `CONFIG_KVM_INTEL=y` and
`CONFIG_KVM_IOAPIC=y` (resolved `.config` lines 738 to 747). No module is
loaded, so "`kvm_intel` not loaded" cannot happen; it becomes "`kvm_intel`
init failed", seen as a missing `/dev/kvm`. The QEMU boot log shows this:

```
[    0.741511] kvm_intel: VMX not supported by CPU 0
# ls -l /dev/kvm
ls: /dev/kvm: No such file or directory
```

### 2.4 Side effects of creating a VM at boot

- `kvm.enable_virt_at_load` defaults to true
  ([`kvm_main.c` line 5627](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/virt/kvm/kvm_main.c?h=v6.18.67#n5627)),
  so VMX is already on in every CPU after boot. Creating a VM only takes a
  reference (`kvm_enable_virtualization()`, line 1196).
- `kvm_create_vm()` (line 1114) takes a reference on the caller's memory
  map, makes a debugfs directory only when debugfs is set up (line 1212),
  and sends a `KVM_EVENT_CREATE_VM` uevent (line 5567). The Host runs no
  udev, so nobody reads it.
- The first `KVM_RUN` starts a `kvm-nx-lpage-recovery` worker task for that
  VM ([`mmu.c` lines 7828 to 7855](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/mmu/mmu.c?h=v6.18.67#n7828),
  called from [`x86.c` line 11538](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/x86.c?h=v6.18.67#n11538)).
  It is stopped when the VM is destroyed.
- When the last file descriptor (VM and vCPU) is closed, the VM is
  destroyed. Nothing stays behind. The cost is a few milliseconds
  (unverified).

So the check has no lasting side effects, as long as it closes every file
descriptor and unmaps the memory. Run it once, in its own goroutine.

### 2.5 The check in Go, standard library only

This prototype was compiled with `go1.27.4`, passed `gofmt` and `go vet`,
and was run on the build machine, where it printed
`kvm=no: open /dev/kvm: no such file or directory`. The success path is
unverified. It should be tried in the Proxmox test VM before #44 relies
on it.

```go
const (
	kvmGetAPIVersion       = 0xAE00     // _IO(KVMIO, 0x00)
	kvmCreateVM            = 0xAE01     // _IO(KVMIO, 0x01)
	kvmCheckExtension      = 0xAE03     // _IO(KVMIO, 0x03)
	kvmGetVcpuMmapSize     = 0xAE04     // _IO(KVMIO, 0x04)
	kvmCreateVcpu          = 0xAE41     // _IO(KVMIO, 0x41)
	kvmSetUserMemoryRegion = 0x4020AE46 // _IOW(KVMIO, 0x46, 32 bytes)
	kvmSetTSSAddr          = 0xAE47     // _IO(KVMIO, 0x47)
	kvmRun                 = 0xAE80     // _IO(KVMIO, 0x80)

	kvmAPIVersion = 12
	kvmExitHLT    = 5
)

// Capabilities that Firecracker 1.18 requires on x86_64.
var firecrackerCaps = []struct {
	name string
	nr   uintptr
}{
	{"IRQCHIP", 0}, {"IOEVENTFD", 36}, {"IRQFD", 32}, {"USER_MEMORY", 3},
	{"SET_TSS_ADDR", 4}, {"PIT2", 33}, {"PIT_STATE2", 35},
	{"ADJUST_CLOCK", 39}, {"DEBUGREGS", 50}, {"MP_STATE", 14},
	{"VCPU_EVENTS", 41}, {"XCRS", 56}, {"XSAVE", 55}, {"EXT_CPUID", 7},
}

func ioctl(fd int, req, arg uintptr) (uintptr, error) {
	r, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, arg)
	if errno != 0 {
		return r, errno
	}
	return r, nil
}

func checkKVM() error {
	kvm, err := syscall.Open("/dev/kvm", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open /dev/kvm: %w", err)
	}
	defer syscall.Close(kvm)
	v, err := ioctl(kvm, kvmGetAPIVersion, 0)
	if err != nil {
		return fmt.Errorf("KVM_GET_API_VERSION: %w", err)
	}
	if v != kvmAPIVersion {
		return fmt.Errorf("api version %d, want %d", v, kvmAPIVersion)
	}
	for _, c := range firecrackerCaps {
		if r, err := ioctl(kvm, kvmCheckExtension, c.nr); err != nil || r == 0 {
			return fmt.Errorf("missing KVM_CAP_%s", c.name)
		}
	}
	vm, err := createVM(kvm) // KVM_CREATE_VM, type 0, retried on EINTR
	if err != nil {
		return err
	}
	defer syscall.Close(vm)
	return runHLT(kvm, vm)
}

// runHLT runs one vCPU from the reset vector (CS base 0xffff0000, IP
// 0xfff0) on memory that holds a single HLT, and expects KVM_EXIT_HLT.
func runHLT(kvm, vm int) error {
	// Firecracker's TSS address; needed for real mode on CPUs without
	// "unrestricted guest".
	if _, err := ioctl(vm, kvmSetTSSAddr, 0xfffbd000); err != nil {
		return fmt.Errorf("KVM_SET_TSS_ADDR: %w", err)
	}
	const base, size = 0xffff0000, 0x10000
	mem, err := syscall.Mmap(-1, 0, size, syscall.PROT_READ|syscall.PROT_WRITE,
		syscall.MAP_PRIVATE|syscall.MAP_ANONYMOUS)
	if err != nil {
		return err
	}
	defer syscall.Munmap(mem)
	mem[0xfff0] = 0xf4 // HLT
	region := struct {
		slot, flags                  uint32
		guestPhys, memSize, userAddr uint64
	}{0, 0, base, size, uint64(uintptr(unsafe.Pointer(&mem[0])))}
	if _, err := ioctl(vm, kvmSetUserMemoryRegion, uintptr(unsafe.Pointer(&region))); err != nil {
		return fmt.Errorf("KVM_SET_USER_MEMORY_REGION: %w", err)
	}
	cpu, err := ioctl(vm, kvmCreateVcpu, 0)
	if err != nil {
		return fmt.Errorf("KVM_CREATE_VCPU: %w", err)
	}
	defer syscall.Close(int(cpu))
	runSize, err := ioctl(kvm, kvmGetVcpuMmapSize, 0)
	if err != nil {
		return fmt.Errorf("KVM_GET_VCPU_MMAP_SIZE: %w", err)
	}
	run, err := syscall.Mmap(int(cpu), 0, int(runSize),
		syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		return err
	}
	defer syscall.Munmap(run)
	if _, err := ioctl(int(cpu), kvmRun, 0); err != nil {
		return fmt.Errorf("KVM_RUN: %w", err)
	}
	// struct kvm_run: exit_reason is the __u32 at offset 8.
	if reason := *(*uint32)(unsafe.Pointer(&run[8])); reason != kvmExitHLT {
		return fmt.Errorf("KVM_RUN: exit reason %d, want %d (HLT)", reason, kvmExitHLT)
	}
	return nil
}
```

Notes on the code:

- The reset state needs no `KVM_SET_SREGS`: KVM sets CS selector `0xf000`
  with base `0xffff0000`
  ([`vmx.c` lines 4866 to 4867](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/vmx/vmx.c?h=v6.18.67#n4866))
  and RIP `0xfff0`
  ([`x86.c` line 12260](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/x86.c?h=v6.18.67#n12260)).
  The first instruction is at guest address `0xfffffff0`, which is offset
  `0xfff0` of the memory slot.
- The `struct kvm_userspace_memory_region` layout (`kvm.h` lines 30 to 36)
  and the `exit_reason` offset (`struct kvm_run`, lines 215 to 222) match
  the Go struct and the offset 8 above.
- `KVM_RUN` with a guest that halts at once returns quickly. A buggy guest
  setup could loop instead. To be safe, run the check in its own goroutine
  and treat "no answer after 5 seconds" as `kvm=no`.
- If the HLT run is ever too risky, stopping after `KVM_CREATE_VM` is the
  same check Firecracker makes before it creates its VM. It proves that
  KVM is there and VMX is on, but not that a VM entry works.

## 3. What `recover` cannot catch in PID 1

### 3.1 Errors that end the program

`recover` stops a panic only in the goroutine that panicked, and only from
a deferred function. Everything below ends the whole process. The runtime
uses `throw` for a runtime bug and `fatal` for a user bug; both go to
`fatalthrow`, which prints and calls `exit(2)` with no recovery
([`panic.go` lines 1236, 1257 and 1436 to 1465](https://github.com/golang/go/blob/go1.27.4/src/runtime/panic.go#L1236)).

| Condition | Message | Source (go1.27.4) |
|---|---|---|
| Panic with no `recover` in its goroutine | `panic: ...` then `fatalpanic` | [`runtime/panic.go` line 1472](https://github.com/golang/go/blob/go1.27.4/src/runtime/panic.go#L1472) |
| Map written from two goroutines | `fatal error: concurrent map writes` | [`internal/runtime/maps/map.go` lines 507, 533, 548, 677](https://github.com/golang/go/blob/go1.27.4/src/internal/runtime/maps/map.go#L507) |
| Map read while written | `fatal error: concurrent map read and map write` | [same file, line 432](https://github.com/golang/go/blob/go1.27.4/src/internal/runtime/maps/map.go#L432) |
| Out of memory | `fatal error: out of memory` | [`runtime/mcache.go` line 207](https://github.com/golang/go/blob/go1.27.4/src/runtime/mcache.go#L207), `stack.go` 202, 363, 424, `malloc.go` 866 to 896 |
| Stack overflow (1 GB per goroutine) | `goroutine stack exceeds 1000000000-byte limit`, `fatal error: stack overflow` | [`runtime/stack.go` lines 1200 to 1207](https://github.com/golang/go/blob/go1.27.4/src/runtime/stack.go#L1200), limit in [`proc.go` line 164](https://github.com/golang/go/blob/go1.27.4/src/runtime/proc.go#L164) |
| No goroutine can ever run again | `fatal error: all goroutines are asleep - deadlock!` | [`runtime/proc.go` line 6519](https://github.com/golang/go/blob/go1.27.4/src/runtime/proc.go#L6519) |
| `runtime.Goexit` in `main` | `no goroutines (main called runtime.Goexit) - deadlock!` | [`runtime/proc.go` line 6477](https://github.com/golang/go/blob/go1.27.4/src/runtime/proc.go#L6477) |
| More than 10000 OS threads | `fatal error: thread exhaustion` | [`runtime/proc.go` lines 876 and 990](https://github.com/golang/go/blob/go1.27.4/src/runtime/proc.go#L985) |
| `clone` fails | `failed to create new OS thread`, `fatal error: newosproc` | [`runtime/os_linux.go` lines 195 to 199](https://github.com/golang/go/blob/go1.27.4/src/runtime/os_linux.go#L195) |
| Fault inside runtime code or a system call | `fatal error: unexpected signal during runtime execution` | [`runtime/signal_unix.go` line 915](https://github.com/golang/go/blob/go1.27.4/src/runtime/signal_unix.go#L905); `canpanic()` decides, [`panic.go` line 1640](https://github.com/golang/go/blob/go1.27.4/src/runtime/panic.go#L1640) |
| Unlock of an unlocked mutex | `fatal error: sync: unlock of unlocked mutex` | [`internal/sync/mutex.go` line 204](https://github.com/golang/go/blob/go1.27.4/src/internal/sync/mutex.go#L204); RWMutex: [`sync/rwmutex.go` lines 132, 212](https://github.com/golang/go/blob/go1.27.4/src/sync/rwmutex.go#L132) |
| `os.Exit`, `log.Fatal`, or `main` returns | normal exit | |

A nil pointer dereference, an index out of range, or a nil map write in
ordinary Go code is a normal runtime panic and can be recovered.

### 3.2 What the machine does (tested)

A tiny Go program was booted as `/init` with our kernel. Results, shortened
to the lines that matter:

```
# a goroutine writes to a nil map, no recover
panic: assignment to entry in nil map
goroutine 7 [running]:
main.main.func1()
...
Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000200

# 4 goroutines write one map, each inside recover; -smp 2
fatal error: concurrent map writes
...
Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000200

# select {} in main
fatal error: all goroutines are asleep - deadlock!
Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000200

# main returns
Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000000

# a nil dereference inside recover: the program goes on
init[1]: segfault at 0 ip 000000000049d942 sp ... error 4 in init[...]
fenice: FAILED clock: panic: runtime error: invalid memory address or nil pointer dereference
```

The exit code is the process status shifted left by 8, so `0x200` is
`exit(2)`. The panic comes from `do_exit()` when the last thread of the
global init exits
([`kernel/exit.c` lines 939 to 941](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/exit.c?h=v6.18.67#n935)).

The `segfault` line in the last case is printed by the kernel even though
Go handled the signal. `unhandled_signal()` always returns true for the
global init
([`kernel/signal.c` lines 560 to 564](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/signal.c?h=v6.18.67#n560)),
so `show_signal_msg()` logs it
([`arch/x86/mm/fault.c` lines 744 to 751](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/mm/fault.c?h=v6.18.67#n744)).
Expect this line on the console for every recovered nil dereference in
PID 1.

### 3.3 After the kernel panic: `panic=N`

`panic()` waits `panic_timeout` seconds and then reboots if it is above 0.
It reboots at once if it is below 0, and it loops forever if it is 0
([`kernel/panic.c` lines 565 to 591](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/panic.c?h=v6.18.67#n565)).
The start value is `CONFIG_PANIC_TIMEOUT` (line 72), and both `panic=` on
the command line (line 1007) and the sysctl `kernel.panic` change it.

Our state: `CONFIG_CMDLINE="console=ttyS0 kvm_intel.nested=0 noinitrd"`
(`os/board/qemu-test/linux.config` line 7, with
`CONFIG_CMDLINE_OVERRIDE=y`) has no `panic=`. The resolved config has
`CONFIG_PANIC_TIMEOUT=0` (`.config` line 5303). So today a dead PID 1 hangs
the machine forever. `make test` would only notice at its timeout (120
seconds by default, `tests/boot/run.sh` line 34).

The sysctl works from PID 1. The test program mounted `/proc`, wrote `3` to
`/proc/sys/kernel/panic`, and panicked:

```
Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000200
Rebooting in 3 seconds..
```

QEMU ran with `-no-reboot`, so it exited, and the whole run took 13
seconds. `docs/research/hardening-sysctls.md` already proposes
`kernel.panic=10` and `CONFIG_PANIC_TIMEOUT=10` (#45). The Kconfig value
covers a panic before `fenice-init` runs; the sysctl alone does not.

### 3.4 `debug.SetTraceback("all")` and `GOTRACEBACK=crash`

- `all` prints every user goroutine, not only the one that failed
  ([`runtime/extern.go` lines 246 to 262](https://github.com/golang/go/blob/go1.27.4/src/runtime/extern.go#L246)).
  That is what we want on the serial console. `SetTraceback` cannot go
  below the level of the `GOTRACEBACK` environment variable
  ([`runtime/debug/garbage.go` lines 170 to 179](https://github.com/golang/go/blob/go1.27.4/src/runtime/debug/garbage.go#L170)),
  and with a built-in command line PID 1 has no such variable.
  `SetTraceback` runs in `main`, so a panic in a package `init` function
  still uses the default level.
- `crash` adds runtime frames and then calls `crash()`, which is
  `dieFromSignal(SIGABRT)`
  ([`runtime/signal_unix.go` lines 969 to 996 and 1063](https://github.com/golang/go/blob/go1.27.4/src/runtime/signal_unix.go#L969)).
  For PID 1 the kernel drops a `SIGABRT` that has the default action
  ([`kernel/signal.c` lines 94 to 96](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/signal.c?h=v6.18.67#n84));
  only `SIGKILL` and `SIGSTOP` sent by the kernel itself are not dropped.
  So the runtime falls through to `exit(128 + 6)`. Tested:
  `Attempted to kill init! exitcode=0x00008600`. No core dump is written.
  `crash` gives nothing useful for PID 1; keep `all`.

### 3.5 A pattern for `fenice-init`

Wrap each long-running goroutine (`KeepUplink`, `KeepClock`, `keepGetty`)
so that a panic becomes a FAILED check, the stack is printed, and the step
starts again after a pause.

```go
// guard runs f. A panic in f becomes an error, and its stack goes to the
// console, because recover alone loses it.
func guard(name string, f func()) (err error) {
	defer func() {
		if r := recover(); r != nil {
			say(fmt.Sprintf("%s: panic: %v\n%s", name, r, debug.Stack()))
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	f()
	return nil
}

// supervise runs f again after each panic, with a capped backoff. A
// normal return ends it.
func supervise(health *Health, name string, f func()) {
	for wait := time.Second; ; wait = min(2*wait, time.Minute) {
		err := guard(name, f)
		if err == nil {
			return
		}
		health.Fail(name, err) // before the line: FAILED; after: a new FAILED line
		time.Sleep(wait)
	}
}

// in stage2:
go supervise(health, "uplink", func() {
	boot.KeepUplink(say, func() {
		clockOnce.Do(func() { go supervise(health, "clock", func() { boot.KeepClock(floor, say) }) })
	})
})
```

Points to keep:

- Every `go` statement in `fenice-init` needs its own wrapper. The
  callback in `KeepUplink` starts `KeepClock` with `go`; a panic there is
  outside the uplink wrapper. A `sync.Once` stops a restarted
  `KeepUplink` from starting a second `KeepClock`.
- A restarted step must not leak: close sockets and netlink file
  descriptors with `defer` inside the step.
- `Health` holds the list of checks (name, value, error) behind a
  `sync.Mutex`. A map shared by goroutines without a lock is exactly the
  "concurrent map writes" case that `recover` cannot stop.
- `debug.SetTraceback("all")` stays the first line of `main`.
- Write `10` to `/proc/sys/kernel/panic` right after `/proc` is mounted in
  stage 2, unless `CONFIG_PANIC_TIMEOUT=10` lands first (#45).

## 4. A deadline for the uplink

Other tools give the network a fixed time and then report a failure.
`systemd-networkd-wait-online` waits 120 seconds by default
([`wait-online.c` line 22](https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/network/wait-online/wait-online.c#L22):
`arg_timeout = 120 * USEC_PER_SEC`; its man page says "Defaults to 120
seconds"). NetworkManager's `NetworkManager-wait-online.service` runs
`nm-online -s -q` with `NM_ONLINE_TIMEOUT=60`
([`data/NetworkManager-wait-online.service.in`](https://github.com/NetworkManager/NetworkManager/blob/afc4f181564f04b1eb5fcd9bbd32e0b25f49a8c8/data/NetworkManager-wait-online.service.in)),
and its comment says the timeout "should commonly not be reached". dhcpcd
gives up after 30 seconds by default
([`dhcpcd.8.in` lines 520 to 523](https://github.com/NetworkConfiguration/dhcpcd/blob/v10.5.3/src/dhcpcd.8.in#L520)).
For fenice, 30 seconds from the start of stage 2 fits: our DHCP client
retries after 4, 8, 16 seconds (`internal/boot/uplink.go` lines 152 to
168), so 30 seconds allows about four tries, and it stays well inside the
120-second `make test` timeout. At the deadline, print the line with the
reason, for example `fenice: FAILED uplink: no carrier` for `-nic none`
(or `no lease` when a link is up but DHCP gets no answer), and let `KeepUplink` go on. Make the `clock` check mean
"the floor was applied", not "SNTP answered", so that a boot without a
network fails only on `uplink`.

## Unverified claims

- The success path of the KVM check (`KVM_CREATE_VM` and the HLT run). It
  was compiled, vetted and run only where `/dev/kvm` is missing.
- That the Proxmox VM with `--cpu host` shows the Proxmox host's real
  microcode revision (read in QEMU and KVM source only).
- That Proxmox with nested KVM off gives a guest without VMX, and so the
  same "VMX not supported" message and no `/dev/kvm` (read in source only).
- That the `microcode` line is always present on real Intel hardware.
- That creating and running a VM for the check costs only a few
  milliseconds.
- That Proxmox's default CPU type (not `host`) shows `0x1`: QEMU's default
  for named Intel models is `0x100000000`, but I did not check which model
  Proxmox uses by default.

## Sources

Kernel (Linux v6.18.67, stable tree; also read on the build machine under
`~/.cache/fenice/output/qemu-test/build/linux-6.18.67/`):

- `arch/x86/kernel/cpu/proc.c`, `arch/x86/kernel/cpu/intel.c`,
  `arch/x86/kernel/cpu/amd.c`, `arch/x86/kernel/cpu/common.c`,
  `arch/x86/kernel/cpu/feat_ctl.c`, `arch/x86/kernel/cpu/microcode/core.c`,
  `arch/x86/kernel/cpu/microcode/intel.c`, `arch/x86/include/asm/microcode.h`,
  `arch/x86/include/asm/msr-index.h`, `arch/x86/kvm/x86.c`,
  `arch/x86/kvm/vmx/vmx.c`, `arch/x86/kvm/mmu/mmu.c`, `virt/kvm/kvm_main.c`,
  `include/uapi/linux/kvm.h`, `include/uapi/asm-generic/ioctl.h`,
  `kernel/exit.c`, `kernel/signal.c`, `kernel/panic.c`,
  `arch/x86/mm/fault.c`:
  https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/?h=v6.18.67
- Resolved config: `~/.cache/fenice/output/qemu-test/build/linux-6.18.67/.config`
  lines 438, 505 to 507, 738 to 747, 5302 to 5303.
- Repo: `os/board/qemu-test/linux.config`, `os/kernel/kvm.config`,
  `os/kernel/rules.txt`, `tests/boot/run.sh`, `cmd/fenice-init/main.go`,
  `internal/boot/uplink.go`.

QEMU (v10.0.13):

- https://gitlab.com/qemu-project/qemu/-/blob/v10.0.13/target/i386/cpu.c
- https://gitlab.com/qemu-project/qemu/-/blob/v10.0.13/target/i386/kvm/kvm-cpu.c
- https://gitlab.com/qemu-project/qemu/-/blob/v10.0.13/target/i386/kvm/kvm.c
- https://gitlab.com/qemu-project/qemu/-/blob/v10.0.13/target/i386/tcg/system/misc_helper.c

Firecracker (v1.18.0) and kvm-ioctls (0.25.0):

- https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/vstate/kvm.rs
- https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/arch/x86_64/kvm.rs
- https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/vstate/vm.rs
- https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/arch/x86_64/layout.rs
  (line 41, `KVM_TSS_ADDRESS`)
- https://docs.rs/crate/kvm-ioctls/0.25.0/source/src/ioctls/system.rs
- https://docs.rs/crate/kvm-ioctls/0.25.0/source/src/kvm_ioctls.rs

Go (go1.27.4; also read under
`~/.cache/fenice/output/qemu-test/build/host-go-bin-1.27.4/src/`):

- https://github.com/golang/go/blob/go1.27.4/src/runtime/panic.go
- https://github.com/golang/go/blob/go1.27.4/src/runtime/proc.go
- https://github.com/golang/go/blob/go1.27.4/src/runtime/stack.go
- https://github.com/golang/go/blob/go1.27.4/src/runtime/mcache.go
- https://github.com/golang/go/blob/go1.27.4/src/runtime/os_linux.go
- https://github.com/golang/go/blob/go1.27.4/src/runtime/signal_unix.go
- https://github.com/golang/go/blob/go1.27.4/src/runtime/extern.go
- https://github.com/golang/go/blob/go1.27.4/src/runtime/debug/garbage.go
- https://github.com/golang/go/blob/go1.27.4/src/internal/runtime/maps/map.go
- https://github.com/golang/go/blob/go1.27.4/src/internal/sync/mutex.go
- https://github.com/golang/go/blob/go1.27.4/src/sync/rwmutex.go

Network wait tools:

- systemd `src/network/wait-online/wait-online.c` and
  `man/systemd-networkd-wait-online.service.xml` at commit `c8a2b3b1`:
  https://github.com/systemd/systemd/tree/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761
- NetworkManager `data/NetworkManager-wait-online.service.in` at commit
  `afc4f181`
- dhcpcd `src/dhcpcd.8.in` at `v10.5.3`

Intel SDM, Volume 3A, section "Microcode Update Facilities" (reading the
revision through `IA32_BIOS_SIGN_ID` after `CPUID`), as quoted in the
kernel comment in `microcode.h`; I did not reread the SDM itself.
