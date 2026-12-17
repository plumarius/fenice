# Cloud Hypervisor, and Windows guests next to Firecracker

Date: 2026-12-17. Research for ADR 0002 ("Cloud Hypervisor can be added
later for Windows guests") and PLAN.md section 2 ("Not in version 1:
Windows VMs (needs Cloud Hypervisor)") and the "later" row of section 9.
It also touches ADR 0010 (core scheduling), ADR 0015 (the jailer),
`os/kernel/rules.txt`, and the notes `jailer.md`, `snapshot-forks.md`,
`vm-density-and-overcommit.md` and `nested-virtualization.md`.

## Question

What does Cloud Hypervisor bring compared to Firecracker, for fenice? The
main interest is Windows guests, which Firecracker cannot run. In detail:

1. Windows guests: which versions, which firmware, which drivers, how the
   guest gets disk, network and a console, whether there is graphics, how
   a user reaches the guest, licensing, and known limits.
2. The device model and attack surface compared to Firecracker, the
   seccomp and Landlock sandbox, whether there is a jailer, and what
   fenice would have to build.
3. The API, and how it maps to what `feniced` does with Firecracker.
4. Snapshot, restore and live migration, and snapshot forks.
5. Memory: balloon, huge pages, hotplug, overcommit, boot time, overhead.
6. Architectures and what the Host kernel needs.
7. Project health.
8. Three options: replace Firecracker, run Cloud Hypervisor only for
   Windows VMs, or stay with Firecracker only.

## How each claim is known

- **[code]** and **[docs]**: read in the Cloud Hypervisor source at
  **v55.0** (commit `96bd3afd6d618102dcd4ca4782276468bb62f3ab`, tagged
  2026-11-19), the newest major release. v54.2 (2026-12-15) is a later
  point release of the older line. Paths below are relative to that
  repository and mean v55.0, so a link is
  `https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/<path>`.
  I cloned it fresh into a scratch folder; the `_vendor` clone was not
  used, because this agent cannot run git there.
- Firecracker **v1.18.0** (commit `eaf83bb7`), the version PLAN.md section
  7 pins, for the comparison side.
- Linux **6.18.67**, the Host kernel: `arch/x86/kvm/Kconfig`, `x86.c`,
  `cpuid.c`, `hyperv.c` and `hyperv.h`, fetched from kernel.org at tag
  `v6.18.67`.
- edk2 `OvmfPkg/CloudHv/CloudHvX64.dsc` on tianocore `master`, and the
  release list of the `cloud-hypervisor/edk2` fork (latest release
  `ch-97eeb7b09`, 2026-09-22).
- Kata Containers `0ae0cfe` (the `_vendor` clone), for how another project
  starts Cloud Hypervisor.
- Microsoft's own pages for Windows requirements and evaluation terms,
  read on 2026-12-17.
- The GitHub security advisory list of the Cloud Hypervisor repository,
  read on 2026-12-17 through the GitHub API.
- Nothing was built or run. Every claim about behavior comes from reading
  docs and code. "Open questions" lists what is still unknown.

## Result

1. **Cloud Hypervisor runs Windows, and Firecracker cannot.** Its docs
   name Windows Server 2019, Server Core 2004, Server 2025 and Windows 11
   IoT Enterprise LTSC 2024 as tested. Its CI boots Windows Server 2025 on
   x86_64 and Windows 11 IoT Enterprise on aarch64, with 12 Windows tests
   (boot, snapshot and restore, hotplug, TPM, multi-queue). Firecracker's
   FAQ supports only Linux and OSv guests, and its boot source has a
   required `kernel_image_path`, so there is no firmware boot at all.
2. **Windows needs UEFI (the edk2 `CLOUDHV.fd`), virtio-win drivers, and
   `kvm_hyperv=on`.** BIOS boot is not supported. The lightweight
   rust-hypervisor-firmware is for Linux, not Windows. Windows must be
   installed once under QEMU, because the installer needs a display and
   Cloud Hypervisor has no VGA device.
3. **There is no graphics.** A user reaches Windows over the serial port
   (the Special Administration Console, SAC), over SSH (Windows' OpenSSH
   server), or over RDP through the network. For fenice, SSH with an RDP
   tunnel fits the current network policy without a new open port.
4. **`kvm_hyperv=on` needs `CONFIG_KVM_HYPERV=y` in the Host kernel, which
   fenice turns off today.** Cloud Hypervisor then calls
   `enable_hyperv_synic().unwrap()`, so without the option the VMM panics.
   In Linux 6.18 the Hyper-V MSR and hypercall code is reached only when
   the VMM puts the "Hv#1" signature into the guest's CPUID, so turning
   the option on should not open it to Firecracker guests. A proof must
   show that.
5. **The device model is larger and always uses PCI.** Every virtio device
   sits on virtio-pci; there is no MMIO transport. ADR 0002 forbids
   Firecracker's PCI transport because of CVE-2026-5747. Cloud Hypervisor
   also emulates the IOAPIC and PIC in user space (split irqchip), reads
   qcow2, VHD, VHDX and VMDK images, and offers vhost-user, VFIO, vDPA,
   virtio-fs, pmem, TPM and hotplug. fenice can leave most of these unused
   but cannot remove them from the binary: the device table says none is
   "build configurable".
6. **There is no jailer.** Cloud Hypervisor sandboxes itself with
   per-thread seccomp filters (on by default) and an optional Landlock
   ruleset (`--landlock`). Its threat model says that, until Landlock can
   block AF_UNIX sockets, "sandbox escapes will not be considered security
   vulnerabilities". Firecracker's jailer cannot start it as is: the
   jailer always adds `--id` and `--start-time-us`, which Cloud
   Hypervisor's command line does not accept. `feniced` would have to do
   the chroot, the uid switch, the cgroup and the network namespace
   itself, and add Landlock to the Host kernel's `CONFIG_LSM`.
7. **The API is the same kind as Firecracker's**: HTTP over a Unix socket.
   But it takes one whole VM config in `PUT /api/v1/vm.create` and then
   `vm.boot`, instead of Firecracker's many small `PUT`s. A tap can be
   passed as an open file descriptor (`--net fd=3`, or SCM_RIGHTS on the
   API socket); a disk only as a path.
8. **Snapshot and restore work, also for Windows, and have a copy-on-write
   restore mode** that maps the memory file privately, as Firecracker
   does for forks. VMGenID is always present and changes on every restore.
   Live migration exists (Unix socket or TCP with TLS) and, from v54,
   snapshots from the two previous major releases must restore.
9. **Project health is good, with a fast pace**: a major release about
   every 6 weeks, each supported for about 12 weeks. In the 12 months
   before v55.0, 113 people made 3566 commits; the largest email domains
   are meta.com, cyberus-technology.de, linux.microsoft.com and
   microsoft.com. The project is under the Linux Foundation. Four
   high-severity advisories were published in 2026; three are in code
   fenice would not use (qcow2 metadata, qcow2 backing files,
   virtio-pmem), one in virtio-block's async I/O.
10. **Recommendation (separate from the facts, see the last part):** stay
    with Firecracker only in v1 (option c). When Windows is wanted, add
    Cloud Hypervisor for Windows VMs only (option b), behind the driver
    interface, with its own jail built in `feniced`. Do not replace
    Firecracker (option a).

## 1. Windows guests

### Versions

`docs/windows.md` lines 10 to 12: "Any modern Windows Server version is
compatible, as well as Windows 11. Cloud Hypervisor has been successfully
tested with Windows Server 2019, Windows Server Core 2004, Windows Server
2025, and Windows 11 IoT Enterprise LTSC 2024." Support started in v0.10.0
(line 3). The README says the same in short (lines 42 to 44).

What the CI really boots:

- x86_64: `scripts/run_integration_tests_windows_x86_64.sh` line 16 uses
  `windows-server-2025-amd64-1.raw` with `CLOUDHV.fd`.
- aarch64: `scripts/run_integration_tests_windows_aarch64.sh` lines 18 to
  21 use `windows-11-iot-enterprise-aarch64.raw` with `CLOUDHV_EFI.fd`.
- `cloud-hypervisor/tests/integration.rs` has 12 `test_windows_*` tests
  from line 13702: plain boot, KDNET debugging, TPM, multiple queues,
  snapshot and restore (line 13984), CPU, RAM, net and disk hotplug, two
  multi-device tests, and a qcow2 backing file test.

### Firmware

Cloud Hypervisor boots either a kernel (`--kernel`) or a firmware
(`--firmware`) (README lines 85 to 104). There are two firmwares:

- **rust-hypervisor-firmware** (`hypervisor-fw`), "a lightweight
  Rust-based PVH firmware" for Linux cloud images.
- **edk2 (OVMF) built for Cloud Hypervisor**: `CLOUDHV.fd` on x86_64 and
  `CLOUDHV_EFI.fd` on aarch64, from the project's edk2 fork
  (`docs/uefi.md` lines 7 to 13).

Windows needs the second one. `docs/windows.md` line 14: "only UEFI
capable Windows images are supported ... BIOS boot is not supported."
`docs/uefi.md` line 146: "Windows guests under Cloud Hypervisor only
support UEFI boot, therefore OVMF is mandatory there." The firmware file
is opened read-only (`docs/uefi.md` line 33).

The edk2 platform file `OvmfPkg/CloudHv/CloudHvX64.dsc` (tianocore
`master`) sets `SECURE_BOOT_ENABLE = FALSE` and `SMM_REQUIRE = FALSE`
(lines 32 and 33). So:

- The Host kernel keeps `CONFIG_KVM_SMM` off; the firmware does not need
  SMM.
- The prebuilt firmware has no Secure Boot. I found no UEFI variable store
  that survives a restart (no "nvram" or "pflash" in the Cloud Hypervisor
  source). Whether boot entries and Secure Boot keys can persist is open.

### Drivers

Windows has no virtio drivers of its own. The image needs the virtio-win
drivers from the Fedora project (`docs/windows.md` lines 26 to 28): the
storage driver `viostor` during setup (line 110) and the network driver
`NetKvm` afterwards (line 149). Windows 11 needs the "attestation" signed
driver set (line 27).

### How an image is made

Windows is installed once under QEMU, because the installer needs a
display: "This step currently requires QEMU to install Windows onto the
guest. QEMU is only used at the preparation stage, the resulting image is
then fully functional with Cloud Hypervisor" (`docs/windows.md` line 35).
The disk is a raw file (line 49). QEMU is used once more to enable SAC and
check drivers (line 114). fenice has no QEMU on the Host, so this would
happen on the Mac or on the Proxmox machine, and the raw disk would be
copied to the Host.

### Booting it

The command from `docs/windows.md` lines 120 to 129:

```
cloud-hypervisor \
    --firmware ./CLOUDHV.fd \
    --disk path=./windows-disk.raw,image_type=raw \
    --cpus boot=1,kvm_hyperv=on \
    --memory size=4G \
    --serial tty \
    --console off \
    --net tap=,ip=192.168.249.1,mask=255.255.255.0
```

"It is necessary to always: Pass the `CLOUDHV.fd` firmware with the
`--firmware` option; Add `kvm_hyperv=on` to the `--cpus` option" (lines
131 to 134). The CI test uses the same flags with `boot=2` and 4 GiB
(`integration.rs` lines 13705 to 13710).

A fenice-style version would pass the tap as an open file descriptor, use
an explicit raw image type (so no image format is guessed), put the serial
port on a socket that `feniced` reads, and keep the API socket. Example
for the VM with short id 7 (the paths inside the jail are made up here):

```
cloud-hypervisor \
    --api-socket path=/run/ch.sock \
    --firmware /CLOUDHV.fd \
    --cpus boot=4,kvm_hyperv=on,core_scheduling=off \
    --memory size=8G \
    --disk path=/disk.raw,image_type=raw \
    --net fd=3,mac=02:fe:00:00:00:07 \
    --serial socket=/run/serial.sock \
    --console off \
    --seccomp true \
    --landlock
```

Here `feniced` opens `tap0` itself and starts the VMM with the open tap as
file descriptor 3.

The `fd=3` form is from `docs/macvtap-bridge.md` lines 23 to 29; the
`socket=` serial backend from `docs/device_model.md` lines 43 to 45.
`core_scheduling=off` is explained in section 2.

### Disk, network and console

- **Disk**: virtio-blk over PCI. Raw is enough; the doc creates a raw image
  (`docs/windows.md` line 49).
- **Network**: virtio-net with the `NetKvm` driver. The guest address is
  set inside Windows: in SAC with `i 10 192.168.249.2 255.255.255.0
  192.168.249.1` (line 202), or by DHCP. Windows has no `ip=` kernel
  argument, which is how fenice gives a Linux guest its address today
  (PLAN.md section 3), so a Windows VM needs DHCP or a one-time static
  setup inside the image.
- **Console**: the 16550A serial port. With Emergency Management Services
  turned on in the image (`bcdedit /ems on`, lines 162 to 164), Windows
  prints the SAC prompt there. SAC can open a `cmd` channel (lines 178 to
  186). `docs/windows.md` line 155: "As Cloud Hypervisor doesn't implement
  a VGA adaptor, SAC is an important instrument for the Windows guest
  management." Non-server Windows must first download SAC as an optional
  feature (line 157).

### Graphics

None. The device table in `docs/device_model.md` lines 7 to 24 has no
display device, and the only "gpu" in `vmm/src/config.rs` (line 2228) is a
type name for a generic vhost-user device, which needs an outside backend
process. A GPU is possible only by VFIO passthrough. For fenice this means:
no local screen, no Windows desktop except over RDP.

### How a user reaches the guest

Three ways, from `docs/windows.md`:

1. **SAC over the serial port** (lines 153 to 188). `feniced` already
   plans a bounded serial console (PLAN.md milestone 3), so `fenice
   console win` would reach SAC with no new code in the guest.
2. **SSH**: Windows' own OpenSSH server (lines 248 to 264).
3. **RDP** to the guest address (lines 228 to 246).

The Mac reaches a VM only on TCP port 22 today (`netns-layout.md` line
761). So the simplest fit is SSH, and RDP through an SSH tunnel, with no
change to the Network policy:

```
ssh -L 13389:localhost:3389 administrator@win     # on the Mac
# then point the Mac's RDP client at localhost:13389
```

### Licensing and activation

Facts from Microsoft's pages:

- Windows 11 needs "UEFI, Secure Boot capable", "TPM version 2.0", and 2
  or more cores (Windows 11 specifications page). Cloud Hypervisor offers a
  TPM 2.0 through the separate `swtpm` process (`docs/tpm.md` lines 1 to
  36; `docs/windows.md` lines 32 and 69 to 83). Secure Boot is off in the
  prebuilt firmware (above).
- Windows 11 IoT Enterprise LTSC lists TPM and Secure Boot as "Optional"
  in its "optional minimum requirements" (Microsoft Learn, "Minimum System
  Requirements - Windows IoT Enterprise"). This is likely why it is the
  tested Windows 11 edition, but the Cloud Hypervisor docs do not say so.
- The Windows 11 Enterprise evaluation lasts 90 days; when it expires or
  is not activated, the page warns that the desktop turns black and the PC
  shuts down every hour (Evaluation Center page). The Windows Server 2025
  evaluation "expires in 180 days" and "must
  be activated over the internet in the first 10 days".
- `docs/windows.md` line 270: CPU hotplug needs the guest to be
  "appropriately licensed. SKU limitations like constraints on the number
  of cores are to be taken into consideration."

Concerns to name, without a source that settles them:

- Every Windows VM needs its own license. A snapshot fork or a backup
  restore is a copy of an activated install.
- Moving the existing Proxmox Windows disk to Cloud Hypervisor changes the
  virtual hardware (firmware, disk controller, NIC), which may ask for
  activation again.
- An image for forking would need Windows' `sysprep` step; this note did
  not study it.

### Known limits

- No BIOS boot, no VGA, installation needs QEMU (above).
- No CPU hot-remove in Windows; RAM hot-remove "won't work" in most cases;
  a smaller size shows only after a reboot (`docs/windows.md` lines 270 to
  272).
- A hotplugged disk must be put online inside Windows (line 276).
- On hosts with more than 39 physical address bits, `max_phys_bits` may be
  needed (line 136).

## 2. Device model and attack surface

### Language and shared code

Both are Rust and both use rust-vmm crates. The README says "A large part
of the Cloud Hypervisor code is based on either the Firecracker or the
crosvm project's implementations" (lines 340 to 342), and its vsock device
"is a copy of" Firecracker's (`docs/device_model.md` lines 197 and 198).
The shared crates at v55.0 include `kvm-ioctls` 0.25.1, `kvm-bindings`,
`vm-memory` 0.18.0, `virtio-queue` 0.18.0, `linux-loader`, `seccompiler`
0.5.0 and `vhost` (`Cargo.toml` lines 84 to 101). Minimum Rust is 1.89.0
(`Cargo.toml` line 79).

Size, as a rough guide only: the `.rs` files outside test-only folders
hold about 173,000 lines in Cloud Hypervisor v55.0 and about 128,000 in
Firecracker v1.18.0, unit tests inside files included. Lines say little;
what matters is which code a guest can reach, below.

### What a guest can reach

| | Firecracker 1.18 as fenice runs it | Cloud Hypervisor 55 |
|---|---|---|
| virtio transport | MMIO only (ADR 0002, never `--enable-pci`) | PCI only (`docs/device_model.md` lines 113 and 114) |
| Interrupt controller | in-kernel IOAPIC, PIC, PIT (`CONFIG_KVM_IOAPIC`) | split irqchip: IOAPIC in user space, no PIT (`vmm/src/vm.rs` line 1470; `hypervisor/src/kvm/mod.rs` lines 1092 to 1097) |
| Devices fenice uses | net, block, vsock, serial | the same plus always-on virtio-rng, RTC/CMOS, i8042, ACPI device (`device_model.md` lines 9 to 13, 189) |
| Disk formats | raw | raw, qcow2, VHD, VHDX, VMDK (`vmm/src/config.rs` line 1642, the `image_type` list) |
| Other devices | balloon, pmem, entropy, memory hotplug, optional PCI | virtio-iommu, pmem, vsock, vhost-user blk/net/fs and generic, VFIO, vfio-user, vDPA, TPM, balloon, virtio-mem |
| Hotplug | memory only | CPU, memory, and PCI devices (`docs/hotplug.md`) |
| Hyper-V enlightenments | none | with `kvm_hyperv=on` (needed for Windows) |
| Nested virtualization | not offered (`nested-virtualization.md`) | `--cpus nested=on`, default off (`docs/cpu.md` lines 199 to 203) |

`docs/device_model.md` says no device is "Build configurable" (lines 7 to
24). The Cargo features that can be left out are the D-Bus API, `fw_cfg`,
`ivshmem`, `igvm`, `sev_snp`, `pvmemcontrol`, `guest_debug` and `mshv`;
the defaults are only `io_uring` and `kvm` (`cloud-hypervisor/Cargo.toml`
lines 54 to 67). So the PCI code, the IOAPIC emulation and the disk format
parsers are in every build; fenice can only avoid using them.

The disk format code is where most 2026 advisories were found (section 7).
With `image_type=raw` the qcow2, VHD and VMDK parsers should not run on a
fenice disk; that `image_type=raw` stops all format probing was not
checked in code.

### What Cloud Hypervisor itself says it trusts

From `docs/threat-model.md`:

- The guest is untrusted (line 74), but denial of service from the guest is
  not covered: "The guest may cause Cloud Hypervisor to crash in a
  non-exploitable way, such as a Rust panic" (lines 78 to 81).
- The management side (command line, HTTP API, D-Bus API) is fully trusted
  (lines 39 to 51). Snapshot files are trusted input for restore (line 70).
- File names: "Cloud Hypervisor does not protect against symlink attacks
  when opening files" and "The safest way to provide a file to Cloud
  Hypervisor is via a file descriptor" (lines 142 to 155).
- Disk images are untrusted, except qcow2 and VMDK with `backing_files`
  on, which is off by default (lines 159 to 169).
- The sandbox: "Until support for blocking AF\_UNIX sockets is implemented
  in Landlock and used by Cloud Hypervisor, sandbox escapes will not be
  considered security vulnerabilities" (lines 231 to 247).

The last point matters most for fenice. The jailer gives Firecracker a
chroot with nothing in it; Landlock as Cloud Hypervisor uses it still lets
a compromised VMM connect to any Unix socket it can name, such as
`feniced`'s own socket if one exists, or dnsmasq's.

### seccomp

`docs/seccomp.md`: filters are on by default, per thread (VMM, vCPU,
virtio device threads, HTTP server and more; the thread list is
`vmm/src/seccomp_filters.rs` lines 38 to 55), and the main thread gets a
stricter filter after it starts the workers (lines 22 to 24). A violation
prints `Probable seccomp violation: si_syscall=... thread=...` and ends the
process (lines 29 to 31). `--seccomp false`, `log` and `errno` change this
(lines 36 to 80). This matches what Firecracker does, without the JSON file
and without exit code 148: fenice's proof (#237) would look for the
message and the signal instead.

### Landlock

`docs/landlock.md`: `--landlock` (or `landlock_enable` in `vm.create`)
applies a ruleset at `vm_create` that allows only the files in the VM
config, plus paths given with `--landlock-rules` (lines 30 to 42). Net
devices passed with `fd=` do not need `/dev/net/tun` (lines 101 and 102).
The Host kernel must have Landlock (lines 17 to 28). fenice's kernel has
`CONFIG_LSM="lockdown,yama"` and no Landlock option (`os/kernel/rules.txt`
line 240), so this needs a kernel change and a proof.

### No jailer

There is no jailer, chroot or uid switch anywhere in Cloud Hypervisor (a
search for `jailer`, `chroot`, `pivot_root` and `setuid` finds only a
virtio-fs example). Kata Containers starts Cloud Hypervisor with
`exec.Command` under a chosen uid and gid, and nothing more
(`src/runtime/virtcontainers/clh.go` lines 1843 to 1869).

Firecracker's jailer cannot be reused unchanged. It copies any binary into
the jail (`src/jailer/src/env.rs` lines 318 to 334 accept any file), but it
always starts the binary with `--id`, `--start-time-us`,
`--start-time-cpu-us` and `--parent-cpu-time-us` (lines 562 to 577), and
Cloud Hypervisor's argument list has none of these
(`cloud-hypervisor/src/main.rs`, the `Cli` struct from line 310). A small
wrapper could drop them, but then the wrapper is the program that runs
first in the jail, and the jailer's naming (`<base>/cloud-hypervisor/<id>`)
and device nodes would be relied on for a VMM they were not written for.

What `feniced` would build for a Cloud Hypervisor VM, in Go (ADR 0015
rejected this for Firecracker only because the jailer exists):

- the jail: a tmpfs per VM, bind mounts of the disk, the read-only
  `CLOUDHV.fd`, `/dev/kvm` and `/dev/urandom` (virtio-rng reads it,
  `device_model.md` line 187), then a mount namespace and `pivot_root`;
- the same uid and gid per VM rule as ADR 0015;
- the cgroup (`cpuset.cpus`, `memory.max`, `pids.max`) and the network
  namespace;
- the tap opened by `feniced` and passed as fd 3;
- `--landlock` on, once the kernel has it;
- for Windows 11 (not IoT LTSC): a jailed `swtpm` process per VM, a second
  program to confine.

### Core scheduling

Cloud Hypervisor sets core scheduling cookies by itself. `--cpus
core_scheduling=vm` is the default: all vCPU threads share one new cookie
(`docs/cpu.md` lines 218 to 248; `vmm/src/cpu.rs` lines 1337 to 1393). This
replaces the cookie `feniced` puts on the VMM's pid under ADR 0010 for the
vCPU threads. Either pass `core_scheduling=off` and keep ADR 0010 as is, or
let Cloud Hypervisor do it and check the result. The effect of `vm` mode
is close to ADR 0010 (one VM per core at a time), but the VMM's other
threads keep the old cookie.

## 3. The API

Both VMMs serve HTTP over a Unix socket (`docs/api.md` lines 29 to 35;
the OpenAPI file is `vmm/src/api/openapi/cloud-hypervisor.yaml`). The
socket can be a path or an inherited fd (`--api-socket fd=...`). The CLI,
the REST API and an optional D-Bus API share one internal API.

The style is different. Firecracker gets one resource per `PUT` and then
`InstanceStart`. Cloud Hypervisor gets the whole config in one call:

```
curl --unix-socket /run/ch.sock -X PUT http://localhost/api/v1/vm.create \
  -H 'Content-Type: application/json' -d '{
    "cpus": {"boot_vcpus": 4, "max_vcpus": 4, "kvm_hyperv": true},
    "memory": {"size": 8589934592},
    "payload": {"firmware": "/CLOUDHV.fd"},
    "disks": [{"path": "/disk.raw", "image_type": "Raw"}],
    "landlock_enable": true
  }'
curl --unix-socket /run/ch.sock -X PUT http://localhost/api/v1/vm.boot
```

The shape follows the example in `docs/api.md` lines 66 to 84; the
`kvm_hyperv`, `firmware` and `landlock_enable` fields are from the OpenAPI
file and `docs/landlock.md` lines 45 to 63.

How the calls `feniced` needs map across (Firecracker paths from
`src/firecracker/swagger/firecracker.yaml` in v1.18.0):

| `feniced` step | Firecracker 1.18 | Cloud Hypervisor 55 |
|---|---|---|
| set size, kernel or firmware, disks, net, vsock | `PUT /machine-config`, `/boot-source`, `/drives/{id}`, `/network-interfaces/{id}`, `/vsock` | one `PUT /vm.create` |
| start | `PUT /actions` `InstanceStart` | `PUT /vm.boot` |
| pause, resume | `PATCH /vm` | `PUT /vm.pause`, `/vm.resume` |
| status | `GET /vm/config`, `GET /` | `GET /vm.info`, `/vm.counters` |
| stop | `PUT /actions` `SendCtrlAltDel`, or kill | `PUT /vm.shutdown`, `/vm.power-button`, then `/vmm.shutdown` |
| snapshot, restore | `PUT /snapshot/create`, `/snapshot/load` | `PUT /vm.snapshot`, `/vm.restore` |
| balloon | `PUT/PATCH /balloon`, `/balloon/statistics` | `vm.create` `balloon`, `PUT /vm.resize`, `GET /vm.balloon-stats` |

The tap can be given as an fd on the command line or with SCM_RIGHTS on
the API socket for `add-net` and `restore` (`vmm/src/external_fds.rs`,
`Target::Net`; `docs/snapshot_restore.md` lines 218 to 235). Disks only
take a path (`vmm/src/config.rs` lines 1628 to 1643), as in Firecracker.

So the driver interface in `internal/driver` holds, but the Cloud
Hypervisor driver is not a thin copy of the Firecracker one: it builds one
JSON document, and it has its own jail step. PLAN.md decision 6 (our own
small client) applies the same way.

## 4. Snapshot, restore, live migration and forks

From `docs/snapshot_restore.md`:

- A paused VM is written to a folder as `config.json`, `memory-ranges` and
  `state.json` (lines 31 to 61). Restore gives a paused VM (lines 85 to
  91), or a running one with `resume=true` (lines 93 to 100).
- Memory restore modes: `copy` (default), `ondemand` with userfaultfd
  (lines 127 to 169), and `copyonwrite`, which maps the memory file
  private so "many VMs restored from the same snapshot share it" (lines
  171 to 216). With `copyonwrite` the file must stay unchanged for the
  whole life of the VM (lines 192 to 198). A snapshot of a VM restored this
  way reflinks the source and writes only changed pages, on XFS or btrfs
  (lines 206 to 211). fenice's data partition is XFS.
- **VMGenID**: "The device is always present and needs no configuration";
  it changes on every restore (lines 245 to 273). This is the same
  behavior `snapshot-forks.md` found in Firecracker 1.18, so decision 1 of
  that note carries over for Linux guests.
- A snapshot can be streamed to an "offload daemon" instead of files
  (lines 275 to 448).
- Windows snapshot and restore is tested in CI
  (`test_windows_guest_snapshot_restore`, `integration.rs` line 13984).

Live migration (`docs/live_migration.md`) runs over a Unix socket on one
host or TCP with TLS between hosts (lines 3 to 8). fenice has one Host, so
the useful part is "local migration" with `memory_mode=memfds` for an
upgrade of the VMM without stopping the VM (lines 18 to 20). Migration
peers fully trust each other (`docs/threat-model.md` lines 53 to 68).

Version rules: from v54, a snapshot or migration from the previous two
major releases must work, but not backwards (`docs/live_migration.md`
lines 392 to 412; README lines 281 to 286). With a release every 6 weeks,
"n-2" is about 12 weeks. A fenice update that skips more than two Cloud
Hypervisor majors could make old snapshots unusable.

For forks, the open items of `snapshot-forks.md` (open connections, the
clock, the network rewrite, the disk reflink) are VMM-independent and
apply as written. A Windows fork adds Windows-specific identity (machine
SID, computer name, activation); this note did not study it.

## 5. Memory

- **Balloon** (`docs/balloon.md`): a size, `deflate_on_oom`, and
  `free_page_reporting` (lines 16 to 60), and statistics (from line 62).
  Windows needs the virtio-win balloon driver for any of this.
- **Huge pages**: `--memory hugepages=on,hugepage_size=2M`
  (`docs/memory.md` lines 118 to 146). They imply shared memory and are
  reserved up front.
- **KSM**: `mergeable=on` marks guest RAM for KSM (`docs/memory.md` lines
  29 to 47). `vm-density-and-overcommit.md` covers KSM's side-channel cost.
- **Hotplug**: memory by virtio-mem (ACPI hotplug is deprecated) and CPUs
  (`docs/hotplug.md`; the syntax in `vmm/src/config.rs` lines 1190 to
  1197). Windows supports both, with the limits in section 1.
- **Overcommit**: the threat model leaves limits to cgroups: "Applications
  that need to impose limits on guest CPU or memory usage should rely on
  control groups" (`docs/threat-model.md` lines 83 to 88). Same as fenice
  does with Firecracker.
- **Boot time and overhead**: Firecracker's `SPECIFICATION.md` promises a
  VMM memory overhead of at most 5 MiB and at most 125 ms from
  `InstanceStart` to the guest's init, for a 1 vCPU, 128 MiB Linux guest
  (lines 24 to 41). Cloud Hypervisor's docs give no such number;
  `docs/performance_metrics.md` describes how to measure boot time, not a
  result. A Windows guest boots through UEFI and Windows itself, which no
  primary source here times.

## 6. Architectures and the Host kernel

- **Architectures**: x86_64 and aarch64 are the main ones; riscv64 is
  experimental (README lines 34 to 38). Windows is tested on both main
  ones (section 1). aarch64 needs GICv3 (README lines 50 to 53). This fits
  `buildroot-arm64-host.md` better than Firecracker would for Windows.
- **Hypervisors**: KVM, or the Microsoft Hypervisor (MSHV, `/dev/mshv`)
  when built with the `mshv` feature (`docs/mshv.md`). MSHV is for a Linux
  root partition on Hyper-V and does not matter for fenice's laptop.
- **Host kernel version**: "the minimum supported host kernel version is
  6.8" (README lines 57 to 59). fenice runs 6.18.

What fenice's kernel would need, compared to `os/kernel/kvm.config` and
`os/kernel/rules.txt`:

| Option | fenice today | For Cloud Hypervisor with Windows |
|---|---|---|
| `CONFIG_KVM_HYPERV` | off (`kvm.config` line 7) | **on**: `kvm_hyperv=on` calls `enable_hyperv_synic().unwrap()` (`arch/src/x86_64/mod.rs` lines 1279 to 1281), and `KVM_CAP_HYPERV_SYNIC` exists only with this option (`x86.c` lines 4495 to 4500 and 5661 to 5671) |
| `CONFIG_KVM_SMM` | off | stays off (the firmware has `SMM_REQUIRE = FALSE`) |
| `CONFIG_KVM_IOAPIC` | on, for Firecracker | not needed by Cloud Hypervisor (split irqchip); stays on for Firecracker |
| `CONFIG_SECURITY_LANDLOCK` and `CONFIG_LSM` | not set; `CONFIG_LSM="lockdown,yama"` | on, and `landlock` added to `CONFIG_LSM` |
| `CONFIG_IO_URING` | off | stays off; Cloud Hypervisor falls back when `io_uring_setup` fails (`block/src/lib.rs` lines 242 to 260) |
| `CONFIG_SCHED_CORE` | on | used by `core_scheduling` |
| userfaultfd | not checked | only for `memory_restore_mode=ondemand` |

**Is `CONFIG_KVM_HYPERV` safe for Firecracker guests?** In 6.18.67 the
Hyper-V MSR code returns early when `vcpu->arch.hyperv_enabled` is false
(`hyperv.c` lines 1769, 1770 and 1790), hypercalls need the same flag
(`hyperv.h` lines 98 to 101), and the flag is set only when the VMM's
CPUID leaf `0x40000001` has the "Hv#1" signature (`cpuid.c` lines 323 to
333 and 454). Firecracker's CPUID templates put KVM feature bits in that
leaf (for example `static_cpu_templates/t2.rs` line 40), and a guest
cannot change its own CPUID. So the code should be unreachable from a
Firecracker guest. Following the "hardening needs proof" rule, a proof
should write `HV_X64_MSR_GUEST_OS_ID` from a Firecracker guest and see a
`#GP`.

## 7. Project health

- **Releases**: "A new major release is issued approximately every 6
  weeks ... A major release would receive bug fixes for the next two
  cycles (~12 weeks) and then be considered EOL" (`docs/releases.md` lines
  57 to 62). Tags: v48.0 2025-09-12, v49.0 2025-11-08, v50.0 2025-12-19,
  v51.0 2026-02-19, v52.0 2026-05-14, v53.0 2026-07-12, v54.0 2026-10-14,
  v55.0 2026-11-19. In 2026 the gaps were longer than 6 weeks.
- **Stability**: the API and the command line change only with 2 major
  releases of notice (README lines 272 to 275; `docs/releases.md` lines 49
  to 55). vfio-user, vDPA, ARM SMMUv3, CPU profiles and postcopy migration
  are experimental (`docs/releases.md` lines 31 to 37).
- **Governance**: the docs license was aligned "with the project charter
  under the Linux Foundation" (`release-notes.md` lines 3528 to 3531); the
  community rules are in the separate `cloud-hypervisor/community`
  repository (README line 354).
- **Who works on it**: in the 12 months before v55.0, 113 authors made
  3566 commits. Commits by email domain: meta.com 973,
  cyberus-technology.de 909, linux.microsoft.com 569, microsoft.com 355,
  crusoe.ai 156, fb.com 66, google.com 28 (`git log` on the v55.0 tag).
  Kata Containers has a Cloud Hypervisor driver (`clh.go`). These are
  contributors and one user; no adopter list was found in the repository.
- **Security**: `SECURITY.md` asks for GitHub advisories, has no bug
  bounty, and assumes "Any known or potential memory corruption is
  ... exploitable". Advisories published in 2026:

| Advisory | Published | Severity | What | Fixed in |
|---|---|---|---|---|
| GHSA-jmr4-g2hv-mjj6 (CVE-2026-27211) | 2026-02-20 | high | host file read through qcow backing files | v51.0, v50.1 |
| GHSA-f47p-p25q-83rh (CVE-2026-45782) | 2026-05-14 | high | use-after-free in virtio-block async I/O | v52.0, v51.2 |
| GHSA-3r3x-6hgg-2m38 | 2026-11-11 | high | use-after-free in virtio-pmem at shutdown | v53.1, v54.1, v55.0 |
| GHSA-v7p5-939x-236r (CVE-2026-149223) | 2026-12-15 | high | host file read through guest-made qcow2 metadata | v55.0, v54.2 |

With raw disks and no pmem, only the virtio-block one would have reached
a fenice VM.

## 8. Options for fenice

### (a) Replace Firecracker with Cloud Hypervisor

Costs:

- Rewrite ADR 0002, ADR 0015 and the parts of ADR 0010 that name
  Firecracker's pid; redo the jailer work of #225, the posture proof of
  #237, `jailer.md` and `lab-verification.md`.
- Build the jail in `feniced` (section 2) for every VM, not only Windows.
- Turn on `CONFIG_KVM_HYPERV` and Landlock, with proofs.
- Every Linux VM now has a PCI bus, a user-space IOAPIC and the larger
  device model; ADR 0002 forbids exactly this for Firecracker.

Risks:

- The sandbox is weaker than the jailer, and its escapes are not
  vulnerabilities by the project's own rule.
- A release every 6 weeks with 12 weeks of fixes means more updates to
  follow than Firecracker.
- Gains for Linux VMs are small: fenice does not want hotplug, virtio-fs
  or passthrough (ADR 0002).

### (b) Cloud Hypervisor only for Windows VMs, next to Firecracker

Costs:

- A second driver in `internal/driver/cloudhypervisor`, with one-document
  `vm.create`.
- The jail step in Go for this driver only.
- Packages: a static `cloud-hypervisor` binary and `CLOUDHV.fd`, both
  pinned with a hash, as for Firecracker (PLAN.md section 7); `swtpm` only
  if a non-IoT Windows 11 is wanted.
- Kernel: `CONFIG_KVM_HYPERV=y`, Landlock in `CONFIG_LSM`, and their
  proofs, on the Host for all VMs.
- A Windows base image made outside the Host with QEMU, with virtio-win,
  SAC and OpenSSH turned on, and DHCP for its address.
- The Spec needs a way to say "Windows" (a new Base image kind or a VMM
  field), which ADR 0007's general core allows without changing the API
  shape.

Risks:

- The Host kernel grows by the Hyper-V emulation code, guarded only by the
  CPUID check above.
- Two VMMs to update, with two version rules for snapshots.
- Windows itself: licensing, activation, and updates that fenice cannot
  see into.

### (c) Stay with Firecracker only

Costs: none now. The Windows VM stays on the old Proxmox disk, as PLAN.md
already says.

Risks: the Proxmox install must be kept to reach Windows, and the laptop
cannot run both at once (PLAN.md section 2).

## Recommendation

This part is opinion, built on the facts above.

1. **For v1, option (c).** Nothing in this note makes Windows urgent, and
   every cost of (b) is real work outside the v1 milestones.
2. **When Windows is wanted, option (b), not (a).** Cloud Hypervisor is the
   right tool for the Windows VM: it is tested with Windows Server 2025
   and Windows 11 IoT Enterprise, it snapshots Windows, and it shares
   Firecracker's language and much of its code. But its larger device
   model and its weaker sandbox should only face the guests that need
   them. Linux VMs, which run untrusted agent code, stay on Firecracker
   with the jailer.
3. **Conditions for (b)**:
   - `feniced` builds a jail for Cloud Hypervisor that is no weaker than
     ADR 0015's: tmpfs, `pivot_root`, its own uid, cgroup, network
     namespace, tap by fd, and no Unix socket reachable inside the jail
     (because Landlock does not stop AF_UNIX).
   - `--landlock` on, `--seccomp true`, `image_type=raw`, no
     `backing_files`, no pmem, no vhost-user, no VFIO, no `nested=on`.
   - `CONFIG_KVM_HYPERV=y` only together with a proof that a Firecracker
     guest gets `#GP` on a Hyper-V MSR.
   - Windows 11 IoT Enterprise LTSC or Windows Server 2025, so no `swtpm`
     is needed.
   - Reach the guest by SSH, and RDP through an SSH tunnel, so the Network
     policy and the port 22 rule stay as they are.
   - Follow every Cloud Hypervisor point release; never skip more than two
     majors if snapshots must survive.
4. **Do not plan snapshot forks of Windows VMs** until the Windows identity
   questions below have answers.

## Open questions

- Does Windows boot on Cloud Hypervisor without `kvm_hyperv=on`? The docs
  say it is always needed; no source says what fails without it.
- Does the prebuilt `CLOUDHV.fd` keep UEFI variables (boot entries) across
  a restart of the VMM? No variable store was found in the code.
- Can the existing Proxmox Windows disk be moved? It depends on whether it
  boots by UEFI or BIOS on Proxmox and which disk controller it uses. Not
  checked.
- Does `image_type=raw` stop all format probing, so a guest cannot make a
  raw disk look like qcow2? Not read in code.
- Memory overhead and thread count of one Cloud Hypervisor process, for
  `memory.max` and `pids.max`. No primary number.
- Boot time of Windows on Cloud Hypervisor on the laptop. No primary
  number.
- Windows licensing for VMs, re-activation after a hardware change, and
  `sysprep` for forks. Not studied; Microsoft's license terms are the
  source to read.
- Whether fenice's dnsmasq setup can give a Windows VM its address by DHCP.
  Not checked against `netns-layout.md` and `dhcp-client.md`.
- Which Cloud Hypervisor syscalls the jail must allow beyond the seccomp
  filter, for example whether it needs `/proc` or `/sys` inside the jail.
  Not checked.

## Sources

Cloud Hypervisor v55.0 (commit `96bd3afd6d618102dcd4ca4782276468bb62f3ab`),
https://github.com/cloud-hypervisor/cloud-hypervisor/tree/v55.0:

- `README.md` lines 1 to 59, 85 to 104, 266 to 300, 326 to 354.
- `docs/windows.md` (whole file; lines 3, 10 to 14, 26 to 35, 49, 110 to
  114, 120 to 136, 149 to 188, 196 to 264, 270 to 276 cited).
- `docs/uefi.md` lines 7 to 33, 146; `docs/tpm.md` lines 1 to 36.
- `docs/device_model.md` lines 7 to 24, 43 to 45, 113 to 114, 187 to 198.
- `docs/threat-model.md` lines 32 to 35, 39 to 88, 142 to 169, 231 to 247.
- `docs/seccomp.md` lines 15 to 80; `docs/landlock.md` lines 17 to 102.
- `docs/api.md` lines 17 to 84; `vmm/src/api/openapi/cloud-hypervisor.yaml`
  (endpoint list lines 14 to 617).
- `docs/snapshot_restore.md` lines 31 to 273, 275 to 448.
- `docs/live_migration.md` lines 3 to 20, 392 to 412.
- `docs/balloon.md` lines 16 to 70; `docs/memory.md` lines 29 to 47, 118
  to 146; `docs/hotplug.md`; `docs/cpu.md` lines 199 to 248.
- `docs/mshv.md` lines 1 to 50; `docs/releases.md` lines 27 to 70;
  `docs/performance_metrics.md`; `docs/macvtap-bridge.md` lines 23 to 29.
- `release-notes.md` lines 483 to 501, 3527 to 3531; `SECURITY.md`.
- `Cargo.toml` lines 79, 84 to 101; `cloud-hypervisor/Cargo.toml` lines 54
  to 67; `cloud-hypervisor/src/main.rs` lines 300 to 440, 836.
- `vmm/src/config.rs` lines 800 to 810, 1190 to 1197, 1628 to 1643, 2214
  to 2240; `vmm/src/vm.rs` line 1470; `vmm/src/cpu.rs` lines 245 to 300,
  1337 to 1396; `vmm/src/seccomp_filters.rs` lines 38 to 55;
  `vmm/src/external_fds.rs` lines 1 to 30.
- `arch/src/x86_64/mod.rs` lines 1138 to 1178, 1279 to 1281;
  `hypervisor/src/kvm/mod.rs` lines 1092 to 1097, 2206 to 2215;
  `block/src/lib.rs` lines 242 to 260.
- `cloud-hypervisor/tests/integration.rs` lines 13374 to 13404, 13702 to
  13750, 13984 to 14082; `scripts/run_integration_tests_windows_x86_64.sh`
  lines 16 to 19; `scripts/run_integration_tests_windows_aarch64.sh` lines
  18 to 21; `scripts/test_assets.yaml` lines 18 to 26.
- Tag dates and commit counts from `git log` on the clone.

Cloud Hypervisor security advisories:
https://github.com/cloud-hypervisor/cloud-hypervisor/security/advisories
(GHSA-jmr4-g2hv-mjj6, GHSA-f47p-p25q-83rh, GHSA-3r3x-6hgg-2m38,
GHSA-v7p5-939x-236r).

edk2: `OvmfPkg/CloudHv/CloudHvX64.dsc` lines 32 and 33,
https://github.com/tianocore/edk2/blob/master/OvmfPkg/CloudHv/CloudHvX64.dsc;
fork releases https://github.com/cloud-hypervisor/edk2/releases
(`ch-97eeb7b09`).

Firecracker v1.18.0 (commit `eaf83bb718a559d324613d566eaf776b31a62340`),
https://github.com/firecracker-microvm/firecracker/tree/v1.18.0:
`FAQ.md` lines 69 to 73; `SPECIFICATION.md` lines 24 to 41;
`src/firecracker/swagger/firecracker.yaml` (endpoint list, `BootSource`
lines 1109 to 1122); `src/jailer/src/env.rs` lines 318 to 334, 562 to 577;
`docs/jailer.md` lines 150 to 160;
`src/vmm/src/cpu_config/x86_64/static_cpu_templates/t2.rs` line 40.

Linux 6.18.67,
https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/?h=v6.18.67:
`arch/x86/kvm/Kconfig` lines 173 to 206; `arch/x86/kvm/x86.c` lines 4495
to 4508, 5655 to 5671; `arch/x86/kvm/cpuid.c` lines 323 to 333, 454;
`arch/x86/kvm/hyperv.c` lines 1263 to 1275, 1765 to 1790;
`arch/x86/kvm/hyperv.h` lines 98 to 101.

Kata Containers `0ae0cfe` (`_vendor` clone):
`src/runtime/virtcontainers/clh.go` lines 1843 to 1869.

Microsoft, read 2026-12-17:

- Windows 11 specifications:
  https://www.microsoft.com/en-us/windows/windows-11-specifications
- Windows IoT Enterprise minimum system requirements:
  https://learn.microsoft.com/en-us/windows/iot/iot-enterprise/hardware/system_requirements
- Evaluation Center, Windows 11 Enterprise:
  https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise
- Evaluation Center, Windows Server 2025:
  https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2025

fenice (this repository): ADRs 0002, 0007, 0010, 0015; `PLAN.md` sections
2, 3, 4, 7 and 9; `os/kernel/kvm.config` lines 1 to 8;
`os/kernel/rules.txt` lines 84 to 94, 228 to 247; notes `jailer.md`,
`snapshot-forks.md`, `vm-density-and-overcommit.md`,
`nested-virtualization.md`, `netns-layout.md` line 761.
