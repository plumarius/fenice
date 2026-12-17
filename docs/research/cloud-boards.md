# Boards and drivers for cloud hosts

Date: 2026-12-17. Cloud research session. PLAN.md decisions 4, 20, 24, 27
and 32, ADR 0009, and `os/kernel/rules.txt`.

## Question

fenice may run on five kinds of cloud host:

1. an AWS Nitro virtual instance with nested virtualization (C8i, M8i, R8i
   and some newer Intel types);
2. an AWS `.metal` instance;
3. a Google Cloud C3 or N2 instance with nested virtualization;
4. a Hetzner dedicated server;
5. an OVHcloud dedicated server.

For each one: which devices does the Host see, and which kernel options
must be built in? How does the Host find its disk and its uplink there?
Is it one Board per cloud, one shared `cloud` Board, or one Board per server
model? How is the image packaged for each provider? How does ADR 0009's
probe work where there is no USB stick? And what does the Proxmox test VM
already prove?

This note builds on `docs/research/nested-virtualization.md` (which platforms
allow nested KVM, the CPU side channels, microcode, the watchdog and the
clock in a VM) and `docs/research/hardware-probe-usb.md` (the Rescue image
and the Hardware report). It does not repeat them.

## How each claim is known

- Kernel facts were read in the pinned source, Linux 6.18.67
  (`_vendor/linux`, tag `v6.18.67`). File and line are given for each.
- fenice facts were read in the repository at commit `001224d`.
- What the current Host build has on comes from
  `docs/research/host-kernel-unused-options.tsv`, which was made from the
  real `.config` of `qemu-test` and the Dell Board.
- Provider facts come from the provider's own documentation, read on
  2026-12-17. The URL is given for each. Claims that come only from a
  community post or a blog are marked "(community)".
- Nothing was booted on a cloud. No cloud account was used and no cloud API
  was called. No image was built.

## Result

- **The virtual clouds need few drivers, and all are in 6.18.67.** AWS Nitro
  needs `CONFIG_ENA_ETHERNET` and `CONFIG_BLK_DEV_NVME`. Google Cloud C3
  needs `CONFIG_GVE` and `CONFIG_BLK_DEV_NVME`; N2 can also use virtio-net
  and virtio-scsi, which the Host already has. The console is `ttyS0` at
  115200 on both. Neither offers virtio-rng or a virtual watchdog.
- **The dedicated servers are real hardware, and the providers do not
  publish the NIC model.** Hetzner's AX line is AMD. AMD needs
  `CONFIG_KVM_AMD`, which `os/kernel/rules.txt` line 91 forbids today, and
  `CONFIG_AMD_IOMMU`, which the hardening rules do not cover. A Board per
  server model, made from a probe, is the only way to know the drivers.
- **Hetzner dedicated has no serial console**, only a video KVM console that
  a technician attaches on request. OVH has Serial over LAN through IPMI,
  but its port (`ttyS0` or `ttyS1`) depends on the mainboard.
- **The uplink rule of decision 4 finds the right name on every target**
  (`eth0`), because the Host does not rename interfaces. Every virtual NIC
  reports carrier as soon as it is up, so no carrier event is needed. But
  three things break:
  - fenice's DHCP client refuses a /32 lease (`internal/boot/dhcp.go` lines
    259 to 263). Google Cloud gives /32 leases by default, and Hetzner tells
    customers to set a /32 with a point-to-point gateway.
  - fenice's DHCP client ignores the MTU option. Google Cloud's default MTU
    is 1460, and Google says a custom image must accept DHCP option 26 or
    set the MTU itself.
  - On a dedicated server with two cabled ports (OVH's public and vRack
    ports), "first name with carrier" can pick the private port.
- **Disks: "partitions by label" still holds.** EBS NVMe names
  (`nvme0n1`, `nvme1n1`) can change between boots, but a GPT partition
  label does not. Two cases need a rule: a second disk with the same labels
  (an attached snapshot of another Host), and the first boot on a cloud,
  where no provisioning tool has made the data partition yet.
- **Decision 20 does not hold as written on two targets.** AWS bare metal
  "don't preserve UEFI non-volatile variables across instance stop/start".
  OVH boots every server through its own iPXE, which starts one fixed EFI
  path and does not use the server's boot entries. `BootNext` and the boot
  order are not reliable there.
- **The Rescue image can probe a cloud host without a USB stick.** Import it
  as a disk image like the Host image (AWS, Google Cloud), or write it to
  the server's disk from the provider's rescue system (Hetzner, OVH). The
  report goes to the image's own EFI system partition and, on the virtual
  clouds, also to the serial console.
- **Recommendation:** one Board per virtual cloud (`aws-nitro`, `gce`), with
  several reports each, and one Board per dedicated server model
  (`hetzner-ax102`, `ovh-advance-2`, ...). Not one shared `cloud` Board.
  Section 8 gives the list, what goes in each, and how each is tested.

## 1. What each target shows the Host

### 1.1 AWS Nitro virtual instance, nested

| Role | Device | Kernel option | Source |
|---|---|---|---|
| Uplink | ENA (Elastic Network Adapter), PCI vendor `1d0f` | `CONFIG_ENA_ETHERNET` | `drivers/net/ethernet/amazon/Kconfig` line 19 |
| Data disk | EBS volume as NVMe, model "Amazon Elastic Block Store" | `CONFIG_BLK_DEV_NVME` | `drivers/nvme/host/Kconfig` line 5; [AWS: map EBS volumes to NVMe names](https://docs.aws.amazon.com/ebs/latest/userguide/identify-nvme-ebs-device.html) |
| Console | 8250 UART on `ttyS0`, 115200 | `CONFIG_SERIAL_8250_CONSOLE` (arch default) | [AWS: serial console prerequisites](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-serial-console-prerequisites.html) |
| Clock | kvm-clock; on some types an ACPI "VMCLOCK" device (`AMZNC10C`) | `CONFIG_KVM_GUEST` (arch default), `CONFIG_PTP_1588_CLOCK_VMCLOCK` | `arch/x86/Kconfig` line 835; `drivers/ptp/ptp_vmclock.c` lines 604 to 607 |
| Entropy | RDRAND and RDSEED only | none | section 1.8 |
| Watchdog | none found | none | `docs/research/nested-virtualization.md` |

AWS says every Nitro instance shows EBS as NVMe, and that "all current
generation AWS ... Linux AMIs come with the AWS NVMe driver"
([AWS: EBS and NVMe](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nvme-ebs-volumes.html)).
The NVMe driver is the normal Linux one; AWS does not ship its own.

AWS recommends a long NVMe timeout: "we recommend setting
`nvme_core.io_timeout` to the highest value possible. For current kernels,
the maximum is 4294967295"
([AWS: NVMe I/O timeout](https://docs.aws.amazon.com/ebs/latest/userguide/timeout-nvme-ebs-volumes.html)).
With the default 30 s, a slow EBS volume makes the NVMe driver fail the I/O,
and XFS may shut down the data partition. So the Board's command line should
have it:

```
CONFIG_CMDLINE="console=ttyS0,115200 nvme_core.io_timeout=4294967295 kvm_intel.nested=0 noinitrd ipv6.disable_ipv6=1 page_alloc.shuffle=1"
```

The ENA driver selects `NET_DEVLINK` and needs `PTP_1588_CLOCK_OPTIONAL`
(`drivers/net/ethernet/amazon/Kconfig` lines 19 to 24). ENA's own PTP
hardware clock is off by default. In the in-tree driver it is switched on
through a devlink parameter (`ena_devlink.c` lines 10 to 49), and AWS gives
it only to some types in a "precision-time" placement group
([AWS: PHC](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configure-ec2-ntp.html)).
The Host does not need it. The local NTP server `169.254.169.123` is
reachable from every instance (same page), and the Host's clock uses SNTP
(decision 25).

### 1.2 AWS `.metal`

A `.metal` instance is a real Intel or AMD server with the Nitro cards. The
uplink is still ENA and EBS is still NVMe through the Nitro card; local
instance storage is NVMe too. The serial console works on "all bare metal
instances except" the Mac, Graviton `a1`, `g5g` and `u-*tb1` types
([AWS: serial console prerequisites](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-serial-console-prerequisites.html)).
The instance screenshot is not supported on `.metal`
([AWS: unreachable instance](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/troubleshoot-unreachable-instance.html)).

What differs from the virtual instance:

- No `hypervisor` CPU flag. The microcode loader runs, the CPU side-channel
  files are real, and core scheduling protects real sibling threads
  (`docs/research/nested-virtualization.md`).
- A real IOMMU is likely visible, so `CONFIG_INTEL_IOMMU_DEFAULT_ON`
  (`os/kernel/rules.txt` line 231) has an effect. Not checked.
- An AMD `.metal` type needs the AMD options of section 1.4.
- Which chipset watchdog is visible is unknown (see "Could not verify").

### 1.3 Google Cloud C3 and N2, nested

Google lists the devices a custom image must support
([Google: building a custom OS](https://docs.cloud.google.com/compute/docs/images/building-custom-os)):

- **gVNIC** is required for third generation and later series, except
  bare metal. C3 is third generation, so C3 needs `CONFIG_GVE`
  (`drivers/net/ethernet/google/Kconfig` line 18).
- **virtio-net** is supported only on first and second generation
  series. N2 can use either; the image says which with the `GVNIC` guest OS
  feature (section 6).
- **NVMe** is required for all third generation and later machine
  series. So a C3 data disk is NVMe, for Persistent Disk and Hyperdisk
  alike.
- **virtio-scsi** is the Persistent Disk interface on N2. Google: "Only one
  request queue is supported."
- **IDPF** is required only on bare metal (C3 `-metal` types) and for Cloud
  RDMA. fenice on C3 bare metal would need `CONFIG_IDPF`
  (`drivers/net/ethernet/intel/idpf/Kconfig` line 4). Bare metal is not in
  this note's targets.

Google's required kernel options are `CONFIG_KVM_GUEST`, `CONFIG_VIRTIO_PCI`,
`CONFIG_SCSI_VIRTIO`, `CONFIG_VIRTIO_NET` and `CONFIG_PCI_MSI` (same page).
The current Host has `KVM_GUEST` and `SCSI_VIRTIO` on
(`docs/research/host-kernel-unused-options.tsv`), and `VIRTIO_PCI` and
`VIRTIO_NET` come from the arch default config
(`arch/x86/configs/x86_64_defconfig` lines 156 and 227).

Console: Google's example is `console=ttyS0,115200`, and it warns that lower
speeds on bare metal "can cause garbled or missing console output"
([Google: serial console](https://docs.cloud.google.com/compute/docs/troubleshooting/troubleshooting-using-serial-console)).

No virtio-rng and no watchdog device appear in Google's device list.

### 1.4 Hetzner dedicated

- **CPU.** The AX line is AMD ([Hetzner AX matrix](https://www.hetzner.com/dedicated-rootserver/matrix-ax/)),
  the EX line is Intel. An AMD Host needs:

  ```
  CONFIG_KVM_AMD=y          # arch/x86/kvm/Kconfig line 147
  # CONFIG_KVM_AMD_SEV is not set   # line 157, "default y": guest-reachable code fenice does not use
  CONFIG_AMD_IOMMU=y        # drivers/iommu/amd/Kconfig line 3
  CONFIG_SP5100_TCO=y       # drivers/watchdog/Kconfig line 1239, the AMD chipset watchdog
  CONFIG_EXTRA_FIRMWARE="amd-ucode/microcode_amd_fam19h.bin"
  ```

  The microcode file name comes from `arch/x86/kernel/cpu/microcode/amd.c`
  line 744 (`microcode_amd_fam%02hhxh.bin`); family 19h is Zen 3 and Zen 4.
  The command line needs `kvm_amd.nested=0` instead of `kvm_intel.nested=0`.
  `os/kernel/rules.txt` line 91 says `# CONFIG_KVM_AMD is not set` for every
  Board, and its IOMMU rules (lines 230 and 231) name only Intel. These rules
  must become rules per CPU vendor.
- **Network.** Hetzner does not publish which NIC each model has. A Talos
  user on an unnamed Hetzner server saw an Intel port (`e1000e` or `igb`
  family, "Intel(R) PRO/1000 Network Driver") with no link and a Realtek
  port (`r8169`) with the link
  ([Talos discussion 9168](https://github.com/siderolabs/talos/discussions/9168),
  community). Likely drivers are `CONFIG_IGB` (`intel/Kconfig` line 90),
  `CONFIG_IGC` (line 373), `CONFIG_E1000E` (line 61), `CONFIG_R8169`
  (`realtek/Kconfig` line 98), and for 10G ports `CONFIG_IXGBE` (line 145),
  `CONFIG_I40E` (line 229) or `CONFIG_ICE` (line 291). Only a probe can say.
- **Disk.** NVMe (`CONFIG_BLK_DEV_NVME`) on current models. Most models have
  two disks; Hetzner's own images put them in software RAID 1.
- **Console.** Hetzner's KVM console is a video console that a technician
  attaches; it is "free for 3 hours", and there is no word on serial or
  Serial over LAN
  ([Hetzner: KVM console](https://docs.hetzner.com/robot/dedicated-server/maintenance/kvm-console/)).
  So the Board needs the framebuffer console, as the Dell Board has it
  (`SYSFB_SIMPLEFB`, `DRM_SIMPLEDRM`, `FRAMEBUFFER_CONSOLE`), and no
  `console=ttyS0`. The Talos user also found that `console=ttyS0` was part
  of their boot failure (community).
- **Firmware.** "We now deploy our new server models by default with UEFI
  boot", and those models have no legacy BIOS (CSM). Secure Boot: "You can
  enable it, but we do not support it", and with it on "the rescue system and
  automatic installation will not be available anymore"
  ([Hetzner: UEFI](https://docs.hetzner.com/robot/dedicated-server/operating-systems/uefi/)).

### 1.5 OVHcloud dedicated

- **Network.** OVH does not publish NIC models per range either; no primary
  source was found. Current server NICs are commonly Intel X710 (`i40e`),
  E810 (`ice`) or Broadcom BCM57416 (`bnxt_en`, `CONFIG_BNXT`,
  `broadcom/Kconfig` line 206). Many OVH servers have a second, private
  port for the vRack; OVH's guide calls it the "Private interface (vRack)"
  and identifies it by MAC address
  ([OVH: vRack on a dedicated server](https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/vrack-configuring-on-dedicated-server)).
- **`ice` needs a firmware file.** Without `intel/ice/ddp/ice.pkg`
  (`drivers/net/ethernet/intel/ice/ice_main.c` lines 36 and 37) the driver
  runs in "safe mode" with fewer features. ADR 0009's firmware rule (files
  that really loaded, from the pinned linux-firmware) covers it.
- **Console.** OVH offers Serial over LAN in the browser and over SSH
  ([OVH: IPMI](https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/ipmi)).
  Which `ttyS` port it maps to is not documented; a 2016 blog found `ttyS0`
  on an Intel board (community). The probe must find it, and the Board's
  command line then names it.
- **Watchdog.** A server with a BMC has the IPMI watchdog
  (`CONFIG_IPMI_WATCHDOG`, `drivers/char/ipmi/Kconfig` line 100, with
  `IPMI_HANDLER` and `IPMI_SI`), and the chipset has `iTCO_wdt` (Intel) or
  `sp5100_tco` (AMD). Which one is reliable is a probe question.
- **Boot.** Every boot goes through OVH's iPXE. See section 6.4.

### 1.6 Options and their dependencies in 6.18.67

| Option | Defined in | Depends on, selects | On in today's Host? |
|---|---|---|---|
| `ENA_ETHERNET` | `drivers/net/ethernet/amazon/Kconfig:19` | `PCI_MSI`, `PTP_1588_CLOCK_OPTIONAL`; selects `DIMLIB`, `NET_DEVLINK` | no |
| `GVE` | `drivers/net/ethernet/google/Kconfig:18` | `PCI_MSI`, `PTP_1588_CLOCK_OPTIONAL`; selects `PAGE_POOL` | no |
| `IDPF` | `drivers/net/ethernet/intel/idpf/Kconfig:4` | `PCI_MSI`, `PTP_1588_CLOCK_OPTIONAL`; selects `DIMLIB`, `LIBETH_XDP` | no |
| `VIRTIO_NET` | `drivers/net/Kconfig:448` | | yes |
| `BLK_DEV_NVME` | `drivers/nvme/host/Kconfig:5` | `PCI`, `BLOCK`; selects `NVME_CORE` | no |
| `SCSI_VIRTIO` | `drivers/scsi/Kconfig:1512` | | yes |
| `PTP_1588_CLOCK` | `drivers/ptp/Kconfig:8` | `default ETHERNET` | yes |
| `PTP_1588_CLOCK_KVM` | `drivers/ptp/Kconfig:122` | `KVM_GUEST && X86`; `default y` | yes |
| `PTP_1588_CLOCK_VMCLOCK` | `drivers/ptp/Kconfig:134` | `ACPI`, `ARCH_SUPPORTS_INT128`; `default PTP_1588_CLOCK_KVM` | yes |
| `VMGENID` | `drivers/virt/Kconfig:16` | `default y`; ACPI ids `VMGENCTR`, `VM_GEN_COUNTER` (`vmgenid.c:164`) | not checked |
| `HW_RANDOM_VIRTIO` | `drivers/char/hw_random/Kconfig:247` | `VIRTIO` | no |
| `KVM_GUEST` | `arch/x86/Kconfig:835` | `PARAVIRT`; `default y` | yes |
| `IGB`, `IGC`, `E1000E` | `drivers/net/ethernet/intel/Kconfig:90, 373, 61` | `PCI`, `PTP_1588_CLOCK_OPTIONAL` | `E1000E` yes (arch default), others no |
| `IXGBE`, `I40E`, `ICE` | same file, lines 145, 229, 291 | `ICE` selects `DPLL`, `PLDMFW`, `LIBIE`, `AUXILIARY_BUS` | no |
| `BNXT`, `TIGON3` | `drivers/net/ethernet/broadcom/Kconfig:206, 122` | `BNXT` selects `FW_LOADER`, `AUXILIARY_BUS` | `TIGON3` yes (arch default) |
| `R8169` | `drivers/net/ethernet/realtek/Kconfig:98` | selects `FW_LOADER`, `PHYLIB` | yes (arch default) |
| `KVM_AMD` | `arch/x86/kvm/Kconfig:147` | `CPU_SUP_AMD` | forbidden by `rules.txt:91` |
| `AMD_IOMMU` | `drivers/iommu/amd/Kconfig:3` | `ACPI`, `PCI` | not checked |
| `SP5100_TCO`, `ITCO_WDT`, `I6300ESB_WDT` | `drivers/watchdog/Kconfig:1239, 1397, 1349` | | `ITCO_WDT` on the Dell only |

"On in today's Host" means the option is in the `.config` of `qemu-test`
listed in `docs/research/host-kernel-unused-options.tsv`. That research
proposes turning `E1000E`, `R8169`, `TIGON3` and the PTP clocks off. The
dedicated-server Boards would turn the one NIC driver they need back on.
`PTP_1588_CLOCK_VMCLOCK` is the only clock option with a use in a cloud: it
gives a reliable clock across live migration on AWS. fenice does not use it
today.

Size of the driver sources, as a rough guide to code in the image (C lines
in 6.18.67, `wc -l`; not the size of the built code):

| Driver | Lines | Driver | Lines |
|---|---|---|---|
| `virtio_net.c` | 7,422 | `igb` | 25,546 |
| `ena` | 10,457 | `ixgbe` | 48,094 |
| `gve` | 11,498 | `i40e` | 49,789 |
| `idpf` | 19,700 | `bnxt` | 33,610 |
| `nvme/host` | 28,900 | `ice` | 106,999 |
| `r8169_main.c` | 5,611 | `mlx5/core` | 168,536 |

### 1.7 Console per target

| Target | Console | Command line |
|---|---|---|
| AWS Nitro and `.metal` | `ttyS0`, EC2 Serial Console (interactive, over SSH or browser) | `console=ttyS0,115200` |
| Google Cloud | `ttyS0`, serial port 1 | `console=ttyS0,115200` |
| Hetzner | video only (KVM console on request) | no `console=`; framebuffer console |
| OVH | Serial over LAN; port depends on board; KVM over IPMI too | `console=ttyS?,115200`, from the probe |
| Proxmox test VM | `serial0: socket` | `console=ttyS0` today |

The cloud serial consoles take input, not only output. On AWS, anyone with
the IAM right to open an EC2 Serial Console session can type on `ttyS0`
([AWS: serial console prerequisites](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-serial-console-prerequisites.html)).
The normal Host image has no shell and no getty (decision 33), so this
input reaches nothing. A Debug build must never be imported into a cloud
account.

### 1.8 Entropy, clock and watchdog

- **Entropy.** No target offers virtio-rng. It is not needed: Linux trusts
  RDRAND and RDSEED by default (`trust_cpu = true`, `drivers/char/random.c`
  line 813), and `docs/research/host-kernel-unused-options.tsv` already
  judges `HW_RANDOM` not needed. `CONFIG_HW_RANDOM_VIRTIO` stays off.
- **VM generation ID.** `CONFIG_VMGENID` reseeds the RNG when a VM is
  cloned from a snapshot. A Host is never cloned in fenice's design, so it
  is not needed; it does no harm when no ACPI `VMGENCTR` device exists.
- **Clock.** In the virtual clouds the Host kernel uses kvm-clock. What that
  means for Firecracker guests (`clock_realtime`, `ptp_kvm` in guests) is in
  `docs/research/nested-virtualization.md`, section "The clock". Every
  target reaches an NTP server: AWS at `169.254.169.123`, Google at its
  metadata server, Hetzner and OVH through their own NTP servers.
- **Watchdog.** None on AWS virtual and Google Cloud, so decision 20 rests
  on `panic=10` there, as `docs/research/nested-virtualization.md` found.
  On the dedicated servers the chipset watchdog (`ITCO_WDT` or
  `SP5100_TCO`) or the IPMI watchdog can work; the probe decides.

## 2. Disk naming and discovery

**Names are not stable; partition labels are.** AWS: "Occasionally, devices
can respond to discovery in a different order in subsequent instance starts,
which causes the device name to change"
([AWS: map EBS volumes](https://docs.aws.amazon.com/ebs/latest/userguide/identify-nvme-ebs-device.html)).
Google Cloud C3 names its disks `nvme0n1`, `nvme1n1`, `nvme2n1`, with the
boot disk not always first
([Google: disk symlinks](https://docs.cloud.google.com/compute/docs/disks/disk-symlinks)).
A GPT partition label is inside the disk, so finding partitions by label
(decision 4) works on every target. The name of the block device does not
matter.

**How to find a given volume, if fenice ever needs to.**

- AWS: "NVMe EBS volumes have the EBS volume ID set as the serial number",
  without the dash: `sn : vol01234567890abcdef`. The block device mapping
  name (`sda`, `/dev/sdf`) is in the vendor-specific part of Identify
  Controller, bytes 384 to 4095 (same AWS page). The kernel shows the serial
  in `/sys/block/nvme0n1/device/serial` (`drivers/nvme/host/sysfs.c`, see
  `docs/research/hardware-probe-usb.md`).
- Google Cloud NVMe: the model is `nvme_card-pd` for Persistent Disk and
  `nvme_card` plus a number for Local SSD. The device name is JSON in the
  vendor-specific part of Identify Namespace, from byte 384:
  `"device_name": "..."`
  ([google_nvme_id](https://raw.githubusercontent.com/GoogleCloudPlatform/guest-configs/master/src/lib/udev/google_nvme_id)).
- Google Cloud SCSI (N2): the SCSI serial is the device name; udev makes
  `/dev/disk/by-id/google-NAME` from it.

fenice has no udev, so none of these symlinks exist on the Host. The label
rule does not need them.

**Two cases the label rule must handle.**

1. *Two partitions with the same label.* On a cloud this happens when an
   operator attaches a volume made from a snapshot of another Host, for
   example to recover data. "First partition named `fenice-data`" then
   depends on the NVMe order, which changes between boots. Proposed rule:
   if two partitions carry a fenice label, the Host refuses to use either
   and says so on the health line. A stronger rule: use the data partition
   on the same disk as the EFI system partition the firmware booted from.
   The kernel does not report that partition; fenice-init would read
   `BootCurrent` and that `Boot####` entry's device path through efivarfs,
   which is already built in. This does not work on OVH, where iPXE boots
   the file and no boot entry exists (section 6.4).
2. *The first boot on a cloud.* On the laptop, the provisioning tool of
   milestone 7 makes the data partition. On AWS and Google Cloud, the
   uploaded image is the whole first disk, and the disk is usually larger
   than the image. On OVH, BYOI writes the image to the first disk only.
   So the Host needs a first-boot step: when no data partition exists, make
   one in the free space at the end of the boot disk, with the fenice type
   GUID and label, and format it. Writing to a disk at boot is a new power
   for fenice-init or feniced; it must happen only when the disk has no
   fenice data partition at all, never to "repair" one.

A separate EBS volume or Persistent Disk for the data partition is the other
choice: the boot volume then holds only the two EFI system partitions. It
makes backups by snapshot easy and lets the boot volume be replaced. It
needs the same first-boot step, on an empty disk instead of free space.

## 3. Uplink detection

**Names.** The Host does not rename interfaces
(`os/board/dell-precision-5540/rootfs/etc/fenice/uplink`), so the kernel
names them `eth0`, `eth1`, ... in the order the drivers bind. Names like
`ens5` (AWS) or `eno1` come from systemd's naming, which fenice does not
run. The pattern `eth*` matches on every target.

With built-in drivers, the order follows the link order in
`drivers/net/ethernet/Makefile`: `amazon/` (line 18), `broadcom/` (27),
`google/` (47), `intel/` (51), `realtek/` (82). `virtio_net.o` is linked
from `drivers/net/Makefile` line 36. So on a server with an Intel and a
Realtek port, Intel is `eth0`. The order can still change with asynchronous
probing, so the Board must not rely on it.

**Carrier with one NIC and no event.** `waitForUplink`
(`internal/boot/uplink.go` lines 116 to 162) sets each matching interface up,
then reads `/sys/class/net/NAME/carrier`, and polls once a second if no link
event comes. So it needs no event. The virtual NICs set carrier when they
come up:

- ENA: `if (test_bit(ENA_FLAG_LINK_UP, ...)) netif_carrier_on(...)` in
  `ena_up` (`ena_netdev.c` lines 2204 and 2205);
- gVNIC: carrier follows the device's link status (`gve_main.c` lines 1520
  to 1525);
- virtio-net without `VIRTIO_NET_F_STATUS`: "Assume link up if device can't
  report link status" (`virtio_net.c` lines 7208 to 7217).

So the single-NIC clouds work with the current code.

**What breaks.**

1. **/32 leases.** `parseDHCPReply` refuses a lease with mask
   255.255.255.255 ("a /32 lease can have no router on its subnet",
   `internal/boot/dhcp.go` lines 259 to 263, and the test in
   `dhcp_test.go` line 356). Google Cloud gives /32 by default: the guest OS
   feature `MULTI_IP_SUBNET` exists to "allow interfaces to use netmasks
   other than /32"
   ([Google: guest OS features](https://docs.cloud.google.com/compute/docs/images/create-custom)).
   The DHCP client must accept a /32 with a router outside the subnet and add
   an on-link route to the router first, as `ip route add GW dev eth0` does.
   Option 121 (classless static routes, RFC 3442) should be read too. This
   is a change to the uplink code, not to a Board.
2. **Hetzner's static /32.** Hetzner's guides set the main IPv4 as a /32
   with `pointopoint` to the gateway
   ([Hetzner: network configuration](https://docs.hetzner.com/robot/dedicated-server/network/net-config-debian-ubuntu/)).
   Whether Hetzner's DHCP server answers a booted OS was not found in any
   Hetzner page; PXE needs DHCP, so a server exists on the network. If it
   does not answer, the Site config must carry a static address, gateway and
   DNS for the uplink, and fenice-init must accept them. That is a change to
   decision 4's "found at boot" for these hosts.
3. **MTU.** Google: "Custom guest OS images must either have their NIC MTUs
   configured or verify that they accept the network MTU through Option
   26." The default VPC MTU is 1460
   ([Google: MTU](https://docs.cloud.google.com/vpc/docs/mtu)). The DHCP
   client knows no option 26 (`dhcp.go` lines 31 to 39). With 1500 on a
   1460 network, large packets are dropped, and Google sends "Fragmentation
   Needed" only in some cases (same page). The Host must apply option 26
   and give the VMs' tap devices an MTU no larger than the uplink's. On AWS,
   VPC traffic allows 9001 and the internet gateway 1500; keeping 1500 is
   safe there.
4. **Two cabled ports.** On OVH, the public and the vRack port both have
   carrier. `waitForUplink` takes the first name with carrier and DHCP then
   retries forever on it. Two fixes are possible: try DHCP on every port
   with carrier and keep the first that gets a lease, or let the Site config
   name the uplink's MAC address (OVH shows it in its console). A Board
   cannot name a MAC, since a Hardware report never holds one (ADR 0009).

## 4. One Board per cloud, or one shared `cloud` Board?

A shared `cloud` Board would build in `ENA_ETHERNET`, `GVE`, `IDPF`,
`VIRTIO_NET`, `BLK_DEV_NVME` and `SCSI_VIRTIO`, and boot on AWS, Google
Cloud and Proxmox.

| | One `cloud` Board | One Board per cloud |
|---|---|---|
| Image size | Larger by the drivers of the other clouds (about 41,000 C lines for ENA, gVNIC and IDPF together; built size not measured) | Only what is used |
| Attack surface | A PCI driver runs only when a device with its ID is present. On AWS, `gve` registers and never probes. The device side is the provider, who is already trusted with all memory (THREAT_MODEL.md, nested note). So the real gain is small | Same in practice, and smaller dead code |
| ADR 0009 | Breaks the rule "the generated fragment holds only the drivers on the path of a role". `make board-config` would have to merge reports from three clouds | Fits: each Board merges reports from its own instance types |
| Command line | One line for all: `nvme_core.io_timeout` is harmless off AWS, but the line cannot differ by cloud | Each cloud's line |
| Packaging | One kernel, but still one image format per cloud (section 6) | One image per cloud |
| Tests | Still one boot test per cloud: a shared Board does not remove the need to boot on each | One boot test per cloud |
| Release cost | One kernel build | One kernel build per Board (minutes each) |

The decisive points are ADR 0009 and the tests. The test cost is the same
either way, because each cloud must boot the image. The build cost is
small. A shared Board saves one build and adds drivers that no report asked
for. So: one Board per cloud.

**How `make board-config` works for a cloud.** The Rescue image does not
need a USB stick; it needs a disk the cloud boots from.

- **AWS and Google Cloud.** Package the Rescue image as a raw GPT disk, the
  same way as the Host image (section 6), and import it as an AMI or a
  Google image. Boot it on each instance type the Board should cover. Its
  kernel must have `console=ttyS0,115200` on the line, and Debian's config
  already has ENA, gVNIC and NVMe as modules. The probe writes the report to
  the image's own EFI system partition, as on a stick, and also prints it on
  `ttyS0` between two marker lines. The developer copies it from the EC2
  Serial Console session, from `aws ec2 get-console-output --latest`, or
  from `gcloud compute instances get-serial-port-output`, which keeps "the
  most recent 1 MB of output per port"
  ([Google: serial port output](https://docs.cloud.google.com/compute/docs/troubleshooting/viewing-serial-port-output)).
  A Hardware report holds no serial numbers or addresses (ADR 0009), so it
  is safe on a console log that the cloud keeps.
- **Hetzner.** Hetzner's rescue system is a Debian live system that boots
  by PXE and "runs in the memory of the server"
  ([Hetzner: rescue system](https://docs.hetzner.com/robot/dedicated-server/troubleshooting/hetzner-rescue-system/)).
  From it, write the Rescue image to the server's disk with `dd` and reboot.
  The probe writes the report to the EFI system partition. Then boot
  Hetzner's rescue system again, mount that partition and copy the report
  off with `scp`. Running `fenice-probe` directly in Hetzner's rescue
  system is also possible, but ADR 0009 marks such a report as made on a
  foreign kernel (`--draft` only).
- **OVH.** Install the Rescue image with BYOI (section 6.4), then boot
  OVH's rescue mode to copy the report off the same way.

The probe's KVM check works in all four, since each has KVM (nested or real).

## 5. Dedicated servers: one Board per model or per provider?

One Board per server model, like the Dell laptop. Reasons:

- The NIC chip is not published (sections 1.4 and 1.5) and differs between
  models of one provider: one model has an Intel I210, another a Broadcom
  10G port.
- The CPU vendor differs inside one provider (Hetzner AX is AMD, EX is
  Intel). That changes `KVM_AMD` or `KVM_INTEL`, the IOMMU driver, the
  microcode file and the command line.
- The console differs: OVH's Serial over LAN port depends on the board.
- The watchdog differs (`iTCO_wdt`, `sp5100_tco`, IPMI).
- A provider-wide Board would need every NIC driver the provider might use:
  `igb`, `igc`, `e1000e`, `ixgbe`, `i40e`, `ice`, `bnxt`, `r8169`, and
  perhaps `mlx5` (about 480,000 C lines together), plus both KVM vendors.

A Board name should say provider and model, such as `hetzner-ax102` or
`ovh-advance-2`. A provider can change the hardware behind a model name
without notice; ADR 0009 already covers that case: a probe on the new
machine adds a report to the Board, and `make board-config` merges it.

What is common to one provider (the boot flow, the packaging, the console
kind) goes into the provider's packaging step in `post-image.sh`, not into
the kernel fragment.

## 6. Image packaging per target

All targets start from the same thing `make os` writes today:
`bin/fenice-BOARD.img`, a GPT disk made by genimage
(`os/board/common/genimage.cfg`). For the clouds it needs the slot layout of
milestone 7 (two EFI system partitions) and a fallback file
`EFI/BOOT/BOOTX64.EFI` on the slot that should boot when the firmware has no
boot entry. The data partition is not in the image (section 2).

### 6.1 AWS (Nitro virtual and `.metal`)

Import-snapshot takes "VHD/VHDX, ... VMDK, and raw"
([AWS: import a disk as a snapshot](https://docs.aws.amazon.com/vm-import/latest/userguide/vmimport-import-snapshot.html)).
Raw is the simplest. The account needs the `vmimport` service role that VM
Import requires.

```sh
aws s3 cp bin/fenice-aws-nitro.img s3://BUCKET/fenice-aws-nitro-1.2.0.raw
aws ec2 import-snapshot --description fenice-aws-nitro-1.2.0 \
  --disk-container 'Format=raw,UserBucket={S3Bucket=BUCKET,S3Key=fenice-aws-nitro-1.2.0.raw}'
aws ec2 describe-import-snapshot-tasks --import-task-ids import-snap-0123456789abcdef0
# when the task is "completed", it names the snapshot:
aws ec2 register-image --name fenice-aws-nitro-1.2.0 --architecture x86_64 \
  --virtualization-type hvm --ena-support --boot-mode uefi \
  --root-device-name /dev/xvda \
  --block-device-mappings 'DeviceName=/dev/xvda,Ebs={SnapshotId=snap-0123456789abcdef0,VolumeType=gp3,VolumeSize=64}'
aws ec2 run-instances --image-id ami-0123456789abcdef0 --instance-type m8i.2xlarge \
  --cpu-options NestedVirtualization=enabled
```

`--boot-mode uefi` and `--ena-support` follow AWS's own `register-image`
example ([AWS: set the boot mode](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/set-ami-boot-mode.html)).
`VolumeSize=64` makes the boot volume larger than the image, which leaves
the free space for the data partition. The nested flag is from
`docs/research/nested-virtualization.md`.

UEFI variables: for instances launched after 2022-05-11, "UEFI variables
that are marked as non-volatile are persisted on reboot and stop/start", but
"Bare metal instances don't preserve UEFI non-volatile variables across
instance stop/start operations"
([AWS: UEFI variables](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/uefi-variables.html)).
So on `.metal`, a stop and start forgets `BootNext`, the boot order and any
boot entry fenice wrote. The firmware then boots the fallback
`EFI/BOOT/BOOTX64.EFI`. Decision 20 needs that fallback to point at the
confirmed slot, and an update must change it only after `fenice host
confirm`. The same page warns that the variables can be read by anyone
with `GetInstanceUefiData`; fenice stores nothing secret there.

### 6.2 Google Cloud

Google's rules for a manual import: the file "must be `disk.raw`", its size
"must ... be in an increment of 1 GB", and the archive is a gzip `.tar.gz`
made with `--format=oldgnu`
([Google: import an existing image](https://docs.cloud.google.com/compute/docs/import/import-existing-image)).
The size rule is easiest to meet in genimage, by giving the `hdimage` a
`size` of a whole number of GiB, because growing the file afterwards moves
the end of the disk away from the backup GPT header.

```sh
cp bin/fenice-gce.img disk.raw        # genimage made it exactly 1 GiB
tar --format=oldgnu -Sczf fenice-gce-1.2.0.tar.gz disk.raw
gcloud storage cp fenice-gce-1.2.0.tar.gz gs://BUCKET/
gcloud compute images create fenice-gce-1-2-0 \
  --source-uri gs://BUCKET/fenice-gce-1.2.0.tar.gz \
  --guest-os-features UEFI_COMPATIBLE,GVNIC
gcloud compute instances create fenice-1 --machine-type c3-standard-8 \
  --image fenice-gce-1-2-0 --boot-disk-size 64GB \
  --enable-nested-virtualization --metadata serial-port-enable=TRUE
```

`UEFI_COMPATIBLE` makes the VM boot with UEFI; Google turns Secure Boot off
and vTPM on by default for it. `GVNIC` gives the VM a gVNIC
([Google: guest OS features](https://docs.cloud.google.com/compute/docs/images/create-custom)).
`-S` keeps the sparse parts of the file sparse. Whether Google keeps UEFI
variables across stop and start was not found.

### 6.3 Hetzner dedicated

Hetzner's `installimage` takes only a Linux root file system in a `.tar.gz`
([Hetzner: custom images](https://docs.hetzner.com/robot/dedicated-server/operating-systems/installing-custom-images/)),
so it does not fit. The way that works for any OS is to write the raw disk
from the rescue system:

```sh
# Robot: activate the rescue system (Linux, 64 bit) with your SSH key, then reboot.
ssh root@SERVER 'lsblk -d -o NAME,MODEL,SIZE'
xz -dc fenice-hetzner-ax102-1.2.0.img.xz | ssh root@SERVER 'dd of=/dev/nvme0n1 bs=4M conv=fsync'
ssh root@SERVER 'sgdisk -e /dev/nvme0n1 && reboot'
```

`sgdisk -e` moves the backup GPT header to the real end of the disk. The
firmware then finds `EFI/BOOT/BOOTX64.EFI` on the first disk. Hetzner warns
that with Secure Boot on, the rescue system is gone, so it stays off, like
the Host until milestone 10. Whether the server keeps network boot first in
its boot order, and so whether `BootNext` works, was not checked.

### 6.4 OVHcloud dedicated

BYOI takes "qcow2 or raw", UEFI or legacy, MBR or GPT, and writes it to "the
first disk of the target disk group". The image must be "smaller than the
server RAM minus 3GiB"
([OVH: bring your own image](https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/bring-your-own-image)).

```
POST /dedicated/server/{serviceName}/reinstall
{
  "operatingSystem": "byoi_64",
  "customizations": {
    "imageURL": "https://HOST/fenice-ovh-advance-2-1.2.0.img",
    "imageType": "raw",
    "efiBootloaderPath": "\\efi\\boot\\bootx64.efi",
    "imageCheckSum": "SHA256 OF THE FILE",
    "imageCheckSumType": "sha256"
  }
}
```

Leave out `hostname`, `sshKey` and the config drive fields: "Setting any
customization adds a small config drive partition", and the Host reads none.

How OVH boots afterwards matters for decision 20. From OVH's boot guide
([OVH: boot process](https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/boot-process)):

- the server boots iPXE from the network, and "this process happens every
  time your server boots";
- for UEFI, "iPXE uses sanboot to boot the EFI bootloader path
  (efiBootloaderPath) specified during OS installation";
- "OVHcloud does not create EFI boot entries", "PXE (network boot) must
  remain the first boot option", and the boot order must not be changed;
- the platform "downloads and applies the latest CPU microcode" before the
  OS starts.

So on OVH, `BootNext` and the boot entries play no part. iPXE always starts
`\efi\boot\bootx64.efi`. A/B slots must then work behind that one fixed
path. Which EFI system partition iPXE picks when one disk has two was not
found. The simplest design that fits is the same fallback file as on AWS
`.metal`: one fixed path that names the confirmed slot.

OVH also lets a customer set an iPXE `bootScript` that could fetch the Host
image over HTTPS each boot. That removes the slots on disk but makes the
HTTPS server part of the boot chain; it is left out here.

### 6.5 Summary of formats

| Target | Format | Upload | Boot entry kept? |
|---|---|---|---|
| AWS Nitro virtual | raw (or VMDK, VHD) | S3, `import-snapshot`, `register-image --boot-mode uefi` | yes, since 2022-05-11 |
| AWS `.metal` | same | same | no, lost on stop and start |
| Google Cloud | `disk.raw` in `tar --format=oldgnu -Sczf` | Cloud Storage, `images create --guest-os-features UEFI_COMPATIBLE,GVNIC` | not found |
| Hetzner | raw, compressed for the copy | `dd` from the rescue system | not checked |
| OVH | raw or qcow2 | BYOI over HTTPS | no entries; iPXE uses a fixed path |

## 7. What the Proxmox test VM proves, and what a cloud adds

The test VM (VM 102, OVMF, `docs/research/proxmox-test-vm.md`) already
proves:

- the GPT disk with one EFI system partition boots under OVMF with no boot
  entry and empty load options;
- the built-in command line, `console=ttyS0`, and the health line on the
  serial console;
- a virtio-net uplink named `eth0`, carrier at once, a DHCP lease on a
  normal subnet;
- nested KVM inside KVM (`kvm=yes`), with the `hypervisor` flag set
  (`ucode=none`);
- a virtio-scsi disk (`scsi0`).

AWS Nitro and Google Cloud are KVM-based too, so the nested KVM part carries
over best. What a cloud adds, and the test VM cannot show:

| New in a cloud | Can the test VM or QEMU cover it? |
|---|---|
| ENA and gVNIC drivers | No: QEMU emulates neither |
| NVMe data disk, serial number, label lookup | Yes: QEMU `-device nvme,serial=vol0123...` |
| `igb`, `e1000e` on dedicated servers | Yes: QEMU has `igb` and `e1000e` devices |
| `ice`, `i40e`, `bnxt`, `r8169` | No |
| /32 DHCP lease, router off the subnet, option 26 MTU | Yes: a test DHCP server in `make test` |
| Two cabled ports, uplink choice | Yes: two NICs in QEMU |
| No UEFI variables after stop and start (AWS `.metal`) | Yes: delete the VM's EFI vars disk between boots |
| OVH's iPXE boot of a fixed path | Partly: boot by iPXE in QEMU |
| AMD host (`KVM_AMD`, `AMD_IOMMU`) | No: VM 102 runs on the Intel laptop |
| Hetzner without a serial console | No: needs the framebuffer path |
| Image import and the provider's firmware | No |

## 8. Recommendation

**Boards.**

| Board | Covers | Drivers and settings beyond the common fragments | Reports |
|---|---|---|---|
| `aws-nitro` | AWS Intel Nitro virtual types with nested KVM, and Intel `.metal` | `ENA_ETHERNET`, `BLK_DEV_NVME`; `console=ttyS0,115200 nvme_core.io_timeout=4294967295 kvm_intel.nested=0` | one from `m8i` (nested), one from an Intel `.metal` type |
| `gce` | Google Cloud C3 and N2 with nested KVM | `GVE`, `BLK_DEV_NVME`, plus `VIRTIO_NET` and `SCSI_VIRTIO` already on; `console=ttyS0,115200 kvm_intel.nested=0` | one from C3, one from N2 |
| `hetzner-MODEL` | one Hetzner model, such as `hetzner-ax102` | from the probe: NIC driver, `BLK_DEV_NVME`, for AMD `KVM_AMD`, `AMD_IOMMU`, `SP5100_TCO`, AMD microcode; framebuffer console, no `console=ttyS0` | one per probed server |
| `ovh-MODEL` | one OVH range, such as `ovh-advance-2` | from the probe: NIC driver (and `ice.pkg` if `ice`), `BLK_DEV_NVME`, watchdog, `console=ttyS?` from the probe | one per probed server |

An AMD AWS `.metal` type would be its own Board (`aws-metal-amd`), since it
needs the AMD options. Not in v1.

**Changes outside the Boards that these need.**

- `os/kernel/rules.txt`: rules per CPU vendor. For AMD Boards, `KVM_AMD=y`,
  `# CONFIG_KVM_AMD_SEV is not set`, `# CONFIG_KVM_INTEL is not set`,
  `AMD_IOMMU=y`, and the AMD side-channel mitigations; the Intel rules stay
  for Intel Boards.
- The uplink code: accept /32 leases with an on-link router, read option
  121, apply option 26; choose among several ports with carrier; take a
  static uplink from the Site config where DHCP is not offered.
- A first-boot step that makes the data partition when none exists, and a
  refusal when two partitions carry the same fenice label.
- Decision 20: a fallback `EFI/BOOT/BOOTX64.EFI` that always names the
  confirmed slot, for AWS `.metal` and OVH.
- Packaging in `post-image.sh` per provider: raw for AWS, `disk.raw` in a
  `tar.gz` of whole GiB for Google, compressed raw for Hetzner and OVH.

**Tests.**

- CI, on every pull request: `make board-config` for every Board and compare
  (ADR 0009); `make os` and the kernel config check for every Board.
- CI, in QEMU: an NVMe data disk found by label with a changing NVMe order;
  a second disk with the same labels (must refuse); an `igb` uplink; a /32
  lease with the router off the subnet; option 26; two NICs with carrier;
  a boot with the EFI variables wiped.
- By hand, before each release and for each cloud Board: import the image,
  boot it on one instance of each covered type, and read the health line
  from the serial console. This costs one small instance for a few minutes
  per type. It could later run in CI with a cloud account; that account
  must hold no other resources, since the import role can write to S3.
- By hand, once per new dedicated model and after each Hetzner or OVH
  hardware change: the Rescue image probe (section 4), then the full test of
  PLAN.md section 2 on that server, the uplink unplug done by asking the
  provider or by turning the port off in its console.

**Effects on PLAN.md and ADRs.**

- Decision 4: the uplink is not always found by pattern and carrier alone
  (two ports, static /32), and partitions by label need the duplicate rule
  and a first-boot step.
- Decision 20: `BootNext` does not survive on AWS `.metal` and is not used on
  OVH.
- Decision 24: each cloud Board has its own command line (console, NVMe
  timeout, `kvm_amd.nested=0`).
- Decision 27: microcode on OVH is applied by OVH's iPXE before fenice
  starts; AMD Boards need AMD microcode files.
- Decision 32 and ADR 0009: the Rescue image needs a cloud packaging and a
  serial output of the report; "USB stick" becomes "boot disk" for clouds.
  The rule list in `make board-config` needs AMD entries.
- `os/kernel/rules.txt`: per vendor rules, as above.

## Could not verify

- Which NIC, watchdog and serial port each Hetzner and OVH model has. No
  primary source publishes it; only a probe can tell.
- Whether Hetzner's DHCP server gives a lease to a booted OS, and with which
  mask.
- Which EFI system partition OVH's iPXE `sanboot` uses when one disk has
  two, and whether a `BootNext` entry is honored at all with PXE first.
- Whether Google Cloud keeps UEFI variables across stop and start.
- Whether a chipset watchdog or a real IOMMU is visible on AWS `.metal`.
- Whether `ptp_kvm` and `KVM_HC_CLOCK_PAIRING` work for a Host on AWS or
  Google Cloud (the nested note covers the guest side).
- The built size of each driver in the Host image; only source lines were
  counted.
- How much console output `aws ec2 get-console-output` keeps; the CLI
  reference does not say. The EC2 Serial Console session has no such limit.
- That Google's "increment of 1 GB" means GiB (1,073,741,824 bytes), as is
  common practice; the page does not say.
- The OVH Serial over LAN port: one 2016 blog says `ttyS0` on one board.

## Sources

Kernel, Linux 6.18.67 (`_vendor/linux`, tag `v6.18.67`;
https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/?h=v6.18.67):

- `drivers/net/ethernet/amazon/Kconfig` lines 6 and 19 to 24;
  `drivers/net/ethernet/amazon/ena/ena_netdev.c` lines 2204 and 2205;
  `ena_devlink.c` lines 10 to 49
- `drivers/net/ethernet/google/Kconfig` line 18; `gve/gve_main.c` lines
  1520 to 1525
- `drivers/net/ethernet/intel/idpf/Kconfig` line 4
- `drivers/net/ethernet/intel/Kconfig` lines 61, 90, 145, 229, 291, 373;
  `ice/ice_main.c` lines 36 and 37
- `drivers/net/ethernet/broadcom/Kconfig` lines 122 and 206;
  `drivers/net/ethernet/realtek/Kconfig` line 98;
  `drivers/net/ethernet/mellanox/mlx5/core/Kconfig` line 6
- `drivers/net/ethernet/Makefile` lines 18, 27, 47, 51, 82;
  `drivers/net/Makefile` line 36
- `drivers/net/Kconfig` line 448; `drivers/net/virtio_net.c` lines 7208 to
  7217
- `drivers/nvme/host/Kconfig` line 5; `drivers/scsi/Kconfig` line 1512
- `drivers/ptp/Kconfig` lines 8, 122, 134; `drivers/ptp/ptp_vmclock.c` lines
  604 to 607
- `drivers/virt/Kconfig` line 16; `drivers/virt/vmgenid.c` line 164
- `drivers/char/hw_random/Kconfig` line 247; `drivers/char/random.c` line 813
- `drivers/watchdog/Kconfig` lines 1239, 1349, 1397;
  `drivers/char/ipmi/Kconfig` line 100
- `drivers/iommu/amd/Kconfig` line 3; `arch/x86/kvm/Kconfig` lines 147 and
  157; `arch/x86/Kconfig` line 835
- `arch/x86/kernel/cpu/microcode/amd.c` line 744
- `arch/x86/configs/x86_64_defconfig` lines 156 to 165 and 227

fenice (commit `001224d`):

- `internal/boot/uplink.go` lines 116 to 162; `internal/boot/dhcp.go` lines
  31 to 39 and 259 to 263; `internal/boot/dhcp_test.go` line 356
- `os/kernel/rules.txt` lines 87, 91, 155, 230, 231; `os/kernel/kvm.config`
- `os/board/qemu-test/linux.config`, `os/board/dell-precision-5540/linux.config`,
  `os/board/*/rootfs/etc/fenice/uplink`, `os/board/common/genimage.cfg`
- `docs/research/host-kernel-unused-options.tsv`,
  `docs/research/nested-virtualization.md`,
  `docs/research/hardware-probe-usb.md`, `docs/research/proxmox-test-vm.md`

AWS:

- EBS and NVMe: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nvme-ebs-volumes.html
- Map EBS volumes to NVMe names: https://docs.aws.amazon.com/ebs/latest/userguide/identify-nvme-ebs-device.html
- NVMe I/O timeout: https://docs.aws.amazon.com/ebs/latest/userguide/timeout-nvme-ebs-volumes.html
- Serial console prerequisites: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-serial-console-prerequisites.html
- Unreachable instance, console output: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/troubleshoot-unreachable-instance.html
- `get-console-output`: https://docs.aws.amazon.com/cli/latest/reference/ec2/get-console-output.html
- Import a disk as a snapshot: https://docs.aws.amazon.com/vm-import/latest/userguide/vmimport-import-snapshot.html
- Set the boot mode of an AMI: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/set-ami-boot-mode.html
- UEFI variables: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/uefi-variables.html
- Time Sync and PHC: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configure-ec2-ntp.html

Google Cloud:

- Building a custom OS: https://docs.cloud.google.com/compute/docs/images/building-custom-os
- Guest OS features: https://docs.cloud.google.com/compute/docs/images/create-custom
- Import an existing image: https://docs.cloud.google.com/compute/docs/import/import-existing-image
- Disk symlinks: https://docs.cloud.google.com/compute/docs/disks/disk-symlinks
- `google_nvme_id`: https://raw.githubusercontent.com/GoogleCloudPlatform/guest-configs/master/src/lib/udev/google_nvme_id
- Serial console: https://docs.cloud.google.com/compute/docs/troubleshooting/troubleshooting-using-serial-console
- Serial port output: https://docs.cloud.google.com/compute/docs/troubleshooting/viewing-serial-port-output
- MTU: https://docs.cloud.google.com/vpc/docs/mtu
- Nested virtualization: https://docs.cloud.google.com/compute/docs/instances/nested-virtualization/overview

Hetzner:

- UEFI: https://docs.hetzner.com/robot/dedicated-server/operating-systems/uefi/
- KVM console: https://docs.hetzner.com/robot/dedicated-server/maintenance/kvm-console/
- Rescue system: https://docs.hetzner.com/robot/dedicated-server/troubleshooting/hetzner-rescue-system/
- Custom images: https://docs.hetzner.com/robot/dedicated-server/operating-systems/installing-custom-images/
- Network configuration: https://docs.hetzner.com/robot/dedicated-server/network/net-config-debian-ubuntu/
- AX matrix: https://www.hetzner.com/dedicated-rootserver/matrix-ax/
- Talos discussion 9168 (community): https://github.com/siderolabs/talos/discussions/9168

OVHcloud:

- Bring your own image: https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/bring-your-own-image
- Boot process: https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/boot-process
- IPMI and Serial over LAN: https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/ipmi
- vRack on a dedicated server: https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/vrack-configuring-on-dedicated-server
- Serial over LAN port, 2016 (community): http://divideoverflow.com/2016/07/Configuring_IPMI_on_OVH_server/
