# The guest kernel and the Debian 13 Base image

Date: 2026-12-17. Research for #223 (guest kernel), #224 (first Debian 13
Base image), #163 (guest command line), #162 (timings), and the milestone 4
issues #170 (no first-boot work), #171 (no ext4 lazy init), #173 (small
guest speed items) and #172 (jails). It also touches PLAN.md (section 3,
decisions 11, 17 and 31, section 7, milestones 2, 3c and 4), #125 (fork),
and the notes `speed-and-efficiency.md`, `vm-density-and-overcommit.md` and
`jailer.md`.

`speed-and-efficiency.md` already covers much of the guest boot path: the
command line, the first-boot rules of systemd, ext4 lazy init, entropy. This
note does not repeat that work. It adds the kernel config, the build and
pinning, how to make the Base image, the pre-boot step, and updates. Where
it relies on the older note, it says so.

## Question

1. Which guest kernel version and config? What do Firecracker's guest
   configs turn on and off, and why? What does Debian 13 with systemd need?
   Which options matter for the attack surface and for boot time?
   virtio-mmio or PCI, ACPI, entropy, the clock, vsock, balloon and hotplug,
   serial console, modules and initramfs.
2. How is the guest kernel built and pinned, where does it live on the
   Host, and how does it reach the jail?
3. How to build a Debian 13 Base image reproducibly, without root on the
   Mac? What do E2B, Fly.io and Kata do? Which ext4 settings fit XFS reflink
   clones and Firecracker's `Sync` engine with discard? Which packages?
4. What makes a Debian guest boot slow, and what do E2B and Firecracker do?
5. How does the Host put per-VM data (authorized key, host key, hostname,
   machine-id) into a fresh clone without mounting it?
6. How is a Base image named and pinned, and how does a VM from an older
   image relate to a newer one?

## How each claim is known

- **[code]**: read in the source.
  - Firecracker **v1.18.0** (commit `eaf83bb7`), the version PLAN.md
    section 7 pins. The `_vendor` clone is `main` at `52eb633`; the
    `v1.18.0` tag was already fetched into it (for `jailer.md`), and I read
    that tree with `git show` and `git archive`. Paths mean v1.18.0 unless
    they say "main".
  - Linux **6.18.67**, the Host kernel source, from a build tree on the
    build machine (`~/.cache/fenice/output/142-health-hypervisor/qemu-test/build/linux-6.18.67`).
  - The `_vendor` clones, default branch, 2026-12-17: E2B infra `91cbe2d`,
    Kata Containers `0ae0cfe`, Cloud Hypervisor `0bd08ee`, flyctl `cbad485`.
    Two helper agents read E2B, Kata, Cloud Hypervisor and flyctl for this
    note; I checked the lines quoted here myself.
  - systemd **v257** (`src/shared/hostname-setup.c`, `README`) and
    e2fsprogs **v1.47.2** (`lib/ext2fs/mkjournal.c`, `misc/mke2fs.conf.in`)
    from their GitHub tags.
  - Moby `contrib/check-config.sh` on `master` (2026-12-17), for Docker's
    kernel options.
- **[docs]**: Debian 13 man pages from manpages.debian.org: mmdebstrap(1)
  from `mmdebstrap 1.5.7-1+deb13u1`, mke2fs(8) from
  `e2fsprogs 1.47.2-3+b12`, kernel-command-line(7), machine-id(5) and
  systemd.system-credentials(7) from `systemd 257.13-1~deb13u1`.
- **[run]**: two things were run, and nothing was built.
  - On the build machine (`fenice-build`, Debian 13 arm64), I unpacked the
    pinned `linux-6.18.67.tar.xz` into `/tmp`, copied Firecracker's
    `microvm-kernel-ci-x86_64-6.18.config` in, and ran `make ARCH=x86_64
    olddefconfig` twice: once with the build machine's own gcc 14 and once
    with fenice's x86_64 cross compiler (gcc 15.3, Buildroot 2026.11). Then
    I removed the folder. Section 1.3 has the result.
  - On the build machine I read package versions and the enabled timers
    with `apt-cache` and `ls`.
- Where a doc and the code differ, section 8 lists it, and the code wins.
- `lab-verification.md` later built the kernel and the image and booted
  them under the jailer. Where a run differed, the text here says so.

## Result

1. **Start from Firecracker's 6.18 x86_64 CI config, unchanged, as the base
   config, on the same upstream 6.18.67 source as the Host.** Firecracker
   writes these configs for Amazon Linux kernels and says it does not
   promise they work upstream. In practice, `olddefconfig` on upstream
   6.18.67 with fenice's cross compiler drops only seven options (four
   Amazon Linux ones: `CRYPTO_FIPS140_*`, `MICROVM`, `SYSGENID`; and
   three upstream ones that need `MODULES` off, which fenice's fragment
   turns off) and compiler version lines. Section 1.3.
2. **The guest kernel config is not a security control for the Host.**
   THREAT_MODEL.md assumes root in the guest, so the guest can run any
   kernel code it likes in its own VM. What the Host is exposed to is
   decided by Firecracker's device list and KVM, not by the guest's
   drivers. So trim the config only for size, boot time and correctness,
   and spend no hardening effort on it. Section 1.4.
3. **Keep ACPI and virtio-mmio; add a small fenice fragment.** In 1.18
   Firecracker describes each MMIO device in ACPI and also on the command
   line; the 6.18 config turns the command line way off and needs `CONFIG_PCI`
   for ACPI. The fragment adds Docker's missing options (`IP_NF_RAW`,
   `IP6_NF_RAW`, and IPVS), the i8042 keyboard that `SendCtrlAltDel`
   needs, and turns modules off. Do not copy Kata's `acpi=off`. Sections
   1.1 and 1.5.
4. **Build the guest kernel in Buildroot as a second kernel package** that
   reuses the Host kernel's tarball and hash, so one point release updates
   both. Ship `vmlinux` in the Host image and bind-mount it read-only into
   each jail. The check script needs a small change to take a base config
   and its own rules file. Section 2.
5. **Make the Base image in two steps: `mmdebstrap --mode=unshare` writes a
   tarball, then `mke2fs -d` makes the ext4 file with fenice's options.**
   Both run as a normal user on the build machine; no loop mount, no root,
   no Docker. mmdebstrap's own `ext4` output cannot take fenice's `mke2fs`
   options. Pin the Debian snapshot date and `SOURCE_DATE_EPOCH`; fix the
   ext4 UUID and hash seed. Section 3.
6. **Use `--variant=minbase` plus an explicit package list**, not the
   default `debootstrap` variant. Add `systemd-sysv`, `udev`, `iproute2`
   and `chrony` (with the KVM PTP clock only) to PLAN.md decision 31's
   list.
   Point `/etc/resolv.conf` at `/proc/net/pnp`, ship no `/etc/hostname`, and
   leave `/etc/machine-id` empty. Section 3.3.
7. **The hostname needs no pre-boot write.** The `ip=` argument sets the
   kernel hostname, and systemd 257 keeps it when `/etc/hostname` is
   missing. So the pre-boot `debugfs` batch writes three things: the
   machine-id, the Ed25519 host key and `authorized_keys`. Section 5.
8. **Keep `debugfs` for the pre-boot step, but run it with no privileges,
   and only on fresh clones of Base images that came from the build
   recipe.** The cheaper-looking ways (kernel command line, MMDS, a seed
   disk) each add a part or leak a secret. Two planned features break the
   "fresh clone" rule: fork (#125) and "capture a VM's disk as a Base
   image". Section 5.
9. **A Base image is immutable and named by date and hash.** A VM's disk is
   cloned once; after that it never follows its Base image, and
   `unattended-upgrades` keeps it current. The guest kernel is the one part
   that changes under an old VM, with each Host update. Section 6.
10. **Boot time:** the known slow parts of a Debian guest are first-boot
    work, the console, waits for the network or the clock, and a few units
    E2B and Firecracker turn off. A `minbase` image avoids most of them.
    Measure with #162 before masking more. Section 4.

## Recommendations

For #223, `guest/kernel/` holds three files:

```
guest/kernel/
  microvm-kernel-ci-x86_64-6.18.config   # Firecracker v1.18.0, unchanged (eaf83bb7)
  fenice.config                          # fenice's fragment, every line with a reason
  rules.txt                              # what must hold in the final .config
```

`fenice.config` (first version):

```
# Docker in the guest (Moby check-config.sh "Generally Necessary").
CONFIG_IP_NF_RAW=y
CONFIG_IP6_NF_RAW=y
CONFIG_IP_VS=y
CONFIG_NETFILTER_XT_MATCH_IPVS=y
CONFIG_BRIDGE_VLAN_FILTERING=y
# BRIDGE_VLAN_FILTERING depends on VLAN_8021Q, which the base config has off.
CONFIG_VLAN_8021Q=y
# SendCtrlAltDel needs the i8042 keyboard. The base config has SERIO off;
# Firecracker adds these lines only in ci.config (lab-verification.md section 9).
CONFIG_SERIO=y
CONFIG_SERIO_I8042=y
CONFIG_SERIO_LIBPS2=y
CONFIG_INPUT_KEYBOARD=y
CONFIG_KEYBOARD_ATKBD=y
# Built in only, like the Host and like E2B and Kata; nothing to load.
# CONFIG_MODULES is not set
# systemd 257 README: legacy hotplug helper and user-space firmware loading off.
CONFIG_UEVENT_HELPER_PATH=""
# CONFIG_FW_LOADER_USER_HELPER is not set
# Whole-disk ext4, no partition table.
# Firecracker's ci.config adds MSDOS_PARTITION only for root=PARTUUID.
```

`rules.txt` for the guest (first version; each rule keeps a Host-side
feature working):

```
CONFIG_IP_PNP=y              # ip= on the command line (#163); silently ignored without it
CONFIG_VIRTIO_MMIO=y         # every device (ADR 0002: no --enable-pci)
CONFIG_ACPI=y                # Firecracker describes the MMIO devices in ACPI
CONFIG_PCI=y                 # needed for ACPI on x86_64 (Firecracker kernel-policy.md)
CONFIG_VIRTIO_BLK=y
CONFIG_VIRTIO_NET=y
CONFIG_HW_RANDOM_VIRTIO=y    # the entropy device (#173)
CONFIG_VIRTIO_BALLOON=y      # density note: the balloon and free page reporting
CONFIG_PAGE_REPORTING=y
CONFIG_PTP_1588_CLOCK_KVM=y  # chrony's clock source
CONFIG_VMGENID=y             # reseed after a snapshot restore (milestone 3c)
CONFIG_SERIAL_8250_CONSOLE=y # fenice console
CONFIG_SERIO_I8042=y         # SendCtrlAltDel for a clean stop
CONFIG_KVM_GUEST=y           # kvm-clock
CONFIG_EXT4_FS=y
CONFIG_OVERLAY_FS=y          # Docker
# CONFIG_MODULES is not set
```

For #224, the build (run as a normal user on the build machine; tried in
`lab-verification.md` section 10, which added `udev`, the UTF-8 locale for
`mke2fs`, and the hook path rule below):

```
export SOURCE_DATE_EPOCH=1797292800        # 2026-12-15, pinned in git
snap=20261215T000000Z
mmdebstrap --mode=unshare --variant=minbase \
  --include=systemd-sysv,udev,openssh-server,ca-certificates,curl,tmux,unattended-upgrades,iproute2,chrony \
  --aptopt='Acquire::Check-Valid-Until "false"' \
  --customize-hook='rm "$1/etc/hostname"' \
  --customize-hook='ln -sf /proc/net/pnp "$1/etc/resolv.conf"' \
  --customize-hook='guest/rootfs/debian/customize.sh "$1"' \
  trixie base.tar \
  "deb http://snapshot.debian.org/archive/debian/$snap trixie main" \
  "deb http://snapshot.debian.org/archive/debian/$snap trixie-updates main" \
  "deb http://snapshot.debian.org/archive/debian-security/$snap trixie-security main"

truncate -s 2G base.ext4
LC_ALL=C.UTF-8 mke2fs -t ext4 -b 4096 -J size=64 -m 0 \
  -U 2c5c0d0e-0000-4000-8000-000000000001 \
  -E lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0,hash_seed=2c5c0d0e-0000-4000-8000-000000000002 \
  -d base.tar base.ext4
```

The `customize.sh` path must be readable by any uid: the hooks run as the
mapped root, a subuid. `mke2fs` needs e2fsprogs 1.47.1 or newer for a
tarball, and a UTF-8 locale, because some file names in the tarball are
not ASCII (in the C locale it fails with "Pathname can't be converted from
UTF-8 to current locale"). On a build machine that is not Debian, also
pass `--keyring=/usr/share/keyrings/debian-archive-keyring.gpg`.

`customize.sh` writes the real `sources.list` (the normal mirrors, not the
snapshot), deletes the package's SSH host keys, masks `sshd-keygen.service`,
sets `HostKey /etc/ssh/ssh_host_ed25519_key`, masks `99-default.link`, and
writes the chrony config. Section 3 explains each line. The UUIDs above are
examples; derive them from `SOURCE_DATE_EPOCH` as mmdebstrap does.

For #163, the line `feniced` passes (Firecracker appends `root=/dev/vda rw`
and `pci=off` itself). No `i8042.nopnp`: with ACPI, the i8042 driver finds
its IRQ only through PNP, and `SendCtrlAltDel` does nothing without it
(Firecracker v1.18.0 `CHANGELOG.md` lines 521 to 524;
`lab-verification.md` section 11):

```
console=ttyS0 quiet reboot=k panic=1 i8042.noaux i8042.nomux
i8042.dumbkbd swiotlb=noforce net.ifnames=0
ip=10.200.3.2::10.200.3.1:255.255.255.252:fowl:eth0:off:10.200.3.1
```

For milestone 4, the pre-boot step, as the VM's uid with no capabilities:

```
cp --reflink=always /data/images/debian-13-20261215-3f9a1c2e.ext4 /data/vms/3/disk.ext4
RESIZE2FS_FORCE_ITABLE_INIT=1 resize2fs /data/vms/3/disk.ext4 12G
debugfs -w -f /run/fenice/vm3/preboot.cmd /data/vms/3/disk.ext4
```

## 1. The guest kernel

### 1.1 What Firecracker ships, and how it builds it

At v1.18.0, `resources/guest_configs/` holds full configs for 5.10, 6.1
and 6.18, for x86_64 and aarch64, and small fragments: `ci.config`,
`nvme.config`, `efi.config`, `debug.config` and `ftrace.config`.

- The CI kernels are **Amazon Linux kernels, not upstream**.
  `resources/rebuild.sh` clones `amazonlinux/linux` (line 99) and checks out
  the newest `kernel.*6.18.*.amzn2023` tag for 6.18 (lines 114 to 120).
  It concatenates the base config and the fragments with `awk 1` and runs
  `make olddefconfig` (lines 165 to 168). For 6.18 the fragments are
  `ci.config`, `nvme.config` and `efi.config` (line 255).
- The 6.18 config's header says `Linux/x86_64 6.18.39-79.141.amzn2023.x86_64.microvm`
  (`microvm-kernel-ci-x86_64-6.18.config` line 3).
- `docs/kernel-policy.md` lines 44 to 55: the configs are for Amazon
  Linux's microVM kernels, which "may have diverged from the equivalent
  mainline versions", and "We do not guarantee that using these
  configurations to build upstream kernels, will work".
- 6.18 is a supported guest kernel from 1.16.1 until at least 2028-06-01
  (`kernel-policy.md` line 38). That is close to the Host kernel's end of
  support in PLAN.md section 7 (December 2028).
- `ci.config` adds `IKCONFIG`, `MSDOS_PARTITION`, `DEVMEM` and the i8042
  keyboard options; the comment says the keyboard is "Needed for CTRL+ALT+DEL
  support" (`ci.config` lines 1 to 13). `efi.config` turns on EFI, which
  Firecracker's x86_64 direct boot does not use.

What the 6.18 x86_64 config does, by topic (line numbers in
`microvm-kernel-ci-x86_64-6.18.config`):

| Topic | Setting | Line | Why it matters to fenice |
|---|---|---|---|
| Modules | `CONFIG_MODULES=y`, but no option is `=m` | 871 | Nothing to load; turning the loader off costs nothing |
| Initramfs | `CONFIG_BLK_DEV_INITRD=y`, `INITRAMFS_SOURCE=""` | 237, 238 | fenice passes no initrd; the kernel mounts `/dev/vda` itself |
| Compression | `CONFIG_KERNEL_GZIP=y` | 45 | Only used for a `bzImage`; Firecracker prefers `vmlinux` |
| Boot entry | `CONFIG_PVH=y` | 360 | `vmlinux` boots through PVH (`docs/pvh.md` lines 3 to 11) |
| ACPI | `CONFIG_ACPI=y`, no EC, battery, button, fan, thermal | 543 to 591 | Device discovery (section 1.2) |
| Legacy discovery | `# CONFIG_X86_MPPARSE is not set`, `# CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES is not set` | 344, 2528 | ACPI only; Firecracker's deprecated paths off |
| PCI | `CONFIG_PCI=y`, `CONFIG_VIRTIO_PCI=y` | 1644, 2520 | `PCI` is needed for ACPI; `VIRTIO_PCI` is unused without `--enable-pci` |
| virtio | `VIRTIO_MMIO`, `VIRTIO_BLK`, `VIRTIO_NET`, `VIRTIO_BALLOON`, `VIRTIO_MEM`, `VIRTIO_PMEM` | 2527, 1834, 2009, 2524, 2525, 2523 | All built in |
| vsock | `CONFIG_VSOCKETS=y`, `CONFIG_VIRTIO_VSOCKETS=y` | 1578, 1581 | Unused in v1 (no guest agent, decision 17); harmless |
| Entropy | `CONFIG_HW_RANDOM_VIRTIO=y` | 2168 | The entropy device (#173) |
| Clock | `KVM_GUEST`, `PARAVIRT_CLOCK`, `PTP_1588_CLOCK_KVM`, `PTP_1588_CLOCK_VMCLOCK`; `# CONFIG_RTC_CLASS is not set` | 358, 362, 2212, 2213, 2461 | kvm-clock and the PTP clock for chrony; no RTC (section 1.2) |
| Snapshots | `CONFIG_VMGENID=y` | 2512 | Reseeds the kernel RNG on restore |
| Memory | `MEMORY_HOTPLUG`, `MEMORY_BALLOON`, `PAGE_REPORTING`, `DEFERRED_STRUCT_PAGE_INIT` | 1024, 1035, 1039, 1074 | Balloon and hotplug for later; fast boot with large memory |
| Serial | `SERIAL_8250_CONSOLE=y`, `SERIAL_8250_NR_UARTS=1` | 2117, 2122 | `console=ttyS0` |
| Network boot | `IP_PNP=y`, `IP_PNP_DHCP=y` | 1166, 1167 | `ip=` (#163) |
| Docker basics | namespaces, cgroups, `OVERLAY_FS`, `VETH`, `BRIDGE`, `BRIDGE_NETFILTER`, iptables | 227 to 233, 197 to 223, 2876, 2008, 1482, 1245, 1417 | Most of what Docker needs (section 1.5) |
| LSMs | `SECURITY_SELINUX=y` as default; no AppArmor; no Yama | 3089, 3106, 3098, 3100 | Debian installs no SELinux policy, so it does nothing |
| Debug | `CONFIG_DEBUG_INFO_NONE=y`, `# CONFIG_KPROBES is not set`, `# CONFIG_BPF_JIT is not set` | 3507, 715, 119 | Small; systemd's IP filters use BPF (section 1.4) |
| Scheduler | `PREEMPT_NONE`, `HZ_250`, `NO_HZ_IDLE`, `NR_CPUS=64` | 127, 451, 103, 392 | Server defaults |

### 1.2 Firecracker 1.18 devices, as the guest sees them

- **virtio-mmio or PCI.** Without `--enable-pci`, Firecracker makes every
  virtio device an MMIO device (`docs/kernel-policy.md` lines 156 to 166).
  For each one it adds both a `virtio_mmio.device=4K@<addr>:<irq>` argument
  to the command line and an ACPI device with `_HID` `LNRO0005`
  (`src/vmm/src/device_manager/mmio.rs` lines 79 to 100, 242 to 261 and
  279 to 290). The 6.18 config has `VIRTIO_MMIO_CMDLINE_DEVICES` off, so
  the guest finds the devices through ACPI only, as `kernel-policy.md`
  lines 137 to 146 suggest. ADR 0002 already rules out `--enable-pci`.
- **ACPI needs `CONFIG_PCI`.** "The `CONFIG_PCI` option is needed for ACPI
  initialization inside the guest" (`kernel-policy.md` lines 132 to 135,
  and lines 180 to 184). So `PCI` stays, even with no PCI bus.
- **`pci=off` is added by Firecracker even when fenice sets `boot_args`.**
  `src/vmm/src/builder.rs` lines 189 to 193 use the user's line instead of
  the default, and lines 241 to 243 then insert `pci=off` when PCI is not
  enabled. So `feniced` does not write `pci=off` itself.
- **`root=` is added by Firecracker** when a drive has
  `is_root_device: true`: `root=/dev/vda rw`, or `root=PARTUUID=...`
  (`builder.rs` lines 696 to 704; `src/vmm/src/vmm_config/boot_source.rs`
  lines 83 to 94). So `feniced` does not write it either.
- **Legacy devices on x86_64:** only the serial port at `0x3f8` and the
  i8042 keyboard controller at `0x060` (`src/vmm/src/device_manager/legacy.rs`
  lines 30 to 66). There is no CMOS RTC, which is why `RTC_CLASS` is off
  in the config. The wall clock comes from kvm-clock.
- **The PIT** is always created, in the kernel, with
  `KVM_PIT_SPEAKER_DUMMY` (`src/vmm/src/arch/x86_64/vm.rs` lines 173 to
  183). The guest does not need it to calibrate the TSC: kvm-clock sets
  `calibrate_tsc` and `calibrate_cpu` to `kvm_get_tsc_khz` and marks the
  frequency as known (`arch/x86/kernel/kvmclock.c` lines 117 to 128 and
  323 to 324). Whether the APIC timer calibration still ticks the PIT at
  boot (`arch/x86/kernel/apic/apic.c` lines 795 to 890) I did not follow.
  It does not matter for #164: a hostile guest can program the PIT in a
  loop whatever the guest config is, so the fix stays on the Host.
- **Entropy:** one optional `virtio-rng` device, backed by aws-lc on the
  Host, with an optional rate limiter (`docs/entropy.md` lines 18 to 20
  and 56 to 64). The guest also gets RDRAND and RDSEED
  (`speed-and-efficiency.md`, "Entropy").
- **Serial:** 1.18 has a rate limiter for serial output on `PUT /serial`
  and can write the output to a file with `serial_out_path`
  (`CHANGELOG.md` lines 185 to 186 and 334 to 337).
- **The kernel command line** may be at most 2048 bytes, in Firecracker
  (`src/vmm/src/arch/x86_64/layout.rs` line 19) and in the guest kernel
  (`arch/x86/include/asm/setup.h` line 7). Firecracker adds about 33 bytes
  per MMIO device. fenice's line is about 260 bytes, so there is room.

### 1.3 The config on upstream 6.18.67

I resolved the Firecracker config on the pinned upstream tarball, as
described under "How each claim is known". With fenice's x86_64 cross
compiler, `olddefconfig` changed these lines and no others:

| Dropped | Dropped or changed (compiler and tools) | Added |
|---|---|---|
| `CRYPTO_FIPS`, `CRYPTO_FIPS_NAME`, `CRYPTO_FIPS140_EXTMOD`, `CRYPTO_FIPS140_HMAC_KEY`, `CRYPTO_JITTERENTROPY_MEMSIZE_2`, `MICROVM`, `SYSGENID` | `CC_VERSION_TEXT`, `GCC_VERSION`, `AS_VERSION`, `LD_VERSION`, `PAHOLE_VERSION`, `CC_HAS_MARCH_NATIVE` | `ACPI_PLATFORM_PROFILE`, `GCC_PLUGINS`, `CC_HAS_*` lines |

Only `CRYPTO_FIPS140_*`, `MICROVM` and `SYSGENID` are Amazon Linux
options. `CRYPTO_FIPS`, `CRYPTO_FIPS_NAME` and
`CRYPTO_JITTERENTROPY_MEMSIZE_2` are upstream options: `CRYPTO_FIPS`
`depends on (MODULE_SIG || !MODULES)` (`crypto/Kconfig` line 29), and the
base config has `MODULES=y` without `MODULE_SIG`. With fenice's fragment,
which turns modules off, the three come back, with the Amazon name string
(`lab-verification.md` section 9). That is harmless: FIPS mode still needs
`fips=1` on the command line. The compiler column depends on the compiler:
the lab's native x86_64 gcc 13.3 kept `CC_HAS_MARCH_NATIVE` and added no
`GCC_PLUGINS`, so it changed 12 set lines, not 13.

None of the dropped options is needed by fenice. `SYSGENID` is an Amazon
Linux patch for snapshot generation IDs; upstream 6.18 has `VMGENID`
instead, which the config keeps.

**The compiler matters.** The first run used the build machine's native
arm64 gcc with `ARCH=x86_64`. It also dropped `MITIGATION_RETHUNK`,
`MITIGATION_SRSO`, `MITIGATION_UNRET_ENTRY`, `MITIGATION_ITS` and
`HAVE_CALL_THUNKS`, because Kconfig tests the compiler, and an arm64 gcc
has no `-mfunction-return`. `scripts/resolve-kernel-config` warns that
"its own compiler can differ" from Buildroot's. For the guest, CI must
resolve with the cross toolchain, or the rules file must require the
`MITIGATION_*` lines so a wrong compiler fails loudly.

**So the full Firecracker config cannot be a fragment for
`check-kernel-config`.** That script requires every fragment line to be in
the final config (`scripts/check-kernel-config` lines 9 to 13). The 13
dropped lines (12 with gcc 13.3) would fail it. Use the Firecracker file as the base config
(Buildroot's `BR2_LINUX_KERNEL_USE_CUSTOM_CONFIG` way), and check only
`fenice.config` and the guest `rules.txt`.

### 1.4 Attack surface: what the guest config protects, and what it does not

THREAT_MODEL.md section 1 assumes "root inside the VM". Root in the guest
can load its own code into the guest kernel in many ways, so removing an
option from the guest config never takes a capability away from the
attacker fenice worries about. The parts a guest reaches on the Host are
Firecracker's devices and KVM. Those are set by the Firecracker
configuration (which devices `feniced` adds) and by the Host kernel, not by
the guest kernel.

So for the guest config:

- **No hardening work.** The guest config protects the processes inside one
  VM from each other, for example the project's code from a container it
  runs. That boundary is the user's, not fenice's.
- **Turn off what is useless or confusing**, not what is dangerous:
  modules (nothing is a module), the user-space firmware helper and the
  legacy hotplug helper that systemd's README asks to turn off (systemd
  `README` lines 70 to 75; the config has them on at lines 1731 and 1745).
- **Keep what Host-side features depend on.** The rules file in
  "Recommendations" lists them. Without `HW_RANDOM_VIRTIO`, the entropy
  rate limiter limits nothing useful. Without `PAGE_REPORTING`, the balloon
  cannot return free memory. Without `IP_PNP`, the address is never set.
- **What does matter for the Host:** the devices `feniced` attaches. Keep
  them to block, net, entropy, serial and later the balloon. No vsock and
  no MMDS in v1 (section 5.2), no `--enable-pci` (ADR 0002).

systemd 257 also lists options it uses (systemd `README` lines 55 to 125).
The config has all the required ones (`DEVTMPFS`, `CGROUPS`,
`INOTIFY_USER`, `SIGNALFD`, `TIMERFD`, `EPOLL`, `UNIX`, `FHANDLE`, `DMIID`,
`NET_NS`, `USER_NS`, `SECCOMP_FILTER`, `KCMP`, `CGROUP_BPF`,
`CFS_BANDWIDTH`). Two optional ones are missing: `NET_SCH_FQ_CODEL` and
`BPF_JIT`. `IPAddressDeny=` and similar unit settings list `BPF_JIT`
(lines 111 to 117). Leave them out until a unit needs them.

### 1.5 Docker in the guest

PLAN.md milestone 2 and #223 ask for "Docker options". Moby's
`contrib/check-config.sh` names what Docker needs. Its "Generally
Necessary" list (lines 213 to 227) against the 6.18 config:

| Option | In the 6.18 config |
|---|---|
| namespaces, cgroups, `CPUSETS`, `MEMCG`, `KEYS`, `VETH`, `BRIDGE`, `BRIDGE_NETFILTER` | yes |
| `IP_NF_FILTER`, `IP_NF_MANGLE`, `IP_NF_TARGET_MASQUERADE`, `IP_NF_NAT`, `NF_NAT`, the `IP6_NF_*` equivalents | yes |
| `NETFILTER_XT_MATCH_ADDRTYPE`, `NETFILTER_XT_MATCH_CONNTRACK`, `NETFILTER_XT_MARK`, `POSIX_MQUEUE`, `CGROUP_BPF` | yes |
| `IP_NF_RAW`, `IP6_NF_RAW` | **no** (lines 1432, 1464) |
| `NETFILTER_XT_MATCH_IPVS` (needs `IP_VS`) | **no** (`IP_VS` off, line 1400) |

The optional list (lines 319 to 345) adds `BRIDGE_VLAN_FILTERING` (absent),
`NET_CLS_CGROUP` (off, line 1541), and nftables expressions for a future
nftables backend (`NFT_MASQ`, `NFT_FIB_*`, `NFT_REJECT`, all off). Docker
also uses AppArmor if the kernel has it; the config has no AppArmor
(line 3098), so containers run without an AppArmor profile. That is a
property of the VM's own containers, not of the Host boundary.

Two things are not checked:

- Which Docker version `guest/setup/dev.sh` installs, and whether it uses
  iptables or its nftables backend. The fragment should follow that
  choice. The simplest test is the one #223 can run: `check-config.sh`
  against the final `.config` in CI, failing on the "Generally Necessary"
  list.
- Whether Docker starts cleanly with `ipv6.disable=1` on the guest command
  line. #224 asks for "IPv6 off" in the image; a sysctl in the image is the
  safer choice until Docker is tried.

Kata does the same kind of check for its own fragments: `build-kernel.sh`
lines 344 to 364 stop the build when `merge_config.sh` reports an option
"not in final" that is not on a whitelist. fenice's `check-kernel-config`
already does this for the Host.

### 1.6 What others do

| | Kernel source | Config | Transport, ACPI | Modules | Notable command line |
|---|---|---|---|---|---|
| Firecracker CI | Amazon Linux tags | full config + small fragments (`rebuild.sh` 165 to 168, 241 to 256) | MMIO and ACPI; PCI with `--enable-pci` | none built | test default `reboot=k panic=1 nomodule swiotlb=noforce console=ttyS0 cryptomgr.notests` + `pci=off` (`tests/framework/kvm.py` lines 89 to 96) |
| E2B | Amazon Linux `microvm-kernel` tags, 6.1 (`firecracker/fc-kernels/kernel_versions.txt`) | full configs in the repo | MMIO only, `# CONFIG_PCI is not set` (`configs/x86_64/6.1.158.config` line 1465) | `# CONFIG_MODULES is not set` (line 739) | `quiet loglevel=1 ... panic=1 reboot=k pci=off random.trust_cpu=on rootflags=discard selinux=0 i8042.nokbd i8042.noaux` (`packages/orchestrator/pkg/sandbox/fc/kernel_args.go` lines 156 to 196) |
| Kata | upstream 6.18.62 from cdn.kernel.org (`versions.yaml` lines 211 to 217) | allnoconfig + fragments (`build-kernel.sh` 232 to 344) | MMIO and PCI; for Firecracker `CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES=y` and `X86_MPPARSE=y` (`common/mmio.conf` 1 to 3; `x86_64/acpi.conf` 4 to 5) | none unless signing (`common/signing/module_signing.conf` line 3) | `pci=off reboot=k panic=1 iommu=off net.ifnames=0 random.trust_cpu=on acpi=off` (`src/runtime/virtcontainers/fc.go` lines 92 to 104) |
| Cloud Hypervisor | its own `linux` fork, `ch-7.2.8` (`README.md` lines 170 to 178) | `ch_defconfig` in that fork | PCI | | `root=/dev/vda1 console=hvc0 rw` (`README.md` line 217) |
| Fly.io | not in flyctl | not in flyctl | | | `--kernel-arg` exists (`internal/command/machine/run.go` lines 112 to 114) |

Notes:

- **Kata's `acpi=off` is stale.** Its comment says "Firecracker doesn't
  support ACPI" (`fc.go` lines 101 to 103). Firecracker 1.18 does, and the
  6.18 config relies on it: with `acpi=off` and `X86_MPPARSE` off, the
  guest would find neither the extra CPUs nor the MMIO devices. Kata gets
  away with it because its own config keeps `MPPARSE` and the command line
  devices. Do not copy `acpi=off`.
- Kata verifies the kernel tarball against `sha256sums.asc` downloaded at
  build time, without checking its signature, and stores no hash in the
  repo (`build-kernel.sh` lines 153 to 217). fenice's `.hash` file in git
  is stronger.
- Kata names each kernel `vmlinux-<version>-<config version>`, with a
  config version number that its CI makes every config change bump
  (`tools/packaging/kernel/kata_config_version`; `build-kernel.sh` lines
  587 to 632).

## 2. Building and pinning the guest kernel

### 2.1 In Buildroot, next to the Host kernel

#223 says: the guest kernel is built "from the same pinned 6.18 source as
the Host kernel", and `vmlinux` goes into the Host image. Buildroot's
`linux` package builds one kernel per image, so the guest needs a second
package, for example `os/package/guest-kernel`:

- `GUEST_KERNEL_VERSION = $(LINUX_VERSION)` and the same tarball name and
  site as the Host kernel.
- `GUEST_KERNEL_DL_SUBDIR = linux`, so it uses the tarball already in
  `dl/linux`. Buildroot supports this: `package/pkg-generic.mk` lines 521
  to 534 build the download folder from `<PKG>_DL_SUBDIR`, and
  `package/linux-headers/linux-headers.mk` line 111 does the same for the
  headers. Its `.hash` file repeats the line from
  `os/patches/linux/6.18.67/linux.hash` (line 3). One point release then
  updates the Host and the guest together, which matches PLAN.md section 7
  ("Ships with the host image").
- Build steps: copy `guest/kernel/microvm-kernel-ci-x86_64-6.18.config` to
  `.config`, merge `fenice.config` with `scripts/kconfig/merge_config.sh -m`,
  `make olddefconfig`, `make vmlinux`, with Buildroot's cross toolchain.
- Install `vmlinux` and its `.config` to `/usr/lib/fenice/guest/` in the
  target. Strip it (`DEBUG_INFO_NONE` already keeps it small).
- `make os` then runs `scripts/check-kernel-config` on the guest `.config`
  too. The script reads its fragments from a Buildroot defconfig and its
  rules from the fixed path `os/kernel/rules.txt` (lines 30 and 40). It
  needs a third argument for the rules file, or a small guest defconfig
  that names `guest/kernel/fenice.config`.

Why not build the guest kernel apart from the Host image, as E2B and Kata
do? Their guests outlive many Host versions, and they keep old kernels
around for old templates (section 6). fenice has one Host and wants one
pinned source, one hash and one schedule for point releases. The cost is
Host RAM: the root is a tmpfs, so the uncompressed `vmlinux` takes RAM for
as long as the Host runs. #223 measures the size.

### 2.2 Reproducibility

The guest kernel inherits the Host kernel's measures: `KBUILD_BUILD_TIMESTAMP`
from the commit time and no builder name (`Makefile`, `check-build-id`).
`CONFIG_IKCONFIG` stays off in the guest (line 171 of the config; only
`ci.config` turns it on), so the config is not inside the image; ship it as
a file next to `vmlinux` instead.

### 2.3 From the Host image into the jail

`jailer.md` section 2.3 bind-mounts the guest kernel read-only into each
jail. Its example uses `/data/kernels/vmlinux-6.18`, a path on the data
partition. With the kernel in the Host image, the source is
`/usr/lib/fenice/guest/vmlinux-6.18.67` on the root tmpfs; a bind mount
works across file systems, so nothing else changes. Firecracker opens the
file as the VM's uid, so it must be readable by others (mode `0644`, owner
root).

### 2.4 `vmlinux` or `bzImage`

Firecracker recommends `vmlinux`: "A `bzImage` is compressed and is
decompressed by the guest at boot, which costs additional boot time and
guest memory" (`docs/rootfs-and-kernel-setup.md` lines 11 to 16). #173
measures both. The trade-off for fenice is that the `vmlinux` sits
uncompressed in Host RAM, once for all VMs.

## 3. The Debian 13 Base image

### 3.1 Tools

| Tool | Root needed | Reproducible | Notes |
|---|---|---|---|
| `mmdebstrap --mode=unshare` | No: user namespaces, with `newuidmap` and `newgidmap` as the only setuid programs (mmdebstrap(1), "unshare") | "bit-by-bit identical" tarballs; reproducible "with the same options and mirror content" when `SOURCE_DATE_EPOCH` is set (mmdebstrap(1), "SOURCE_DATE_EPOCH") | Needs apt, so it runs on the build machine (Debian 13), not on macOS |
| `debootstrap` | Yes, or `fakechroot` | No such promise | |
| Docker image + copy (Firecracker CI, E2B) | Yes: `docker run --privileged` (Firecracker `tools/functions` lines 164 to 180), loop mount and `rsync` (E2B `packages/orchestrator/pkg/template/build/core/oci/oci.go` lines 381 to 532) | No | Brings in Docker's image choices |
| Kata osbuilder | Mostly root or privileged containers (`rootfs.sh` lines 290 to 299; `image_builder.sh` line 180) | Its new read-only path pins UUID and hash seed | Uses `mmdebstrap --mode auto --variant required` (`rootfs-builder/ubuntu/rootfs_lib.sh` lines 23 to 25) |

mmdebstrap's own `ext4` output pipes a tarball to `mke2fs` and makes an
image "approximately 90% full"; with `SOURCE_DATE_EPOCH` it derives the
UUID and `hash_seed` from it (mmdebstrap(1), "FORMATS", `ext4`). It gives
no way to pass `mke2fs` options. fenice needs some (section 3.2), so make a
tarball and call `mke2fs -d` directly; mke2fs 1.47.2 reads a tarball with
`-d` when built with libarchive (mke2fs(8), `-d`). Kata does the same for
its unprivileged image (`image_builder.sh` lines 845 to 866).

**The build machine is not ready yet.** On `fenice-build` (Debian 13,
arm64), `mmdebstrap` and `e2fsprogs` are not installed, and `/etc/subuid`
is empty. Unprivileged user namespaces work (`unshare --user
--map-root-user true` succeeds). `scripts/build-machine` must install
`mmdebstrap`, `uidmap` and `e2fsprogs` and add a subuid and subgid range.
The build machine is arm64 and the image is amd64. On OrbStack no emulator
package is needed: OrbStack registers Rosetta as the x86_64 binfmt handler
(with the F flag) in every machine, and mmdebstrap runs the amd64
maintainer scripts through it (`lab-verification.md` section 13). Do not
install `qemu-user-static` or `binfmt-support` there: binfmt_misc looks
shared across OrbStack machines, so they could replace Rosetta's entry for
all of them.

**Pinning the packages.** snapshot.debian.org serves the archive as it was
at a given time. Its old `Release` files have expired `Valid-Until` dates,
so apt needs `Acquire::Check-Valid-Until "false"` (mmdebstrap(1), example
under `--aptopt`). apt still checks the archive signatures. Turning off the
date check allows an old `Release` file to be replayed; here that is the
point, because the date is pinned in git. The image must not keep the
snapshot mirror: a `--customize-hook` writes the normal
`deb.debian.org` and `security.debian.org` sources, so `unattended-upgrades`
sees new security fixes.

**Reproducible bytes.** mmdebstrap removes files that make the result
unreproducible and writes an empty `/etc/machine-id`, but it copies the
build machine's `/etc/resolv.conf` and `/etc/hostname`; remove or replace
them in a hook (mmdebstrap(1), cleanup step and "SOURCE_DATE_EPOCH"). For
the ext4 layer, pass a fixed `-U` and `hash_seed`, and `root_owner=0:0`.
mke2fs 1.47.2 takes the superblock times and each inode's crtime from
`SOURCE_DATE_EPOCH` (mtime comes from the tar entry; atime and ctime are
0); this is not in its man page, but was run (`lab-verification.md`
section 13). The SSH host keys that openssh-server's postinst makes are
the only difference between two builds, so the customize hook deletes
them. E2B
pins neither UUID nor hash seed; Kata pins both.

### 3.2 ext4 settings

| Setting | Value | Why |
|---|---|---|
| Block size | `-b 4096` | The default (`misc/mke2fs.conf.in` line 5); matches XFS's 4 KiB blocks, so a guest block write copies one XFS block |
| Lazy init | `-E lazy_itable_init=0,lazy_journal_init=0` | #171: no zeroing in the guest after the first boot (`speed-and-efficiency.md`, "First boot of ext4") |
| Journal | keep it; `-J size=64` | Must have 10 and "no lost writes that the guest had flushed" need a journal. mke2fs sizes the journal from the file system size: 16 MiB under 1 GiB, 32 MiB under 2 GiB, 64 MiB under 16 GiB (`lib/ext2fs/mkjournal.c` lines 359 to 378). `resize2fs` does not grow it, so a 2 GiB Base image would give every 12 GiB VM a 32 MiB journal. `-J size=64` gives the size a 12 GiB disk would get |
| Reserved blocks | `-m 0` | One user (root) per VM; E2B and Kata do the same |
| Features | the Debian defaults: `has_journal,extent,huge_file,flex_bg,metadata_csum,metadata_csum_seed,64bit,dir_nlink,extra_isize,orphan_file` plus `resize_inode` | `resize_inode` lets `resize2fs` grow the clone; `metadata_csum_seed` lets `tune2fs -U` change a UUID without rewriting checksums (`mke2fs.conf.in` lines 2 and 14) |
| Size | content plus headroom, for example 2 GiB, as a sparse file | Each clone is grown to its VM's size before the first boot (#171) |
| Discard | no `discard` mount option; the `fstrim` timer | `speed-and-efficiency.md` section 3. On the build machine (Debian 13) `fstrim.timer` comes from `util-linux` and is enabled in `timers.target.wants`. E2B mounts with `rootflags=discard` instead (`process.go` lines 94 to 99), for its snapshot diffs |
| UUID | fixed in the Base image | Every clone shares it. That is fine for one root disk per VM. If a VM ever gets a second disk cloned from the same Base image, `tune2fs -U random` on the clone fixes the clash cheaply |

`mke2fs` on an existing regular file punches holes first and then trusts
them to read as zeros, so it marks every group as zeroed
(`speed-and-efficiency.md`, "First boot of ext4"). `truncate -s 2G` before
`mke2fs` gets that path; the explicit `lazy_*=0` options make the intent
plain.

Growing inside the guest instead (for example with `x-systemd.growfs`) is
not a way around `resize2fs` on the Host. Online resize marks new groups as
zeroed only with the `noinit_itable` mount option; by default it leaves
them to the kernel's lazy init thread (`fs/ext4/resize.c` lines 617 to 628
and 1665 to 1671). That brings back the zeroing that #171 removes.

### 3.3 Packages and settings

PLAN.md decision 31 lists sshd, ca-certificates, curl, tmux and
unattended-upgrades. `speed-and-efficiency.md` showed that the default
`debootstrap` variant (`important`) adds `ifupdown`, `dhcpcd-base` and
more, all idle. `minbase` (only `required`) is smaller and has no network
manager at all, but no init either.

Proposed list for `--variant=minbase --include=...`:

| Package | Why |
|---|---|
| `systemd-sysv` | The init; `minbase` has none (`speed-and-efficiency.md`) |
| `udev` | Without it, systemd's device units never appear: `serial-getty@ttyS0` waits 90 s for `dev-ttyS0.device`, and the boot is "finished" only after that timeout (`lab-verification.md` section 11). `minbase` does not have it, and mmdebstrap installs no Recommends |
| `openssh-server`, `ca-certificates`, `curl`, `tmux`, `unattended-upgrades` | Decision 31 |
| `iproute2` | `ip -br addr` (#163's check) and any network debugging over SSH |
| `chrony` | A clock for VMs that run for weeks or are suspended. Configured with only `refclock PHC /dev/ptp0 poll 3 dpoll -2 offset 0` and `makestep 1 -1` (`vm-density-and-overcommit.md`, "The guest clock"; Firecracker `FAQ.md`). It needs no NTP traffic, so it also works under `egress: allowlist`. With only the PHC source, `chrony.service` fails when `/dev/ptp0` is missing, as it was in the nested lab, whose own clocksource is not the TSC (`lab-verification.md` section 11) |

Versions in Debian 13 today (from `apt-cache` on the build machine):
openssh-server `1:10.0p1-7+deb13u4`, unattended-upgrades `2.12`, tmux
`3.5a-3`, curl `8.14.1-2+deb13u7`, ca-certificates `20250419+deb13u1`,
systemd `257.13-1~deb13u1`, util-linux `2.41.5-0+deb13u1`.

Not installed: a kernel package (the kernel comes from the Host), a boot
loader, `initramfs-tools`, `ifupdown`, `dhcpcd`, `systemd-resolved`,
`systemd-timesyncd`. `unattended-upgrades` therefore never touches the
kernel; the guest kernel changes only with a Host update.

Settings, all in `customize.sh`:

- **Network:** nothing. The kernel sets the address from `ip=`
  (`speed-and-efficiency.md`). `/etc/resolv.conf -> /proc/net/pnp`.
- **Interface name:** `ln -s /dev/null /etc/systemd/network/99-default.link`,
  as Firecracker's CI image does "to keep ethN names" (`resources/rootfs/setup-ubuntu-ci.sh`
  lines 63 to 65), or `net.ifnames=0` on the command line, as Kata does.
  This settles the speed note's open question about a rename of `eth0`
  without a measurement. A lab boot later showed that neither is needed:
  udev offers only a MAC-based name for the ACPI platform device, which
  Debian's default policy does not use, so `eth0` stays (`lab-verification.md`
  section 11).
- **Hostname:** delete `/etc/hostname` (section 5.1).
- **machine-id:** leave mmdebstrap's empty file; the pre-boot step writes
  the real one (#170).
- **SSH:** delete `/etc/ssh/ssh_host_*`, mask `sshd-keygen.service`, write
  `/etc/ssh/sshd_config.d/fenice.conf` with `HostKey
  /etc/ssh/ssh_host_ed25519_key` and `PasswordAuthentication no` (#170).
- **Console:** `console=ttyS0` makes systemd start `serial-getty@ttyS0`.
  root has no password, so nobody can log in there; the console is for
  reading output.
- **IPv6:** a sysctl file with `net.ipv6.conf.all.disable_ipv6=1` (#224),
  or `ipv6.disable=1` on the command line once Docker is checked (section
  1.5).
- **Package lists:** keep `/var/lib/apt/lists` empty (mmdebstrap's
  default), so the image does not carry stale lists.

### 3.4 What others put in the root disk

- **Firecracker CI** (Ubuntu 24.04 in v1.18.0, `rebuild.sh` line 203):
  installs `udev systemd-sysv openssh-server iproute2 curl ...` with
  `--no-install-recommends`; disables resolved and timesyncd, removes all
  timers and `e2scrub_reap`, makes `/tmp` a tmpfs, keeps `ethN` names, and
  sets addresses with its own `fcnet.service` from the MAC address
  (`setup-ubuntu-ci.sh` lines 12 to 65; `overlay/etc/systemd/system/fcnet.service`).
  The result is a squashfs (`tools/functions` lines 190 and 191).
- **E2B:** any OCI image, plus its own files: the `envd` agent,
  `/etc/hostname` with `e2b.local`, `resolv.conf` with `8.8.8.8`, chrony
  with the PTP clock when present, and a provisioning boot that installs
  `systemd openssh-server sudo chrony socat ...` and removes
  `/etc/machine-id`, so its next boot is a systemd first boot
  (`packages/orchestrator/pkg/template/build/phases/base/provision.sh`
  lines 153 to 155). It masks `systemd-networkd-wait-online`,
  `systemd-firstboot`, `chrony-wait`, `systemd-binfmt` and `e2scrub_reap`
  (`phases/base/distro/init.go` lines 24 to 71).
- **Kata:** `kata-agent` as a systemd unit or as PID 1; for Debian 13 its
  "substrate" image starts from `trixie-slim` with `kata-agent` as
  `/usr/sbin/init` (`rootfs-builder/debian/Dockerfile.substrate`).
- **Fly.io:** flyctl only shows that a guest init sets up swap and reports
  root disk usage (`internal/command/machine/run.go` lines 815 to 823;
  `status.go` lines 76 to 87). How Fly turns an OCI image into a root disk
  is server-side and not in the clone.

## 4. Boot time

`speed-and-efficiency.md` section 1 has the time budget and the first-boot
analysis. What this note adds:

- **What makes a Debian guest slow**, from the code and from what others
  turned off:
  - first-boot work: presets and `ssh-keygen -A` (#170). E2B pays for this
    on every template, because it deletes `/etc/machine-id`.
  - waiting for the network: `systemd-networkd-wait-online` (E2B masks it;
    a `minbase` image does not have `systemd-networkd` enabled).
  - waiting for the clock: E2B's comment says `chrony-wait` "blocks
    multi-user.target until the first clock sync (~8s)" (`init.go` lines
    60 to 65). Debian's `chrony` package ships `chrony-wait.service`; check
    that it is not enabled, or mask it.
  - `systemd-binfmt`: "~1s of CPU early in boot" (`init.go` lines 67 to
    71). Measured in the lab on this image: 858 ms, on the critical chain
    of `ssh.service`, the largest single item (`lab-verification.md`
    section 11). Mask it.
  - console output: `quiet` (#163). E2B also uses `loglevel=1`.
  - `e2scrub_reap.service`: Firecracker CI and E2B disable it. It is part
    of `e2fsprogs` (in `minbase`); check with `systemd-analyze blame`.
- **Kernel arguments** for boot time: the i8042 arguments from
  Firecracker's default line and test (`boot_source.rs` lines 15 to 20;
  `test_boottime.py` lines 18 to 21), but not `i8042.nopnp`: Firecracker
  removed it from its default line because it breaks `SendCtrlAltDel` on
  ACPI guests, and the lab saw the same (`lab-verification.md` section
  11). Add `cryptomgr.notests selinux=0 audit=0`: #163 measured about
  280 ms less to the SSH banner (`speed-and-efficiency.md`). E2B uses
  `i8042.nokbd`; fenice cannot, because Ctrl-Alt-Del goes through the keyboard (`ci.config` line 7).
- **Firecracker's boot timer** (`--boot-timer`) logs "Guest-boot-time" when
  the guest writes 123 to a magic MMIO address
  (`resources/rebuild.sh` lines 69 to 80; `test_boottime.py` lines 33 to
  52). It needs `/dev/mem` in the guest. For #162, `systemd-analyze` and
  the SSH banner time are enough; the boot timer is a debug tool.
- **What to measure in #162** for the first image: `systemd-analyze`,
  `systemd-analyze critical-chain ssh.service`, and `systemd-analyze blame`.
  Then mask units only where the numbers show a cost. No numbers exist yet.

## 5. Pre-boot setup without mounting

### 5.1 What really must be written

| Item | Must the Host write it into the disk? |
|---|---|
| Hostname | **No.** The fifth field of `ip=` sets the kernel's hostname (`net/ipv4/ipconfig.c` lines 1773 to 1781). systemd 257 reads `systemd.hostname=`, then `/etc/hostname`, then a credential, and "Don't override the hostname if it is already set" (`src/shared/hostname-setup.c` lines 158 to 201). With no `/etc/hostname` in the Base image, the `ip=` name stays |
| machine-id | Yes, or `systemd.machine_id=` on every boot (machine-id(5), lines about "network booting"). The file is simpler: written once, and the first boot is a normal boot (#170) |
| SSH host private key | **Yes.** It is a secret; it must not go on the command line, which every process in the guest can read in `/proc/cmdline` |
| `authorized_keys` | Yes, or as the credential `ssh.authorized_keys.root` (systemd.system-credentials(7): "written to /root/.ssh/authorized_keys, if the file does not exist yet", consumed by `/usr/lib/tmpfiles.d/provision.conf`). Not checked: whether Debian 13 ships `provision.conf` |

So the disk write cannot go away: the host key forces it. Once the Host
opens the file system for that, adding the machine-id and the authorized
key costs nothing.

### 5.2 The ways to do it

| Way | Host parses guest data? | New parts | Secret exposure | Verdict |
|---|---|---|---|---|
| `debugfs -w -f batch` on the fresh clone (PLAN.md milestone 4) | Only a fresh clone of a trusted Base image | `e2fsprogs` in the Host image (also needed for `resize2fs`, #171) | None | **Use** |
| `e2tools` (`e2cp`, `e2mkdir`) | Same | Another package; one run per file | None | No: more runs, not in Buildroot |
| Kernel command line (`systemd.machine_id=`, `systemd.set_credential=`) | No | None | Everything on it is readable in the guest; no good for the host key | Only for public data; not needed |
| MMDS (Firecracker's metadata service) | No | A guest program that fetches and installs files; MMDS turned on | Same as any guest file | **No:** MMDS runs a small HTTP, TCP, IPv4 and ARP stack ("Dumbo") inside Firecracker that parses guest frames (`docs/mmds/mmds-design.md` lines 67 to 130). That is new attack surface on the main boundary, for data that a file can carry |
| A second, Host-made "seed" disk read by a guest unit at boot | No | A small guest unit and a disk format | None | Keep as the answer for fork (section 5.4) |
| Mount the clone on the Host | Yes, in the Host kernel | None | None | **No:** PLAN.md says the Host never mounts a guest file system |

E2B writes no per-sandbox files into the disk; everything comes through
`ip=`, MMDS and its agent (`process.go` lines 543 to 560 and 604 to 606).
It does run `debugfs -w` on a root disk from the host, for one job (swapping
its agent binary), in a jail (`packages/orchestrator/pkg/sandbox/rootfs/envd_swap_linux.go`
lines 24 to 66). Kata, Firecracker CI and Cloud Hypervisor write nothing
per VM into the disk; Cloud Hypervisor's tests use a cloud-init `CIDATA`
FAT image (`scripts/create-cloud-init.sh` lines 34 to 37), which is the
"seed disk" idea.

### 5.3 Making the `debugfs` run safe

`debugfs` and `resize2fs` are C programs that parse a whole file system.
They are safe here only because the input is a byte-for-byte clone of a
Base image that came from the build recipe and the Mac. Recommendations:

- Run them as the VM's uid, with no capabilities and `no_new_privs`, after
  the clone is `chown`ed to that uid (`jailer.md` does that anyway). They
  need only the clone and the batch file. A bug in them then has no more
  rights than the VM's Firecracker.
- Check the Base image's SHA-256 against the value recorded at
  `fenice image push` before the first clone of a boot, or keep Base
  images on a read-only path that only `feniced` writes.
- Write the batch with absolute guest paths and fixed modes:

```
rm /etc/machine-id
write /run/fenice/vm3/machine-id /etc/machine-id
set_inode_field /etc/machine-id mode 0100444
write /run/fenice/vm3/ssh_host_ed25519_key /etc/ssh/ssh_host_ed25519_key
set_inode_field /etc/ssh/ssh_host_ed25519_key mode 0100600
write /run/fenice/vm3/ssh_host_ed25519_key.pub /etc/ssh/ssh_host_ed25519_key.pub
set_inode_field /etc/ssh/ssh_host_ed25519_key.pub mode 0100644
write /run/fenice/vm3/authorized_keys /root/.ssh/authorized_keys
set_inode_field /root/.ssh/authorized_keys mode 0100600
```

  The Base image already has an empty `/etc/machine-id`, so the batch
  starts with `rm /etc/machine-id`, as the speed note's batch does. Never
  write `uninitialized` (#170). `/root/.ssh` (mode 0700) is already in the
  `minbase` image, so the batch does not make it.
- `debugfs -f` exits 0 even when a command in the batch fails
  (`lab-verification.md` section 12). After the batch, check each written
  path, for example with `debugfs -R "stat <path>"`, before the boot.
- Buildroot 2026.11 packages e2fsprogs 1.47.4 with separate switches for
  `debugfs` and `resize2fs` (`package/e2fsprogs/Config.in` lines 24 and 71;
  `e2fsprogs.mk` line 7). Turn on only those two (and the default `fsck`
  if it cannot be turned off).

### 5.4 Where the "fresh clone" rule breaks

- **Fork (#125, milestone 3c).** #125 says each copy needs its own SSH host
  key and machine ID. A fork's disk is a reflink copy of a disk a guest has
  used, so `debugfs` on it would parse a file system that a hostile guest
  wrote. The ADR needs another way: for example a Host-made seed disk that
  a guest unit reads on resume, or accepting that forks share the host key.
  The command line does not help either: a restored snapshot does not read
  its command line again.
- **"Capture a VM's disk as a new Base image"** (`agent-sandbox-interfaces.md`
  lines 372 and 477). Every clone of such an image would carry a file
  system a guest wrote, and `resize2fs` and `debugfs` would parse it. If
  that feature comes, its images must be marked as untrusted, and their
  clones must get their per-VM data another way.
- **Restore (milestone 6)** is fine: the restored disk is the same VM, with
  its own keys already inside. The restore must not run the pre-boot step.

## 6. Naming, pinning and updates

- **A Base image is immutable.** Name it by Debian release, snapshot date
  and content hash, for example `debian-13-20261215-3f9a1c2e`. The build
  writes a small manifest next to it: the fenice commit, the snapshot
  timestamp, `SOURCE_DATE_EPOCH`, the SHA-256, and `dpkg-query --show`
  (Firecracker CI keeps such a manifest, `setup-ubuntu-ci.sh` line 77;
  Kata writes `/var/lib/osbuilder/osbuilder.yaml`, `tools/osbuilder/scripts/lib.sh`
  lines 207 to 263).
- **The Spec names the Base image a VM was made from.** That is history,
  not a link: the VM's disk is a clone, and from the first write it owns
  its blocks. A newer Base image changes nothing for existing VMs.
- **Old VMs stay current through `unattended-upgrades`**, from the normal
  Debian mirrors (section 3.1). A Debian 14 move later is an in-VM upgrade
  or a new VM, never a re-base.
- **Deleting a Base image is safe for its clones.** XFS reflinks count
  references to shared blocks, so the clones keep their data. `fenice image
  delete` should still refuse while a Spec names the image, so that the
  list stays honest; that is a user interface choice, not a storage need.
- **The guest kernel is the exception.** It ships in the Host image, so
  every VM boots the newest guest kernel after a Host update, whatever its
  Base image. That is the point (kernel fixes reach every VM), and it is a
  risk: a new guest kernel could break an old userland. Debian 13 userland
  on a newer 6.18 point release is the normal case. The milestone 7 update
  tests should boot one VM from each Base image still in use.
- **E2B and Kata do it differently**, because their templates are shared
  and long-lived: E2B records `kernel_version` and `firecracker_version` in
  each template and keeps old kernels (`template_metadata.go` lines 118 to
  122; default `vmlinux-6.1.158`, `featureflags/flags.go` lines 1453 to
  1492). fenice's VMs have no such need: a VM is one machine, not a
  template.

## 7. Kernel options and Host parts this needs

- Host image: e2fsprogs (`debugfs`, `resize2fs`) for milestone 4; the
  guest kernel package for milestone 2.
- Host kernel: none new for this note. `CONFIG_XFS_FS` for reflinks is
  #246.
- Build machine: `mmdebstrap`, `uidmap`, `e2fsprogs`, and subuid and
  subgid ranges (section 3.1). No `qemu-user-static`.

## 8. Errors found in fenice documents

1. **#223 "Done when", first item:** "Firecracker's 6.18 CI config ... and
   a Docker fragment". The config is written for Amazon Linux's tree
   (`kernel-policy.md` lines 44 to 55). On upstream 6.18.67 it still
   resolves cleanly with the cross compiler, but 13 of its lines change
   (section 1.3), so `check-kernel-config` cannot use it as a fragment.
   Use it as the base config.
2. **#223 "Done when", third item:** "A rules file for the guest kernel,
   checked by `scripts/check-kernel-config`". The script reads its rules
   only from `os/kernel/rules.txt` and its fragments only from a Buildroot
   defconfig (`scripts/check-kernel-config` lines 30 and 40). It needs a
   change first.
3. **PLAN.md section 3 (lines 182 and 183):** the Host "writes the SSH
   authorized key, the VM's SSH host key and the hostname into the fresh
   clone".
   Not needed: `ip=` sets it and systemd keeps it when `/etc/hostname` is
   missing (section 5.1). PLAN.md milestone 4 (line 446) lists the hostname
   too.
4. **`speed-and-efficiency.md`, "Guest kernel command line":** the example
   line has `root=/dev/vda rw`. Firecracker adds exactly that for the root
   drive (`builder.rs` lines 696 to 704), so it appears twice. Harmless,
   but the line should not carry it.
5. **`speed-and-efficiency.md` "Not checked: whether udev renames `eth0`"**
   can be closed without a measurement by masking `99-default.link` or
   passing `net.ifnames=0` (section 3.3), as Firecracker CI and Kata do.
6. **`jailer.md` Recommendations (line 118):** the guest kernel path
   `/data/kernels/vmlinux-6.18` puts it on the data partition, but PLAN.md
   section 7 says the guest kernel ships with the Host image. The source
   path should be in the Host image (section 2.3).
7. **PLAN.md decision 31 and must have 4** ("Nothing else"): the image also
   needs `systemd-sysv` and `udev` with `minbase`, and this note proposes
   `iproute2` and `chrony`. PLAN.md section 7 already says the guest has the `fstrim`
   timer; that comes with `util-linux` and needs nothing extra.

Upstream documents that differ from their code (not fenice's errors, but
worth knowing):

- Firecracker `docs/rootfs-and-kernel-setup.md` lines 89 and 90 list
  `5.10`, `5.10-no-acpi` and `6.1` as the supported CI kernels; `rebuild.sh`
  line 234 also builds `6.18`. Lines 196 and 199 say "Ubuntu 22.04";
  `rebuild.sh` line 203 builds `ubuntu:24.04`.
- Firecracker `docs/kernel-policy.md` lines 132 to 135 say "Firecracker
  does not support PCI devices", while lines 156 to 166 of the same file
  describe `--enable-pci`.
- Kata's `acpi=off` comment (section 1.6).

## 9. Suggested changes, per issue

**#223 (guest kernel)**

- `guest/kernel/` holds Firecracker's v1.18.0 config unchanged (with commit
  `eaf83bb7` in a comment or a README line), `fenice.config` and
  `rules.txt` (see Recommendations).
- Build it as a Buildroot package that shares the Host kernel's tarball
  and hash (`_DL_SUBDIR = linux`), with the cross toolchain.
- Extend `scripts/check-kernel-config` to take a rules file (and a fragment
  list) as arguments, and run it on the guest `.config` in `make os` and
  in CI.
- Add a CI step that runs Moby's `check-config.sh` on the guest `.config`
  and fails on the "Generally Necessary" list.
- Require the `MITIGATION_*` lines in the guest rules, so a resolve with
  the wrong compiler fails.
- Report the `vmlinux` size and the resulting Host RAM cost. The lab build
  was 27,846,416 bytes (24,541,464 stripped), in 21 minutes on two nested
  vCPUs (`lab-verification.md` section 9).

**#224 (Base image)**

- Name the variant: `--variant=minbase` with an explicit `--include` list.
- `--mode=unshare` to a tarball, then `mke2fs -d` with the options in
  section 3.2. Pin `SOURCE_DATE_EPOCH`, the snapshot timestamp, the UUID
  and the hash seed.
- Delete `/etc/hostname`, link `/etc/resolv.conf` to `/proc/net/pnp`,
  replace the snapshot sources with the normal mirrors, mask
  `99-default.link`.
- Prepare the build machine (`scripts/build-machine`): `mmdebstrap`,
  `uidmap`, `e2fsprogs`, subuid and subgid. Not `qemu-user-static` or
  `binfmt-support` (section 3.1).
- Write a manifest (section 6).

**#163 (command line)**

- Leave out `pci=off` and `root=`; Firecracker adds both.
- Leave out `i8042.nopnp`; it breaks `SendCtrlAltDel`.
- `net.ifnames=0` is not needed, but harmless.
- The hostname field of `ip=` is the VM's hostname; nothing else sets it.

**#162 (timings)**

- Also save `systemd-analyze blame`, and check that `chrony-wait.service`
  and `e2scrub_reap.service` are not on the path to `ssh.service`.

**#170 (first-boot work)**

- Drop the hostname from the pre-boot list. Keep machine-id, host key and
  `authorized_keys` in one `debugfs -f` run.
- Run `debugfs` and `resize2fs` as the VM's uid with no capabilities.

**#171 (lazy init)**

- Add `-J size=64` (or another fixed size), because `resize2fs` never grows
  the journal of a small Base image.
- Do not grow the file system inside the guest instead; ext4 online resize
  leaves the new groups to lazy init by default.

**#173 (small speed items)**

- No change. Note that the entropy device's limiter only means something
  while `HW_RANDOM_VIRTIO` stays in the guest rules.

**#125 (fork ADR)**

- Add: the pre-boot step cannot be used on a fork, because the fork's disk
  was written by a guest. Decide how a fork gets a new host key and
  machine-id (section 5.4).

**PLAN.md**

- Section 3 and milestone 4: the Host writes the authorized key, the host
  key and the machine-id; the hostname comes from `ip=`.
- Decision 31: name `minbase` and the extra packages (`systemd-sysv`,
  `udev`, `iproute2`, `chrony`).
- Section 6 layout: `guest/kernel/` holds the base config, a fenice
  fragment and a rules file; the comment "Firecracker's CI config for the
  same LTS + Docker options" can stay.
- Milestone 4: Base images come only from the build recipe; a captured VM
  disk is never a trusted Base image.

**THREAT_MODEL.md**

- Section 1: add a row "The Host parses a file system a guest wrote" with
  the control "pre-boot writes and `resize2fs` run only on fresh clones of
  Base images from the build recipe, as the VM's uid with no capabilities".
- Section 4: add the Base image to the supply chain: Debian packages are
  checked by apt's signatures, the snapshot date is pinned in git, and the
  image hash is recorded at `fenice image push`.

## 10. Open questions

- **Docker's version and firewall backend** in `guest/setup/dev.sh`, which
  decide the final Docker fragment (iptables or nftables options).
- **Docker with `ipv6.disable=1`.** Not tried.
- **Docker and the missing module tree.** With no modules, `modprobe
  overlay` or `modprobe br_netfilter` fails because
  `/lib/modules/$(uname -r)` does not exist. Docker probably only warns.
  Check in #223's boot test.
- Answered: mke2fs 1.47.2 takes the superblock times and each inode's
  crtime from `SOURCE_DATE_EPOCH`, and the build is byte-for-byte
  reproducible (`lab-verification.md` section 13).
- Answered: mmdebstrap on the arm64 build machine builds the amd64 image
  in about 82 s, through OrbStack's Rosetta (`lab-verification.md`
  section 13).
- **Whether Debian 13 ships `/usr/lib/tmpfiles.d/provision.conf`.** Only
  matters if `authorized_keys` ever moves to a credential.
- **The APIC timer calibration and the PIT** in a 6.18 guest on kvm-clock
  (section 1.2). Does not change #164.
- **The size of `vmlinux`**: about 27.8 MB (`lab-verification.md` section
  9). Its Host RAM cost on the real Host is for #223.
- **Fork and per-copy identity** (section 5.4), for the #125 ADR.

## Sources

Firecracker v1.18.0 (commit `eaf83bb718a559d324613d566eaf776b31a62340`),
https://github.com/firecracker-microvm/firecracker/tree/v1.18.0:

- `resources/guest_configs/microvm-kernel-ci-x86_64-6.18.config` (whole
  file; lines cited in section 1.1), `ci.config` lines 1 to 13,
  `efi.config`, `nvme.config`, `DISCLAIMER.md`.
- `resources/rebuild.sh` lines 60 to 125, 165 to 168, 203, 234, 241 to
  256; `tools/functions` lines 146 to 193;
  `resources/rootfs/setup-ubuntu-ci.sh` lines 12 to 83;
  `resources/rootfs/overlay/etc/systemd/system/fcnet.service`.
- `docs/kernel-policy.md` lines 30 to 55, 57 to 211;
  `docs/rootfs-and-kernel-setup.md` lines 7 to 16, 89 to 90, 187 to 200;
  `docs/pvh.md` lines 3 to 11; `docs/entropy.md` lines 18 to 20, 56 to 64;
  `docs/mmds/mmds-design.md` lines 62 to 130; `CHANGELOG.md` lines 185 to
  186, 334 to 337.
- `src/vmm/src/builder.rs` lines 169 to 330 (189 to 193, 241 to 243),
  696 to 704; `src/vmm/src/vmm_config/boot_source.rs` lines 15 to 94;
  `src/vmm/src/device_manager/mmio.rs` lines 60 to 100, 242 to 290;
  `src/vmm/src/device_manager/legacy.rs` lines 30 to 66;
  `src/vmm/src/arch/x86_64/vm.rs` lines 173 to 183;
  `src/vmm/src/arch/x86_64/layout.rs` line 19.
- `tests/integration_tests/performance/test_boottime.py` lines 18 to 52,
  120 to 169; `tests/framework/kvm.py` lines 89 to 100.

Linux 6.18.67 (`v6.18.67`),
https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/?h=v6.18.67:
`net/ipv4/ipconfig.c` lines 130, 445 to 446, 1773 to 1781;
`fs/ext4/resize.c` lines 617 to 628, 1660 to 1671;
`arch/x86/kernel/kvmclock.c` lines 117 to 128, 323 to 324;
`arch/x86/kernel/apic/apic.c` lines 795 to 890;
`arch/x86/include/asm/setup.h` line 7.

systemd v257, https://github.com/systemd/systemd/tree/v257: `README` lines
31 to 150; `src/shared/hostname-setup.c` lines 158 to 218.

e2fsprogs v1.47.2, https://github.com/tytso/e2fsprogs/tree/v1.47.2:
`lib/ext2fs/mkjournal.c` lines 359 to 378; `misc/mke2fs.conf.in` lines 1
to 15.

Moby, https://github.com/moby/moby/blob/master/contrib/check-config.sh
(read 2026-12-17): lines 213 to 227, 319 to 345.

Debian 13 man pages, https://manpages.debian.org/trixie/:
mmdebstrap(1) (`mmdebstrap 1.5.7-1+deb13u1`), sections `--mode`
("unshare"), `--aptopt`, "FORMATS" (`ext4`), "SOURCE_DATE_EPOCH", the
cleanup step; mke2fs(8) (`e2fsprogs 1.47.2-3+b12`), `-d`, `-E
lazy_itable_init`, `lazy_journal_init`, `root_owner`;
kernel-command-line(7), `systemd.hostname=`, `systemd.machine_id=`;
machine-id(5); systemd.system-credentials(7), `ssh.authorized_keys.root`
(all from `systemd 257.13-1~deb13u1`).

Buildroot 2026.11 (the build machine's copy): `package/pkg-generic.mk`
lines 521 to 534; `package/linux-headers/linux-headers.mk` line 111;
`package/e2fsprogs/Config.in` lines 24 to 72; `package/e2fsprogs/e2fsprogs.mk`
line 7.

Other projects (the `_vendor` clones, 2026-12-17):

- E2B infra `91cbe2d`: `packages/orchestrator/pkg/sandbox/fc/kernel_args.go`
  lines 156 to 200; `packages/orchestrator/pkg/sandbox/fc/process.go` lines
  94 to 99, 543 to 560, 604 to 606;
  `packages/orchestrator/pkg/template/build/core/filesystem/ext4.go` lines
  57 to 103; `.../core/oci/oci.go` lines 346 to 532;
  `.../phases/base/provision.sh` lines 150 to 160;
  `.../phases/base/distro/init.go` lines 24 to 71;
  `packages/orchestrator/pkg/sandbox/rootfs/envd_swap_linux.go` lines 24 to
  66; `firecracker/fc-kernels/kernel_versions.txt`,
  `firecracker/fc-kernels/configs/x86_64/6.1.158.config` lines 739, 1465;
  `packages/orchestrator/pkg/template/metadata/template_metadata.go` lines
  118 to 122; `packages/shared/pkg/featureflags/flags.go` lines 1453 to
  1492.
- Kata Containers `0ae0cfe`: `versions.yaml` lines 211 to 217;
  `tools/packaging/kernel/build-kernel.sh` lines 153 to 217, 232 to 385,
  587 to 632; `tools/packaging/kernel/configs/fragments/common/mmio.conf`
  lines 1 to 3; `.../x86_64/acpi.conf` lines 4 to 5;
  `.../common/signing/module_signing.conf` line 3;
  `src/runtime/virtcontainers/fc.go` lines 92 to 104;
  `tools/osbuilder/rootfs-builder/ubuntu/rootfs_lib.sh` lines 23 to 25;
  `tools/osbuilder/rootfs-builder/rootfs.sh` lines 290 to 299;
  `tools/osbuilder/image-builder/image_builder.sh` lines 180, 845 to 866;
  `tools/osbuilder/rootfs-builder/debian/Dockerfile.substrate`;
  `tools/osbuilder/scripts/lib.sh` lines 207 to 263.
- Cloud Hypervisor `0bd08ee`: `README.md` lines 168 to 178, 217;
  `scripts/create-cloud-init.sh` lines 34 to 37.
- flyctl `cbad485`: `internal/command/machine/run.go` lines 112 to 114,
  815 to 823; `internal/command/machine/status.go` lines 76 to 87.

fenice (this repository, `main` at `4268846`): `PLAN.md` sections 3, 4, 6,
7 and 9; `THREAT_MODEL.md` sections 1, 2 and 4; `GLOSSARY.md`;
ADR 0002; `scripts/check-kernel-config` lines 9 to 13, 30, 40;
`scripts/resolve-kernel-config`; `Makefile` lines 132 to 171;
`os/configs/qemu_test_defconfig` lines 29 to 40;
`os/patches/linux/6.18.67/linux.hash` line 3;
`docs/research/speed-and-efficiency.md` sections 1 and 3;
`docs/research/vm-density-and-overcommit.md` sections 1 and 3;
`docs/research/jailer.md` Recommendations and section 2.3;
`docs/research/agent-sandbox-interfaces.md` lines 372 and 477.
