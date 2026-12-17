# Host kernel options that are on but that nothing asks for

Date: 2026-12-16. Issue #195, stage 1. Linux 6.18.67, `main` at `3227255`.

This note lists every option that is on in the resolved Host kernel config
of each Board although no fragment and no rule asks for it. For each one it
says why it is on, what code it builds, what reaches that code, whether the
Host uses it, whether a later milestone needs it, and a proposal: off, keep,
or "off with X" (it goes by itself when X goes). **This change turns nothing
off.** The maintainer marks each line; stage 2 turns the marked options off,
one area per pull request, each with a rule and a proof (ADR 0011).

The full table, one row per option per Board, is
`docs/research/host-kernel-unused-options.tsv`. The hand-made judgments are
in `docs/research/host-kernel-unused-options-judgments.tsv`.
`scripts/kernel-unused-options` makes the table from the kernel source and
the judgments, so it can be made again for a new kernel version.

## Summary

### Counts

Every option that is `=y` in the resolved config of a Board falls into
exactly one class. No option is `=m`: the Host has no modules
(`# CONFIG_MODULES is not set`), so every tristate is `y` or `n`.

| | qemu-test | dell-precision-5540 |
|---|---:|---:|
| Options that are on (`=y`) | 1554 | 1589 |
| Asked for by a fragment (`os/kernel/*.config`, the Board's `linux.config`) | 48 | 56 |
| Asked for only by a rule in `os/kernel/rules.txt` | 11 | 11 |
| **Listed**: has a prompt, so it can be turned off | 715 | 721 |
| **No prompt**: cannot be turned off alone (last section) | 780 | 801 |
| Sum of the four classes | 1554 | 1589 |

The script checks that the four classes add up, and prints:

```
qemu-test: on 1554 = fragments 48 + rules only 11 + listed 715 + no prompt 780 (ok); ...
dell-precision-5540: on 1589 = fragments 56 + rules only 11 + listed 721 + no prompt 801 (ok); ...
```

The 11 rule-only options are `BLK_DEV_INITRD`, `DEVTMPFS`, `TMPFS`,
`STACKPROTECTOR_STRONG`, `CPU_MITIGATIONS`, `MITIGATION_VMSCAPE`,
`MITIGATION_GDS`, `KVM_IOAPIC`, `MICROCODE`, `INITRAMFS_COMPRESSION_NONE`
and `KERNEL_LZ4`. A rule is a decision too, so they are not listed.

Proposals for the listed options:

| Proposal | qemu-test | dell-precision-5540 |
|---|---:|---:|
| off | 404 | 398 |
| off with X (goes when X goes) | 75 | 71 |
| keep | 236 | 252 |

If every "off" proposal is taken, about 116 (qemu-test) and 123 (Dell) of
the no-prompt options also go, because every option that selects them goes.

### Why the listed options are on

| Reason | qemu-test | Dell |
|---|---:|---:|
| `default y` (or a default that is true) in Kconfig | 367 | 368 |
| named in `arch/x86/configs/x86_64_defconfig` | 203 | 203 |
| selected by another option that is on | 102 | 106 |
| the chosen entry of a choice | 20 | 21 |
| left from the first pass (see below) | 21 | 21 |
| implied by another option | 2 | 2 |

So most of the list does not come from the arch default config at all: 367
options are on only because their Kconfig default is `y`.

**Left from the first pass.** `scripts/resolve-kernel-config` (and
Buildroot) first runs `make defconfig`, then merges the fragments into that
`.config`, then runs `olddefconfig`. A value from the first pass stays, even
when its default after the merge is `n`. 21 options are on only because of
this. For example `NAMESPACES` has `default !EXPERT`: it was `y` in the
first pass, and stays `y` after `hardening.config` turns `EXPERT` on. The
jailer needs it. Others are left over from options the fragments turned
off: `NETWORK_SECMARK` (SELinux selected it), `XZ_DEC` (`RD_XZ`),
`COMPAT_32BIT_TIME` (`IA32_EMULATION`), `THERMAL_NETLINK`
(`X86_PKG_TEMP_THERMAL`). Any change to the way the config is made could
flip them. `NAMESPACES`, `PID_NS` and `NET_NS` should go into a fragment
whatever the maintainer decides here.

### The biggest groups

| Area | Listed (qemu-test) | Proposed off or off with X | Lines in the files they build (off ones) |
|---|---:|---:|---:|
| network drivers | 117 | 113 | 124k |
| network protocols | 71 | 44 | 157k |
| other drivers | 70 | 40 | 37k |
| arch x86 | 71 | 16 | 26k |
| core kernel | 63 | 31 | 20k |
| input and HID | 55 | 55 | 42k |
| file systems | 39 | 28 | 132k |
| crypto | 30 | 23 | 17k |
| graphics | 12 | 12 | 272k |
| USB | 15 | 15 | 59k |
| storage drivers | 22 | 18 | 38k |
| sound | 17 | 17 | 19k |

The line counts are rough. They count the `.c` and `.S` files that
`obj-$(CONFIG_X)` builds, and leave out code inside `#ifdef CONFIG_X` in
other files. Together the "off" proposals build about 1.0 million lines on
qemu-test and 0.9 million on the Dell.

### Top 20 candidates for "off", by attack surface

Ordered by who can reach the code: any user or the network first, then
root, then only a device that someone plugs in.

| # | Options | What reaches the code | Size |
|---|---|---|---|
| 1 | `CFG80211`, `MAC80211` (and `RFKILL`, `WLAN`, `WIRELESS`) | the nl80211 generic netlink family, registered with no Wi-Fi card; many queries need no privilege. No Wi-Fi card on either Board | 108k lines |
| 2 | `NFS_FS`, `NFS_V3`, `NFS_V4`, `ROOT_NFS` (and `SUNRPC`, `LOCKD`, `RPCSEC_GSS_KRB5`, `DNS_RESOLVER` with them) | file system types `nfs` and `nfs4` (root), and RPC replies from the network once mounted | 54k lines, `fs/nfs` 85k |
| 3 | `EXT4_FS` | file system type `ext4` (also ext2 and ext3), root; a parser of on-disk data. M04 never mounts a guest disk | 59k lines |
| 4 | `BLK_DEV_LOOP` | `/dev/loop-control` and `/dev/loop*` ioctls, root: turns any file into a block device that can then be mounted | 2k lines |
| 5 | `SYSVIPC` | `msgget`, `semget`, `shmget` and their calls, any user | 7k lines |
| 6 | `POSIX_MQUEUE` | `mq_open` and the `mqueue` file system, any user | 2k lines |
| 7 | `KEYS` (goes with `NFS_V4` and `CFG80211`, which select it) | `add_key`, `keyctl`, any user | 14k lines |
| 8 | `XFRM_USER`, `INET6_AH`, `INET6_ESP` | the IPsec netlink family (root), and IPsec packets | 6k lines |
| 9 | `NET_SCHED`, `NET_CLS_ACT`, `NET_EMATCH` | traffic control over rtnetlink (root); a frequent source of privilege escalation bugs | 5k lines |
| 10 | `NF_CONNTRACK_FTP`, `NF_CONNTRACK_IRC`, `NF_CONNTRACK_SIP` | helpers that parse VM traffic once a rule assigns them | 3k lines |
| 11 | `DRM`, `DRM_VIRTIO_GPU`, `DRM_I915` on qemu-test; `DRM_I915` on the Dell (#204) | `/dev/dri/card0` and `renderD128` ioctls | i915 alone 213k lines |
| 12 | `SOUND`, `SND` and all of the sound area | `/dev/snd/*` ioctls, the sequencer | 19k lines |
| 13 | `BLK_DEV_MD`, `MD_AUTODETECT`, `BLK_DEV_DM`, `DM_MIRROR`, `DM_ZERO` | RAID superblocks read from disks at boot; `/dev/md*` and `/dev/mapper/control` ioctls (root) | 30k lines |
| 14 | `ISO9660_FS`, `9P_FS` with `NET_9P`, `AUTOFS_FS`, `MSDOS_FS` | more file system types for root, and `/dev/autofs` | 16k lines |
| 15 | `ETHTOOL_NETLINK` | the ethtool netlink family; most queries need no privilege | 13k lines |
| 16 | `FHANDLE`, `CROSS_MEMORY_ATTACH`, `COMPAT_32BIT_TIME`, `SGETMASK_SYSCALL` | system calls nothing uses (`open_by_handle_at` was the "shocker" container escape) | small |
| 17 | `IP_MROUTE`, `IP_PIMSM_V1`, `IP_PIMSM_V2`, `IP_MULTICAST`, `IP_PNP` | multicast routing socket options (root), IGMP packets, boot-time IP setup | 5k lines |
| 18 | `INTEL_MEI`, `NVRAM`, `HPET` (the char device), `CHR_DEV_SG`, `BLK_DEV_BSG`, `BLK_DEV_SR` | device nodes with ioctls for root: the Management Engine, CMOS bytes, SCSI commands | 15k lines |
| 19 | `USB_STORAGE`, `USB_MON`, `HIDRAW`, `USB_HIDDEV`, `INPUT_EVDEV` and the HID quirk drivers | what a plugged-in USB device or a root reader reaches (the Dell has USB for its uplink) | 18k lines |
| 20 | `NETCONSOLE`, `AF_UNIX_OOB`, `PROC_PAGE_MONITOR`, `NETLABEL`, `NETWORK_SECMARK`, `SECURITY_NETWORK` | a way to send the kernel log out, a socket option with a bug history, `/proc/pid/pagemap`, and hooks for SELinux, which is off | small |

The 113 network driver options for hardware neither Board has (cards and
vendor menus) are "off, high" too. They are not in the top 20 because only
their hardware reaches them.

### Known side effects for stage 2

- **The `BLK_DEV_WRITE_MOUNTED` proof (#193)** mounts a FAT image as
  `msdos` through a loop device (`internal/hardening/bdev_linux_amd64.go`).
  The pull request that turns off `BLK_DEV_LOOP` or `MSDOS_FS` must change
  it: mount the image as `vfat` (if loop stays), use the data partition, or
  make it `NoProof` ("the Host can mount no block device but its own").
- **The hardware parameter proof** writes
  `/sys/module/8250/parameters/share_irqs` (`lockdown_linux_amd64.go`). The
  Dell has no serial port, but `SERIAL_8250` must stay there until the
  proof uses another hardware parameter.
- **The `/sys/power/disk` proof** uses `/sys/power/state` as its control.
  That file needs `PM`, which `SUSPEND` selects today through `PM_SLEEP`.
  When `SUSPEND` goes, keep `PM` on.
- **`MAGIC_SYSRQ` off** needs the `MAGIC_SYSRQ_DEFAULT_ENABLE` and
  `MAGIC_SYSRQ_SERIAL` lines removed from `hardening.config` and
  `rules.txt` in the same change; they depend on it. Then
  `kernel.sysrq` can get a real proof instead of `NoProof`.
- **The TIOCSTI proof** opens `/dev/ptmx`, and falls back to fd 2.
  `UNIX98_PTYS` is proposed "keep" for that reason.
- **The kallsyms proof** reads `/proc/kallsyms` as its control, so
  `KALLSYMS` stays.
- **`CGROUP_CPUACCT`** is a cgroup v1-only controller, but the v1-only
  list in `internal/hardening/judge.go` does not name `cpuacct`. Add it when
  the option goes.
- **`FW_LOADER` stays on the Dell**: `CONFIG_EXTRA_FIRMWARE`, which holds
  the microcode (decision 27), is inside `if FW_LOADER`
  (`drivers/base/firmware_loader/Kconfig`). Turning it off would drop the
  Dell's microcode line, which the config check would then report.
- **`VFAT_FS` and the `NLS` code pages it uses stay** for milestone 7,
  which writes the new image to an EFI system partition, unless M07 writes
  FAT from user space.

### Missing options that later milestones need

This note is about options that are on. For the record, these are off today
and later milestones must add them in a fragment: `TUN` (Firecracker's TAP,
M02), `NF_TABLES` with `NF_TABLES_INET` and the `NFT_*` expressions (M02,
decision 9), probably `VETH` (M02, open question 3), `XFS_FS` (the data
partition, M03/M04), `BLK_DEV_NVME` (the Dell's disk, M03/M08), and
`USERFAULTFD` if snapshots use Firecracker's UFFD backend (M03c).

### An allnoconfig base?

The list shows how much of the Host kernel nobody chose: of 1554 options on
qemu-test, 59 are asked for, and 404 more are proposed off. Starting from
`allnoconfig` and listing what the Host needs would make the fragments the
whole truth, and would end the first-pass effect above. It would also make
the fragments much longer (every "keep" line here, about 240, plus what the
no-prompt options need). That is a separate decision; this note does not
make it.

## How the list was made

`scripts/kernel-unused-options` runs on Linux, such as the build machine:

```
orb -m fenice-build scripts/kernel-unused-options ~/.cache/fenice \
  docs/research/host-kernel-unused-options-judgments.tsv \
  docs/research/host-kernel-unused-options.tsv
```

It takes about one minute. For each Board (each `os/configs/*_defconfig`
with a kernel) it:

1. makes the `.config` with `scripts/resolve-kernel-config`, the same way
   `make kernel-config` and the kernel config check in CI make it;
2. builds `kconfig-dump`, a small C program, against the kernel's own
   Kconfig parser from the same source (`scripts/kconfig`), and runs it on
   that `.config`. It prints, for each bool and tristate option, the value,
   whether it has a visible prompt, the Kconfig file and line, the help,
   the dependencies (and which of them the option really needs), the active
   default and its value, and every `select` and `imply`. The report checks
   that these values match the `.config` exactly, so the Kconfig
   environment (compiler, `ARCH`) is the one the build used;
3. joins that with the fragments and `rules.txt`, with the Makefiles (which
   files each `obj-$(CONFIG_X)` builds, and their lines), with the C source
   (how often `CONFIG_X` is named, as in `#ifdef`), with a search of the
   built files for the ways user space reaches them (`SYSCALL_DEFINE`,
   `register_filesystem`, `sock_register`, `.unlocked_ioctl`,
   `misc_register`, `genl_register_family` and others), and with the
   judgments.

An option is **needed by a chosen option** when a fragment or rule option
selects it, or depends on it so that turning it off alone would make that
dependency false, followed through. With `depends on A || B` and both on,
neither is marked. 36 listed options (qemu-test) and 59 (Dell) are needed
this way. The script prints any option that is proposed off but needed:
today only `MAGIC_SYSRQ` (see the side effects).

### For a new kernel version

Change the version in the defconfigs and run the script again. Each
judgment line matches by option name, by a name pattern, by the Kconfig
file, or by area, so most judgments carry over. The script prints how many
listed rows no judgment matches ("listed without a judgment"); today it is 0
for both Boards. Judge those rows, and check the counts still add up.

### The columns of the table

One example row (qemu-test, `SYSVIPC`), one column per line:

```
class        listed
area         core kernel
why_on       arch defconfig
kconfig      init/Kconfig:447
help         Inter Process Communication is a suite of library functions and ...
built_files  ipc/msg.c ipc/msgutil.c ipc/sem.c ipc/shm.c ipc/syscall.c ipc/util.c
lines        7062
refs         11
reach_hints  procfs syscall
reach        System V IPC: msgget, semget, shmget, any user
host_use     none: not in Firecracker's seccomp list; Go does not use it
proposal     off
sure         high
judged_by    CONFIG_SYSVIPC
```

- `class`: `listed` or `noprompt`.
- `why_on`: `arch defconfig`, `default <expression>`, `selected`,
  `implied`, `choice: ...`, or `first pass; default now n`.
- `forced_by`: the options that select or imply it, or the default and the
  dependencies of a no-prompt option.
- `needed_by`: the fragment or rule option that needs it (see above).
- `built_files`, `built_dirs`, `lines`: what `obj-$(CONFIG_X)` builds. A
  folder (`obj-$(CONFIG_X) += dir/`) is listed with all the lines under it,
  an upper bound.
- `refs`: lines in C files that name `CONFIG_X`; code an option adds
  inside other files shows here, not in `lines`.
- `reach_hints`: what the search of the built files found. A hint, not
  proof: `sysfs` in a driver for absent hardware is never reached.
- `reach`, `host_use`, `milestone`, `proposal`, `sure`, `note`: the
  judgment, and `judged_by` names the judgment line that matched.
- `goes_if_proposals_taken`: for a no-prompt option, `yes` when every
  option that selects it is proposed off.

### How Host use was checked

- **fenice-init**: its source (`cmd/fenice-init`, `internal/boot`,
  `internal/hardening`), searched for mounts, sockets, device nodes and
  `/proc` and `/sys` paths. It mounts `devtmpfs`, `proc`, `sysfs`,
  `cgroup2` and `tmpfs`, opens `AF_NETLINK` (route), `AF_PACKET` (DHCP) and
  UDP sockets, and the proofs use `/dev/kvm`, `/dev/ptmx`, a loop device
  with an `msdos` mount, network namespaces and `perf_event_open`.
- **Firecracker v1.18.0**: its seccomp filter
  (`resources/seccomp/x86_64-unknown-linux-musl.json`) lists every system
  call it may make after start: 51 calls, among them `epoll_pwait`,
  `eventfd2`, `timerfd_create`, `memfd_create`, `madvise`, `fallocate`,
  AF_UNIX sockets and the KVM and TAP ioctls. No `signalfd`, `inotify`,
  System V IPC or `membarrier`.
- **The jailer**: `docs/jailer.md` at v1.18.0: mount, PID and network
  namespaces, `pivot_root`, `chroot`, `mknod` of `/dev/kvm` and
  `/dev/net/tun`, cgroup v1 or v2 files, `setrlimit`. No UTS, IPC, time or
  user namespaces.
- **dnsmasq and nft**: not in the image yet (M02). Judged from what they
  need: nft needs nftables (not on yet) and netlink; dnsmasq needs UDP and
  TCP sockets and netlink, and inotify only for some options. These
  judgments are marked low or medium.
- **Hardware**: qemu-test runs in QEMU `q35` with virtio-net, a virtio disk,
  an Intel IOMMU and the serial port (`tests/boot/run.sh`), and in the
  Proxmox test VM (q35, virtio-net, a virtio-scsi disk). For the Dell,
  `docs/research/laptop-hardware-check.md` and PLAN.md section 8: USB RTL8153
  uplink on xHCI, Thunderbolt, no Wi-Fi, no battery, the CM246 chipset.
  An `lspci -nnk` and `lsusb` on the same laptop (taken under Proxmox on
  2026-12-17) confirm this: two xHCI controllers (CM246 and the JHL6340),
  no EHCI, no PCI network or Wi-Fi device, the RTL8153 (`0bda:8153`) as the
  only USB device, a Toshiba XG6 NVMe disk, an AHCI controller with no disk,
  Intel UHD 630 (`i915`) and an NVIDIA Quadro T1000.

## The listed options, by area

Each table row is a group of options with the same judgment. "Board" says
where the row applies; an option can have a different row per Board. The
`reach`, `refs`, line counts and notes are in the TSV file.

### File systems (39 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `9P_FS`, `AUTOFS_FS`, `ISO9660_FS`, `NFS_DISABLE_UDP_SUPPORT`, `NFS_FS`, `NFS_V3`, `NFS_V3_ACL`, `NFS_V4` | both | none | - | off | high |
| `BINFMT_SCRIPT` | both | none: the Host has no shell (ADR 0008); debug builds use BusyBox scripts only by hand | - | off | medium |
| `DNOTIFY`, `NETWORK_FILESYSTEMS`, `NLS_ASCII`, `NLS_UTF8`, `TMPFS_POSIX_ACL` | both | none | - | off | medium |
| `EXT4_FS` | both | none: M04 writes guest disks with debugfs or e2tools, without a mount | M04 says the Host never mounts a guest file system | off | high |
| `MISC_FILESYSTEMS` | both | none | - | off | low |
| `MSDOS_FS` | both | fenice-init: the BLK_DEV_WRITE_MOUNTED proof mounts a FAT image as msdos (internal/hardening/bdev_linux_amd64.go) | M07 writes the EFI partitions; VFAT_FS is enough for that | off | medium |
| `PROC_PAGE_MONITOR` | both | none: Firecracker tracks dirty pages through KVM | - | off | medium |
| `QUOTA`, `QUOTA_NETLINK_INTERFACE` | both | none: XFS has its own quota code | M04 sizes disks per file, not with quota | off | medium |
| `EXT4_FS_POSIX_ACL`, `EXT4_FS_SECURITY`, `EXT4_USE_FOR_EXT2` | both | none | - | off with EXT4_FS | high |
| `JOLIET`, `ZISOFS` | both | none | - | off with ISO9660_FS | high |
| `ROOT_NFS` | both | none | - | off with NFS_FS | high |
| `QFMT_V2` | both | none | - | off with QUOTA | medium |
| `TMPFS_XATTR` | both | none | - | off with TMPFS_POSIX_ACL | medium |
| `BINFMT_ELF` | both | every program | - | keep | high |
| `FILE_LOCKING` | both | SQLite (modernc.org/sqlite) locks its database with fcntl | M03: SQLite state | keep | high |
| `HUGETLBFS` | both | none today | The density work may give VMs huge pages (Firecracker huge_pages 2M; speed-and-efficiency.md section 3) | keep | low |
| `INOTIFY_USER` | both | none in fenice-init or Firecracker | M02: dnsmasq uses inotify only to watch resolv.conf and dhcp-hostsdir; decide with its options | keep | low |
| `NLS` | both | selected by ACPI and others | - | keep | high |
| `NLS_CODEPAGE_437`, `NLS_ISO8859_1` | both | none today | M07 with VFAT_FS | keep | medium |
| `PROC_FS` | both | fenice-init, the jailer (/proc/mounts), Go | - | keep | high |
| `PROC_SYSCTL` | both | fenice-init writes sysctls (internal/boot/sysctl.go) | - | keep | high |
| `SYSFS` | both | fenice-init, the jailer (cgroup paths) | - | keep | high |
| `VFAT_FS` | both | none today | M07: a Host update writes the new image to its EFI system partition (decision 20) | keep | medium |

### Block (18 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `BLK_CGROUP_IOCOST`, `BLK_CGROUP_IOLATENCY`, `BLK_CGROUP_IOPRIO` | both | none: the jailer writes cpuset, memory and pids only | M03 might limit disk I/O per VM; Firecracker has its own rate limiters | off | medium |
| `BLK_DEV_DM`, `BLK_DEV_MD`, `MD`, `MD_AUTODETECT`, `MD_BITMAP`, `MD_BITMAP_FILE` | both | none | - | off | high |
| `BLK_DEV_LOOP` | both | fenice-init: the BLK_DEV_WRITE_MOUNTED proof uses a loop device | none: M04 clones with reflinks and Firecracker opens disk image files directly | off | high |
| `VIRTIO_BLK` | Dell | none: no virtio devices | - | off | high |
| `DM_MIRROR`, `DM_ZERO` | both | none | - | off with BLK_DEV_DM | high |
| `BLOCK_LEGACY_AUTOLOAD` | both | none | - | off with BLK_DEV_MD | high |
| `BLK_DEV` | both | none today | M03 on qemu-test: VIRTIO_BLK is in it | keep | high |
| `BLOCK` | both | none today | M03/M04: the data partition | keep | high |
| `MQ_IOSCHED_DEADLINE`, `MQ_IOSCHED_KYBER` | both | none | - | keep | low |
| `VIRTIO_BLK` | qemu-test | the boot disk in QEMU (make test); M03 data partition in QEMU | M03 | keep | high |

### Network protocols (71 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `AF_UNIX_OOB`, `ETHTOOL_NETLINK`, `IP_ADVANCED_ROUTER`, `IP_ROUTE_MULTIPATH`, `IP_ROUTE_VERBOSE` | both | none | - | off | medium |
| `CFG80211`, `CFG80211_CRDA_SUPPORT`, `CFG80211_DEFAULT_PS`, `NET_9P`, `NET_9P_FD`, `NET_9P_VIRTIO`, `NF_CONNTRACK_FTP`, `NF_CONNTRACK_IRC`, `NF_CONNTRACK_SIP`, `RFKILL`, `RFKILL_INPUT`, `XFRM_USER` | both | none | - | off | high |
| `INET6_AH`, `INET6_ESP` | both | none: no IPsec on the Host | - | off | high |
| `IP_MROUTE` | both | none: VMs get no multicast (decision 9) | - | off | high |
| `IP_MULTICAST` | both | none: decision 9 drops multicast | - | off | medium |
| `IP_MULTIPLE_TABLES` | both | none today | M02 may route per netns; decide there | off | low |
| `IP_PNP`, `IP_PNP_BOOTP`, `IP_PNP_DHCP`, `IP_PNP_RARP` | both | none: fenice-init does DHCP itself; the guest kernel needs IP_PNP, not the Host | - | off | high |
| `MAC80211`, `MAC80211_LEDS`, `MAC80211_RC_DEFAULT_MINSTREL`, `MAC80211_RC_MINSTREL` | both | none: no Wi-Fi card | - | off | high |
| `NETLABEL` | both | none: only SELinux and Smack use it | - | off | high |
| `NETWORK_SECMARK` | both | none: only SELinux, Smack and AppArmor use it, and rules.txt turned SELinux off | - | off | high |
| `NET_SCHED` | both | none today | M03b or the flood test may want a rate limit; Firecracker has its own rate limiters | off | medium |
| `NF_CONNTRACK_SECMARK` | both | none: no LSM uses secmark | - | off | high |
| `NF_LOG_ARP` | both | none | - | off | low |
| `TCP_MD5SIG` | both | none: for BGP | - | off | high |
| `IP_PIMSM_V1`, `IP_PIMSM_V2` | both | none | - | off with IP_MROUTE | high |
| `NET_CLS_ACT`, `NET_EMATCH` | both | none | - | off with NET_SCHED | medium |
| `DNS_RESOLVER`, `RPCSEC_GSS_KRB5`, `RPCSEC_GSS_KRB5_ENCTYPES_AES_SHA1` | both | none | - | off with NFS_FS | high |
| `WIRELESS` | both | none | - | off with WLAN | high |
| `BQL` | both | every NIC queue | - | keep | medium |
| `DEFAULT_CUBIC`, `TCP_CONG_CUBIC` | both | every TCP connection | - | keep | high |
| `FAILOVER` | both | selected by NET_FAILOVER | - | keep | high |
| `INET` | both | fenice-init (SNTP, DHCP), feniced, dnsmasq, Firecracker guests' traffic | - | keep | high |
| `IPV6` | both | fenice-init writes disable_ipv6; the proof binds [::1] | M02: NF_TABLES_INET (decision 9, inet tables) depends on IPV6 | keep | high |
| `NET` | both | fenice-init (netlink, AF_PACKET, UDP), Firecracker (TAP, unix sockets), dnsmasq, nft | - | keep | high |
| `NETFILTER` | both | none today | M02: nftables (decision 9) | keep | high |
| `NETFILTER_EGRESS`, `NETFILTER_INGRESS` | both | none today | M02 may use netdev ingress for source address rules | keep | low |
| `NETFILTER_NETLINK_LOG` | both | none today | M02: logging may go through NFLOG | keep | low |
| `NET_FLOW_LIMIT`, `RFS_ACCEL`, `TCP_CONG_ADVANCED` | both | none | - | keep | low |
| `NF_CONNTRACK` | both | none today | M02: NAT and "new connection" logging (decision 9, 11) | keep | high |
| `NF_CT_NETLINK` | both | none today | M02: conntrack events can log connections; decide there | keep | low |
| `NF_LOG_IPV4`, `NF_LOG_IPV6`, `NF_LOG_SYSLOG` | both | none today | M02: connection logging (decision 11) | keep | medium |
| `NF_NAT` | both | none today | M02: NAT out (decision 9) | keep | high |
| `NF_REJECT_IPV4`, `NF_REJECT_IPV6` | both | none today | M02 ruleset may reject | keep | medium |
| `PACKET` | both | fenice-init: the DHCP client opens AF_PACKET (internal/boot/dhcpconn.go) | - | keep | high |
| `PCPU_DEV_REFCNT` | both | all network devices | - | keep | high |
| `RPS` | both | none set; default off at run time | - | keep | low |
| `SYN_COOKIES` | both | feniced listens for the Mac | M03 | keep | high |
| `UNIX` | both | Firecracker API socket (AF_UNIX in its seccomp filter), Go programs | - | keep | high |

### Core kernel (63 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `BLK_CGROUP`, `CGROUP_HUGETLB`, `PROFILING`, `TASKSTATS`, `TASK_DELAY_ACCT`, `TASK_IO_ACCOUNTING`, `TASK_XACCT` | both | none | - | off | medium |
| `BSD_PROCESS_ACCT`, `CGROUP_CPUACCT`, `CGROUP_MISC`, `CGROUP_PERF`, `CGROUP_RDMA`, `CROSS_MEMORY_ATTACH`, `FHANDLE`, `IPC_NS`, `PCSPKR_PLATFORM`, `PM_DEBUG`, `PM_TRACE_RTC`, `POSIX_MQUEUE`, `SGETMASK_SYSCALL`, `TIME_NS` | both | none | - | off | high |
| `KALLSYMS_ALL` | both | none | - | off | low |
| `MEMBARRIER` | both | none: not in Firecracker's seccomp list; Go does not use it | - | off | medium |
| `RCU_TRACE` | both | none: tracing is off | - | off | low |
| `SIGNALFD` | both | none: not in Firecracker's seccomp list | - | off | medium |
| `SUSPEND` | both | none: the Host never sleeps | - | off | medium |
| `SYSVIPC` | both | none: not in Firecracker's seccomp list; Go does not use it | - | off | high |
| `UTS_NS` | both | none: the jailer does not use them | - | off | high |
| `SYSTEM_TRUSTED_KEYRING` | both | selected by SYSTEM_DATA_VERIFICATION | - | off with CFG80211 | medium |
| `KCMP` | qemu-test | none | - | off with DRM | high |
| `RELAY` | both | selected by DRM_I915 | - | off with DRM_I915 | high |
| `ADVISE_SYSCALLS` | both | Firecracker (madvise), Go | - | keep | high |
| `AUDIT` | both | rules.txt keeps it: it prints a seccomp kill of Firecracker | - | keep | high |
| `BUG` | both | PANIC_ON_OOPS | - | keep | high |
| `CC_OPTIMIZE_FOR_PERFORMANCE`, `INITRAMFS_PRESERVE_MTIME`, `LOCALVERSION_AUTO` | both | none | - | keep | high |
| `CGROUPS` | both | the jailer (cgroup v2) | - | keep | high |
| `CGROUP_SCHED` | both | none today | M03 core allocator and the Shared pool (ADR 0010) may use cpu.weight | keep | medium |
| `CPU_ISOLATION` | both | none today | ADR 0010 Dedicated cores may use it | keep | low |
| `EPOLL` | both | Firecracker (epoll_pwait), Go | - | keep | high |
| `EVENTFD` | both | Firecracker (eventfd2, KVM_IRQFD) | - | keep | high |
| `FAIR_GROUP_SCHED` | both | with CGROUP_SCHED | - | keep | medium |
| `FUTEX` | both | every program | - | keep | high |
| `HIGH_RES_TIMERS` | both | KVM's timers | - | keep | high |
| `HZ_1000`, `PREEMPT_DYNAMIC`, `PREEMPT_VOLUNTARY` | both | scheduling | - | keep | high |
| `KALLSYMS` | both | the kallsyms proof reads /proc/kallsyms as its control; readable oops | - | keep | high |
| `KCMP` | Dell | none; DRM selects it, and SIMPLEDRM needs DRM | #204 | keep | high |
| `MULTIUSER` | both | the jailer drops to one uid per VM | - | keep | high |
| `NAMESPACES` | both | the jailer: mount, PID and network namespaces | - | keep | high |
| `NET_NS` | both | the jailer (--netns, one per VM); the IPv6 proof | - | keep | high |
| `NO_HZ`, `NO_HZ_IDLE` | both | power | - | keep | high |
| `PERF_EVENTS` | both | forced by X86 and KVM | - | keep | high |
| `PID_NS` | both | the jailer (--new-pid-ns) | - | keep | high |
| `PM` | both | device power | - | keep | medium |
| `POSIX_TIMERS` | both | Go (CPU profiling timers), libc | - | keep | medium |
| `PRINTK` | both | the health line, the proofs that read the log | - | keep | high |
| `SHMEM` | both | TMPFS (rules.txt) depends on it | - | keep | high |
| `TICK_CPU_ACCOUNTING` | both | cgroup cpu.stat | - | keep | high |
| `TIMERFD` | both | Firecracker (timerfd_create) | - | keep | high |
| `WERROR` | both | none at run time | - | keep | high |

### Storage drivers (22 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `ATA`, `ATA_ACPI`, `ATA_BMDMA`, `ATA_FORCE`, `ATA_PIIX`, `ATA_SFF`, `ATA_VERBOSE_ERROR` | both | none: qemu-test boots from virtio; the Dell has NVMe only | - | off | high |
| `BLK_DEV_BSG`, `BLK_DEV_SR`, `CHR_DEV_SG`, `PATA_AMD`, `PATA_OLDPIIX`, `PATA_SCH`, `SATA_AHCI`, `SATA_PMP`, `SCSI_SPI_ATTRS` | both | none | - | off | high |
| `BLK_DEV_SD`, `SCSI`, `SCSI_CONSTANTS`, `SCSI_LOWLEVEL`, `SCSI_PROC_FS`, `SCSI_VIRTIO` | Dell | none | - | off | high |
| `SCSI_CONSTANTS` | qemu-test | none | - | off | low |
| `SCSI_PROC_FS` | qemu-test | none | - | off | medium |
| `BLK_DEV_SD` | qemu-test | the test VM's disk | M03 | keep | medium |
| `SCSI`, `SCSI_VIRTIO` | qemu-test | the Proxmox test VM's disk is virtio-scsi (scsi0) | M03 data partition in the test VM | keep | medium |
| `SCSI_LOWLEVEL` | qemu-test | virtio-scsi is in it | - | keep | high |

### Graphics (15 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `AGP`, `AGP_AMD64`, `AGP_INTEL` | both | none: no AGP on either Board | - | off | high |
| `DRM`, `DRM_I915`, `DRM_I915_CAPTURE_ERROR`, `DRM_I915_COMPRESS_ERROR`, `DRM_I915_USERPTR` | qemu-test | none on qemu-test (serial console) | - | off | high |
| `DRM_I915`, `DRM_I915_CAPTURE_ERROR`, `DRM_I915_COMPRESS_ERROR`, `DRM_I915_DP_TUNNEL`, `DRM_I915_USERPTR` | Dell | the Dell's screen after SIMPLEDRM | #204 decides the console of the Host | off | medium |
| `DRM_VIRTIO_GPU`, `DRM_VIRTIO_GPU_KMS` | both | none: QEMU runs with no virtio GPU | - | off | high |
| `VGA_CONSOLE` | both | none: UEFI boot has no text mode | - | off | medium |
| `BACKLIGHT_CLASS_DEVICE` | both | none | - | off with DRM_I915 | high |
| `DRM` | Dell | SIMPLEDRM needs it | #204 | keep | high |
| `DRM_CLIENT_DEFAULT_FBDEV` | Dell | FRAMEBUFFER_CONSOLE (asked for) | #204 | keep | high |
| `FRAMEBUFFER_CONSOLE_DETECT_PRIMARY` | Dell | FRAMEBUFFER_CONSOLE | #204 | keep | high |

### Sound (17 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `SND`, `SND_CTL_FAST_LOOKUP`, `SND_DRIVERS`, `SND_HDA_HWDEP`, `SND_HDA_INTEL`, `SND_HRTIMER`, `SND_PCI`, `SND_PCM_TIMER`, `SND_PROC_FS`, `SND_SEQUENCER`, `SND_SEQ_DUMMY`, `SND_SEQ_HRTIMER_DEFAULT`, `SND_SUPPORT_OLD_API`, `SND_USB`, `SND_VERBOSE_PROCFS`, `SND_X86`, `SOUND` | both | none: the Host plays no sound | - | off | high |

### Input and HID (55 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `HID`, `HID_A4TECH`, `HID_APPLE`, `HID_BELKIN`, `HID_CHERRY`, `HID_CHICONY`, `HID_CYPRESS`, `HID_EZKEY`, `HID_GENERIC`, `HID_GYRATION`, `HID_ITE`, `HID_KENSINGTON`, `HID_MICROSOFT`, `HID_MONTEREY`, `HID_NTRIG`, `HID_PANTHERLORD`, `HID_PETALYNX`, `HID_PID`, `HID_REDRAGON`, `HID_SAMSUNG`, `HID_SONY`, `HID_SUNPLUS`, `HID_SUPPORT`, `HID_TOPSEED`, `INPUT`, `INPUT_FF_MEMLESS`, `INPUT_JOYSTICK`, `INPUT_KEYBOARD`, `INPUT_MISC`, `INPUT_MOUSE`, `INPUT_SPARSEKMAP`, `INPUT_TABLET`, `INPUT_TOUCHSCREEN`, `KEYBOARD_ATKBD`, `MOUSE_PS2`, `MOUSE_PS2_ALPS`, `MOUSE_PS2_BYD`, `MOUSE_PS2_CYPRESS`, `MOUSE_PS2_FOCALTECH`, `MOUSE_PS2_LIFEBOOK`, `MOUSE_PS2_LOGIPS2PP`, `MOUSE_PS2_SYNAPTICS`, `MOUSE_PS2_SYNAPTICS_SMBUS`, `MOUSE_PS2_TRACKPOINT`, `PANTHERLORD_FF`, `SERIO`, `SERIO_I8042`, `SERIO_LIBPS2`, `USB_HID` | qemu-test | none on qemu-test (serial console) | - | off | high |
| `HIDRAW`, `INPUT_EVDEV`, `SERIO_SERPORT`, `USB_HIDDEV` | both | none | - | off | high |
| `HID_A4TECH`, `HID_APPLE`, `HID_BELKIN`, `HID_CHERRY`, `HID_CHICONY`, `HID_CYPRESS`, `HID_EZKEY`, `HID_GYRATION`, `HID_ITE`, `HID_KENSINGTON`, `HID_MICROSOFT`, `HID_MONTEREY`, `HID_NTRIG`, `HID_PANTHERLORD`, `HID_PETALYNX`, `HID_PID`, `HID_REDRAGON`, `HID_SAMSUNG`, `HID_SONY`, `HID_SUNPLUS`, `HID_TOPSEED`, `INPUT_FF_MEMLESS`, `INPUT_JOYSTICK`, `INPUT_MISC`, `INPUT_MOUSE`, `INPUT_SPARSEKMAP`, `INPUT_TABLET`, `INPUT_TOUCHSCREEN`, `MOUSE_PS2`, `MOUSE_PS2_ALPS`, `MOUSE_PS2_BYD`, `MOUSE_PS2_CYPRESS`, `MOUSE_PS2_FOCALTECH`, `MOUSE_PS2_LIFEBOOK`, `MOUSE_PS2_LOGIPS2PP`, `MOUSE_PS2_SYNAPTICS`, `MOUSE_PS2_SYNAPTICS_SMBUS`, `MOUSE_PS2_TRACKPOINT`, `PANTHERLORD_FF` | Dell | the debug build's login on tty1 needs the keyboard | #204 | off | medium |
| `I2C_HID` | both | none: the Dell touchpad is not needed on a headless Host | - | off | medium |
| `INPUT_LEDS` | both | none | - | off | medium |
| `HID`, `HID_GENERIC`, `HID_SUPPORT` | Dell | USB keyboards | #204 | keep | low |
| `INPUT` | Dell | keyboard for the debug build | #204 | keep | medium |
| `INPUT_KEYBOARD` | Dell | keyboard | #204 | keep | medium |
| `KEYBOARD_ATKBD`, `SERIO`, `SERIO_I8042`, `SERIO_LIBPS2` | Dell | debug build on tty1 | #204 | keep | medium |
| `USB_HID` | Dell | a USB keyboard for the debug build | #204 | keep | low |

### USB (15 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `USB`, `USB_ANNOUNCE_NEW_DEVICES`, `USB_DEFAULT_PERSIST`, `USB_EHCI_HCD`, `USB_EHCI_TT_NEWSCHED`, `USB_OHCI_HCD`, `USB_OHCI_HCD_PCI`, `USB_PCI`, `USB_PCI_AMD`, `USB_SUPPORT`, `USB_UHCI_HCD`, `USB_XHCI_HCD` | qemu-test | none on qemu-test: QEMU and the test VM attach no USB device the Host uses | - | off | high |
| `USB_EHCI_HCD`, `USB_EHCI_TT_NEWSCHED` | Dell | none: the Dell has only xHCI | - | off | medium |
| `USB_MON`, `USB_PRINTER` | both | none | - | off | high |
| `USB_OHCI_HCD`, `USB_OHCI_HCD_PCI`, `USB_PCI_AMD`, `USB_UHCI_HCD` | Dell | none | - | off | high |
| `USB_STORAGE` | both | none: the Rescue image is a separate image | - | off | high |
| `USB` | Dell | the uplink adapter RTL8153 | - | keep | high |
| `USB_ANNOUNCE_NEW_DEVICES` | Dell | shows the uplink replug in the log | - | keep | low |
| `USB_DEFAULT_PERSIST` | Dell | none | - | keep | low |
| `USB_PCI`, `USB_SUPPORT` | Dell | uplink | - | keep | high |
| `USB_XHCI_HCD` | Dell | uplink (both xHCI paths, laptop-hardware-check.md section 1.2) | - | keep | high |

### TTY and console (22 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `SERIAL_8250_CONSOLE`, `SERIAL_8250_PNP` | Dell | none | - | off | medium |
| `SERIAL_8250_DEPRECATED_OPTIONS`, `SERIAL_8250_DETECT_IRQ`, `SERIAL_8250_DMA`, `SERIAL_8250_EXAR`, `SERIAL_8250_EXTENDED`, `SERIAL_8250_LPSS`, `SERIAL_8250_MANY_PORTS`, `SERIAL_8250_MID`, `SERIAL_8250_PCI`, `SERIAL_8250_PERICOM`, `SERIAL_8250_RSA`, `SERIAL_8250_SHARE_IRQ` | both | none | - | off | medium |
| `SERIAL_NONSTANDARD` | both | none | - | off | high |
| `VT` | qemu-test | none: the console is ttyS0 | - | off | medium |
| `CONSOLE_TRANSLATIONS`, `VT_CONSOLE` | qemu-test | none | - | off with VT | medium |
| `CONSOLE_TRANSLATIONS` | Dell | screen console | #204 | keep | low |
| `SERIAL_8250` | Dell | the hardware parameter proof writes /sys/module/8250/parameters/share_irqs | - | keep | medium |
| `SERIAL_8250` | qemu-test | console=ttyS0; the boot test reads it; the hardware parameter proof writes /sys/module/8250/parameters/share_irqs | - | keep | high |
| `SERIAL_8250_CONSOLE` | qemu-test | console=ttyS0 | - | keep | high |
| `SERIAL_8250_PNP` | qemu-test | QEMU's serial port | - | keep | high |
| `TTY` | both | fenice-init writes the health line to /dev/console | - | keep | high |
| `UNIX98_PTYS` | both | fenice-init: the TIOCSTI proof opens /dev/ptmx (it falls back to fd 2) | - | keep | medium |
| `VT` | Dell | the screen console and the debug build's tty1 | #204 | keep | medium |
| `VT_CONSOLE`, `VT_HW_CONSOLE_BINDING` | Dell | screen console | #204 | keep | medium |

### Network drivers (117 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `8139TOO`, `E100`, `E1000`, `E1000E`, `FORCEDETH`, `NET_TULIP`, `R8169`, `SKY2` | both | none: neither Board has this hardware | - | off | high |
| `ETHERNET` | both | none: virtio-net, the RTL8153 driver and PHYLIB are not under it | - | off | medium |
| `NETCONSOLE`, `NET_VENDOR_3COM`, `NET_VENDOR_8390`, `NET_VENDOR_ADAPTEC`, `NET_VENDOR_AGERE`, `NET_VENDOR_ALACRITECH`, `NET_VENDOR_ALTEON`, `NET_VENDOR_AMAZON`, `NET_VENDOR_AMD`, `NET_VENDOR_AQUANTIA`, `NET_VENDOR_ARC`, `NET_VENDOR_ASIX`, `NET_VENDOR_ATHEROS`, `NET_VENDOR_BROADCOM`, `NET_VENDOR_BROCADE`, `NET_VENDOR_CADENCE`, `NET_VENDOR_CAVIUM`, `NET_VENDOR_CHELSIO`, `NET_VENDOR_CISCO`, `NET_VENDOR_CORTINA`, `NET_VENDOR_DAVICOM`, `NET_VENDOR_DEC`, `NET_VENDOR_DLINK`, `NET_VENDOR_EMULEX`, `NET_VENDOR_ENGLEDER`, `NET_VENDOR_EZCHIP`, `NET_VENDOR_FUNGIBLE`, `NET_VENDOR_GOOGLE`, `NET_VENDOR_HISILICON`, `NET_VENDOR_HUAWEI`, `NET_VENDOR_I825XX`, `NET_VENDOR_INTEL`, `NET_VENDOR_LITEX`, `NET_VENDOR_MARVELL`, `NET_VENDOR_MELLANOX`, `NET_VENDOR_META`, `NET_VENDOR_MICREL`, `NET_VENDOR_MICROCHIP`, `NET_VENDOR_MICROSEMI`, `NET_VENDOR_MICROSOFT`, `NET_VENDOR_MYRI`, `NET_VENDOR_NATSEMI`, `NET_VENDOR_NETERION`, `NET_VENDOR_NETRONOME`, `NET_VENDOR_NI`, `NET_VENDOR_NVIDIA`, `NET_VENDOR_OKI`, `NET_VENDOR_PACKET_ENGINES`, `NET_VENDOR_PENSANDO`, `NET_VENDOR_QLOGIC`, `NET_VENDOR_QUALCOMM`, `NET_VENDOR_RDC`, `NET_VENDOR_REALTEK`, `NET_VENDOR_RENESAS`, `NET_VENDOR_ROCKER`, `NET_VENDOR_SAMSUNG`, `NET_VENDOR_SEEQ`, `NET_VENDOR_SILAN`, `NET_VENDOR_SIS`, `NET_VENDOR_SMSC`, `NET_VENDOR_SOCIONEXT`, `NET_VENDOR_SOLARFLARE`, `NET_VENDOR_STMICRO`, `NET_VENDOR_SUN`, `NET_VENDOR_SYNOPSYS`, `NET_VENDOR_TEHUTI`, `NET_VENDOR_TI`, `NET_VENDOR_VERTEXCOM`, `NET_VENDOR_VIA`, `NET_VENDOR_WANGXUN`, `NET_VENDOR_WIZNET`, `NET_VENDOR_XILINX`, `RTL_CARDS`, `TIGON3`, `TIGON3_HWMON` | both | none | - | off | high |
| `PTP_1588_CLOCK`, `PTP_1588_CLOCK_KVM`, `PTP_1588_CLOCK_VMCLOCK` | both | none: nothing on the Host keeps time with PTP | - | off | medium |
| `USB_NET_DRIVERS` | qemu-test | none on qemu-test | - | off | high |
| `VIRTIO_NET` | Dell | none: the Dell has no virtio devices | - | off | high |
| `WLAN`, `WLAN_VENDOR_ADMTEK`, `WLAN_VENDOR_ATH`, `WLAN_VENDOR_ATMEL`, `WLAN_VENDOR_BROADCOM`, `WLAN_VENDOR_INTEL`, `WLAN_VENDOR_INTERSIL`, `WLAN_VENDOR_MARVELL`, `WLAN_VENDOR_MEDIATEK`, `WLAN_VENDOR_MICROCHIP`, `WLAN_VENDOR_PURELIFI`, `WLAN_VENDOR_QUANTENNA`, `WLAN_VENDOR_RALINK`, `WLAN_VENDOR_REALTEK`, `WLAN_VENDOR_RSI`, `WLAN_VENDOR_SILABS`, `WLAN_VENDOR_ST`, `WLAN_VENDOR_TI`, `WLAN_VENDOR_ZYDAS` | both | none: the Dell has no Wi-Fi card (PLAN.md section 8) | - | off | high |
| `8139TOO_PIO` | both | none | - | off with 8139TOO | high |
| `E1000E_HWTS` | both | none | - | off with E1000E | high |
| `MDIO_BUS`, `PHYLIB` | qemu-test | none on qemu-test | - | off with R8169 | high |
| `REALTEK_PHY` | both | none: the RTL8153 has its PHY inside | - | off with R8169 | medium |
| `FIXED_PHY` | both | none | - | off with R8169 and PHYLIB users | medium |
| `NET_FAILOVER` | Dell | none | - | off with VIRTIO_NET | high |
| `MDIO_BUS` | Dell | Dell: needed by USB_RTL8152 | - | keep | high |
| `NETDEVICES` | both | fenice-init: the uplink (virtio-net, RTL8153) | M02: TUN and veth are in this menu | keep | high |
| `NET_CORE` | both | M02 needs TUN and veth, which are in it | M02 | keep | high |
| `NET_FAILOVER` | qemu-test | selected by VIRTIO_NET | - | keep | high |
| `PHYLIB` | Dell | Dell: USB_RTL8152 selects it | - | keep | high |
| `USB_NET_DRIVERS` | Dell | Dell: USB_RTL8152 is in it | - | keep | high |
| `VIRTIO_NET` | qemu-test | fenice-init: the uplink in QEMU and in the test VM | - | keep | high |

### Other drivers (71 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `ALLOW_DEV_COREDUMP`, `CONNECTOR`, `CPU_FREQ_GOV_ONDEMAND`, `DEBUG_DEVRES`, `DMADEVICES`, `FW_CACHE`, `HPET`, `PROC_EVENTS`, `RTC_INTF_PROC`, `RTC_NVMEM`, `THERMAL_NETLINK` | both | none | - | off | medium |
| `CPU_FREQ_GOV_USERSPACE`, `PNP_DEBUG_MESSAGES` | both | none | - | off | low |
| `CRYPTO_HW`, `INTEL_MEI`, `INTEL_MEI_ME`, `MACINTOSH_DRIVERS`, `MAC_EMUMOUSEBTN`, `NVRAM`, `VIRTIO_CONSOLE` | both | none | - | off | high |
| `HALTPOLL_CPUIDLE` | Dell | none: bare metal | - | off | medium |
| `HW_RANDOM_VIA` | both | none: Intel CPUs | - | off | high |
| `RTC_INTF_DEV` | both | none: fenice-init sets the clock with settimeofday | M07 power-on after AC loss is a firmware setting, not RTC wake | off | medium |
| `VHOST_ENABLE_FORK_OWNER_CONTROL`, `VHOST_MENU` | both | none: Firecracker uses no vhost | - | off | medium |
| `X86_ACPI_CPUFREQ`, `X86_ACPI_CPUFREQ_CPB` | both | none: intel_pstate drives the Dell; a VM has no frequency control | - | off | medium |
| `POWER_SUPPLY`, `POWER_SUPPLY_HWMON` | both | none | - | off with ACPI_AC and ACPI_BATTERY | medium |
| `SYNC_FILE` | qemu-test | none | - | off with DRM | high |
| `HWMON` | both | none | - | off with EEEPC_LAPTOP | medium |
| `LEDS_CLASS`, `LEDS_TRIGGERS`, `NEW_LEDS` | both | none | - | off with EEEPC_LAPTOP and MAC80211_LEDS | high |
| `CPU_IDLE_GOV_HALTPOLL` | Dell | none: bare metal | - | off with HALTPOLL_CPUIDLE | medium |
| `THERMAL_HWMON` | both | none | - | off with HWMON | low |
| `PPS` | both | none | - | off with PTP_1588_CLOCK | high |
| `FW_LOADER` | qemu-test | none: qemu-test names no EXTRA_FIRMWARE | - | off with R8169 and CFG80211 | low |
| `NVMEM`, `NVMEM_SYSFS` | qemu-test | none | - | off with RTC_NVMEM | medium |
| `X86_AMD_PSTATE` | both | none: Intel CPUs | - | off with SCHED_MC_PRIO | low |
| `EEPROM_93CX6` | both | none | - | off with SERIAL_8250_EXAR | high |
| `ACPI_I2C_OPREGION` | both | firmware on the Dell | - | keep | medium |
| `CPUFREQ_ARCH_CUR_FREQ`, `PREVENT_FIRMWARE_BUILD`, `STANDALONE` | both | none | - | keep | high |
| `CPU_FREQ`, `CPU_FREQ_GOV_PERFORMANCE`, `CPU_FREQ_GOV_SCHEDUTIL` | both | intel_pstate on the Dell (power and heat) | - | keep | high |
| `CPU_FREQ_DEFAULT_GOV_USERSPACE` | both | none | density work: frequency choice (speed-and-efficiency.md) | keep | low |
| `CPU_IDLE`, `CPU_IDLE_GOV_MENU` | both | every CPU | - | keep | high |
| `CPU_IDLE_GOV_HALTPOLL` | qemu-test | every CPU | - | keep | high |
| `DEVTMPFS_MOUNT` | both | none: fenice-init mounts devtmpfs itself, and the kernel mounts it only for a root from a disk | - | keep | low |
| `FW_LOADER` | Dell | the Dell: CONFIG_EXTRA_FIRMWARE (the microcode, decision 27) is inside "if FW_LOADER" (drivers/base/firmware_loader/Kconfig) | - | keep | high |
| `HALTPOLL_CPUIDLE` | qemu-test | qemu-test as a guest | - | keep | medium |
| `HW_RANDOM` | both | none: RDRAND and the CPU jitter feed the RNG | - | keep | low |
| `I2C`, `I2C_HELPER_AUTO` | both | the Dell: I2C_I801 registers the TCO watchdog (ITCO_WDT, decision 20) | - | keep | high |
| `I2C_I801` | Dell | the Dell: I2C_I801 registers the TCO watchdog (ITCO_WDT, decision 20) | - | keep | high |
| `I2C_I801` | qemu-test | none on qemu-test | - | keep | low |
| `MAILBOX` | both | PCC | - | keep | medium |
| `NVMEM`, `NVMEM_SYSFS` | Dell | Dell: USB4 selects NVMEM | - | keep | high |
| `PCC` | both | firmware (CPPC) | - | keep | medium |
| `PNP` | both | selected by ACPI; finds the serial port and RTC | - | keep | high |
| `RTC_CLASS`, `RTC_DRV_CMOS`, `RTC_INTF_SYSFS` | both | the kernel reads the clock at boot (RTC_DRV_CMOS, RTC_CLASS); fenice-init reads the system clock, not /dev/rtc | - | keep | medium |
| `RTC_SYSTOHC` | both | none: fenice never marks the clock as synchronized (decision 25) | - | keep | low |
| `SYNC_FILE` | Dell | none; DRM selects it | #204 | keep | high |
| `THERMAL`, `THERMAL_DEFAULT_GOV_STEP_WISE`, `THERMAL_GOV_STEP_WISE` | both | the Dell: the kernel shuts down at a critical temperature | - | keep | high |
| `WATCHDOG` | Dell | ITCO_WDT (decision 20) | - | keep | high |
| `WATCHDOG` | qemu-test | none on qemu-test | M07: a watchdog in QEMU (i6300esb) could test the update path | keep | low |
| `WATCHDOG_CORE` | Dell | ITCO_WDT | M07: watchdog | keep | high |
| `WATCHDOG_HANDLE_BOOT_ENABLED` | both | decision 20 | M07 | keep | medium |
| `X86_INTEL_PSTATE` | both | the Dell (intel_pstate active under Proxmox) | - | keep | high |

### ACPI and firmware (27 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `ACPI_AC`, `ACPI_DEBUG`, `WMI_BMOF` | both | none | - | off | medium |
| `ACPI_BATTERY` | both | none: the Dell has no battery | - | off | high |
| `ACPI_BGRT`, `ACPI_DOCK`, `EEEPC_LAPTOP`, `SURFACE_PLATFORMS` | both | none | - | off | high |
| `ACPI_BUTTON` | both | none: nothing in user space acts on a button event | M07 or later may want a clean shutdown on the power button | off | low |
| `FIRMWARE_MEMMAP` | both | none: only kexec used it | - | off | medium |
| `ACPI_VIDEO`, `X86_PLATFORM_DEVICES` | both | selected by DRM_I915 | - | off with DRM_I915 | medium |
| `ACPI_WMI` | both | selected by DRM_I915 | - | off with DRM_I915 and EEEPC_LAPTOP | medium |
| `ACPI` | both | every Board: devices, power off, the FPDT (asked for) | - | keep | high |
| `ACPI_CONTAINER` | both | selected by ACPI_HOTPLUG_CPU | - | keep | medium |
| `ACPI_EC` | both | the Dell's firmware methods | - | keep | high |
| `ACPI_FAN` | both | the Dell's fans may need ACPI control | - | keep | medium |
| `ACPI_PCC` | both | firmware | - | keep | medium |
| `ACPI_PRMT` | both | firmware may call them | - | keep | low |
| `ACPI_PROCESSOR` | both | CPU idle and frequency | - | keep | high |
| `ACPI_REV_OVERRIDE_POSSIBLE` | both | none known | - | keep | low |
| `ACPI_SPCR_TABLE` | both | none: the console is on the command line | - | keep | low |
| `ACPI_THERMAL` | both | critical temperature shutdown on the Dell | - | keep | high |
| `APPLE_PROPERTIES` | Dell | selected by USB4 | - | keep | high |
| `DMIID` | both | none today | M07b: the probe runs on the Rescue image, not the Host | keep | low |
| `EFI_DXE_MEM_ATTRIBUTES` | both | boot | - | keep | high |
| `X86_PM_TIMER` | both | every Board | - | keep | high |

### PCI (11 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `HOTPLUG_PCI` | qemu-test | none | - | off | low |
| `VGA_ARB` | both | none | - | off | medium |
| `HOTPLUG_PCI` | Dell | Dell: HOTPLUG_PCI_PCIE (asked for) needs it | - | keep | high |
| `PCI`, `PCIEASPM_DEFAULT`, `PCIE_BUS_DEFAULT`, `PCI_MSI`, `PCI_PASID`, `PCI_PRI`, `PCI_QUIRKS` | both | every device | - | keep | high |
| `PCIEASPM` | both | power | - | keep | medium |
| `PCIEPORTBUS` | both | Dell: pciehp needs it | - | keep | high |

### IOMMU (3 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `INTEL_IOMMU_PERF_EVENTS` | both | none | - | off | medium |
| `INTEL_IOMMU_SCALABLE_MODE_DEFAULT_ON`, `IOMMU_SUPPORT` | both | INTEL_IOMMU (asked for) | - | keep | high |

### Virtualization (6 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `VIRTIO_INPUT` | both | none | - | off | high |
| `VIRTIO_MENU` | Dell | none | - | off | high |
| `VIRTIO_PCI`, `VIRTIO_PCI_LEGACY` | Dell | none: the Dell has no virtio devices | - | off | high |
| `KVM_WERROR` | both | none at run time | - | keep | high |
| `VIRTIO_MENU` | qemu-test | virtio | - | keep | high |
| `VIRTIO_PCI`, `VIRTIO_PCI_LEGACY` | qemu-test | virtio-net, virtio-blk, virtio-scsi in QEMU and the test VM | - | keep | high |
| `VIRTUALIZATION` | both | KVM is in it | - | keep | high |

### Crypto (30 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `CRYPTO_LZO` | both | none | - | off | medium |
| `ASYMMETRIC_KEY_TYPE`, `ASYMMETRIC_PUBLIC_KEY_SUBTYPE`, `CRYPTO_AES`, `CRYPTO_AUTHENC`, `CRYPTO_CAMELLIA`, `CRYPTO_CBC`, `CRYPTO_CCM`, `CRYPTO_CMAC`, `CRYPTO_CTR`, `CRYPTO_CTS`, `CRYPTO_ECB`, `CRYPTO_ECHAINIV`, `CRYPTO_GCM`, `CRYPTO_GHASH`, `CRYPTO_KRB5`, `CRYPTO_KRB5ENC`, `CRYPTO_MD5`, `CRYPTO_RSA`, `CRYPTO_SEQIV`, `CRYPTO_SHA1`, `PKCS7_MESSAGE_PARSER`, `X509_CERTIFICATE_PARSER` | both | selected by other options | - | off with the options that select them | medium |
| `CRYPTO` | both | RNG | - | keep | high |
| `CRYPTO_DRBG_MENU` | both | selected by CRYPTO_RNG_DEFAULT | - | keep | high |
| `CRYPTO_HMAC`, `CRYPTO_SHA512` | both | the DRBG | - | keep | high |
| `CRYPTO_JITTERENTROPY` | both | the DRBG seeds from it | - | keep | high |
| `CRYPTO_SHA256` | both | the DRBG and others | - | keep | high |
| `CRYPTO_SHA3` | both | selected by CRYPTO_JITTERENTROPY | - | keep | high |

### Library (9 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `XZ_DEC`, `XZ_DEC_ARM`, `XZ_DEC_ARM64`, `XZ_DEC_ARMTHUMB`, `XZ_DEC_POWERPC`, `XZ_DEC_RISCV`, `XZ_DEC_SPARC`, `XZ_DEC_X86` | both | none: the kernel and initramfs use lz4 (#158) | - | off | medium |
| `CRC_OPTIMIZATIONS` | both | none | - | keep | medium |

### Debug (23 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `DEBUG_ENTRY`, `DEBUG_MISC`, `DEBUG_STACK_USAGE`, `SCHEDSTATS` | both | none | - | off | medium |
| `DEBUG_MEMORY_INIT`, `X86_DEBUG_FPU` | both | none | - | off | low |
| `EARLY_PRINTK_DBGP`, `RUNTIME_TESTING_MENU` | both | none | - | off | high |
| `MAGIC_SYSRQ` | both | none; hardening.config sets the default mask to 0 | - | off | medium |
| `SLUB_DEBUG` | both | none on the fixed command line | - | off | low |
| `DEBUG_BUGVERBOSE` | both | reading an oops | - | keep | high |
| `DEBUG_INFO_NONE` | both | smaller image | - | keep | high |
| `DEBUG_KERNEL` | both | selected by EXPERT | - | keep | high |
| `DEBUG_WX` | both | a check at every boot | - | keep | high |
| `EARLY_PRINTK` | both | debugging a boot hang | - | keep | low |
| `IO_DELAY_0X80` | both | boot | - | keep | high |
| `PAGE_EXTENSION` | both | PAGE_TABLE_CHECK (asked for) | - | keep | high |
| `PRINTK_TIME` | both | the boot budget reads times | - | keep | high |
| `SECTION_MISMATCH_WARN_ONLY` | both | none | - | keep | high |
| `STACKTRACE` | both | KFENCE (asked for) | - | keep | high |
| `SYMBOLIC_ERRNAME` | both | readable logs | - | keep | medium |
| `UNWINDER_ORC` | both | readable oops | - | keep | high |
| `X86_VERBOSE_BOOTUP` | both | none | - | keep | low |

### Memory (9 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `SECRETMEM` | both | none | - | off | medium |
| `COMPACTION` | both | THP and huge pages | - | keep | high |
| `MEMFD_CREATE` | both | Firecracker (memfd_create in its seccomp list) | - | keep | high |
| `MIGRATION` | both | compaction | - | keep | high |
| `PT_RECLAIM`, `SLUB_CPU_PARTIAL`, `VM_EVENT_COUNTERS`, `ZONE_DMA`, `ZONE_DMA32` | both | all | - | keep | high |

### Security (7 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `SECURITY_NETWORK` | both | none: lockdown and yama use no socket hooks | - | off | medium |
| `KEYS` | both | none | - | off with NFS_V4 and CFG80211 | high |
| `DEFAULT_SECURITY_DAC`, `HARDENED_USERCOPY_DEFAULT_ON`, `INIT_STACK_ALL_ZERO`, `RANDSTRUCT_NONE` | both | all | - | keep | high |
| `SECURITY` | both | lockdown and yama (asked for) | - | keep | high |

### Arch x86 (71 options)

| Options | Board | Used today | Later need | Proposal | Sure |
|---|---|---|---|---|---|
| `COMPAT_32BIT_TIME` | both | none: no 32-bit programs (IA32_EMULATION is off) | - | off | high |
| `HYPERVISOR_GUEST` | Dell | none: bare metal | - | off | medium |
| `ISA_DMA_API`, `X86_CHECK_BIOS_CORRUPTION` | both | none | - | off | low |
| `NUMA` | both | none: one node on both Boards | - | off | medium |
| `PERF_EVENTS_AMD_UNCORE`, `PERF_EVENTS_INTEL_CSTATE`, `PERF_EVENTS_INTEL_RAPL`, `PERF_EVENTS_INTEL_UNCORE` | both | none | - | off | medium |
| `X86_EXTENDED_PLATFORM` | both | none | - | off | high |
| `X86_MCE_AMD` | both | none: Intel CPUs | - | off | high |
| `X86_MPPARSE` | both | none: ACPI MADT is used | - | off | low |
| `X86_VSYSCALL_EMULATION` | both | none: LEGACY_VSYSCALL_NONE | - | off | medium |
| `IOSF_MBI` | both | none | - | off with DRM_I915 | high |
| `KVM_GUEST` | Dell | none | - | off with HYPERVISOR_GUEST | high |
| `PARAVIRT` | Dell | none | - | off with HYPERVISOR_GUEST | medium |
| `ARCH_CPUIDLE_HALTPOLL` | Dell | none | - | off with KVM_GUEST | high |
| `AMD_NUMA` | both | none | - | off with NUMA | high |
| `X86_64_ACPI_NUMA` | both | none | - | off with NUMA | medium |
| `X86_BOOTPARAM_MEMORY_CORRUPTION_CHECK` | both | none | - | off with X86_CHECK_BIOS_CORRUPTION | low |
| `ARCH_CPUIDLE_HALTPOLL` | qemu-test | the guest | - | keep | medium |
| `DMI`, `JUMP_LABEL`, `LTO_NONE`, `MITIGATION_CALL_DEPTH_TRACKING`, `MITIGATION_IBPB_ENTRY`, `MITIGATION_IBRS_ENTRY`, `MITIGATION_ITS`, `MITIGATION_L1TF`, `MITIGATION_MDS`, `MITIGATION_MMIO_STALE_DATA`, `MITIGATION_PAGE_TABLE_ISOLATION`, `MITIGATION_RETBLEED`, `MITIGATION_RETHUNK`, `MITIGATION_RETPOLINE`, `MITIGATION_RFDS`, `MITIGATION_SPECTRE_BHI`, `MITIGATION_SPECTRE_V1`, `MITIGATION_SPECTRE_V2`, `MITIGATION_SRBDS`, `MITIGATION_SRSO`, `MITIGATION_SSB`, `MITIGATION_TAA`, `MITIGATION_TSA`, `MITIGATION_UNRET_ENTRY`, `MTRR`, `PAGE_SIZE_4KB`, `PCI_MMCONFIG`, `RANDOMIZE_BASE`, `RANDOMIZE_KSTACK_OFFSET`, `RANDOMIZE_MEMORY`, `RELOCATABLE`, `SCHED_CLUSTER`, `SCHED_MC`, `SCHED_MC_PRIO`, `SCHED_OMIT_FRAME_POINTER`, `SCHED_SMT`, `SMP`, `STACKPROTECTOR`, `VMAP_STACK`, `X86_BUS_LOCK_DETECT`, `X86_FRED`, `X86_INTEL_TSX_MODE_OFF`, `X86_KERNEL_IBT`, `X86_MCE`, `X86_MCE_INTEL`, `X86_PAT`, `X86_UMIP`, `X86_X2APIC` | both | every Board | - | keep | high |
| `HYPERVISOR_GUEST` | qemu-test | qemu-test runs as a guest: kvmclock in the test VM | - | keep | high |
| `KVM_GUEST` | qemu-test | the test VM | - | keep | high |
| `PARAVIRT` | qemu-test | the guest | - | keep | high |
| `SECCOMP` | both | Firecracker's filters (PLAN.md must have 9) | - | keep | high |
| `X86_INTEL_MEMORY_PROTECTION_KEYS` | both | none | - | keep | low |
| `X86_REROUTE_FOR_BROKEN_BOOT_IRQS` | both | none known | - | keep | low |

## Options with no prompt

These options have no prompt, or a prompt that a condition hides, so a
fragment cannot turn them off alone. Each row of the TSV with class
`noprompt` names what forces it (`forced_by`). They are not judged one by
one.

| | qemu-test | Dell |
|---|---:|---:|
| No-prompt options that are on | 780 | 801 |
| forced by `select` | 539 | 559 |
| forced by their default (`def_bool`, `default y` with dependencies) | 241 | 242 |
| go by themselves if every "off" proposal is taken | 116 | 123 |

The options that select the most of them:

| Selected by | Options | What they are |
|---|---:|---|
| `X86` | 250 | `ARCH_HAS_*`, `HAVE_*` and `ARCH_SUPPORTS_*` flags: they say what the architecture can do and build no code of their own |
| `KVM_X86` | 28 | KVM's internal options; needed by `KVM` |
| `DRM_I915` | 19 (20 on the Dell) | display helpers, `INTEL_GTT`, `DRM_BUDDY`; go with i915 |
| `X86_64` | 10 | 64-bit flags |
| `CRYPTO_MANAGER2` | 8 | the crypto API core |
| `INTEL_IOMMU` | 7 | IOMMU library code |
| `EXT4_FS`, `NFS_FS` | 5 each | `JBD2`, `CRC16`, `LOCKD`, `SUNRPC`, `NFS_COMMON`; go with them |
| `DRM_SIMPLEDRM` (Dell) | 5 | framebuffer helpers for the screen console |

Of the 241 options forced by a default, 77 are a plain `default y` with no
condition. Most of them describe the compiler or the architecture
(`CC_IS_GCC`, `CC_HAS_*`, `ARCH_SUPPORTS_*`, `X86_DISABLED_FEATURE_*`) and
build no code; a few are core parts such as `MMU`, `SLUB` and
`X86_LOCAL_APIC`. The rest have `default y` with a dependency, such as
`depends on X86_64` (18) or `depends on BLOCK` (4).

A few prompts are only hidden. They can go once the option that hides them
is turned on:

| Options | Hidden by | Proposal |
|---|---|---|
| `CPU_SUP_CENTAUR`, `CPU_SUP_HYGON`, `CPU_SUP_ZHAOXIN` | `PROCESSOR_SELECT` is off | off: support for CPUs neither Board has. Turn on `PROCESSOR_SELECT` and turn them off (and `CPU_SUP_AMD`, if no AMD host is planned) |
| `MSDOS_PARTITION` | `PARTITION_ADVANCED` is off | off: the MBR parser runs on every disk; the data partition is on GPT (`EFI_PARTITION`, keep) |
| `HPET_TIMER`, `STRICT_KERNEL_RWX`, `64BIT`, `CPU_SUP_INTEL`, `EFI_PARTITION` | | keep |
| `CFG80211_REQUIRE_SIGNED_REGDB`, `CFG80211_USE_KERNEL_REGDB_KEYS` | `EXPERT` and `CFG80211` | off with `CFG80211` |
| `SUSPEND_FREEZER` | `SUSPEND` | off with `SUSPEND` |
| `FONT_8x16`, `FONT_8x8` (Dell) | `FONT_SUPPORT` | keep with the screen console (#204) |

## Limits of this note

- **Line counts** count only whole files built by `obj-$(CONFIG_X)`
  (and composite objects such as `ext4-y`). Code inside `#ifdef CONFIG_X`
  in other files is not counted; the `refs` column shows how much of it
  there is. A folder counts everything under it, also files that other
  options control.
- **Reach hints** come from a text search of the built files. They show
  where to look, not that a path exists.
- **"Needed by"** follows `select` and `depends on`. It does not see
  functional needs that Kconfig does not state, such as `KVM_X86`, whose
  default is `KVM`.
- **The Dell's hardware** is known from PLAN.md, the hardware check and
  one `lspci` taken under Proxmox (see Inputs). The judgments were made
  before that `lspci`, so the Dell rows for USB controllers and input are
  still marked medium or low. The milestone 7b Hardware report will give the
  list as fenice sees it.
- **dnsmasq and nft** are judged from what they do, not from their code in
  the image, since M02 adds them.
- **Proposals with "low"** are the ones the maintainer should look at
  first; "high" means the option has no user on the Host and no milestone
  needs it.
