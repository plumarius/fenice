# Speed and efficiency for the Host and the VMs

Date: 2026-12-16. PLAN.md must have 1, 4, 9 and 10, the "Done means" test
"`fenice create` gives a VM you can SSH into in under 5 seconds", decisions
2, 3, 9, 11, 24, 26, 27 and 31, milestones 1, 2, 3 and 4. ADRs 0003, 0008,
0009, 0010, 0011 and 0012. THREAT_MODEL.md sections 1 and 7.

## Question

What should fenice do, and not do, to be fast and efficient in four areas?

1. **VM create to SSH in under 5 seconds**: guest kernel and boot
   arguments, Firecracker boot time, the disk, pre-boot writes, guest init
   and sshd, host keys, entropy, and what to measure.
2. **Host boot and the EFI image**: time from power-on to `feniced` ready,
   compression, image size, built-in drivers, fenice-init steps, and what
   delays boot.
3. **Guest runtime speed**: block IO engine and cache, discard, virtio-net,
   TAP options, NAT and nftables, CPU and host kernel options, rate limiters.
4. **Host overhead per VM**: memory and CPU of Firecracker and the jailer,
   seccomp, dnsmasq, logs, `feniced` (Go), metrics.

Every item must keep the security goals of THREAT_MODEL.md. Every item says
how to measure its gain, because the project rule is that every hardening
or tuning item needs a test that shows it works (ADR 0011).

Left out on purpose, because `docs/research/vm-density-and-overcommit.md`
covers them: snapshots and suspend (its section 1), sharing cores versus
pinning (section 2 and ADR 0010), memory overcommit, the balloon, KSM, swap
and huge pages for overcommit (section 3), and disk overcommit (section 4).

Facts were checked in these sources, all at the pinned versions:

- Firecracker and the jailer: the `v1.18.0` tag (source tarball) and the
  `firecracker-v1.18.0-x86_64.tgz` release (published 2026-11-09, SHA-256
  `1ac8eec8...623cd`, the same as the release's own sum file).
- Linux: the 6.18.67 stable tree (the Host kernel). Some files were first
  read from the `gregkh/linux` GitHub mirror at tag `v6.18.67`. Later
  (#175) every cited file was downloaded again from git.kernel.org at
  `v6.18.67`, and all 55 files were the same, byte for byte. Five line
  ranges were then corrected.
- Buildroot 2026.11 (tarball hash `55ca95e9...d616`, the one in the
  Makefile), with dnsmasq 2.93 and nftables 1.1.7 (hashes match Buildroot's
  `.hash` files).
- Debian 13 (13.8) packages: openssh `1:10.0p1-7+deb13u4`, systemd
  `257.13-1~deb13u1`, e2fsprogs `1.47.2-3+b12`, ifupdown `0.8.44+deb13u1`,
  dhcpcd `1:10.1.0-11+deb13u5`, mmdebstrap `1.5.7-1+deb13u1`. Versions and
  priorities come from the trixie `main/binary-amd64/Packages` file, and
  each downloaded file matched its SHA-256 in that file or in its `.dsc`.
- e2fsprogs 1.47.2, the upstream version in Debian 13. Line numbers are
  for the upstream tarball. Debian's patches change `mke2fs.c` only for
  `-O verity` and `-E desc_size`, not the code read here.
- The Go GC guide.

Numbers marked "estimate" are not measured. Nothing in this note was
measured on the laptop.

## Summary

The 5-second target is reachable, and most of the time is in places
fenice controls. Firecracker itself is fast: the VMM starts in about 12 ms
and a minimal guest reaches `/sbin/init` in at most 125 ms on the
Firecracker CI machine. The risk is the guest's userspace: Debian's first
boot generates SSH host keys, and the guest prints its boot messages one
byte at a time through an emulated serial port.

The main findings:

- **Debian 13 generates host keys on the first boot.**
  `sshd-keygen.service` runs `ssh-keygen -A` when systemd sees a first boot,
  before `ssh.service`. It creates every missing key type, RSA included.
  A first boot is a boot where `/etc/machine-id` is missing or says
  `uninitialized`. So the pre-boot step should write a fresh
  `/etc/machine-id` together with the host key, and the base image should
  mask `sshd-keygen.service`.
- **The guest's console costs a VM exit per byte.** The serial port is an
  emulated 8250 at I/O port 0x3f8, handled in the Firecracker process. Add
  `quiet` to the guest command line, and keep `console=ttyS0` for
  `fenice console`, with Firecracker's serial rate limiter on.
- **The guest kernel does not need DHCP.** A complete `ip=` argument that
  names `eth0` and `off` costs about 10 ms in the kernel. The kernel also
  writes the DNS server to `/proc/net/pnp` in `resolv.conf` format.
- **A fresh ext4 can write hundreds of MiB after its first boot.** With
  lazy inode table init, the guest kernel zeroes the inode tables in the
  background. Firecracker has no write-zeroes command, so the guest writes
  real zero blocks, and XFS allocates real blocks for each clone. Lazy init
  is the `mke2fs` default, and `resize2fs` on the Host is lazy too, because
  the Host kernel has ext4. Build the base image with `lazy_itable_init=0`,
  run `resize2fs` with `RESIZE2FS_FORCE_ITABLE_INIT=1`, and check both with
  `dumpe2fs`.
- **The Host zeroes all of its RAM at boot**, because `init_on_free` is on.
  Without `CONFIG_DEFERRED_STRUCT_PAGE_INIT`, one CPU does it for all 31 GB.
  With the option, the kernel does it on every CPU of the node in parallel,
  and the security of `init_on_free` stays the same.
- **The Host image is compressed twice by default.** Buildroot picks gzip
  for the kernel, and the kernel's default for a built-in initramfs is gzip
  too. Use no compression for the initramfs and zstd (or lz4) for the
  kernel.
- **The jailer copies the Firecracker binary (3.7 MiB) into every jail.**
  This is on purpose: VMs must not share its memory. If the jails sit on the
  Host's root tmpfs, about 17 VMs fill the 64 MiB headroom of that tmpfs.
  Put the jails on the XFS data partition.
- **Firecracker gives each VM one queue pair and one emulation thread** for
  all its devices. Network and disk of one VM share that thread. There is
  no multi-queue TAP and no vhost. This is a security choice; keep it.
- **Two things that look fast are bad trades here.** The `Async` block
  engine needs io_uring, which the Host kernel does not have, and it is a
  developer preview. nftables flowtables bypass the forward chain for
  flows already offloaded, so `fenice kill` and the egress allowlist would
  need extra work to cut them, for little gain behind a 1 Gbit/s USB
  adapter.
- **Logging can block or flood.** dnsmasq that logs to a file or a pipe
  blocks when the reader is slow. The nftables `log` statement without
  `group` prints through the kernel log, also to the console. Send
  connection logs with `log group` (NFLOG) to `feniced`, and DNS logs to a
  syslog socket with `--log-async`.

The ranked list of changes is at the end.

## 0. What to measure, and how

Every recommendation below names a number. These are the tools.

**VM create to SSH.** Take timestamps in `feniced` at each step, and print
them with the result of `fenice create`:

```
t0 request received        (feniced, Connect handler)
t1 disk cloned and written (after FICLONE and the debugfs batch)
t2 network ready           (netns, TAP, nft transaction, dnsmasq)
t3 jailer started          (exec)
t4 InstanceStart returned  (Firecracker API)
t5 TCP port 22 accepts     (connect from the VM's network namespace)
t6 SSH banner read         ("SSH-2.0-OpenSSH_10.0p2 Debian-...")
```

Inside the guest, `systemd-analyze` prints kernel and userspace time, and
`systemd-analyze critical-chain ssh.service` and `systemd-analyze blame`
show which units are on the path to sshd. Firecracker's own boot time test
records the same three numbers ("time_to_ssh_up", "systemd_kernel",
"systemd_userspace") (`tests/integration_tests/performance/test_boottime.py`
lines 236 to 263). Firecracker also has a `--boot-timer` flag that logs
"Guest-boot-time" when the guest writes a magic value to an MMIO address
(`src/firecracker/src/main.rs` lines 247 to 250), but that needs `/dev/mem`
in the guest, so the host-side timestamps above are simpler.

A test in CI or on the test VM can create 10 VMs in a row and fail when the
95th percentile of `t6 - t0` is over 5 s. The milestone 8 test runs the same
on the laptop.

**Host boot.** Three clocks cover the whole boot:

- The firmware's own record. With `CONFIG_ACPI_FPDT=y`,
  `/sys/firmware/acpi/fpdt/boot/` has `firmware_start_ns`,
  `bootloader_load_ns` and `bootloader_launch_ns`
  (`Documentation/ABI/testing/sysfs-firmware-acpi` lines 1 to 26;
  `drivers/acpi/Kconfig` lines 96 to 102). On fenice the "boot loader" is
  the EFI file itself, so `bootloader_launch_ns - bootloader_load_ns` is the
  time the firmware takes to read the image. That is the number that image
  size changes. The file is read-only data about the firmware; fenice-init
  can print it on the console.
- Kernel timestamps. `CONFIG_PRINTK_TIME=y` is in the x86 default config
  (`arch/x86/configs/x86_64_defconfig` line 262). On a debug build,
  `initcall_debug` on the command line prints every initcall and its time
  (`Documentation/admin-guide/kernel-parameters.txt` line 2409).
- fenice-init's own steps. fenice-init should print the uptime
  (`/proc/uptime`) on each step line and on the health line, for example
  `fenice: HEALTHY ... up=2.41s`. Then `make test` can fail when a change
  makes the boot slower than a set limit.

**Guest runtime.** `fio` for the disk and `iperf3` for the network, inside
the VM, with the host side measured by the VM's cgroup (`cpu.stat`
`usage_usec`, `memory.current`, `memory.stat`). Firecracker's own numbers
come from the same tools (`docs/network-performance.md` lines 16 to 34).

**Host overhead.** For each VM, `memory.current` and `memory.stat` of its
cgroup, `/proc/<pid>/smaps_rollup` of the Firecracker process (Pss), and
`cpu.stat` of the cgroup while the guest is idle.

## 1. VM create to SSH in under 5 seconds

### The time budget

| Step | Estimate | Source |
|---|---|---|
| CLI to `feniced` (TLS, one request) | tens of ms | estimate |
| XFS reflink clone of the Base image | ms | estimate; cost follows the number of extents, not the size |
| Pre-boot writes, one `debugfs` run | 10 to 100 ms | estimate |
| netns, TAP, one nft transaction, dnsmasq start | 10 to 50 ms | estimate |
| jailer and Firecracker start | about 12 ms wall, 8 CPU ms | Firecracker `SPECIFICATION.md` lines 13 to 17 |
| Firecracker configuration and InstanceStart | a few ms | estimate |
| Guest kernel to `/sbin/init` | at most 125 ms for 1 vCPU and 128 MiB; more for 4 GiB | `SPECIFICATION.md` lines 37 to 43 |
| systemd to sshd listening | unknown; this is the big one | measure |
| SSH handshake from the Mac | about 0.1 s | estimate |

Firecracker's numbers come from an EC2 M5D.metal host with a minimal guest
and the serial console off (`SPECIFICATION.md` lines 8 to 12 and 37 to 43).
So the host side and the guest kernel should fit in well under one second.
Whether fenice meets 5 s depends mostly on Debian's userspace.

### Firecracker and the jailer

- The jailer copies the `--exec-file` into the jail on every start, "so the
  new process will not share memory with any other Firecracker process"
  (`docs/jailer.md` lines 120 and 121; `src/jailer/src/env.rs` lines 515 to
  545). The release binary is 3,921,872 bytes. Copying it costs a few ms
  (estimate) and 3.7 MiB per VM wherever the jail lives (see section 4).
- Firecracker can start from a JSON file with `--config-file` instead of
  about ten API calls. The jailer passes every argument after `--` to
  Firecracker (`docs/jailer.md` lines 101 to 107). The gain is a few ms
  at most (not measured). We configure through the API instead (#162):
  the config stays outside the jail, so Firecracker needs no file it can
  read after `pivot_root`; each PUT names the step that failed and its
  `fault_message`, where a bad config file makes Firecracker panic; and
  "InstanceStart returned" (t4) is a time we can measure. feniced needs
  the API anyway, for stop, pause and snapshot load.
- The Firecracker docs describe a boot time regression on Linux 6.1: the
  `kvm-nx-lpage-recovery` thread was created inside `KVM_CREATE_VM` and moved
  between cgroups, which was slow (`docs/prod-host-setup.md` lines 389 to
  423). In 6.18 the thread is a `vhost_task` started on the first `KVM_RUN`,
  not in `KVM_CREATE_VM` (`arch/x86/kvm/mmu/mmu.c` lines 7828 to 7855;
  `arch/x86/kvm/x86.c` line 11538). So the regression should not apply.
  The suggested fixes have costs: `favordynmods` makes every fork and exit
  more expensive (`Documentation/admin-guide/cgroup-v2.rst` lines 193 to
  199), and `kvm.nx_huge_pages=never` turns off a mitigation (see section 3).
  Do neither unless `t3` to `t4` is measured as slow.

### Guest kernel: format and config

- Firecracker loads an uncompressed ELF `vmlinux` first and falls back to a
  `bzImage` (`src/vmm/src/arch/x86_64/mod.rs` lines 491 to 560). `bzImage`
  support is new in 1.17.0 (`CHANGELOG.md` line 36). An ELF with a PVH note
  boots through the PVH entry point (`docs/pvh.md` lines 3 to 11), and the
  CI config has `CONFIG_PVH=y` (`microvm-kernel-ci-x86_64-6.18.config` line
  360).
- A `bzImage` decompresses itself inside the guest on every boot (gzip in
  the CI config, line 45). A `vmlinux` skips that, but it is several times
  larger, and the guest kernel ships inside the Host image (PLAN.md section
  7), so it costs Host RAM. Measure both: guest kernel time from
  `systemd-analyze`, and the file size.
- The CI config is already small. It has no modules at all (no `=m` line),
  `CONFIG_IP_PNP=y` and `CONFIG_IP_PNP_DHCP=y` (lines 1166 and 1167),
  `CONFIG_HW_RANDOM_VIRTIO=y` (line 2168), `CONFIG_DEFERRED_STRUCT_PAGE_INIT=y`
  (line 1074), and `CONFIG_DEBUG_INFO_NONE=y` (line 3507). So PLAN.md
  milestone 2's note about `CONFIG_IP_PNP` is already covered by the base
  config; keep a check so the Docker fragment cannot turn it off.

### Guest kernel command line

When `boot_args` is set, Firecracker uses it instead of its default line
(`src/vmm/src/vmm_config/boot_source.rs` lines 19, 20, 66 and 67). The
default is `reboot=k panic=1 nomodule 8250.nr_uarts=0 i8042.noaux
i8042.nomux i8042.dumbkbd swiotlb=noforce`; the i8042 arguments save boot
time (`docs/kernel-policy.md` lines 186 to 209). The boot time test adds
`i8042.nopnp` (`test_boottime.py` lines 18 to 21).

fenice needs the serial console for `fenice console`, so it cannot use
`8250.nr_uarts=0`. The cost of the console: the guest's 8250 driver writes
one byte per `OUT` instruction to port 0x3f8, and Firecracker handles each
one as an `IoOut` exit in the vCPU thread (`src/vmm/src/device_manager/legacy.rs`
line 45; `src/vmm/src/arch/x86_64/vcpu.rs` line 770). Every boot message is
paid for byte by byte. `quiet` stops most kernel messages ("Disable most log
messages", `kernel-parameters.txt` line 5440).

A line for one VM (example values):

```
console=ttyS0 quiet reboot=k panic=1 nomodule i8042.noaux i8042.nomux
i8042.dumbkbd swiotlb=noforce net.ifnames=0
ip=10.200.3.2::10.200.3.1:255.255.255.252:fowl:eth0:off:10.200.3.1
```

No `i8042.nopnp`: with it the i8042 driver cannot find its IRQ, and
`SendCtrlAltDel` does nothing (`docs/research/lab-verification.md` section 11).

The `ip=` fields are client, server, gateway, netmask, hostname, device,
autoconf and DNS server (`net/ipv4/ipconfig.c` lines 1756 to 1810).
Firecracker itself appends `root=/dev/vda rw` for the root drive and
`pci=off`, so the line leaves them out (`docs/research/guest-kernel-and-base-image.md`,
section 8). With
the address set and only one device, the kernel uses no DHCP or BOOTP
(lines 1525 to 1535). Its cost is a wait of 10 ms after opening the device
(`CONF_POST_OPEN`, lines 86 and 1521). virtio-net reports carrier at once
when the device does not offer `VIRTIO_NET_F_STATUS`
(`drivers/net/virtio_net.c` lines 7209 to 7216), and Firecracker does not
offer it (`src/vmm/src/devices/virtio/net/device.rs` lines 297 to 307). The
kernel writes the DNS server to `/proc/net/pnp` in `resolv.conf` format
(`ipconfig.c` lines 1335 to 1358), so a base image can have
`/etc/resolv.conf -> /proc/net/pnp` and need no per-VM `resolv.conf`.

**Does the Debian 13 image fight the `ip=` address?** No, not as Debian
installs it. fenice does not name an `mmdebstrap` variant yet (PLAN.md
only says "mmdebstrap script", and decision 31 lists packages). The
default variant is `debootstrap`, which is the same as `important`: all
`Essential: yes` packages plus every package with `Priority: required` or
`important` (mmdebstrap(1), "VARIANTS"). In Debian 13 that set has these
network packages:

| Package | Priority | What it does to `eth0` |
|---|---|---|
| `ifupdown` | important | Nothing. `networking.service` is enabled and runs `ifup -a`, but the `/etc/network/interfaces` that the package writes has only `source /etc/network/interfaces.d/*`, and that directory is empty. The udev rule acts only on `allow-hotplug` interfaces. |
| `dhcpcd-base` | important | Nothing. It ships the `dhcpcd` program and no systemd unit. |
| `systemd` (with `systemd-networkd`) | important | Nothing. Debian's install script enables only `getty@tty1`, `remote-fs.target` and `systemd-pstore`, not `systemd-networkd`. |
| `network-manager`, `systemd-resolved`, `netplan.io`, `isc-dhcp-client` | optional | Not installed. |

The `minbase` variant (`required` only) has none of these, not even
systemd, so its script must add `systemd-sysv` itself. With either
variant, the address that the kernel set from `ip=` stays as it is.

One case changes this: a first boot. On a first boot, systemd 257 enables
every unit that its preset files allow (`src/core/manager.c` lines 1988 to
2012, enable-only mode). Units with no preset rule are enabled too
(`src/shared/install.c` lines 3486 to 3488). Debian ships upstream's
`90-systemd.preset`, which says `enable systemd-networkd.service`,
`enable systemd-networkd-wait-online.service` and
`enable systemd-network-generator.service` (lines 26 to 28). The generator
turns the kernel's `ip=` into a `.network` file, so `systemd-networkd`
would set the same address, not a different one. But it is more work on
the way to sshd, and `systemd-networkd-wait-online` may wait for a link
that it does not manage. A boot is a first boot only when
`/etc/machine-id` is missing or says `uninitialized`; an empty file is not
a first boot (machine-id(5), "First Boot Semantics";
`src/core/main.c` lines 2359 to 2368). `mmdebstrap` leaves an empty
`/etc/machine-id` (`/usr/bin/mmdebstrap` lines 4216 to 4233), and the
pre-boot step writes a real one, so neither is a first boot.

Answered without a measurement: `net.ifnames=0` on the line above, or a
masked `99-default.link` in the Base image, keeps the name `eth0`, as
Firecracker CI and Kata do (`docs/research/guest-kernel-and-base-image.md`,
section 3.3).

Add `cryptomgr.notests selinux=0 audit=0`. This section said before not to
add `cryptomgr.notests` without a measurement; #163 made it. Six boots
each on the test VM, in turns, all with `quiet`: from `InstanceStart` to the
SSH banner 3.71 s without the three and 3.43 s with them (means). They skip
the crypto self-tests (`kernel-parameters.txt` line 1136), which the CI
config runs (`CONFIG_CRYPTO_SELFTESTS=y`), SELinux, for which Debian
installs no policy, and audit, for which `minbase` has no `auditd`. The
self-tests check the guest's own crypto code, and the guest is not a
security layer for the Host.

### The disk: clone, pre-boot writes, first boot of ext4

**Clone.** An XFS reflink clone shares the Base image's blocks, so its cost
does not grow with the image size (`vm-density-and-overcommit.md` section 4).
Measure it with `time` around the `FICLONE` call.

**Pre-boot writes.** PLAN.md milestone 4 writes the authorized key, the SSH
host key and the hostname into the fresh clone with `debugfs` or `e2tools`,
so the Host never mounts a guest file system. Each `debugfs` or `e2cp` run
opens the file system again. One `debugfs -w -f cmdfile` run executes a
whole list of commands and exits (`debugfs.8` lines 113 to 120). The
commands needed are `write`, `mkdir`, `symlink` and `set_inode_field` for
the mode and owner (lines 616, 661, 726 and 823). For example:

```
rm /etc/hostname
write /run/fenice/fowl/hostname /etc/hostname
rm /etc/machine-id
write /run/fenice/fowl/machine-id /etc/machine-id
write /run/fenice/fowl/ssh_host_ed25519_key /etc/ssh/ssh_host_ed25519_key
set_inode_field /etc/ssh/ssh_host_ed25519_key mode 0100600
write /run/fenice/fowl/authorized_keys /root/.ssh/authorized_keys
set_inode_field /root/.ssh/authorized_keys mode 0100600
```

This runs only on a fresh clone of a Base image that the Host built, so
`debugfs` parses data the Host trusts. Never run it on a disk that a guest
has used: then it would parse a file system that a hostile guest wrote.

**First boot of ext4.** `mke2fs` can leave the inode tables uninitialized
(`lazy_itable_init`), and then "the kernel [must] finish initializing the
file system in the background when the file system is first mounted"
(`mke2fs.8` lines 323 to 331). The guest kernel does that with
`sb_issue_zeroout()` and a flush per block group (`fs/ext4/ialloc.c` lines
1608 to 1616), with no flags (`include/linux/blkdev.h` lines 1270 to 1278).
Firecracker's block device offers no write-zeroes command: its features are
`BLK_SIZE`, `DISCARD`, `FLUSH`, `RO` and `TOPOLOGY`
(`src/vmm/src/devices/virtio/block/virtio/device.rs`). So the guest writes
real zero blocks, and with `Writeback` each flush is an `fsync` on the host
(section 3).

How much? With the default `inode_ratio = 16384` and `inode_size = 256`
(`misc/mke2fs.conf.in` lines 6 and 7), a 12 GiB file system has 786,432
inodes, so 192 MiB of inode tables. If the guest zeroes them, each clone
gets about 192 MiB of new blocks and the IO right after its first boot
(estimate from the defaults).

What `mke2fs` does when the option is absent (e2fsprogs 1.47.2,
`misc/mke2fs.c`):

- The default is lazy: `lazy_itable_init = 1` on any kernel from 2.6.37,
  or when `/sys/fs/ext4/features/lazy_itable_init` exists. Then
  `mke2fs.conf` may change it (lines 2489 to 2503). Debian's
  `mke2fs.conf` does not set it. The journal default is the other way:
  `lazy_journal_init` is 0 unless set (lines 2505 to 2507).
- There is one exception. If the target is a regular file of known size,
  `mke2fs` first "discards" it with `fallocate(PUNCH_HOLE)`, and for a
  regular file it trusts that the holes read as zeros
  (`lib/ext2fs/unix_io.c` lines 752 to 771 and 1340 to 1349). Then it
  sets `itable_zeroed` and marks every group `ITABLE_ZEROED`
  (`mke2fs.c` lines 3219 to 3231, and lines 439 to 443). The guest
  kernel then has nothing to zero. This does not happen when `mke2fs`
  creates the file itself (the size is then 0, lines 2083 to 2101), or
  with `-E nodiscard`.
- With `lazy_itable_init=0`, `mke2fs` zeroes the inode tables with
  `ext2fs_zero_blocks2()`, which on a regular file tries
  `fallocate(ZERO_RANGE)` and then `fallocate(PUNCH_HOLE)` before it
  writes zeros (`lib/ext2fs/mkjournal.c` lines 187 to 190;
  `unix_io.c` lines 1372 to 1389). So the build stays fast and the file
  stays sparse.

What `resize2fs` does with the groups it adds (`resize/resize2fs.c`):

- It is lazy when `/sys/fs/ext4/features/lazy_itable_init` exists on the
  machine that runs it, unless the environment has
  `RESIZE2FS_FORCE_ITABLE_INIT` (lines 940 to 943).
  `RESIZE2FS_FORCE_LAZY_ITABLE_INIT` forces lazy.
- When lazy, it marks the new groups `INODE_UNINIT` but not
  `ITABLE_ZEROED` (lines 964 to 971), and skips the zeroing (lines 1171
  to 1179). The guest kernel then zeroes those groups after its first
  boot.
- When not lazy, it zeroes each new inode table with
  `ext2fs_zero_blocks2()` (lines 1199 to 1206), so with `fallocate` on a
  regular file.
- The Host kernel has ext4: `CONFIG_EXT4_FS=y` is in `x86_64_defconfig`
  (line 233), which both Boards use, and fenice's fragments do not turn
  it off. ext4 creates `/sys/fs/ext4/features/lazy_itable_init` at init
  (`fs/ext4/sysfs.c` lines 317, 337 and 616 to 632). So `resize2fs` on
  the Host is lazy by default.

**This changes the recommendation.** Growing a clone on the Host with a
plain `resize2fs` leaves the new groups to the guest, so most of the 192
MiB comes back. The fix:

```
mkfs.ext4 -E lazy_itable_init=0,lazy_journal_init=0 base.img   # Base image
RESIZE2FS_FORCE_ITABLE_INIT=1 resize2fs clone.img 12G           # each clone
```

`feniced` runs `resize2fs` with a fixed environment, so it can set the
variable. Measure: `dumpe2fs -h` and `dumpe2fs | grep -c ITABLE_ZEROED` on
a fresh clone (it must equal the group count), and `du` of the clone file
before and one minute after the first boot. Not checked: how much space
XFS gives a reflinked file for `fallocate(ZERO_RANGE)`; the `du` check
shows it.

### Guest userspace: systemd and sshd

PLAN.md decision 31 picks minimal Debian 13 with systemd. Keep systemd:
`unattended-upgrades` and the `fstrim` timer are systemd timers, and Docker
expects it. A smaller init would save time but would be a second guest
design to secure. Tune what systemd starts instead.

Facts from Debian 13's `openssh` package (`1:10.0p1-7+deb13u4`):

- `ssh.service` is enabled; `ssh.socket` is installed but not enabled
  (`debian/rules` lines 209 to 213). `ssh.service` runs `sshd -t` first
  (`ExecStartPre`, `debian/systemd/ssh.service` line 9) and is
  `Type=notify` (line 16), so systemd counts sshd as started only when it
  listens.
- `sshd-keygen.service` runs `ssh-keygen -A` with `ConditionFirstBoot=yes`
  and `Before=ssh.service` (`debian/systemd/sshd-keygen.service` lines 1 to
  14). `ssh-keygen -A` creates every missing key type, RSA included.
- The package's install script also creates RSA, ECDSA and Ed25519 host
  keys (`debian/openssh-server.postinst` lines 27 to 55 and 99). The Base
  image build must delete them; otherwise every VM has the same host keys.

Facts from systemd 257:

- A first boot is a boot where `/etc/machine-id` is missing or contains
  `uninitialized` (machine-id(5), "First Boot Semantics"). An empty file
  is not a first boot: systemd then mounts a random transient id over it
  and writes that id to disk later (same section; `src/core/main.c` lines
  2359 to 2368).
- On a first boot, systemd initializes the machine id and "preset[s] all
  units, enabling or disabling them according to the systemd.preset(5)
  settings" (systemd.unit(5), `ConditionFirstBoot=`).

So a clone with a missing `/etc/machine-id`, or one that says
`uninitialized`, has a "first boot": presets run (which also enables
`systemd-networkd`, see "Guest kernel command line"), and
`sshd-keygen.service` makes an RSA key before sshd may start. An empty
`/etc/machine-id` does not do this. `mmdebstrap` leaves exactly that empty
file in the image (`/usr/bin/mmdebstrap` lines 4216 to 4233), so the plan
from `docs/research/similar-projects.md` to empty the file would give each
VM its own id without a first boot. (An earlier version of this note said
the opposite; that was wrong.) Writing a fresh random machine id (32 hex
characters) in the pre-boot step is still better: the Host knows the id,
the first boot is a normal boot, and no transient id must be written back
to disk. In the Base image, also mask `sshd-keygen.service` and set
`HostKey /etc/ssh/ssh_host_ed25519_key` in an `sshd_config.d` file, so sshd
looks for no other key. The Host makes the Ed25519 key in Go
(`crypto/ed25519`), which takes microseconds.

Other units to check with `systemd-analyze critical-chain ssh.service`:
anything that waits for the network (the address comes from the kernel, so
no network manager is needed in the guest), `systemd-timesyncd` (the
density note proposes chrony with the PTP clock instead), and
`e2scrub_reap.service`, which Firecracker's own CI image disables together
with resolved, timesyncd and all timers (`resources/rootfs/setup-ubuntu-ci.sh`
lines 45 to 57). fenice should not copy that list blindly: the timers for
`unattended-upgrades` and `fstrim` are wanted (PLAN.md section 7). Timers
do not block boot; they only add load after it.

### Entropy

- The guest kernel trusts RDRAND by default (`trust_cpu = true`,
  `drivers/char/random.c` line 813). In `random_init_early()` it fills the
  pool from RDSEED or RDRAND and credits those bits when `trust_cpu` is set
  (lines 857 to 892).
- Firecracker passes RDRAND to the guest. It starts from KVM's
  `KVM_GET_SUPPORTED_CPUID` (`src/vmm/src/arch/x86_64/kvm.rs` lines 55 to
  57; `arch/x86_64/mod.rs` lines 206 and 207), and KVM reports RDRAND
  (leaf 1 ECX bit 30) and RDSEED (leaf 7 EBX bit 18) when the host CPU has
  them (`arch/x86/kvm/cpuid.c` lines 833, 868, 904 and 921). Firecracker's
  CPUID normalization changes leaf 1 ECX bits 15, 24 and 31 only, and leaf
  7 EBX bits 6 and 13 only (`src/vmm/src/cpu_config/x86_64/cpuid/normalize.rs`
  lines 244 to 252; `cpuid/intel/normalize.rs` lines 194 and 195;
  `cpuid/amd/normalize.rs` changes neither). So without a CPU template the
  guest gets both RDRAND and RDSEED from the i7-9850H.
- The static CPU templates (C3, T2, T2S, T2CL, T2A) keep RDRAND (bit 30
  is outside their leaf 1 ECX filter) but clear RDSEED (bit 18 is in
  their leaf 7 EBX filter with value 0), for example
  `static_cpu_templates/t2s.rs` lines 55 to 58 and 109 to 112. fenice
  plans no CPU template. With a template, RDRAND alone still credits the
  pool. So the guest's random number generator should be ready early
  without help.
- Firecracker's boot time test still adds the virtio-rng device "to keep
  the guest from blocking on crng init" (`test_boottime.py` lines 127 and
  128). The device is backed by aws-lc on the host and takes an optional
  rate limiter (`docs/entropy.md` lines 18 to 20 and 56 to 64).
- Add the entropy device with a rate limiter, for example 64 KiB/s. The
  limiter bounds the host CPU a guest can spend through `/dev/hwrng`.
  Measure: the time of "crng init done" in the guest's `dmesg`.

### Do

- Measure `t0` to `t6` on every `fenice create` and fail a test above 5 s.
- Write all per-VM files, including a fresh `/etc/machine-id`, in one
  `debugfs -f` run on the fresh clone.
- Mask `sshd-keygen.service`, delete the package's host keys, and point
  sshd at the one Ed25519 key.
- Give the guest a complete `ip=` with `eth0` and `off`, `quiet`, and the
  i8042 arguments. Keep `console=ttyS0`.
- Build the Base image with `lazy_itable_init=0,lazy_journal_init=0`, and
  grow the clone before its first boot with
  `RESIZE2FS_FORCE_ITABLE_INIT=1 resize2fs`.
- Check in a fresh VM that nothing in the Base image changes the address
  that `ip=` set.
- Add the virtio-rng device with a rate limiter.
- Configure Firecracker through its API, not `--config-file`: the config
  stays outside the jail, each step reports its own error, and
  "InstanceStart returned" is a time we can measure (#162).

### Do not

- Do not remove the serial console to save time; use `quiet` and the rate
  limiter instead.
- Do not delete `/etc/machine-id` in clones or write `uninitialized` to it.
- Do not run `debugfs`, `e2fsck` or `resize2fs` on a disk a guest has used.
- Do not add `favordynmods` or
  `kvm.nx_huge_pages=never` for boot time without a measurement that shows
  the need (and see section 3 for `nx_huge_pages`).

## 2. Host boot and the EFI image

### What happens from power-on

1. Firmware POST. Out of fenice's control, except firmware settings.
2. The firmware reads the EFI file from the ESP and starts it. Bigger
   file, longer read. FPDT shows this time.
3. The kernel decompresses itself, initializes memory (and zeroes it, see
   below), probes devices, and unpacks the initramfs.
4. fenice-init stage 1 raises the clock, copies the initramfs to a tmpfs and
   switches to it (decision 3). Stage 2 mounts, writes sysctls, runs the
   proofs, brings up the uplink, and starts SNTP (`cmd/fenice-init/main.go`).
5. `feniced` starts (milestone 3) and starts the autostart VMs.

### Kernel and initramfs compression

- Buildroot chooses the kernel compression in its own menu, and forces the
  kernel option to match: `LINUX_KCONFIG_FIXUP_CMDS` enables the chosen
  `CONFIG_KERNEL_*` and disables the others (`linux/linux.mk` lines 110 to
  116 and 437 to 444; `linux/Config.in` lines 377 to 406). The first choice,
  gzip, is the default. So setting `CONFIG_KERNEL_ZSTD=y` in a kernel
  fragment does nothing; set `BR2_LINUX_KERNEL_ZSTD=y` in the defconfig.
- Buildroot links `rootfs.cpio` into the kernel with
  `CONFIG_INITRAMFS_SOURCE`, and "the default rootfs compression set in the
  kernel configuration is used" (`fs/initramfs/Config.in` lines 1 to 14;
  `linux/linux.mk` lines 416 to 422).
- In the kernel, the "Built-in initramfs compression mode" choice has no
  `default` line, so Kconfig takes the first entry, gzip, although the help
  says "If in doubt, select 'None'" (`usr/Kconfig` lines 111 to 133). For a
  file ending in `.cpio`, the kernel compresses it with that choice
  (`usr/Makefile` lines 6 to 13, 30 to 34, 80 and 81). Then the whole kernel
  image, with the compressed initramfs inside, is compressed again
  (`arch/x86/boot/compressed/Makefile` lines 136 to 157). The help for
  "None" says the initramfs "will be compressed at a later stage anyways
  along with the rest of the kernel" (`usr/Kconfig`, `INITRAMFS_COMPRESSION_NONE`).
- The kernel's own help on the methods: gzip is "a good balance"; zstd
  "will compress better than GZIP and decompress around the same speed as
  LZO, but slower than LZ4"; LZ4 is the fastest to decompress and about 8%
  bigger than LZO (`init/Kconfig` lines 345 to 420). The help gives no
  numbers in ms.
- The initramfs is unpacked in the background while drivers probe
  (`initramfs_async=1` by default, `kernel-parameters.txt` lines 2417 to
  2427; `init/initramfs.c` lines 594 to 599 and 782 to 788). It still has
  to finish before `/init` runs.

So: `CONFIG_INITRAMFS_COMPRESSION_NONE=y` and `BR2_LINUX_KERNEL_ZSTD=y`.
The initramfs is decompressed once, by the faster code. Try lz4 too: the
file is bigger, but it decompresses faster; which wins depends on how fast
the Dell firmware reads the ESP. Measure both with FPDT (firmware read) and
the kernel timestamps (decompression and unpack), and add the image size to
the build output. Security does not change; the file is checked and signed
as a whole (decision 21).

### Image size

What goes into the image is the bigger lever. The biggest items today and
later: the Go programs (`fenice-init`, `feniced` with SQLite and Connect,
and `restic` in milestone 6), the guest kernel (section 1), Firecracker
(3,921,872 bytes) and the jailer (2,243,040 bytes, release tarball). Buildroot
strips target binaries by default (`BR2_STRIP_strip`, `Config.in` lines 500
to 509), and the Go package infrastructure builds with `-trimpath`
(`package/pkg-golang.mk` line 53). A CI step that prints the size of each
file in the initramfs, and fails above a budget, keeps the size from
growing unseen.

Every byte of the initramfs is in RAM three times for a short time during
boot: in the kernel image, in rootfs after unpacking, and in the tmpfs after
fenice-init's copy. Then the first two are freed: the kernel frees its init memory, and
fenice-init deletes the old rootfs files when it switches root
(`internal/boot/switch.go`). After boot, the tmpfs copy stays: the
whole image costs RAM for as long as the Host runs.

### Zeroing memory at boot

The Host has `CONFIG_INIT_ON_FREE_DEFAULT_ON=y` (`os/kernel/hardening.config`).
The kernel then prints "mem auto-init: clearing system memory may take some
time..." (`mm/mm_init.c` lines 2637 to 2641), because every page freed to the
page allocator at boot goes through `__free_pages_core()` to
`__free_pages_prepare()`, which zeroes it (`mm/page_alloc.c` lines 1372,
1486, 1487, 1647 and 1695). Without `CONFIG_DEFERRED_STRUCT_PAGE_INIT`, which
is off on the Host (`docs/research/kernel-hardening-review.md` section 6),
one CPU does this for all 31 GB.

With `CONFIG_DEFERRED_STRUCT_PAGE_INIT=y`, the kernel initializes a part of
memory early and "the rest in parallel" (`mm/Kconfig` lines 1063 to 1077).
The `pgdatinit` thread splits the work with `padata_do_multithreaded()`
over as many threads as the node has CPUs, and it frees, so zeroes, the
pages there (`mm/mm_init.c` lines 2139 to 2192). The kernel waits for it
before it starts `/init` (`page_alloc_init_late()`, lines 2342 to 2356), and
prints "node 0 deferred pages initialised in N ms" (line 2192).

This keeps `init_on_free` exactly as it is; only the work is spread over
12 threads. The gain is probably seconds on 31 GB (estimate: one core
zeroes memory at a few GB/s). Measure: the time between "mem auto-init" and
the next lines in `dmesg`, and the "deferred pages initialised" line, on
the laptop and on the test VM (3 GB, so a small gain there). Add the option
to `os/kernel/rules.txt` as a required `y`.

### Console output

- The 8250 serial console in 6.18 is a legacy console, not an nbcon console
  (no `nbcon` or `write_atomic` in `drivers/tty/serial/8250/8250_core.c`
  or `8250_port.c`). In 6.18, without `CONFIG_PREEMPT_RT`, a legacy
  console prints in the context of the code that calls `printk()`
  (`kernel/printk/`):
  - `vprintk_emit()` stores the message, and then, when the flush type is
    `legacy_direct`, disables preemption, takes the console lock with
    `console_trylock_spinning()` and prints all pending records in
    `console_unlock()` (`printk.c` lines 2391 to 2432 and 3360 to 3368).
  - `legacy_direct` is the normal case. The flush type is `legacy_offload`
    only when `is_printk_legacy_deferred()` is true: in an NMI, in a printk
    safe section, while holding the printk CPU lock, or always under
    PREEMPT_RT (`internal.h` lines 239 to 259; `printk_safe.c` lines 59 to
    73). Messages from the scheduler (`LOGLEVEL_SCHED`) are offloaded too
    (`printk.c` lines 2393 to 2398).
  - An offloaded flush runs from an irq_work, so in interrupt context on
    the same CPU, not in a thread (`printk.c` lines 4587 to 4601).
  - If another context holds the console lock, that context prints the
    message when it unlocks, or the new caller spins and takes over the
    printing (`console_trylock_spinning()`, from line 1978).
  - A legacy printing kthread (`pr/legacy`) exists only when
    `force_legacy_kthread()` is true, and that is only under
    `CONFIG_PREEMPT_RT` (`internal.h` lines 24 to 35; `printk.c` lines
    3770 to 3789). Neither the Host config (`x86_64_defconfig` has
    `CONFIG_PREEMPT_VOLUNTARY=y`, line 7) nor Firecracker's guest CI config
    (`# CONFIG_PREEMPT_RT is not set`, line 131) has it.

  So the task that calls `printk()` (or the interrupt right after it) pays
  for every byte on the serial port. At 115200 baud a real UART sends about 11.5 KB/s, so 50 KB of boot
  messages would take about 4 s (arithmetic). QEMU does not slow its
  emulated UART like that, so `make test` will not show this cost.
- Firecracker recommends `quiet loglevel=1` on the host command line,
  because console logging slowed a snapshot restore from 3 ms to 8.5 ms in
  their tests (`docs/prod-host-setup.md` lines 56 to 67).
- The Dell has no serial port, and its console is not settled
  (`os/board/dell-precision-5540/linux.config`). A framebuffer console also
  costs time per line (not measured).

So: add `quiet` to the built-in line of the Dell Board, and to `qemu-test`
once the boot test no longer needs the kernel lines. fenice-init writes the
health line to `/dev/console` itself, not through `printk`, so `quiet` does
not hide it. Errors at `KERN_ERR` and above still print with `quiet`
(it sets the console log level to 4). Measure: boot time to `HEALTHY` with
and without `quiet` on the laptop.

### Device probe and built-in drivers

- The Host has no modules (`# CONFIG_MODULES is not set`, ADR 0009), so
  every driver is built in and probes at boot. Generated Boards keep the
  list to the drivers the machine needs, which is also the fastest list.
- Built-in drivers probe one after another unless they ask for async
  probing. `driver_async_probe=<names>` lets chosen drivers probe in
  parallel (`kernel-parameters.txt` lines 1369 to 1374). fenice finds its
  devices by name pattern and label after boot (decision 4), so the order
  does not matter. Try it for slow drivers only after `initcall_debug`
  shows which ones are slow.
- Firmware for the USB adapter (`rtl_nic/rtl8153a-3.fw`) must be built in
  with `CONFIG_EXTRA_FIRMWARE`, like the microcode. Keep
  `CONFIG_FW_LOADER_USER_HELPER` off: its fallback waits for user space
  that does not exist (`drivers/base/firmware_loader/Kconfig` lines 94 to
  116).

### fenice-init steps

- **Carrier.** `waitForUplink` checks carrier once a second
  (`internal/boot/uplink.go` line 146). A netlink subscription to link
  changes (`RTNLGRP_LINK`) would react at once and save up to 1 s on the way
  to a reachable Host. The USB adapter's link negotiation itself takes time
  that fenice cannot change.
- **DHCP** waits 4 s for an offer before it tries again (`uplink.go` lines
  155 to 171). That only matters when the first offer is lost.
- **SNTP.** `feniced` does not need to wait for SNTP. Its TLS uses pinned
  keys with nothing that expires (decision 19), and the clock floor already
  holds before the first line. VMs also do not need the Host's SNTP.
- **Proofs.** fenice-init runs 45 proofs one after another, many in a child
  process with a 10 s timeout each (`internal/hardening/run.go` from line
  52; `internal/hardening/judge.go` line 20). They run in parallel with the
  uplink, so they are on the critical path only if `feniced` waits for
  `hardening=ok`. Print the time the proofs took on the console. Parallel
  children (for example 4 at a time) would cut it, but only do that if the
  number is large; some proofs may depend on global state.
- **What `feniced` should wait for.** Waiting for the sysctls and the
  nftables ruleset is a must: a VM must never run before its network rules
  exist. Whether VMs may start before the proofs pass is a security choice
  for milestone 3. Recommended: `feniced` may load its state, open its port
  and prepare clones while the proofs run, but starts VMs only after
  `hardening=ok`. If the proofs fail, the Host is weaker than designed, and
  starting hostile guests on it is the wrong default.
- **Entropy.** The EFI stub passes a seed from `EFI_RNG_PROTOCOL`, and the
  kernel trusts RDRAND, so `getrandom` does not block for long
  (`docs/research/init-process-design.md`, "Random numbers"). Nothing to do.
  Measure: the "crng init done" line in `dmesg`.

### Do

- Set `BR2_LINUX_KERNEL_ZSTD=y` (or LZ4 after measuring) and
  `CONFIG_INITRAMFS_COMPRESSION_NONE=y`.
- Turn on `CONFIG_DEFERRED_STRUCT_PAGE_INIT` and keep `init_on_free`.
- Add `quiet` to the Dell Board's built-in command line.
- Turn on `CONFIG_ACPI_FPDT`, print the FPDT times and the uptime of each
  fenice-init step, and keep a boot time budget in `make test`.
- Watch carrier with netlink instead of a 1 s poll.
- Keep an image size budget in CI.

### Do not

- Do not turn `init_on_free` off for boot time. Talos does it for speed
  (`docs/research/kernel-hardening-review.md` section 7), but it is a
  hardening item with a proof.
- Do not make `feniced` wait for SNTP.
- Do not start VMs before the network rules are loaded.

## 3. Guest runtime speed

### Block device

Facts:

- Firecracker's `Sync` engine uses blocking `read`, `write` and `fsync`
  calls; `Async` uses io_uring and is a developer preview
  (`docs/block.md` lines 32 to 34 and 84 to 92). Developer preview features
  "should not be used in production" and may get no security fixes
  (`docs/RELEASE_POLICY.md` lines 143 to 145). The io_uring workers can run
  outside the VM's cgroup and can exhaust PIDs
  (`docs/api_requests/block-io-engine.md` lines 116 to 149). The Host kernel
  has no io_uring at all (`# CONFIG_IO_URING is not set`,
  `os/kernel/hardening.config`), so `Async` would fail anyway.
- `Unsafe` (the default) ignores guest flushes. `Writeback` turns each
  guest flush into an `fsync` of the backing file (`docs/block.md` lines 74
  to 80). In code it is `sync_all()`, so `fsync`, not `fdatasync`
  (`src/vmm/src/devices/virtio/block/virtio/io/sync_io.rs` lines 127 to
  131). Firecracker says `Writeback` costs boot time and latency
  (`docs/api_requests/block-caching.md` lines 42 to 48). PLAN.md needs it:
  "no lost writes that the guest had flushed" after a power cut, and the
  laptop has no battery (section 8).
- The backing file is opened with plain read and write flags, without
  `O_DIRECT` (`device.rs` lines 71 to 76). So every block the guest reads is
  cached twice: once in the guest's page cache and once in the Host's page
  cache. The Host's copy is charged to the VM's cgroup and can be
  reclaimed. Reflink clones are separate inodes, so ten VMs cloned from one
  Base image do not share host page cache either (how the page cache works:
  one cache per inode).
- Discard is off by default, and works only for writable `Sync` drives; for
  a file it punches holes (`docs/api_requests/block-discard.md` lines 10 to
  20).
- `blk_size` sets the logical block size the guest sees; the default is 512
  bytes for a file, and 4096 "forces the guest to submit all reads and
  writes aligned to that size" (`docs/block.md` lines 129 to 152).
- The whole stack is rated at "up to 1 GiB/s storage throughput" on one
  host core (`SPECIFICATION.md` line 55). Device emulation for all devices
  of a VM runs in one VMM thread (`docs/design.md` lines 72 to 79), so heavy
  disk IO and heavy network IO of one VM compete for that thread.

What fenice should do:

- Keep `Sync`, `Writeback` and `"discard": true` (PLAN.md must have 10).
- Keep periodic `fstrim` in the guest (the Debian timer), not the ext4
  `discard` mount option. ext4's online discard is off by default
  (`Documentation/admin-guide/ext4.rst` lines 343 to 347); with it, every
  delete would become a hole punch on the Host.
- Consider `noatime` in the guest's `/etc/fstab`: fewer metadata writes, so
  fewer copy-on-write blocks in the clone. Measure: Firecracker's block
  `write_bytes` metric over a day of work.
- Try `"blk_size": 4096` with `fio` (4 KiB random writes and 1 MiB
  sequential). Keep it only if it helps. The Base image's ext4 uses 4 KiB
  blocks already (`misc/mke2fs.conf.in` line 5).
- Count host page cache in the memory budget of a VM: `memory.stat` `file`
  of the VM's cgroup shows it. The density note's margin above guest memory
  is where it lives.

### Network device

Facts:

- Firecracker opens the TAP with `IFF_TAP | IFF_NO_PI | IFF_VNET_HDR`, and no
  `IFF_MULTI_QUEUE` (`src/vmm/src/devices/virtio/net/tap.rs` lines 138 to
  142). The device has one RX and one TX queue (`net/mod.rs` line 13).
- The kernel refuses to attach to an existing TAP when `IFF_MULTI_QUEUE`
  differs (`drivers/net/tun.c` lines 2810 to 2812). So `feniced` must create
  the TAP without multi-queue, or Firecracker cannot open it.
- Firecracker offers checksum offload, TSO4, TSO6, UFO and mergeable RX
  buffers to the guest by default, and sets the matching TAP offloads
  (`net/device.rs` lines 297 to 307 and 835 to 854). Nothing to turn on.
- The MTU can be advertised with the `mtu` field (from 1.16;
  `CHANGELOG.md` lines 201 to 203). Leave it unset: the uplink has a 1500
  byte MTU.
- Firecracker measured 25 Gbit/s for one VM with one emulation thread fully
  busy, on a server, and 0.06 ms of added latency
  (`docs/network-performance.md` lines 10 to 14 and 38 to 39).
- The PCI transport "typically achieves higher throughput and lower latency
  for VirtIO devices" (`docs/kernel-policy.md` lines 158 to 163), with
  `--enable-pci` (added in 1.13.0, `CHANGELOG.md` lines 421 to 426). It
  also adds PCI emulation that a guest can reach.
- In 1.18 the PCI transport is not marked as a developer preview. The
  release policy says a feature is in developer preview when the roadmap
  or the release notes mark it (`docs/RELEASE_POLICY.md` lines 136 to 141).
  The 1.13.0 entry that adds PCI has no such mark (`CHANGELOG.md` lines
  421 to 426, and the same text in the GitHub release notes for v1.13.0).
  Only PCI hotplug, added in 1.16.0, is a developer preview (`CHANGELOG.md`
  lines 174 to 179; `README.md` lines 119 and 120;
  `docs/device-hotplug.md` line 1). In the code, Firecracker logs a
  `[DevPreview]` warning for hotplug and hot-unplug
  (`src/vmm/src/lib.rs` lines 735 and 747) but not for `--enable-pci`
  (`src/firecracker/src/main.rs` lines 278 to 280 and 398). The getting
  started guide even suggests the PCI transport "as it yields higher
  throughput and lower latency" (`docs/getting-started.md` lines 213 to
  218). The roadmap itself (GitHub project 42) was not readable with the
  token used.

The recommendation below does not change: the reason not to switch is the
uplink speed and the extra emulated device surface, not the preview
status.

What this means for fenice: the uplink is a USB adapter at 1 Gbit/s at
best, behind a home internet line. Firecracker's network path is about 20
times faster than that. VM-to-internet speed is limited by the adapter and
the line, not by Firecracker. Mac-to-VM traffic (SSH, code-server) is small.
So there is little to win, and the TAP needs no special options.

Measure once on the laptop: `iperf3` from the VM to a host on the LAN side
(through NAT), and the VM's cgroup CPU during it. If that reaches the
adapter's speed, stop. Do not switch to PCI for network speed in v1.

### NAT and nftables

Facts:

- Conntrack hooks are registered per network namespace, on demand, when a
  rule in that namespace needs conntrack or NAT (`nf_ct_netns_get()`,
  `net/netfilter/nf_conntrack_proto.c` line 585, called from
  `net/netfilter/nft_ct.c` line 520). A connection that passes through two
  namespaces with conntrack rules gets an entry in each.
- The conntrack table has a default size of RAM / 16384 buckets, at least
  1024 and at most 262144, and `nf_conntrack_max` defaults to the number of
  buckets (`Documentation/networking/nf_conntrack-sysctl.rst` lines 17 to 22
  and 94 to 100). On 31 GB that is the maximum, 262144 entries. The sysctl
  can be set only in the initial namespace (line 22, for buckets), so one VM
  that opens connections fast can fill the table that every VM uses.
- A flowtable sends packets of an offloaded flow around the forward chain:
  "you do not see these packets from any of the Netfilter hooks coming
  after ingress" (`Documentation/networking/nf_flowtable.rst` lines 15 to 25
  and 72 to 79).
- The nft `log` statement without `group` prints through the kernel log at
  level `warning` by default (`net/netfilter/nft_log.c` lines 150 to 160 and
  176 to 180; `nft` docs `statements.txt` lines 115 to 130). With `group`,
  it sends the packet to user space over NFLOG instead (same lines; needs
  `CONFIG_NETFILTER_NETLINK_LOG`, `net/netfilter/Kconfig` lines 62 to 68).
- nftables has verdict maps (`vmap`) that jump to a chain by a key, such as
  the input interface (`statements.txt` lines 948 to 965), and `ct count`
  to limit connections per key (`payload-expression.txt` line 937; needs
  `CONFIG_NFT_CONNLIMIT`, `net/netfilter/Kconfig` lines 522 to 528).

What fenice should do (milestone 2, with open question 3):

- **Conntrack and NAT in one namespace only.** Whatever layout question 3
  picks, put the `ct state` rules and the masquerade in one namespace, so a
  connection costs one conntrack entry, not two.
- **Rules that do not grow with the number of VMs.** Put the per-VM rules
  in a `vmap` keyed by `iifname`, or in sets with concatenated keys, such as
  `iifname . ip saddr`, instead of one rule per TAP in a long chain. Then
  adding a VM is one nft transaction that adds elements, and each packet
  does one lookup. Example:

  ```
  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    iifname vmap @vm_chains
  }
  ```

- **`ct state established,related accept` first**, so most packets match
  the first rule.
- **Connection log through NFLOG**, for example
  `ct state new log group 1 prefix "vm-fowl "`, read by `feniced`, which
  writes capped logs. Never the plain `log` statement: with the console on,
  every new connection of every VM would be printed on the Host's console
  (and `quiet` would hide it from the console, but not from the kernel ring
  buffer, which a VM could flood). Do not rate-limit the log rule itself:
  a hostile guest could then hide connections inside a flood. If the NFLOG
  socket overflows, `feniced` gets `ENOBUFS`; count those and show "log
  lost" in `fenice log`.
- **A per-VM cap on connections**, for example `ct count over 4096` per
  source address, so one VM cannot fill the shared conntrack table. This is
  an availability item, so it needs its own test: one VM opens connections
  in a loop, and a second VM can still connect.
- **No flowtables in v1.** The gain is small behind a 1 Gbit/s adapter. The
  cost is real: an offloaded flow bypasses the forward chain, so
  `fenice kill` (milestone 3b) and allowlist changes would not cut flows that
  are already offloaded; `feniced` would also have to flush them. The
  flowtable's device list would also change every time the USB adapter comes
  back as a new interface (PLAN.md section 8).

Measure: `nft list ruleset | wc -l` stays constant as VMs are added; the
time of one `create` transaction; `iperf3` with 1 and with 10 VMs; the
isolation test still passes.

### Host CPU and kernel options

CPU sharing and pinning are in `vm-density-and-overcommit.md` section 2 and
ADR 0010. The points here are about speed.

- **The VMM thread stays with the VM.** The jailer moves the whole process
  into the VM's cgroup, so the emulation thread runs in the VM's cpuset
  and is counted to the VM. Do not move it to core 0: it runs code that
  the guest drives.
- **`kvm-pit` thread.** KVM creates a `kvm-pit/<pid>` kernel thread for the
  PIT that Firecracker creates (`arch/x86/kvm/i8254.c` line 753;
  `src/vmm/src/arch/x86_64/vm.rs` line 182). It starts in the root cgroup,
  so it can run on any core, also on another VM's Dedicated cores, and its
  CPU is not counted to the VM. Firecracker recommends that an outside
  agent moves it into the VM's cgroup (`docs/prod-host-setup.md` lines 177
  to 192). The kernel refuses this only for threads with
  `PF_NO_SETAFFINITY` (`kernel/cgroup/cgroup.c` lines 3021 to 3030), and the
  PIT worker is not bound to a CPU (`kthread_run_worker(0, ...)`). So
  `feniced` should write its pid to the VM's `cgroup.procs` after start.
  Test: `/proc/<pid>/cgroup` of the thread names the VM's cgroup.
- **The NX huge page thread.** In 6.18 `kvm-nx-lpage-recovery` is a
  `vhost_task` of the Firecracker process (`mmu.c` lines 7835 to 7845), so it
  is already in the VM's cgroup (inference from how `vhost_task` works).
- **`kvm.nx_huge_pages`** is the workaround for the iTLB multihit bug;
  `auto` (the default) turns it on when the CPU has the bug
  (`kernel-parameters.txt` lines 3047 to 3055). With it on, KVM splits
  executable huge pages of the guest into 4K pages. Do not set it to `off`
  or `never` on a CPU that has the bug: a guest could then crash the Host.
  Read `/sys/devices/system/cpu/vulnerabilities/itlb_multihit` on the
  laptop (not checked yet).
- **Transparent huge pages.** `CONFIG_TRANSPARENT_HUGEPAGE` has no default
  (`mm/Kconfig` lines 817 to 831), and neither the x86 default config nor
  fenice's fragments set it. So Firecracker's `huge_pages: Transparent`
  probably does nothing on this Host (inference; check that
  `/sys/kernel/mm/transparent_hugepage` exists). Huge pages also help boot:
  hugetlbfs pages cut boot time "by up to 50%" in Firecracker's tests
  (`docs/hugepages.md` lines 41 to 47), but they cannot be overcommitted
  (density note, section 3). Leave this to the density work.
- **Halt polling.** When a vCPU halts, KVM polls for up to `halt_poll_ns`
  (200 us by default, `arch/x86/include/asm/kvm_host.h` line 73) before it
  sleeps. Polling stops at once if another task can run on that CPU, so it
  cannot starve other VMs, but it turns idle time into host CPU time and
  power (`Documentation/virt/kvm/halt-polling.rst` lines 7 to 20 and 138 to
  154). On a laptop, heat lowers the turbo clock of every core. Measure the
  host CPU of 8 idle VMs (`cpu.stat` of their cgroups) with the default
  and with `/sys/module/kvm/parameters/halt_poll_ns` at 50000 and 0, and a
  build in one VM for the latency side. Keep the default unless the idle
  cost is large.
- **Frequency.** On x86, `SCHED_MC_PRIO` (default `y`) selects
  `X86_INTEL_PSTATE` (`arch/x86/Kconfig` lines 1056 to 1062). With HWP,
  intel_pstate uses its `powersave` algorithm unless
  `CPU_FREQ_DEFAULT_GOV_PERFORMANCE` is set (`Documentation/admin-guide/pm/intel_pstate.rst`
  lines 92 to 95), and the energy versus performance hint can be written in
  `sysfs` (`energy_performance_preference`, lines 657 to 680). The x86 default config sets
  `CPU_FREQ_DEFAULT_GOV_USERSPACE=y` (line 49), which only matters if
  intel_pstate is not in use. Check on the laptop that `scaling_driver` is
  `intel_pstate`, and report it in the Hardware report. Change the hint only
  after measuring a build's time and the CPU temperature.
- **Tickless.** The x86 default config has `NO_HZ` (idle) and `HZ_1000`
  (lines 5 and 43). Full tickless (`nohz_full=`) makes every user and kernel
  switch "slightly more expensive", needs a fixed CPU list on the built-in
  command line, and "should not (yet) be enabled by default"
  (`Documentation/timers/no_hz.rst` lines 144 to 174). The Shared pool
  changes at run time (ADR 0010), so a fixed list does not fit. Do not use
  it.
- **Mitigations.** Never turn CPU mitigations off for speed. The density
  note's "Never" list already says this.

### Rate limiters

- With no limiter configured, Firecracker's `consume()` finds no bucket and
  allows the request; a limiter that runs out arms a `timerfd` and stops the
  queue until it fires (`src/vmm/src/rate_limiter/mod.rs` lines 450 to 475).
  So the cost is a few compare and add steps per request when on, and
  nothing when off (inference from the code).
- The network has no limit in v1 (THREAT_MODEL.md section 7). When one is
  added, prefer Firecracker's per-device `tx_rate_limiter` over `tc` on the
  Host: it is per VM by construction, and its work is done in the VM's own
  thread. Measure with `iperf3` that the limit holds within 10 percent.
- The serial port and the entropy device get limiters now (sections 1 and
  4). The block device gets none unless one VM's disk IO is shown to slow
  the others.

### Do

- Keep `Sync`, `Writeback`, `discard`, and periodic `fstrim`.
- Create TAPs without `IFF_MULTI_QUEUE`; leave offloads to Firecracker.
- Conntrack and NAT in one namespace; `vmap` or sets for per-VM rules;
  `established,related` first; NFLOG for the connection log; a per-VM
  `ct count` cap.
- Move `kvm-pit/<pid>` into the VM's cgroup.
- Measure halt polling and the frequency driver on the laptop.

### Do not

- Do not use the `Async` engine or `Unsafe` cache.
- Do not use flowtables in v1.
- Do not use the plain nft `log` statement or rate-limit the connection log.
- Do not set `kvm.nx_huge_pages=never` on an affected CPU, `nohz_full=`, or
  `mitigations=off`.
- Do not use virtio-pmem with DAX as a faster root disk. It maps the whole
  file into guest memory, every flush is an `msync` of the whole file, and
  one backing file shared by VMs is a side channel
  (`docs/pmem.md` lines 152 to 181).

## 4. Host overhead per VM

### Firecracker and the jailer

- Firecracker's VMM threads use at most 5 MiB for a VM with 1 vCPU and
  128 MiB (`SPECIFICATION.md` lines 26 to 33). This is besides guest
  memory, KVM's own data (page tables, vCPU state) and the host page cache
  of the disk (section 3). None of these is measured for a 4 GiB VM.
- The jailer does not stay running: it `exec`s into Firecracker
  (`docs/jailer.md` lines 155 to 157). With `--new-pid-ns` it clones a child
  that `exec`s (lines 149 to 153).
- Every jail holds its own copy of the Firecracker binary, 3.7 MiB
  (section 1). On the Host's root tmpfs, which has a size of "the image plus
  64 MiB" (THREAT_MODEL.md section 7), 17 jails fill that headroom, and the
  copies are RAM for as long as the VMs run. On the XFS data partition they
  cost disk and page cache, and the jail can hold hard links to the VM's
  disk. (Correction: the disk does not have to be on the jail's file
  system. Mounts bound into the jail before the jailer starts reach it,
  and ADR 0015 puts each jail on its own tmpfs instead;
  `docs/research/jailer.md`, section 2.) The guest kernel can be hard linked
  too, from one copy on the data partition: Firecracker reads it into guest
  memory once and never maps it, so a shared read-only inode does not share
  memory between guests (inference from `load_kernel`, which reads the file).
  The Firecracker binary must not be hard linked: the jailer refuses a
  destination with more than one link (`env.rs` lines 531 to 533).

### seccomp

- Firecracker installs one filter per thread type. In the 1.18 x86 filter
  file, the VMM thread allows 88 rules (51 with argument checks), the vCPU
  threads 50 (30 with arguments) and the API thread 37 (14 with arguments);
  anything else traps (`resources/seccomp/x86_64-unknown-linux-musl.json`,
  counted with a script).
- The kernel keeps a bitmap of system calls that a filter always allows, and
  skips the BPF program for those (`kernel/seccomp.c` lines 367 to 377).
  Calls with argument checks, such as `ioctl`, run the program each time.
- Most VM exits are handled inside KVM and never return to the Firecracker
  process, so they pay no seccomp cost. The cost is on exits to user space
  (MMIO and PIO, such as the serial port) and on the VMM thread's reads and
  writes.
- No measured number was found in the Firecracker docs. Keep the default
  filters; production use of `--no-seccomp` or a custom filter is "not
  recommended" (`docs/prod-host-setup.md` lines 13 to 24). If a number is
  wanted, run `fio` and `iperf3` once with `--no-seccomp` on a test build
  only, and write the difference down.

### dnsmasq: one per VM or one shared

- One dnsmasq process is single-threaded and handles queries in order. One
  VM that floods its gateway with DNS queries would slow DNS for every VM
  that shares the process. A process per VM keeps that to the VM that
  floods. It also writes one log per VM without parsing addresses.
- The layout depends on open question 3 (where the gateway lives). With a
  gateway inside each VM's namespace, one dnsmasq per namespace is the
  natural fit.
- Per-process cost: the binary is shared page cache; each process has its
  own heap and a cache of 150 names by default (`man/dnsmasq.8` lines 848 to
  849). Not measured; check `Pss` in `/proc/<pid>/smaps_rollup`.
- **Logging can block DNS.** When dnsmasq logs to a file or to stderr
  (`--log-facility=/path` or `-`), it sets its log queue to zero
  (`src/log.c` lines 71 to 83), so `--log-async` does not apply, and the
  descriptor stays blocking (lines 146 to 148). If `feniced` reads that pipe
  too slowly, dnsmasq stops answering. When it logs to syslog with
  `--log-async=N`, it queues up to N lines (at most 100), makes the socket
  non-blocking, and counts what it drops (`man/dnsmasq.8` lines 160 to 170;
  `src/log.c` lines 27, 28, 146 to 148 and 199 to 201).
- So: `feniced` listens on a datagram socket that dnsmasq sees as
  `/dev/log`, and starts dnsmasq with `--log-queries=extra --log-async=25`.
  dnsmasq never blocks on logging, and `feniced` writes capped,
  rate-limited logs (THREAT_MODEL.md section 7). Test: stop reading the
  socket in a test build and check that DNS still answers; the DNS flood test
  of PLAN.md checks memory.

### Firecracker logs, metrics and the serial console

- Firecracker's log level defaults to `Info` (`swagger/firecracker.yaml`
  lines 1578 to 1582). Paths that a guest can trigger use per-call-site rate
  limits: 10 messages, then one every 500 ms (`src/vmm/src/logger/rate_limited.rs`
  lines 29 to 37). Set `Warning` for normal VMs.
- Metrics are written every 60 s (`src/firecracker/src/metrics.rs` line
  13), one JSON line per VM, and `FlushMetrics` writes them on demand
  (`docs/api_requests/actions.md` line 22). Lines written while a named
  pipe is full are lost and counted (`SPECIFICATION.md` lines 56 to 60).
  Let `feniced` read the metrics FIFO and keep only the last line of each
  VM in memory; do not write them to disk. Measure the line size once with
  `wc -c` to know the cost.
- The serial port can have a rate limiter since 1.17; bytes over the limit
  are dropped and counted in `uart.rate_limiter_dropped_bytes`
  (`swagger/firecracker.yaml` lines 2004 to 2019; `CHANGELOG.md` lines 185
  and 186). Firecracker warns that a guest can fill the host with serial
  output (`docs/prod-host-setup.md` lines 26 to 44). Use the limiter, for
  example 16 KiB/s, before `feniced`'s bounded buffer (milestone 3). This
  saves `feniced` CPU on core 0 during a flood. Test: a guest writes
  `/dev/urandom | base64` to `/dev/ttyS0`; `feniced`'s CPU and memory stay
  flat, and the dropped counter grows.

### `feniced` (Go)

- `feniced` runs on core 0, the Host's core, so its CPU and memory compete
  with fenice-init and dnsmasq, not with VMs.
- The Go GC guide: use a memory limit when "the execution environment ...
  is entirely within your control", leave 5 to 10 percent headroom, and do
  not set `GOGC=off` with a limit when the program shares its memory with
  others. A limit that is too low slows the program "at most by 2x, because
  the GC can't take more than 50% of its CPU time"
  (https://go.dev/doc/gc-guide, "Suggested uses").
- So: keep `GOGC` at its default (100), set a soft limit with
  `debug.SetMemoryLimit` (for example 256 MiB, after measuring the real
  heap with 20 VMs), and no hard `memory.max` on `feniced` itself: an OOM
  kill of the control plane is worse than a slow GC. The density note
  already gives `feniced` `oom_score_adj -1000`.
- Per VM, `feniced` holds a few goroutines (serial, logs, metrics) with
  bounded buffers. Measure with `runtime/metrics` (`/memory/classes/total:bytes`)
  at 0, 10 and 20 VMs, and fail a test if the cost per VM grows past a
  budget.

### Do

- Put the jails on the XFS data partition; hard link disks and the guest
  kernel; let the jailer copy the binary.
- One dnsmasq per VM namespace, logging to a syslog socket with
  `--log-async`.
- Firecracker logs at `Warning`, metrics to a FIFO kept in memory, the
  serial rate limiter on.
- `GOGC` default and a soft memory limit for `feniced`.
- Measure each VM's overhead: `memory.current` minus guest RSS, and idle
  `cpu.stat`.

### Do not

- Do not use `--no-seccomp` or a looser filter in production.
- Do not hard link the Firecracker binary or put many jails on the root
  tmpfs.
- Do not let dnsmasq log to a pipe or file that can block it.
- Do not put a hard memory limit on `feniced`.

## Recommended changes, ranked

Ranked by gain for the cost. Each one keeps the threat model as it is,
unless it says otherwise.

1. **Timestamps for create and boot.** `t0` to `t6` in `feniced`, FPDT
   and per-step uptime in fenice-init, a boot budget in `make test`, a
   create budget in the milestone 4 test.
   - Gain: every later item can show its effect; regressions fail a test.
   - Cost: small code in `feniced` and fenice-init; `CONFIG_ACPI_FPDT=y`.
   - Measure: the numbers themselves.
2. **No first-boot work in the guest.** A fresh `/etc/machine-id` and the
   Ed25519 host key written before the first boot, `sshd-keygen.service`
   masked, the package's host keys deleted from the Base image, sshd set to
   the one key.
   - Gain: no `ssh-keygen -A` (RSA, ECDSA, Ed25519) and no preset run on the
     path to sshd. Estimate: 0.1 to 1 s; also one less way to get shared
     keys.
   - Cost: a few lines in the Base image script and the pre-boot batch.
   - Measure: `systemd-analyze critical-chain ssh.service` and `t5 - t4`;
     a test that the host key the CLI pinned is the one sshd shows.
3. **Guest command line.** Full `ip=` with `eth0` and `off`, `quiet`, the
   i8042 arguments, `console=ttyS0` kept, the serial rate limiter on.
   - Gain: no DHCP, far fewer VM exits for console bytes. Estimate: tens to
     hundreds of ms.
   - Cost: none.
   - Measure: `systemd-analyze` kernel time, `t5 - t4`, and the serial
     flood test.
4. **Parallel memory zeroing at Host boot.**
   `CONFIG_DEFERRED_STRUCT_PAGE_INIT=y`, with a rule in
   `os/kernel/rules.txt`; `init_on_free` stays.
   - Gain: estimate 1 to 3 s on 31 GB.
   - Cost: one Kconfig line and its rule.
   - Measure: "deferred pages initialised in N ms" and time to `HEALTHY`.
5. **One compression.** `BR2_LINUX_KERNEL_ZSTD=y` (or LZ4) and
   `CONFIG_INITRAMFS_COMPRESSION_NONE=y`.
   - Gain: one decompression instead of two, with faster code than gzip;
     smaller or similar file. Not measured.
   - Cost: two config lines; a host zstd or lz4 tool in the build.
   - Measure: EFI file size; FPDT load time; kernel timestamps up to
     "Freeing initrd memory" and "Run /init".
6. **Base image without lazy init.** `mkfs.ext4 -E
   lazy_itable_init=0,lazy_journal_init=0`; grow each clone before its first
   boot with `RESIZE2FS_FORCE_ITABLE_INIT=1 resize2fs`. Without that
   variable, `resize2fs` on the Host is lazy (the Host kernel has ext4),
   and the guest zeroes the new groups.
   - Gain: no background zeroing and no per-group `fsync` after first boot.
     Estimate for 12 GiB: up to 192 MiB less disk per VM.
   - Cost: a slightly slower Base image build and clone step; on a regular
     file both use `fallocate`, not real writes.
   - Measure: `dumpe2fs` group flags, `du` of a clone before and after its
     first boot, Firecracker's block `write_bytes`.
7. **Jails on the data partition.** `--chroot-base-dir` on XFS, hard links
   for the disk and the guest kernel.
   - Gain: 3.7 MiB of root tmpfs per VM, which would otherwise run out at
     about 17 VMs.
   - Cost: none; the disks must be on that file system anyway.
   - Measure: root tmpfs `df` with 20 VMs; a test that two jails' Firecracker
     binaries are different inodes.
8. **nftables shape.** Conntrack and NAT in one namespace, `vmap` or sets for
   per-VM rules, `established,related` first, NFLOG for the connection log,
   a per-VM `ct count` cap.
   - Gain: constant rule cost per packet; no console flood; one conntrack
     entry per connection; one VM cannot fill the conntrack table.
   - Cost: design work in milestone 2 (with question 3);
     `CONFIG_NETFILTER_NETLINK_LOG` and `CONFIG_NFT_CONNLIMIT`.
   - Measure: rule count with 1 and 20 VMs; `iperf3`; the conntrack fill
     test; the isolation test.
9. **dnsmasq that never blocks.** One per VM namespace, `--log-async=25` to a
   syslog socket that `feniced` reads.
   - Gain: a slow `feniced` or a flood never stops DNS for other VMs.
   - Cost: a small syslog reader in `feniced`.
   - Measure: stop reading the socket; DNS still answers; dropped lines are
     counted.
10. **`kvm-pit` into the VM's cgroup.**
    - Gain: the PIT thread's CPU is counted to the VM and stays on the VM's
      cores. It also closes a gap in the core separation of ADR 0010.
    - Cost: a few lines in `feniced` after each start.
    - Measure: `/proc/<pid>/cgroup` of the thread; CPU accounting with a
      guest that programs the PIT in a loop.
11. **Firecracker logs and metrics.** `Warning` level, metrics FIFO kept in
    memory, `FlushMetrics` on demand.
    - Gain: less IO and CPU on core 0, and the 60 s metric lines never touch
      disk.
    - Cost: small.
    - Measure: bytes written per VM per day on the data partition.
12. **`quiet` on the Host.** On the Dell Board now, on `qemu-test` when the
    boot test allows.
    - Gain: unknown on the Dell (framebuffer); seconds on a real serial port.
    - Cost: fewer kernel lines on the screen; errors still show.
    - Measure: time to `HEALTHY` with and without.
13. **Carrier by netlink.** Replace the 1 s poll in `waitForUplink`.
    - Gain: up to 1 s until the Mac can reach the Host.
    - Cost: small code; a netlink socket that fenice-init already opens
      for addresses.
    - Measure: time from carrier to the first DHCP DISCOVER in the boot
      test log.
14. **`feniced` start order.** Do not wait for SNTP; start VMs after
    `hardening=ok` and after the ruleset; prepare clones before that.
    - Gain: VMs start as soon as it is safe.
    - Cost: a design point for milestone 3.
    - Measure: time from `HEALTHY` to the first autostart VM's `t6`.
15. **virtio-rng with a limiter, `noatime`, `blk_size`
    4096, guest `vmlinux` versus `bzImage`.** Small items; measure each
    and keep it only if it helps.
16. **Laptop checks for CPU options.** Halt polling idle cost, the
    `scaling_driver` and energy hint, `itlb_multihit`, THP present or not.
    - Gain: unknown until measured; possibly lower heat and idle CPU.
    - Cost: a measurement day (milestone 8).

### Not recommended

| Idea | Why not |
|---|---|
| `Async` block engine | Developer preview; io_uring workers escape the cgroup; the Host has no io_uring |
| `Unsafe` block cache | Loses writes the guest flushed on a power cut (PLAN.md section 8) |
| `--no-seccomp` or looser filters | Removes a layer of the main boundary |
| Flowtables | Small gain behind 1 Gbit/s; offloaded flows bypass kill and allowlist rules |
| Rate limit on the connection log rule | A guest could hide connections in a flood |
| `kvm.nx_huge_pages=never` on an affected CPU | A guest could crash the Host |
| `mitigations=off`, SMT changes for speed | Side channels (ADR 0010) |
| `nohz_full=` | Static CPU list; costs on every switch; not for a changing Shared pool |
| `init_on_free=0` for boot time | A hardening item with a proof; the deferred init gives most of the gain |
| virtio-pmem with DAX as root disk | Whole-file `msync` per flush; shared files are a side channel |
| Shared read-only Base image with overlay | Unattended upgrades write everywhere; one more guest design; not needed for speed |
| `favordynmods` | Costs every fork and exit; the 6.1 problem it fixed does not apply to 6.18 |
| Multi-queue TAP, vhost-net | Firecracker supports neither, by design |

### Changes to current documents

- **PLAN.md milestone 2:** the guest kernel note can say that Firecracker's
  6.18 CI config already has `CONFIG_IP_PNP=y`, and that the guest needs a
  check so the Docker fragment keeps it.
- **PLAN.md milestone 4:** the reason not to use `Async` can add that the
  Host kernel has no io_uring. The pre-boot list can add `/etc/machine-id`.
- **`docs/research/similar-projects.md`:** its advice to empty
  `/etc/machine-id` in clones became "write a fresh one" (section 1
  above). Done, with the reason corrected: an empty file is not a first
  boot; a missing file or `uninitialized` is.
- **THREAT_MODEL.md section 7:** "Endless serial console output" can name
  Firecracker's serial rate limiter as the first layer, and a new row can
  cover a VM that fills the shared conntrack table.

## Open questions

1. How long does Debian 13 take from `/sbin/init` to sshd listening, with
   and without the first-boot fixes? (Test VM, milestone 2 or 4.)
2. How much faster does the laptop boot with
   `CONFIG_DEFERRED_STRUCT_PAGE_INIT`? (Laptop, milestone 8; the test VM
   has only 3 GB.)
3. How fast does the Dell firmware read the EFI file, and is zstd or lz4
   better for it? (FPDT on the laptop.)
4. Answered in the source (#175): `resize2fs` is lazy when the machine
   that runs it has ext4, and the Host has it, so the guest zeroes the new
   groups unless `RESIZE2FS_FORCE_ITABLE_INIT=1` is set (section 1, "First
   boot of ext4"). The `dumpe2fs` check on a grown clone still confirms it.
5. Answered (#175): the PCI transport is not marked as a developer preview
   in 1.18; only PCI hotplug is (section 3, "Network device").
6. Is the i7-9850H affected by iTLB multihit under the fenice kernel, and
   does the Host kernel have THP? (Health line or Hardware report.)
7. What do halt polling and the energy hint cost in idle power and heat on
   the laptop?
8. Can `feniced` give the `kvm-pit` thread the VM's core scheduling cookie,
   not only its cgroup?
9. How big is one Firecracker metrics line for a VM with one disk and one
   network device?
10. What are the real per-VM costs: Firecracker Pss, KVM memory, dnsmasq
    Pss, `feniced` heap, with 1, 10 and 20 VMs?

## Could not verify

- No number in this note was measured on the laptop or the test VM. Every
  "estimate" is arithmetic or judgement, and is marked.
- Whether the Dell's console is a framebuffer, and what it costs.
- Whether Firecracker's roadmap (GitHub project 42) lists the PCI
  transport as a developer preview. The token used cannot read GitHub
  projects. The repository, the changelog and the release notes do not.
- How much space XFS gives a reflinked file for `fallocate(ZERO_RANGE)`;
  it is measured in a VM, not read. (Whether udev renames `eth0` is
  answered: `net.ifnames=0` keeps it.)
- That moving `kvm-pit` works on 6.18 is read from the code and from
  Firecracker's docs; it was not tried.
- Answered: Rust's `std::io::copy` in the jailer tries `copy_file_range`
  first (`docs/research/jailer.md`, section 2.3).

## Checked later (#175)

These were in "Could not verify" and are now read in the source:

- A legacy 8250 console prints in the context of the `printk()` caller,
  unless the caller is in NMI, in a printk safe section, holds the printk
  CPU lock, or logs from the scheduler; then an irq_work prints it. Only
  `CONFIG_PREEMPT_RT` moves legacy printing into a kthread (section 2,
  "Console output").
- The default Debian 13 `mmdebstrap` variant installs `ifupdown` and
  `systemd`, but nothing in it changes the `ip=` address. A first boot
  would enable `systemd-networkd`, which would set the same address
  (section 1, "Guest kernel command line").
- `mke2fs` defaults to `lazy_itable_init=1`, except that it marks all
  groups zeroed when it can punch holes in an existing image file. This
  changes the recommendation for `resize2fs` (section 1, "First boot of
  ext4").
- Firecracker passes RDRAND, and without a CPU template also RDSEED, to
  the guest (section 1, "Entropy").
- The PCI transport is not a developer preview in 1.18 (section 3,
  "Network device").
- The kernel files first read from the `gregkh/linux` mirror are the same
  as git.kernel.org at `v6.18.67`. Five line ranges were wrong and are
  fixed: `mm/mm_init.c` 2342 to 2356, `usr/Kconfig` 111 to 133 and 111 to
  229, `arch/x86/boot/compressed/Makefile` 133 to 157 (body 136 to 157),
  `init/initramfs.c` 782 to 788.
- While checking the network question, one more fact turned out wrong: an
  empty `/etc/machine-id` is not a first boot in systemd 257 (section 1,
  "Guest userspace").

## Sources

Firecracker v1.18.0 (base
`https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/`):

- `SPECIFICATION.md` lines 8 to 60: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/SPECIFICATION.md#L8-L60
- `CHANGELOG.md` lines 27, 36, 185 and 186, 201 to 203, 421 to 426: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/CHANGELOG.md
- `docs/design.md` lines 72 to 79: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/design.md#L72-L79
- `docs/block.md` lines 32 to 34, 74 to 92, 99 to 104, 129 to 152: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/block.md#L74-L92
- `docs/api_requests/block-io-engine.md` lines 70 to 79 and 116 to 149: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/api_requests/block-io-engine.md#L116-L149
- `docs/api_requests/block-caching.md` lines 42 to 48: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/api_requests/block-caching.md#L42-L48
- `docs/api_requests/block-discard.md` lines 10 to 20: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/api_requests/block-discard.md#L10-L20
- `docs/api_requests/actions.md` line 22: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/api_requests/actions.md#L22
- `docs/network-performance.md` lines 10 to 39: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/network-performance.md#L10-L39
- `docs/kernel-policy.md` lines 158 to 163 and 186 to 209: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/kernel-policy.md#L186-L209
- `docs/prod-host-setup.md` lines 13 to 24, 26 to 44, 56 to 67, 177 to 192, 389 to 462: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/prod-host-setup.md#L56-L67
- `docs/jailer.md` lines 96 to 157 and 275 to 279: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/jailer.md#L111-L157
- `docs/pvh.md` lines 3 to 11: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/pvh.md
- `docs/entropy.md` lines 18 to 20 and 56 to 64: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/entropy.md#L56-L64
- `docs/hugepages.md` lines 41 to 47: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/hugepages.md#L41-L47
- `docs/pmem.md` lines 152 to 181: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/pmem.md#L152-L181
- `docs/RELEASE_POLICY.md` lines 136 to 149: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/RELEASE_POLICY.md#L136-L149
- `src/firecracker/swagger/firecracker.yaml` lines 1573 to 1593, 1746 to 1753, 2004 to 2019: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/firecracker/swagger/firecracker.yaml#L2004-L2019
- `src/firecracker/src/main.rs` lines 247 to 250: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/firecracker/src/main.rs#L247-L250
- `src/firecracker/src/metrics.rs` line 13: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/firecracker/src/metrics.rs#L13
- `src/jailer/src/env.rs` lines 515 to 545: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/jailer/src/env.rs#L515-L545
- `src/vmm/src/arch/x86_64/mod.rs` lines 491 to 560: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/arch/x86_64/mod.rs#L491-L560
- `src/vmm/src/arch/x86_64/vcpu.rs` line 770: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/arch/x86_64/vcpu.rs#L770
- `src/vmm/src/arch/x86_64/vm.rs` line 182: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/arch/x86_64/vm.rs#L182
- `src/vmm/src/device_manager/legacy.rs` line 45: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/device_manager/legacy.rs#L45
- `src/vmm/src/devices/virtio/block/virtio/device.rs` lines 71 to 76: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/devices/virtio/block/virtio/device.rs#L71-L76
- `src/vmm/src/devices/virtio/block/virtio/io/sync_io.rs` lines 127 to 131: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/devices/virtio/block/virtio/io/sync_io.rs#L127-L131
- `src/vmm/src/devices/virtio/net/tap.rs` lines 138 to 142: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/devices/virtio/net/tap.rs#L138-L142
- `src/vmm/src/devices/virtio/net/device.rs` lines 297 to 307 and 835 to 854: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/devices/virtio/net/device.rs#L297-L307
- `src/vmm/src/devices/virtio/net/mod.rs` line 13: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/devices/virtio/net/mod.rs#L13
- `src/vmm/src/logger/rate_limited.rs` lines 29 to 37: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/logger/rate_limited.rs#L29-L37
- `src/vmm/src/rate_limiter/mod.rs` lines 450 to 475: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/rate_limiter/mod.rs#L450-L475
- `src/vmm/src/vmm_config/boot_source.rs` lines 19 to 20 and 66 to 67: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/vmm_config/boot_source.rs#L19-L20
- `resources/guest_configs/microvm-kernel-ci-x86_64-6.18.config`: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/resources/guest_configs/microvm-kernel-ci-x86_64-6.18.config
- `resources/rootfs/setup-ubuntu-ci.sh` lines 45 to 57: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/resources/rootfs/setup-ubuntu-ci.sh#L45-L57
- `resources/seccomp/x86_64-unknown-linux-musl.json`: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/resources/seccomp/x86_64-unknown-linux-musl.json
- `tests/integration_tests/performance/test_boottime.py` lines 18 to 21, 127 to 128, 236 to 263: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/tests/integration_tests/performance/test_boottime.py#L18-L21
- Release `firecracker-v1.18.0-x86_64.tgz` (binary sizes): https://github.com/firecracker-microvm/firecracker/releases/tag/v1.18.0
- `CHANGELOG.md` lines 174 to 179 (PCI hotplug is a developer preview): https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/CHANGELOG.md#L174-L179
- `README.md` lines 119 and 120: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/README.md#L119-L120
- `docs/device-hotplug.md` line 1: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/device-hotplug.md#L1
- `docs/getting-started.md` lines 213 to 218: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/getting-started.md#L213-L218
- `src/firecracker/src/main.rs` lines 278 to 280 and 398: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/firecracker/src/main.rs#L278-L280
- `src/vmm/src/lib.rs` lines 735 and 747: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/lib.rs#L735
- `src/vmm/src/logger/mod.rs` lines 36 to 50 (`log_dev_preview_warning`): https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/logger/mod.rs#L36-L50
- `src/vmm/src/arch/x86_64/kvm.rs` lines 55 to 57: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/arch/x86_64/kvm.rs#L55-L57
- `src/vmm/src/arch/x86_64/mod.rs` lines 206 and 207: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/arch/x86_64/mod.rs#L206-L207
- `src/vmm/src/cpu_config/x86_64/cpuid/normalize.rs` lines 244 to 252: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/cpu_config/x86_64/cpuid/normalize.rs#L244-L252
- `src/vmm/src/cpu_config/x86_64/cpuid/intel/normalize.rs` lines 194 and 195: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/cpu_config/x86_64/cpuid/intel/normalize.rs#L194-L195
- `src/vmm/src/cpu_config/x86_64/cpuid/amd/normalize.rs` lines 193 and 207: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/cpu_config/x86_64/cpuid/amd/normalize.rs
- `src/vmm/src/cpu_config/x86_64/static_cpu_templates/t2s.rs` lines 55 to 58 and 109 to 112 (the same filters in `c3.rs`, `t2.rs`, `t2cl.rs`, `t2a.rs`): https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/vmm/src/cpu_config/x86_64/static_cpu_templates/t2s.rs#L55-L58
- GitHub release notes for v1.13.0 (PCI support, no preview mark): https://github.com/firecracker-microvm/firecracker/releases/tag/v1.13.0

Linux 6.18.67 (all `?h=v6.18.67`, base URL
`https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/`):

- `Documentation/admin-guide/kernel-parameters.txt` lines 1136, 1369 to 1374, 2409, 2417 to 2427, 3047 to 3055, 4472, 5440: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/kernel-parameters.txt?h=v6.18.67
- `Documentation/admin-guide/cgroup-v2.rst` lines 193 to 199: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/cgroup-v2.rst?h=v6.18.67#n193
- `Documentation/admin-guide/ext4.rst` lines 330 to 347: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/ext4.rst?h=v6.18.67#n330
- `Documentation/admin-guide/pm/intel_pstate.rst` lines 92 to 95 and 650 to 680: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/pm/intel_pstate.rst?h=v6.18.67#n92
- `Documentation/ABI/testing/sysfs-firmware-acpi` lines 1 to 26: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/ABI/testing/sysfs-firmware-acpi?h=v6.18.67#n1
- `Documentation/networking/nf_flowtable.rst` lines 15 to 25 and 72 to 79: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/networking/nf_flowtable.rst?h=v6.18.67#n15
- `Documentation/networking/nf_conntrack-sysctl.rst` lines 17 to 22 and 94 to 100: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/networking/nf_conntrack-sysctl.rst?h=v6.18.67#n17
- `Documentation/timers/no_hz.rst` lines 144 to 174: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/timers/no_hz.rst?h=v6.18.67#n144
- `Documentation/virt/kvm/halt-polling.rst` lines 7 to 20 and 138 to 154: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/virt/kvm/halt-polling.rst?h=v6.18.67#n138
- `arch/x86/Kconfig` lines 1056 to 1062: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/Kconfig?h=v6.18.67#n1056
- `arch/x86/configs/x86_64_defconfig` lines 5, 43, 49, 262: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/configs/x86_64_defconfig?h=v6.18.67
- `arch/x86/boot/compressed/Makefile` lines 133 to 157: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/boot/compressed/Makefile?h=v6.18.67#n133
- `arch/x86/include/asm/kvm_host.h` line 73: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/include/asm/kvm_host.h?h=v6.18.67#n73
- `arch/x86/kvm/i8254.c` line 753: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/i8254.c?h=v6.18.67#n753
- `arch/x86/kvm/mmu/mmu.c` lines 7828 to 7855: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/mmu/mmu.c?h=v6.18.67#n7828
- `arch/x86/kvm/x86.c` line 11538: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/x86.c?h=v6.18.67#n11538
- `drivers/acpi/Kconfig` lines 96 to 102: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/acpi/Kconfig?h=v6.18.67#n96
- `drivers/base/firmware_loader/Kconfig` lines 94 to 116: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/base/firmware_loader/Kconfig?h=v6.18.67#n94
- `drivers/char/random.c` line 813: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/char/random.c?h=v6.18.67#n813
- `drivers/net/tun.c` lines 2810 to 2812: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/net/tun.c?h=v6.18.67#n2810
- `drivers/net/virtio_net.c` lines 7209 to 7216: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/net/virtio_net.c?h=v6.18.67#n7209
- `drivers/tty/serial/8250/8250_core.c` and `8250_port.c` (no nbcon): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/tty/serial/8250/8250_port.c?h=v6.18.67
- `fs/ext4/ialloc.c` lines 1608 to 1616: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/fs/ext4/ialloc.c?h=v6.18.67#n1608
- `include/linux/blkdev.h` lines 1270 to 1278: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/include/linux/blkdev.h?h=v6.18.67#n1270
- `init/Kconfig` lines 323 to 420 (kernel compression): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/init/Kconfig?h=v6.18.67#n323
- `init/initramfs.c` lines 594 to 599 and 782 to 788: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/init/initramfs.c?h=v6.18.67#n782
- `kernel/cgroup/cgroup.c` lines 3021 to 3030: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/cgroup/cgroup.c?h=v6.18.67#n3021
- `kernel/seccomp.c` lines 367 to 377: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/seccomp.c?h=v6.18.67#n367
- `mm/Kconfig` lines 817 to 831 and 1063 to 1077: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/mm/Kconfig?h=v6.18.67#n1063
- `mm/mm_init.c` lines 2139 to 2192, 2342 to 2356, 2637 to 2641: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/mm/mm_init.c?h=v6.18.67#n2139
- `mm/page_alloc.c` lines 1372, 1486 to 1487, 1647 to 1695: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/mm/page_alloc.c?h=v6.18.67#n1647
- `net/ipv4/ipconfig.c` lines 86, 1335 to 1358, 1440 to 1535, 1756 to 1810: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/net/ipv4/ipconfig.c?h=v6.18.67#n1519
- `net/netfilter/Kconfig` lines 62 to 68 and 522 to 528: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/net/netfilter/Kconfig?h=v6.18.67#n62
- `net/netfilter/nf_conntrack_proto.c` line 585: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/net/netfilter/nf_conntrack_proto.c?h=v6.18.67#n585
- `net/netfilter/nft_ct.c` line 520: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/net/netfilter/nft_ct.c?h=v6.18.67#n520
- `net/netfilter/nft_log.c` lines 150 to 180: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/net/netfilter/nft_log.c?h=v6.18.67#n150
- `usr/Kconfig` lines 111 to 229: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/usr/Kconfig?h=v6.18.67#n111
- `kernel/printk/printk.c` lines 1978, 2391 to 2432, 3360 to 3368, 3770 to 3789, 4587 to 4601: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/printk/printk.c?h=v6.18.67#n2391
- `kernel/printk/internal.h` lines 24 to 35 and 239 to 259: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/printk/internal.h?h=v6.18.67#n239
- `kernel/printk/printk_safe.c` lines 59 to 73: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/printk/printk_safe.c?h=v6.18.67#n59
- `arch/x86/kvm/cpuid.c` lines 833, 868, 904, 921: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/kvm/cpuid.c?h=v6.18.67#n833
- `drivers/char/random.c` lines 857 to 892: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/char/random.c?h=v6.18.67#n857
- `fs/ext4/sysfs.c` lines 317, 337, 616 to 632: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/fs/ext4/sysfs.c?h=v6.18.67#n616
- `arch/x86/configs/x86_64_defconfig` lines 7 and 233: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/configs/x86_64_defconfig?h=v6.18.67
- `usr/Makefile` lines 6 to 41 and 80 to 81: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/usr/Makefile?h=v6.18.67#n6

Buildroot 2026.11 (base `https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/`):

- `linux/Config.in` lines 377 to 406: https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/linux/Config.in#L377
- `linux/linux.mk` lines 110 to 116, 416 to 422, 437 to 444: https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/linux/linux.mk#L437
- `fs/initramfs/Config.in` lines 1 to 14: https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/fs/initramfs/Config.in
- `fs/cpio/Config.in` lines 52 to 64: https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/fs/cpio/Config.in#L52
- `Config.in` lines 500 to 509 (`BR2_STRIP_strip`): https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/Config.in#L500
- `package/pkg-golang.mk` line 53: https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/package/pkg-golang.mk#L53
- `package/dnsmasq/dnsmasq.mk` (2.93), `package/nftables/nftables.mk` (1.1.7)

Other projects:

- dnsmasq 2.93 (tarball from thekelleys.org.uk, hash as in Buildroot):
  `man/dnsmasq.8` lines 133 to 170 and 848 to 849; `src/log.c` lines 27 and
  28, 71 to 83, 146 to 148, 199 to 201.
- nftables 1.1.7 (tarball from netfilter.org, hash as in Buildroot):
  `doc/statements.txt` lines 115 to 160 and 948 to 965;
  `doc/payload-expression.txt` line 937; `doc/nft.txt` lines 872 to 901.
- e2fsprogs v1.47.2: `misc/mke2fs.8.in` lines 323 to 337, `misc/mke2fs.conf.in`
  lines 5 to 7, `debugfs/debugfs.8.in` lines 113 to 120, 616, 661, 726,
  823: https://github.com/tytso/e2fsprogs/tree/v1.47.2. Code read in
  Debian's `e2fsprogs_1.47.2.orig.tar.gz` (SHA-256 `6dcd67ff...6371f`, as in
  `e2fsprogs_1.47.2-3.dsc`): `misc/mke2fs.c` lines 439 to 443, 2083 to
  2101, 2489 to 2507, 3219 to 3231; `lib/ext2fs/unix_io.c` lines 752 to
  771, 1340 to 1349, 1372 to 1389; `lib/ext2fs/mkjournal.c` lines 187 to
  190; `resize/resize2fs.c` lines 940 to 943, 964 to 971, 1171 to 1179,
  1199 to 1206: https://github.com/tytso/e2fsprogs/blob/v1.47.2/misc/mke2fs.c
- Debian openssh `1:10.0p1-7+deb13u4`: `debian/rules` lines 209 to 213,
  `debian/systemd/ssh.service`, `debian/systemd/sshd-keygen.service`,
  `debian/openssh-server.postinst` lines 27 to 55 and 99:
  https://sources.debian.org/src/openssh/1:10.0p1-7+deb13u4/debian/
- systemd 257 (Debian 13 has 257.13): machine-id(5), "First Boot
  Semantics": https://www.freedesktop.org/software/systemd/man/257/machine-id.html;
  systemd.unit(5), `ConditionFirstBoot=`:
  https://www.freedesktop.org/software/systemd/man/257/systemd.unit.html
- systemd 257.13 source (Debian's `systemd_257.13.orig.tar.gz`, SHA-256
  `1eb7d5f9...dabe7`, as in the `.dsc`; Debian adds no patches):
  `src/core/manager.c` lines 1988 to 2012, `src/core/main.c` lines 2359 to
  2368, `src/shared/install.c` lines 3486 to 3488, `meson_options.txt`
  lines 38 and 39, `man/machine-id.xml` lines 122 to 153:
  https://github.com/systemd/systemd/blob/v257.13/src/core/manager.c
- Debian `systemd_257.13-1~deb13u1_amd64.deb`:
  `/usr/lib/systemd/system-preset/90-systemd.preset` lines 26 to 28;
  `debian/systemd.postinst` lines 61 to 66:
  https://sources.debian.org/src/systemd/257.13-1~deb13u1/debian/systemd.postinst
- Debian 13.8 package index (`Priority` and `Version` fields):
  https://deb.debian.org/debian/dists/trixie/main/binary-amd64/Packages.xz
  (SHA-256 `be3d7d96...57412`, as in that `Release` file)
- mmdebstrap `1.5.7-1+deb13u1`: mmdebstrap(1) "VARIANTS" and `--variant`;
  `/usr/bin/mmdebstrap` lines 4216 to 4233:
  https://sources.debian.org/src/mmdebstrap/1.5.7-1+deb13u1/
- ifupdown `0.8.44+deb13u1`: `debian/postinst` lines 18 to 27,
  `debian/rules` lines 26 to 30, `networking.service`, `80-ifupdown.rules`,
  `ifupdown-hotplug` line 59:
  https://sources.debian.org/src/ifupdown/0.8.44+deb13u1/debian/
- dhcpcd-base `1:10.1.0-11+deb13u5`: the package's file list (no systemd
  unit): https://packages.debian.org/trixie/amd64/dhcpcd-base/filelist
- Go GC guide, "Suggested uses": https://go.dev/doc/gc-guide

fenice (this repository, `origin/main` at `8bcdf1b`):
`cmd/fenice-init/main.go`, `internal/boot/uplink.go`, `internal/boot/switch.go`,
`internal/hardening/run.go`, `internal/hardening/judge.go`,
`os/kernel/hardening.config`, `os/board/*/linux.config`,
`docs/research/vm-density-and-overcommit.md`,
`docs/research/kernel-hardening-review.md`,
`docs/research/init-process-design.md`, `docs/research/similar-projects.md`.
