# Buildroot on an arm64 build host

Date: 2026-12-14. Issue #1. Decision 28 in PLAN.md.

## Question

Can Buildroot build our x86_64 images on an arm64 Linux machine in OrbStack
on the Mac? Buildroot does not document arm64 build hosts, and its
autobuilders are mostly x86_64. The fallback was an x86_64 build host.

## Result

Yes. A stock `qemu_x86_64_defconfig` built from scratch with the internal
toolchain, with no changes and no workarounds, and the image boots.

```
$ make qemu_x86_64_defconfig && make
...
exit 0 after 20 min

$ qemu-system-x86_64 -M pc -m 512 -kernel bzImage \
    -drive file=rootfs.ext2,if=virtio,format=raw,snapshot=on \
    -append "rootwait root=/dev/vda console=ttyS0" -nographic
Linux version 6.18.7 (goose@fenice-build) (x86_64-buildroot-linux-gnu-gcc.br_real (Buildroot 2026.11) 15.3.0, GNU ld (GNU Binutils) 2.46.1) ...
Welcome to Buildroot
buildroot login:
```

So the fallback is not needed.

## Setup

- Mac: Apple silicon, 10 cores. OrbStack 2.2.4 with a 16 GB memory limit.
- Build machine: `orb create debian:trixie fenice-build` (Debian 13, arm64,
  9 CPUs, 15 GB memory).
- Host packages: `build-essential file wget cpio unzip rsync bc git python3
  perl libncurses-dev gnupg xz-utils` (gcc 14.2 on the host). Since #10,
  `make build-machine` creates the machine; `scripts/build-machine` holds the
  current package list.
- Buildroot 2026.11. The release file matched the SHA-256 in
  `buildroot-2026.11.tar.xz.sign`, and that file carries a good signature
  from Peter Korsgaard (key `AB07 D806 D2CE 741F B886 EE50 B025 BA8B 59C3 6319`).
- Toolchain built by Buildroot: gcc 15.3.0, binutils 2.46.1, glibc. Kernel
  6.18.7.

## Numbers

| What | Value |
|---|---|
| First build, including all downloads | 20 minutes |
| `output/` | 14 GB |
| `dl/` (downloaded sources) | 1.2 GB |

## Notes for the Makefile (#10)

- Build inside the Linux machine's own filesystem (for example `~/br`), not
  in a folder shared from macOS. The macOS filesystem is case-insensitive by
  default, and Buildroot needs a case-sensitive one.
- Keep `dl/` outside `output/`, so a clean build does not download again.
- The configure warnings about unrecognized options (`--disable-gtk-doc` and
  others) are normal Buildroot noise, not a problem of the arm64 host.
- Booting x86_64 images on this Mac uses QEMU without KVM (software
  emulation). It is enough for a boot test; it is too slow to run
  Firecracker inside it.
