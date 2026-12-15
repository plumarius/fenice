# The Rescue image probes a machine, and a Board's drivers are generated

A Host image builds every driver into the kernel and loads no modules, so
each Board needs a kernel fragment with exactly the drivers its machine uses.
People who are not fenice developers must be able to add a Board, so they
cannot be asked to read Kconfig. So the Rescue image also probes the machine
it boots on: it runs our own kernel with almost every driver as a module, lets
the drivers bind, runs the checks that fenice needs, and writes a Hardware
report to the USB stick. A deterministic generate step
(`make board-config REPORT=... BOARD=...`) turns the report into the Board's
generated fragment and its firmware list. Each Board commits its report, and
CI runs generate again and fails on any difference. The research behind this
is in `docs/research/hardware-probe-usb.md`.

## Considered options

- **Ask the user to boot a distribution's live USB and run a script**: no
  image to build, but the distribution's kernel is not our kernel version, so
  module names and config options have to be guessed across versions, and the
  probe cannot run our own checks, such as booting a Firecracker guest.
- **A probe image separate from the Rescue image**: both need broad hardware
  support on a machine we may not know yet, so two images would double the
  work, and a user would have two sticks.
- **`make localyesconfig` alone**: it keeps every `=y` line of its base config
  and ignores `&&`, `||` and `!` in dependencies (it turned on `KVM_AMD` in a
  test). We use its dependency walk only after our own module map, and
  `check-kernel-config` runs after it.
- **Generate once and commit only its output**: a kernel upgrade could then
  change a Board without anyone noticing.

## Consequences

- The Rescue image boots the same pinned kernel source as the Host image,
  with Debian's config for that kernel series run through `olddefconfig`.
  The stick has a FAT EFI system partition (the kernel, and the report after a
  probe) and a read-only erofs partition (modules, firmware, Firecracker, a
  test guest and the rescue tools). It is released with every Host image.
- The stick build writes the map from module name to config option and checks
  it against its own config. A module with no option or more than one fails
  the stick build. Generate fails when a report names a module that the map
  does not have; that Board then needs a new probe.
- The generated fragment holds only the drivers on the path of a role (the
  uplink, the data disk, the console, the watchdog), found by walking up from
  each role's device in `/sys`, plus a short list of CPU and platform drivers.
  Sound, Wi-Fi, Bluetooth and cameras are in the report but not in the Board.
- A Board keeps `linux.generated.config`, which only generate writes, apart
  from the hand-written `linux.config`.
- Host firmware comes from the report's list of files that really loaded. The
  files go into the initramfs `/lib/firmware` and stay after `switch_root`.
  Only microcode uses `CONFIG_EXTRA_FIRMWARE`.
- `rules.txt` forbids modules on the Host (`# CONFIG_MODULES is not set`).
- A Hardware report never holds serial numbers, MAC addresses, UUIDs or other
  values that identify a machine or a person. They are left out, not hashed,
  so a report can be committed to this public repository.
- A machine is supported only when the probe sees `/dev/kvm` boot a
  Firecracker guest, reads the data disk, gets an address on the uplink and
  shows a console on the framebuffer. If a required role is missing, the probe
  fails and says what to plug in.
- The stick needs Secure Boot off, like the Host until milestone 10.
- The `qemu-test` Board is generated from a probe in QEMU, so CI tests the
  whole chain without real hardware.
