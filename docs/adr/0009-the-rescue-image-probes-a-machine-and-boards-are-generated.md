# The Rescue image probes a machine, and a Board's drivers are generated

A Host image builds every driver into the kernel and loads no modules, so
each Board needs a kernel fragment with the drivers its machine needs.
People who are not fenice developers must be able to add a Board, so they
cannot be asked to read Kconfig. So the Rescue image also probes the machine
it boots on: it runs our own kernel with almost every driver as a module, lets
the drivers bind, runs the checks that fenice needs, and writes a Hardware
report to the USB stick. A step that always gives the same output,
`make board-config REPORT=... BOARD=...`, turns the reports into the Board's
generated fragment and its firmware list. Each Board commits its reports,
and CI runs `make board-config` again and fails on any difference. The
research behind this is in `docs/research/hardware-probe-usb.md`.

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
  test). So `make board-config` first looks up each module in our own map,
  then uses the script only to add dependencies, and then runs
  `check-kernel-config` on the result.
- **Run `make board-config` once and commit only its output**: a kernel
  upgrade could then change a Board without anyone noticing.

## Consequences

- The Rescue image boots the same pinned kernel source as the Host image,
  with Debian's config for that kernel series run through `olddefconfig`.
  The stick has a FAT EFI system partition (the kernel, and the report after a
  probe) and a read-only erofs partition (modules, firmware, Firecracker, a
  test guest and the rescue tools). It is released with every Host image.
- Building the Rescue image writes a map from each module name to the set of
  config options that build it, and checks the map against the image's own
  config. A set can have more than one option: `libahci` is built by both
  `SATA_AHCI` and `SATA_ACARD_AHCI`. Drivers fall into three classes:
  loadable modules, built-in drivers with a tristate option (listed in
  `modules.builtin`), and built-in drivers with a bool option, such as
  `pcieport`, which come from a short hand-written table. Cases the map cannot
  settle go into a reviewed exceptions file. `make board-config` fails, and
  names the driver, when a driver on a role's path is in none of these.
- When a kernel upgrade renames a module, a maintainer adds the old and the new
  name to the exceptions file. When the change is bigger, CI fails for that
  Board, and the Board's tester, named in `BOARDS.md`, probes the machine
  again.
- The generated fragment holds only the drivers on the path of a role (the
  uplink, the data disk, the console, the watchdog), found by walking up from
  each role's device in `/sys`, plus a short list of CPU and platform drivers.
  Sound, Wi-Fi, Bluetooth and cameras are in the report but not in the Board.
- Walking up is not always enough. A Thunderbolt controller is a sibling of
  the USB controller below it, not a parent, and Thunderbolt needs PCIe
  hotplug (`HOTPLUG_PCI_PCIE` is `default y if USB4`). Without them, an uplink
  behind Thunderbolt does not come back after it is unplugged. So
  `make board-config` also has a short list of rules for such cases, and a
  Board's first real boot must pass the uplink unplug test.
- In v1 an uplink must work as a plain USB device. A Thunderbolt dock that
  tunnels PCIe would need the Host to authorize it, which is a separate
  security decision.
- A Board can have several reports, one per probe, such as one with each USB
  network adapter. `make board-config` merges them, so a spare adapter with
  another chip still works.
- A Board has two fragment files. `make board-config` writes only
  `linux.generated.config`, and never changes the hand-written
  `linux.config`.
- Host firmware comes from the report's list of files that really loaded. The
  files go into the initramfs `/lib/firmware` and stay after `switch_root`.
  Only microcode uses `CONFIG_EXTRA_FIRMWARE`. The report gives only file
  names. Each name must be a file in the pinned linux-firmware package, and its
  SHA-256 comes from that package, never from the report.
- A report in a pull request is untrusted input. CI runs the privacy check on
  every committed report, and a reviewer reads the generated diff: a
  report can name any module as being on a role's path.
- `rules.txt` forbids modules on the Host (`# CONFIG_MODULES is not set`).
- A Hardware report never holds serial numbers, MAC addresses, UUIDs or other
  values that identify a machine or a person. They are left out, not hashed,
  so a report can be committed to this public repository.
- A machine is supported only when the probe boots a Firecracker guest with
  `/dev/kvm`, reads the data disk, gets an address on the uplink and shows a
  console on the console that the Board's command line names. If a required
  role is missing, the probe fails and says what to plug in.
- If the Rescue image cannot boot a machine, `fenice-probe` can run on a
  distribution's live USB. That report is marked as made on a foreign kernel,
  `make board-config` accepts it only with `--draft`, and the Board is not
  supported until a probe with the Rescue image passes.
- The stick needs Secure Boot off, like the Host until milestone 10.
- The `qemu-test` Board is generated from a probe in QEMU, so CI tests the
  whole chain without real hardware. CI runners cannot run KVM inside QEMU,
  so this is the one report where the KVM check may be skipped. Before each
  release, the full probe runs in the Proxmox test VM, which has nested KVM.
- **Status (updated 2026-12-18):** Milestone 7b is deferred past the MVP and
  kept on ice unless real external users on diverse bare-metal hardware need
  it. Hand-written Board fragments cover the Dell laptop and the planned
  cloud/dedicated server Boards (ADR 0016), a single hand-written
  `generic-x86` Board (still `MODULES=n`) can cover common bare-metal
  hardware if needed, and a stock Debian live USB covers emergency disk
  repair (ADR 0019).
