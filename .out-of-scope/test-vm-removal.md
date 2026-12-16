# Removing the Proxmox test VM tooling

The Proxmox test VM and its tooling (`make test-vm`) stay after the laptop
becomes the Host. They are not removed in milestone 8.

## Why this is out of scope

The test VM was first meant only to bridge the time until the laptop runs
fenice. It has since become the one place where fenice is tested as a guest
of another hypervisor, with nested KVM:

- `docs/research/nested-virtualization.md` (#137) recommends running the
  Host as a guest for testing only, exactly as the test VM does.
- #141 measures Firecracker under nesting in the test VM, and the same list
  runs on the laptop in milestone 8 to show what nesting costs. That
  comparison needs both.
- #144 tests the watchdog path of decision 20 with a virtual watchdog in the
  test VM, before the laptop.
- Many issues test in the test VM, because it runs real KVM and the Mac's
  QEMU does not.

Removing it would leave no automated test of the Host on a hypervisor, and
every guest test would need the laptop, which then runs real work.

What can still go: Proxmox settings that nothing uses any more. Keep the
image upload, the boot and the serial console reader.

## Prior requests

- #85: "Remove the Proxmox test VM tooling"
