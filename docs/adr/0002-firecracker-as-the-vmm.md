# Firecracker as the VMM, behind a driver interface

The main threat is a hostile VM (`THREAT_MODEL.md`), so the VMM's attack
surface matters more than its features. We run every VM on Firecracker, and
we keep its device model small on purpose: the MMIO transport only (never
`--enable-pci`), and only net, block, vsock and the serial console. Its jailer
puts each VM process in a chroot, under its own uid, with seccomp filters and
its own cgroup and network namespace; we always pass `--cgroup-version 2`
and at least one `--cgroup` value, because the jailer defaults to cgroup v1
and creates no cgroup without a `--cgroup` value. It boots a Linux guest in well under a
second. The rest of fenice talks to the VMM only through a driver interface,
so Cloud Hypervisor can be added later for Windows guests.

## Considered options

- **QEMU** (what Proxmox uses today): it runs any guest and has every device,
  but its device model is many times larger, and so is its history of
  security bugs.
- **Cloud Hypervisor**: a small Rust VMM, like Firecracker, that also runs
  Windows guests. It has more devices than v1 needs. It stays the plan for
  Windows, behind the same driver interface.

## Consequences

- Linux guests only in v1. Windows VMs wait for the Cloud Hypervisor driver;
  until then the old Proxmox disk keeps the Windows VM reachable.
- No shared folders and no device passthrough (such as a GPU). Firecracker
  now has an optional PCI transport, and device passthrough is coming as a
  developer preview, so this is our own rule, not a limit of Firecracker:
  the PCI code already had a high-severity bug (CVE-2026-5747). The same
  rule fits code living only inside the VM.
- `internal/driver` defines the interface, and `internal/driver/firecracker`
  is the only driver in v1.
- We write our own small Firecracker API client (decision 6), because
  `firecracker-go-sdk` was archived on 2026-11-10.
