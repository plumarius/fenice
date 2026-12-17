# fenice

fenice is a small host OS that runs isolated Firecracker microVMs, one per
coding project first. These are the words the code, the issues and the docs
use for its parts.

## The host

**Host**:
The one machine that runs the **Host image** and every **VM**, today a laptop.
_Avoid_: server, node, hypervisor, box

**Host image**:
The single EFI file that holds the whole host OS, built for one **Board** and
run from RAM.
_Avoid_: firmware, ISO, kernel (alone), OS image (a **Base image** is one too)

**Board**:
One kind of machine that a **Host image** is built for, such as `qemu-test` or
the Dell laptop.
_Avoid_: platform, target, machine type

**Slot**:
One of the two places on the **Host** that each hold a **Host image**; an
update goes into the slot that is not running.
_Avoid_: bank, side, A/B partition

**Clock floor**:
The time of the commit a **Host image** was built from. The **Host**'s clock
is never earlier than it.
_Avoid_: build time, minimum time

**Health line**:
The one line a **Host** prints on its serial console when the boot is done:
`fenice: HEALTHY` with the result of each check, or `fenice: FAILED` with the
checks that failed. It ends with the time since the kernel started, such as
`up=2.41s`, which `make test` holds to the **Boot budget**.
_Avoid_: status line, boot report

**Boot budget**:
The most seconds the **Health line**'s `up=` may say when `make test` or
`make test-vm` boots a **Host**: the slowest of 5 boots plus a margin.
_Avoid_: boot timeout (the timeout is how long the test waits at all)

**Proof**:
Code that tries one dangerous thing on the running **Host** kernel and must
see it fail, such as `finit_module` failing with `ENOSYS` because the kernel
has no module loader. Every hardening item has one, or an exception that says
why not. fenice-init runs every proof on every boot and reports them as
`hardening=` on the **Health line**.
_Avoid_: hardening test, exploit test, check (alone)

**Debug build**:
A **Host image** built with `DEBUG=1` for testing in QEMU, with a shell and a
login prompt on the serial console. It is never installed on a **Host**.
_Avoid_: dev build, test image

**Rescue image**:
A separate image on a USB stick that probes a new machine and writes its
**Hardware report**, and that also has a console shell for repairing a
**Host** that does not boot. It is never a **Host image**.
_Avoid_: recovery image, live USB, debug build, probe stick

**Hardware report**:
What the **Rescue image** found on one machine: its devices, the drivers and
firmware they used, and which checks passed. A **Board** is made from it. It
never holds serial numbers or network addresses.
_Avoid_: hwinfo, probe output, inventory

**Role**:
One job the **Host** needs a device for: the uplink, the data disk, the
console or the watchdog. A **Board** has the drivers for every Role of its
machine.
_Avoid_: function, purpose, device type

**Site config**:
The facts of one installation, such as its addresses and its NAS, kept on the
Mac and never in the repository.
_Avoid_: local config, environment, settings

## The VMs

**VM**:
One Firecracker microVM on the **Host**, with its own disk, network and
**Spec**. The operating system inside it is the guest.
_Avoid_: instance, guest (for the whole VM), sandbox, container

**Base image**:
A disk image that a new **VM**'s disk is cloned from, such as the minimal
Debian 13 image.
_Avoid_: template, golden image, rootfs

**Shared pool**:
The CPU cores of the **Host** that are not core 0 and not **Dedicated cores**.
By default a **VM**'s vCPUs run anywhere in it, and core scheduling keeps two
VMs off the two threads of one core at the same moment.
_Avoid_: CPU pool, shared cores, overcommit

**Dedicated cores**:
Whole CPU cores, both threads of each, that one **VM** gets for itself with
`--cores N`, outside the **Shared pool**.
_Avoid_: pinned cores, exclusive cores, reserved CPUs

**Spec**:
What the user wants one **VM** to be: its size, its **Base image**, its
**Network policy**, and whether it is backed up and started at boot.
_Avoid_: config, VM config, definition, manifest

**Status**:
What the **Host** last saw of one **VM**, such as whether it runs, its address
and its last backup.
_Avoid_: state (for the whole record), info

**Reconcile**:
The step that compares a **VM**'s **Status** with its **Spec** and changes the
**VM** until they match; the host agent repeats it in a loop.
_Avoid_: sync, converge, apply

**Network policy**:
The part of a **Spec** that says which traffic a **VM** may start and accept;
in v1 the only values are `egress: internet` and `ingress: none`.
_Avoid_: firewall rules, ACL

**VM namespace**:
The network namespace of one **VM**. It holds the VM's TAP with the gateway
address, one end of a veth pair to the Host's root namespace, the VM's DNS
resolver and a small input table. Every filter rule, the NAT and conntrack
are in the root namespace instead (ADR 0013).
_Avoid_: netns (alone), VM network, sandbox namespace
