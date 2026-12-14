# The host OS is one EFI file built with Buildroot, running from RAM

The Host should need no care: nobody logs in, nothing on it changes by hand,
and a bad update rolls back by itself. So the host OS is one EFI-stub kernel
with the initramfs built in, built with Buildroot, and it runs from RAM. The
firmware starts the file directly. Every boot starts from the same file, so
nothing drifts, and one file is what we build, sign and update.

## Considered options

- **An installed general distribution, such as Debian** (or keeping
  Proxmox): it drifts with every package update and every manual fix, and it
  comes with a shell, SSH and a package manager that we would have to secure.
- **An image-based distribution such as Talos, Flatcar or Bottlerocket**:
  they are built around containers and Kubernetes, not around running
  Firecracker VMs.
- **Yocto**: it can build the same kind of image, but it is much larger and
  slower to learn than Buildroot for one small image.

## Consequences

- The whole OS sits in RAM, so its size counts against the memory the VMs
  can use.
- The jailer's `pivot_root` fails when root is the initramfs, so init copies
  the initramfs to tmpfs and then runs `switch_root` (decision 3).
- Every change, including a kernel security fix, means a new build. Kernel
  point releases have to be built on a schedule.
- There is no shell on the Host. Repairs use a separate Rescue image on a USB
  stick.
- A kernel option that is silently dropped is a real risk, so
  `scripts/check-kernel-config` checks every build.
- Buildroot builds the image in an OrbStack Linux machine on the Mac
  (decision 28).
- Updates are A/B: one EFI file per Slot (decision 20).
