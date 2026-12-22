<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo/fenice-logo-dark.svg">
    <img alt="fenice: One project, one VM." src="docs/assets/logo/fenice-logo.svg" width="320">
  </picture>
</p>

fenice is a small host OS that turns a dedicated machine into a hands-off
appliance for running isolated
[Firecracker](https://firecracker-microvm.github.io/) microVMs.

Running coding agents and untrusted dependencies on your laptop exposes your
other projects, keys, browser sessions and local network. Containers share a
kernel, and a regular VM host is another server to patch and lock down. fenice
puts each project or untrusted task in its own Linux VM — with no shared
folders, no SSH agent forwarding and no Host to administer — so a bad
dependency, a leaked token or a misbehaving agent stays inside that one VM.
The Host and its API know nothing about coding; coding setup is optional, so
the same VMs also fit agent sandboxes, fuzzing or throwaway work.

The name is Italian for phoenix: the Host comes back from one file on every
boot, a bad update rolls back by itself, and a lost VM comes back from its
backup.

**Status: under construction.** Not ready for daily use yet (`feniced` and
`fenice` are still stubs). Milestones 0 and 1 are done: the Host image builds
and boots to `HEALTHY` in QEMU and a Proxmox test VM, with boot-time
hardening Proofs. Milestone 2 (first Firecracker VMs and network isolation) is
in progress; see the
[milestones](https://github.com/plumarius/fenice/milestones).

## What it will look like

From the Mac:

```
$ fenice create fowl --repo <you>/fowl
fowl running, 10.122.0.14 (2.4 s).
$ ssh fowl
$ fenice list
NAME   CPUS  MEM  DISK  STATE    ADDRESS     BACKUP            CLAUDE LOGIN  GH TOKEN
fowl   4     4G   12G   running  10.122.0.14 2026-12-13 03:00  ok            expires in 61 d
```

## How it works

- The Host runs one EFI file, built with Buildroot, from RAM. It has no shell
  and no SSH, and runs hardening Proofs on every boot.
- `feniced`, the host agent, runs each VM in Firecracker's jailer with core
  scheduling, its own `/30` network, NAT to the internet, and no way to the
  local network, the Host or other VMs.
- `fenice`, the CLI on the Mac, talks to `feniced` over TLS with pinned keys,
  and proxies `ssh` to VMs over the same connection — at home or in the cloud.
- VM disks live on an encrypted data partition unlocked from the Mac, with
  nightly encrypted backups to an append-only NAS server or a locked bucket.
- Coding setup (tools, GitHub token, Claude login) happens over SSH from the
  Mac, and only for VMs created with `--repo`.

## Documents

- [PLAN.md](PLAN.md): the goal, the decisions and the milestones.
- [THREAT_MODEL.md](THREAT_MODEL.md): what fenice defends against.
- [GLOSSARY.md](GLOSSARY.md): the words we use.
- [docs/adr/](docs/adr/): the decisions, with their reasons.
- [CONTRIBUTING.md](CONTRIBUTING.md): how changes are made.
- [SECURITY.md](SECURITY.md): how to report a vulnerability.

## Building

On a Mac with Go 1.27, [OrbStack](https://orbstack.dev/) and shellcheck:

```
make check                         # every check that CI runs, except the image build
make check-linux                   # Linux-only Go tests on an Ubuntu VM, as CI runs them
make cli agent                     # the programs, into bin/
make build-machine                 # once: the Linux machine that builds the Host OS
make os BOARD=qemu-test            # the Host image, bin/fenice-qemu-test.efi, and a disk with it (.img)
make kernel-config                 # check the Host kernel config and metrics without a build
make guest-kernel-config           # check the guest kernel config without a build
make os BOARD=dell-precision-5540  # the Dell laptop Board: microcode and milestone 1b drivers
make test BOARD=qemu-test          # boot the Host image in QEMU and run the boot tests
make test-vm                       # boot it in a Proxmox test VM (Site config: docs/site.example.toml)
make os test DEBUG=1               # the Debug build, with a shell and login prompt (never installed on a Host)
make guest-image                   # the Debian 13 Base image for VMs, bin/debian-13-*.ext4, and its manifest
```

## License

Copyright (c) 2026 plumarius.

fenice is under the [GNU Affero General Public License, version 3 only](LICENSE)
(`AGPL-3.0-only`). Versions published before the change from MIT stay under
the MIT License. Other software in the images, such as Linux and Firecracker,
keeps its own license.
