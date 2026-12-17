# fenice

fenice is a small host OS that runs isolated
[Firecracker](https://firecracker-microvm.github.io/) microVMs. Its first use
is one VM per coding project: each VM holds one project's code, tools,
Claude Code login and GitHub access, so a bad dependency, a leaked token or
an agent that does something wrong stays inside that one project.

The name is Italian for phoenix: the Host comes back from one file on every
boot, a bad update rolls back by itself, and a lost VM comes back from its
backup.

**Status: under construction.** Nothing runs yet. Milestone 0 (the
foundation) is in progress; see the
[milestones](https://github.com/plumarius/fenice/milestones).

## What it will look like

From the Mac:

```
$ fenice create fowl --repo <you>/fowl
fowl running, 10.200.3.2 (2.4 s).
$ ssh fowl
$ fenice list
NAME   CPUS  MEM  DISK  STATE    ADDRESS     BACKUP            CLAUDE LOGIN  GH TOKEN
fowl   4     4G   12G   running  10.200.3.2  2026-12-13 03:00  ok            expires in 61 d
```

## How it works

- The Host runs one EFI file, built with Buildroot, from RAM. It has no shell
  and no SSH.
- `feniced`, the host agent, runs each VM in Firecracker's jailer, with its
  own `/30` network, NAT to the internet, and no way to the home network or
  to other VMs.
- `fenice`, the CLI on the Mac, talks to `feniced` over TLS with pinned keys.
- Coding setup (tools, GitHub token, signing key, Claude login) happens over
  SSH from the Mac, and only for VMs created with `--repo`.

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
make check                  # every check that CI runs, except the image build
make cli agent              # the programs, into bin/
make build-machine          # once: the Linux machine that builds the host OS
make os BOARD=qemu-test     # the host image, bin/fenice-qemu-test.efi, and a disk with it (.img)
make kernel-config          # check the kernel config without a build
make os BOARD=dell-precision-5540  # the Dell laptop: microcode, no drivers yet
make test BOARD=qemu-test   # boot the host image in QEMU and wait for BOOT_EXPECT
make test-vm                # boot it in a Proxmox test VM (Site config: docs/site.example.toml)
make os test DEBUG=1        # the debug build, with a login prompt, for QEMU only
make guest-image            # the Debian 13 Base image for VMs, bin/debian-13-*.ext4, and its manifest
```

## License

[MIT](LICENSE)
