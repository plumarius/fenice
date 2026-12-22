# Plan: fenice

Last updated: 2026-12-18

fenice is a small host OS that runs isolated Firecracker microVMs. Its first
use is one VM per coding project. The name is Italian for phoenix: the host
comes back from one file on every boot, a bad update rolls back by itself,
and a lost VM comes back from its backup.

This plan is public. Facts about one home network (addresses, router, NAS,
MAC addresses) live in `SITE.local.md`, which is git-ignored.

## 1. Goal

Isolated Linux VMs, quick to create, on a host nobody has to look after. A
problem inside one VM cannot reach the other VMs, the Mac, the NAS, the host,
or the rest of the home network.

The first use, and the one v1 is built and tested for, is one VM per coding
project. Such a VM holds one project's code, its tools, its Claude Code login
and its GitHub access. A bad dependency, a leaked token or an agent that does
something wrong stays inside that one project.

The design does not limit fenice to coding. The host, the API, the network,
storage and backups know nothing about GitHub, Claude or code; a VM is just a
VM. The coding features are optional steps in the CLI. Other uses (services,
heavy compute such as fuzzing, throwaway sandboxes) must fit later by adding
options, not by redesigning.

The VMs run on one machine, today a laptop that runs Proxmox. Proxmox is
replaced by the fenice host OS: one EFI file with the whole OS inside,
running from RAM, that nobody logs in to.

## 2. The finished product (version 1)

From the Mac:

```
$ fenice create fowl --repo <you>/fowl
Create a fine-grained GitHub token (opens the browser).
  Repository access: only <you>/fowl
  Permissions: Contents, Pull requests, Issues (read and write)
Paste the token: ****
Token reaches <you>/fowl, expires 2027-03-14. OK.
fowl running, 10.122.0.14 (2.4 s).
Installing dev tools (guest/setup/dev.sh)... done (1 min 10 s).
Try: ssh fowl

$ ssh fowl
fowl$ claude            # /login with the subscription; logins expire
fowl$ git push          # PRs squash-merge on GitHub, which signs main

$ fenice list
! backup of fowl failed last night (NAS unreachable)
NAME   CPUS  MEM  DISK  STATE    ADDRESS     BACKUP            CLAUDE LOGIN  GH TOKEN
fowl   4     4G   12G   running  10.122.0.14 2026-12-13 03:00  ok            expires in 61 d

$ fenice create scratch                 # just an isolated VM, no credentials
$ fenice create fuzz --cores 4 --mem 12G --no-backup
$ fenice backup fowl
$ fenice restore fowl --from 2026-12-10
$ fenice token fowl            # replace an expiring GitHub token
$ fenice host update fenice-0.4.0.efi
$ fenice host confirm          # after an update: keep the new image
$ fenice host logs
```

Every command starts by printing warnings: failed backups, tokens or logins
about to expire, low disk space, an update waiting for confirmation.

### Must have

1. **Host OS:** one EFI-stub kernel with the initramfs built in, running from
   RAM. No shell and no SSH: the normal image has no `/bin/sh` or other
   shell, no getty and no login (#41 checks it), and `/init` is a Go program
   (ADR 0008). A separate rescue image on a USB stick has a console shell.
2. **Host updates:** A/B slots with rollback. A new image becomes permanent
   only after the Mac confirms it can reach it.
3. **VM lifecycle from the Mac:** create, start, stop, delete, list, console,
   backup, restore. Linux guests on Firecracker. Size is chosen per VM: vCPUs
   in the Shared pool or Dedicated cores, memory and disk (ADR 0010).
4. **One minimal base image in v1:** Debian 13 with openssh-server,
   ca-certificates, curl, tmux (so work keeps running when the Mac
   disconnects) and unattended-upgrades, on mmdebstrap's `minbase` variant
   with `systemd-sysv`, `iproute2` and `chrony`. Nothing else. More base images can
   be pushed later with the same commands; there are no templates in v1.
5. **Routed network:** each VM has its own `/30` subnet behind the host. The
   host does NAT to the internet. VMs cannot reach the LAN, any private or
   link-local range, the host (except DNS on their gateway), or each other.
   No IPv6 for VMs.
6. **Logged outgoing traffic:** VMs may reach the whole internet. The host
   logs every new connection per VM (nftables) and every DNS lookup
   (`feniced dns-worker`, ADR 0013). A guest can avoid the DNS log, but not
   the connection log.
7. **Coding features, optional per VM (`--repo`):** the dev setup script
   (`guest/setup/dev.sh`: git, gh, build-essential, Claude Code and mise;
   Docker added post-MVP with `#322`; language toolchains are then installed
   per VM with mise), a GitHub fine-grained token for the project's
   repositories, and a separate Claude Code login. All of them reach the VM
   over SSH from the Mac. The host never sees a GitHub token. VMs hold no
   commit signing keys by default (decision 15). Without `--repo`, a VM gets
   no credentials at all.
8. **Editing happens inside the VM.** You connect with plain `ssh` and use a
   terminal editor and Claude Code inside the VM, or a browser editor
   (code-server) served by the VM. Remote editors whose client trusts the
   remote side (VS Code Remote-SSH and similar) are not supported, because a
   compromised VM could run code on the Mac through them.
9. **Sandboxing on the host:** jailer with cgroup v2, one uid and one network
   namespace per VM, default seccomp filters. The Dell Board defaults to
   `nosmt` for the MVP (5 physical cores in the Shared pool); Boards with SMT
   enabled use core scheduling so two VMs never run on the same core at the
   same time (ADR 0010).
10. **Storage:** VM disks on an XFS data partition, cloned from a base image
    with reflinks, block cache mode `Writeback`, `discard` on. Autostart at
    boot is a per-VM setting, on by default. Create and backup refuse to run
    below a free-space floor.
11. **Backups:** a per-VM setting, on by default. Nightly, crash-consistent (pause, reflink copy, resume),
    encrypted and deduplicated with restic, to an append-only server on the
    NAS. Each backup includes the VM's spec. A restore onto a wiped host has
    been tested.
12. **VMs for agents on untrusted code, optional per VM:** a deny-by-default
    egress allowlist (`egress: allowlist`), `fenice kill` that cuts the
    network and keeps the disk and logs as evidence, `fenice log` per VM, and
    snapshots with `reset` and `fork` (milestones 3b and 3c).

### Not in version 1

- Windows VMs (needs Cloud Hypervisor). The old Proxmox disk is kept, so the
  Windows VM stays reachable by swapping disks.
- A guest agent inside the VMs.
- Templates, exposing VM ports to the LAN, and per-VM
  exceptions to the "no LAN access" rule. The spec's network policy field
  (decision 30) is where these go later.
- An offsite backup copy.
- Access from outside the home network, until milestone 12 (ADR 0016).
- A web UI, more than one host, live migration, GPU passthrough.

### Done means these tests pass

- `fenice create` gives a VM you can SSH into in under 5 seconds. With
  `--repo`, the dev setup script finishes in under 10 minutes, and running
  it a second time changes nothing.
- **Isolation test**, from inside a VM as root:
  - the internet works, and DNS through the gateway works;
  - the Mac, the NAS, the router's admin page, any other private address, the
    host on any port but 53, and every other VM do not answer, over IPv4 and
    IPv6 link-local;
  - packets with a faked source address are dropped;
  - a DNS flood and endless serial console output do not grow host memory.
- Killing `feniced` leaves the VMs running, and the restarted `feniced`
  adopts them.
- After pulling the power and plugging it back in, the laptop powers on by
  itself, and marked VMs come back with no lost writes that the guest had
  flushed.
- **Restore after host loss:** wipe the test host's data disk, enroll the
  host again, `fenice restore fowl`, boot it, push a commit.
- **Update tests:** an image that does not boot, an image that hangs, an
  image with no network, and a power cut during an update all end on the old
  image with no help.
- The uplink adapter is unplugged for a minute and plugged back in; VMs reach
  the internet again with no help.
- The host runs for 30 days with no rescue boot, no reinstall and no failed
  nightly backup.

### The MVP: the first stop before version 1

The MVP is done when **I do my daily coding in one VM per project on the
fenice host, and my work is no less safe than it was on Proxmox.** It is a
subset of version 1: nothing above moves out of version 1, it only comes
later.

A feature is in the MVP if it is hard to add later: adding it after the
switch over would mean reinstalling the host, moving VMs or changing every
client. The disk layout and the encrypted data partition (ADR 0019), the
Connect API and pinned-key TLS enrollment are in that group. An allowlist,
snapshots or `fenice host update` can be added to a running host without
moving any VM, so they wait.

The MVP is done when these pass:

- The isolation test, on VMs made by `feniced` (test VM).
- `fenice create myproj` and then `ssh myproj` work from the Mac.
- A VM survives a host reboot, and killing `feniced` loses nothing.
- Inside a `--repo` VM, the dev setup script finishes, `git push` works with
  a token only that VM has, and `claude` logs in.
- The restore-after-host-loss test (the commit need not be signed).
- On the laptop: the power pull and the uplink unplug tests.
- The project VMs run on the new NVMe disk; the old Proxmox disk is kept
  aside, so going back is a disk swap.

| In the MVP | After the MVP, still in version 1 |
|---|---|
| Milestones 1b, 2, 3, 4, 6, 8 and 9 | Milestone 3b: egress allowlist, `fenice kill`, `fenice log` |
| Milestone 5: the dev setup script (without Docker), the token flow, the Claude login | Milestone 3c: suspend, snapshots, `reset` and `fork` |
| Milestone 7: the disk layout, the provisioning tool, the encrypted data partition | Milestone 5: the revoke list, code-server, Docker in guests (`#322`) |
| | Milestone 7: `fenice host update` and `confirm`, the watchdog, the four update tests |
| | Milestone 7b (on ice): the Rescue image and generated Boards (ADR 0009), only if external bare-metal demand justifies it |

Until `fenice host update` exists, the host is updated by hand: boot a
Debian live USB stick, copy the new EFI file into the unused slot, and set
`BootNext` with `efibootmgr`. That is fine for a few weeks, not for longer:
kernel security fixes need a new image. Milestone 8 in the MVP uses the
hand-written Dell Board and a Debian live USB stick in place of the Rescue
image.

Issues in the MVP carry the `mvp` label, and #386 holds its "done when". A new issue outside it gets no
`mvp` label and waits until milestone 9 is done.

## 3. How the parts fit

```
Mac                                  Host (laptop)                        NAS
---                                  -------------                        ---
fenice CLI -- TLS, pinned keys -->   feniced (runs as root)
ssh fowl   -- fenice proxy (TLS) --> |- SQLite state, reconcile loop
                                     |- nftables, TAP devices, netns
                                     |- feniced dns-worker per VM (not root)
                                     |- jailer -> firecracker, one per VM
                                     |     guest: Debian 13, sshd
                                     '- restic ---- HTTPS ---->         rest-server
                                                                        (append-only)
```

- The `fenice` CLI is the only client of `feniced`. `feniced` listens on all
  addresses and refuses any client without a pinned key in the TLS handshake
  (ADR 0006, 0020); nftables limits new connections to its port per source
  address.
- The VMs never see the LAN. They reach the internet through the host's NAT.
- All setup inside a VM after its first boot happens over SSH from the Mac.
  Before the first boot, the host writes the SSH authorized key, the VM's SSH
  host key and a fresh machine-id into the fresh clone of the base image. The
  hostname comes from the `ip=` argument on the guest kernel command line.

## 4. Decisions

ADRs are written when a decision is settled and first shapes code. The ADR
column names the ADR in `docs/adr/`, or the milestone that will write it.

| # | Decision | Why | ADR |
|---|---|---|---|
| 1 | Firecracker as the VMM; Cloud Hypervisor later for Windows, behind a driver interface | Smallest attack surface, fast boot; Linux guests are enough for v1 || 0002 |
| 2 | Host OS built with Buildroot as an EFI-stub kernel with the initramfs built in, running from RAM | One file to boot, sign and update; nothing on the host drifts || 0003 |
| 3 | Two-stage init: copy the initramfs to tmpfs, then `switch_root` | The jailer's `pivot_root` fails when root is the initramfs | |
| 4 | One Buildroot board folder per machine; hardware found at boot (uplink by name pattern and carrier, partitions by label) | A new machine needs one new folder, not code changes | |
| 5 | Go for `feniced` and `fenice`, with `CGO_ENABLED=0` | Pure-Go netlink and SQLite; static binaries; easy cross-builds from the Mac. The ruleset is loaded with the `nft` binary (ADR 0024) || 0004 |
| 6 | Our own small Firecracker API client, no SDK | `firecracker-go-sdk` was archived on 2026-11-10; we need about 10 calls | |
| 7 | API: Connect (connect-go v2) + protobuf, package `fenice.v1`, breaking-change check `WIRE_JSON`, declarative spec and status with a reconcile loop, a `host` field on every resource, a request id on every change | Typed clients, curl still works, self-repair after crashes || 0005 |
| 8 | State in SQLite (`modernc.org/sqlite`); `feniced` adopts running VMs after a restart; a copy of the database before every schema migration | No cgo; a rollback must find a database it can read | |
| 9 | Routed network: one `/30` per VM in its own netns, NAT out; `inet` tables with default drop; drop all private, link-local, CGNAT and multicast destinations; one source-address rule per TAP; IPv6 off on every VM-facing interface | A shared bridge needs many defenses on the LAN; these close the remaining leaks | 0013 |
| 10 | The Mac reaches the VMs through `feniced`'s TLS connection, with `fenice proxy` as the SSH `ProxyCommand`; no route on the Mac | The same path at home and in the cloud; no route that leaks on other networks; no collision with the Mac's networks | 0020 |
| 11 | VM address on the guest kernel command line (`ip=`); pure-Go per-VM DNS forwarder (`feniced dns-worker`, zero-root pre-bound `:53` FDs, no `dnsmasq`) serves DNS on each gateway and logs lookups; nftables logs new connections | No DHCP server; no C parser on the only Host port a guest reaches; native allowlist support without patching `dnsmasq`; logs a guest cannot avoid | 0013 |
| 12 | Outgoing traffic open by default, logged; a per-VM allowlist (`egress: allowlist`) in milestone 3b, designed in #119, where resolved names reach nftables only through `feniced` (ADR 0013) | An allowlist for every VM breaks every new tool; VMs that run agents on untrusted code need one; keeping nftables writes in `feniced` leaves the per-VM resolver with no capability | |
| 13 | Code lives only inside the VM; no shared folders; plain `ssh` or code-server, never a remote editor that trusts the VM | A shared folder or a trusting editor client lets a VM reach the Mac | |
| 14 | GitHub: one fine-grained token per VM (selected repositories; Contents, Pull requests, Issues; 90 days). For repositories in the `plumarius` organization the token belongs to a separate machine account (decision 22); for repositories under a personal account it belongs to that account. The token is delivered by the CLI over SSH (`gh auth login --with-token`); the CLI probes the named repository with the token, with a write probe that cannot succeed (a ref creation to a missing commit: HTTP 422 means write access, 403 means none), because a read works on a public repository even for a token that is still waiting for org approval, and reads its expiry from the `GitHub-Authentication-Token-Expiration` header | The host never holds a GitHub token. For a repository under a personal account, no API shows a fine-grained token's repositories or permissions, and the token page cannot pre-select repositories, so extra access cannot be detected. For `plumarius`, the owner sees the requested access when approving the token, and the organization caps token lifetime at 90 days; the API that lists an approved token's repositories (`GET /orgs/{org}/personal-access-tokens/{pat_id}/repositories`) works only for GitHub Apps | |
| 15 | Commit signing: no per-VM signing keys by default (settled 2026-12-18, question 9). VMs push unsigned commits to feature branches, and GitHub signs squashed merges on `main`. If a repository ever strictly requires signed branch commits, register keys on the machine account (`fenice-dev`), never on the owner's personal account | GitHub signing keys are account-wide and survive removal on already-pushed commits (question 5); keeping signing keys out of VMs prevents a compromised VM from signing as the owner across every repository and avoids the `admin:ssh_signing_key` scope on the Mac | |
| 16 | Claude Code: a separate `/login` with the subscription in each VM (it works over SSH: a URL to open on the Mac and a code to paste back); the CLI reads `claude auth status` (JSON, field `loginExpiresAt`, Claude Code v2.1.318 or later) over SSH, shows when each login ends, and warns before it does. Logins end after a fixed time that the docs do not state, and use does not extend them. One VM's login can be signed out alone on claude.ai (question 4) | No shared long-lived token; `claude setup-token` would put a one-year secret that cannot be renewed in every VM; API keys cost too much | |
| 17 | No guest agent in v1 | Crash-consistent backups and pre-boot setup cover v1; one program fewer to secure | |
| 18 | Backups: pause, XFS reflink copy, resume, then restic to `rest-server --append-only --private-repos --tls` in a container on the NAS; the VM spec goes into the backup; the restic password is made on the Mac and kept in the password manager; prune runs only on the NAS, with `--keep-within` rules only. Without a NAS: an S3-compatible bucket with versioning and Object Lock in compliance mode, prune from the Mac (ADR 0021) | The host can add backups but not delete them; a lost host does not lose the backups | |
| 19 | `feniced` and the CLI authenticate with pinned keys over TLS 1.3, like SSH; no CA, no expiring certificates. The pin is checked in `tls.Config.VerifyConnection`, which also runs on resumed sessions, never in `VerifyPeerCertificate` (`docs/research/connect-buf-api.md`). The key type is chosen in milestone 3: ML-DSA-65 if the Go line is 1.27 by then, otherwise Ed25519 with a switch before 2030 (NIST IR 8547 deprecates EdDSA after 2030). The hybrid post-quantum key exchange (Go's default) stays on | Nothing expires and locks you out; a CA key beside the client key added nothing || 0006 |
| 20 | Host updates: one EFI partition per slot; the new slot boots once with `BootNext`; it becomes the default only after `fenice host confirm` from the Mac within 10 minutes, otherwise the host reboots into the old slot; a reboot 10 s after a kernel panic (`CONFIG_PANIC_TIMEOUT=10` in the shared hardening fragment, so every Board has it); the confirmed image also at `\EFI\BOOT\BOOTX64.EFI` on both EFI partitions, so a lost `BootNext` or `BootOrder` boots it; `softdog` and `softlockup_panic` where there is no hardware watchdog (ADR 0022) | A local health check cannot see "the Mac cannot reach me"; one partition per slot survives a power cut during an update | M1b |
| 21 | Update images are accepted only with a valid GitHub attestation and a signature made with the Mac's key; the host checks the signature, the CLI checks both | A VM that can push to this repository cannot get an image onto the host | |
| 22 | The repository lives in the `plumarius` organization. VM tokens for it belong to a separate machine account, `fenice-dev`: an organization member with the write role and no ruleset bypass. The owner is an organization admin and keeps the bypass. Rulesets protect `main` and `v*` tags; immutable releases are on | fenice is developed inside a fenice VM, whose token has Contents write. A fine-grained token can only reach repositories of its own account or of an organization the account belongs to, and an owner's token carries the owner's bypass (question 8) || 0001 |
| 23 | Secure Boot off until milestone 10, then own keys enrolled together with Microsoft's (`sbctl --microsoft`) | Dell firmware may need Microsoft-signed option ROMs | |
| 24 | Kernel command line built in (`CONFIG_CMDLINE_OVERRIDE`), with `noinitrd`; no bootconfig | Otherwise it can be changed at boot. One gap stays: the early microcode loader reads the firmware's line before the built-in line replaces it, so `dis_ucode_ldr` in a boot entry would skip the microcode without showing in `/proc/cmdline`. So boot entries carry no options (#49), and the health line shows the microcode revision (#44) | |
| 25 | Host clock never set earlier than the commit the image was built from (the clock floor); then SNTP from Go once the uplink has an address, and chrony with NTS later | TLS and logs break with a clock in the past. Plain SNTP is not authenticated, so it never marks the clock as synchronized | |
| 26 | Core 0 is for the host; the other cores form a Shared pool (4 vCPUs and 4 GB by default), with optional `--cores N` Dedicated cores. On the Dell Board, the MVP defaults to `nosmt` (5 clean physical cores for VMs); `CONFIG_SCHED_CORE=y` stays in the kernel so Boards with SMT on give each VM its own core scheduling cookie | `nosmt` closes all sibling-thread side channels on an EOL Intel CPU (906ED) with minimal impact on coding builds; core scheduling stays available as a two-way door for newer CPUs or if builds need extra threads | 0010 |
| 27 | Intel microcode built into the kernel (`CONFIG_EXTRA_FIRMWARE`); `kvm_intel.nested=0` | Side-channel fixes depend on microcode; VMs do not need nesting | |
| 28 | Build on an OrbStack Linux machine on the Mac (arm64), with a toolchain that Buildroot builds from source. Proven 2026-12-14: a stock x86_64 image built in 20 minutes and boots (`docs/research/buildroot-arm64-host.md`). Since 2026-12-16 the toolchain is built once per machine (`make toolchain`) and each image uses it as an external toolchain, with a shared ccache: a new output folder takes about 5 minutes | Prebuilt toolchains need an x86_64 build host; a full build on the Mac costs no laptop memory | |
| 29 | Public repository in the `plumarius` organization, AGPL-3.0-only license (MIT until 2026-12-22), conventions in section 6 | On GitHub Free, rulesets (decision 22) and artifact attestations (decision 21) work only in public repositories. With the AGPL, a changed version that someone distributes or offers over a network must come with its source | |
| 30 | A general core: the host and the API know nothing about coding; GitHub, signing and Claude setup are optional CLI steps. The VM spec has a network policy field (`egress: internet`, `ingress: none`, the only values in v1), and per-VM `backup` and `autostart` settings | Other uses fit later by adding values and options, not by changing the API || 0007 |
| 31 | The base image is minimal Debian 13 (`minbase` with systemd-sysv, sshd, ca-certificates, curl, tmux, unattended-upgrades, iproute2 and chrony); coding tools come from `guest/setup/dev.sh`, run over SSH only with `--repo` | A VM that is not for coding carries no extra software; long-lived VMs get security updates with few surprises. A prebuilt dev image can come later if setup time matters | |
| 32 | Hand-written Board fragments cover the Dell laptop and cloud/dedicated server Boards (plus a `generic-x86` Board if broader bare-metal support is needed); the Rescue image probe and generated Boards (ADR 0009, milestone 7b) are kept on ice until real external bare-metal demand justifies them. The Host stays built in only (`# CONFIG_MODULES is not set`) | Avoids maintaining a second OS image and module-to-Kconfig mapper when a handful of short Board fragments suffice (`docs/research/hardware-probe-usb.md`) | 0009 |
| 33 | `/init` is `fenice-init`, a static Go program that stays PID 1; the normal image has no shell, no getty and no login | With no shell the boot cannot be shell scripts, and an attacker on the Host finds no shell to use | 0008 |
| 34 | Every hardening item (kernel option, sysctl, command line parameter) has a Proof: code that tries the dangerous thing and must see it fail. fenice-init runs the proofs on every boot and reports `hardening=ok` on the health line; an item with no proof needs a written exception | The config check shows that a setting is there, not that it stops anything | 0011, 0012 |
| 35 | Zero automatic phone-home telemetry (never from the Host; none in the CLI for MVP or v1). Shared leaf `internal/oplog` (`log/slog`) separates operational logs from per-VM traffic logs with a `/run/fenice/` early-boot handoff; a dedicated 320 MiB XFS `FENICE-META` partition holds pre-unlock metadata and `boot-state.json` (`<= 4 KiB`); user-initiated `fenice doctor` and allowlisted `fenice bugreport` handle debugging (works even while locked) | Preserves the Host trust model and EU ePrivacy compliance; allowlisting fails closed where scrubbing leaks; XFS on `FENICE-META` reuses `CONFIG_XFS_FS=y`, gives `0600` perms and crash-atomic renames, and keeps ESPs unmounted at rest; `efi-pstore` risks NVRAM bricking and `pstore/blk` lacks NVMe `panic_write` in Linux 6.18 | 0023 |

## 5. Security model (summary)

`THREAT_MODEL.md` is written in milestone 0 and kept up to date. Its core:

- **Main boundary:** a guest VM (assume fully hostile: root inside,
  malicious code, a misbehaving agent) versus the host, the other VMs, the Mac
  and the LAN. Enforced by KVM, Firecracker, the jailer, seccomp, cgroups,
  netns, core scheduling (ADR 0010) and the host firewall. Every hardening
  item has a proof that runs on every boot (ADR 0011, 0012).
- **The Mac's clients are part of the boundary.** Only clients that do not
  trust the VM are allowed: plain `ssh` with no agent, X11 or forwards,
  only fenice's own key and a pinned host key, set in a per-VM block that the
  user's own `~/.ssh/config` cannot override (#298), and a browser for
  code-server.
  The terminal that runs `ssh` (Rex on the author's Mac) shows output a
  hostile VM controls, so it should not let that output write or read the
  clipboard (OSC 52), answer report queries, or run actions on the Mac
  (`docs/research/ssh-client-hostile-guest.md`). No Rex server runs inside VMs.
- **Network versus `feniced`:** one TCP port, only with the pinned key
  (ADR 0020); new connections are rate-limited per source address.
- **Release chain:** the repository ruleset, pinned CI actions, attestations,
  and a signature from the Mac on every image the host accepts.
- **What a compromised VM exposes:** its own GitHub token (one project's
  repositories) and its Claude login (it can be signed out alone on
  claude.ai). VMs hold no commit signing keys by default (decision 15).
  `fenice` lists exactly what to revoke for a VM.
- **What a stolen laptop exposes:** the host's TLS key. The data partition,
  with every VM disk and the restic password, is encrypted, and the Mac
  holds its key (ADR 0019).
- **Resource abuse:** a guest cannot grow host memory (capped, rate-limited
  logs on the data partition, bounded serial output) or fill the disk past
  the free-space floor.

## 6. Repository and project conventions

### Layout

```
fenice/
  AGENTS.md  CLAUDE.md (@AGENTS.md)
  README.md  LICENSE (AGPL-3.0)  SECURITY.md  THREAT_MODEL.md  GLOSSARY.md
  CHANGELOG.md  CONTRIBUTING.md  CODE_OF_CONDUCT.md
  Makefile               # entry point: make cli, agent, check, generate, os BOARD=..., kernel-config BOARD=..., kernel-metrics, guest-kernel-config, board-config REPORT=... BOARD=..., rescue, guest-image, test, release
  go.mod  go.sum         # one Go module: github.com/plumarius/fenice
  release-please-config.json  .release-please-manifest.json
  cmd/
    feniced/             # host agent (linux/amd64)
    fenice/              # CLI (darwin/arm64, linux/amd64)
    fenice-init/         # the Host's /init (PID 1), built by Buildroot (os/package/fenice-init)
    fenice-probe/        # writes a Hardware report; runs on the Rescue image (ADR 0009)
  internal/
    api/gen/             # generated protobuf and Connect code (buf); never edited by hand
    api/server/          # Connect server; converts between api/gen and model (feniced only)
    api/client/          # Connect client (fenice only)
    boot/                # the boot steps of fenice-init: mounts, root, network, clock
    hardening/           # the Proofs that fenice-init runs on every boot (ADR 0012)
    cli/                 # CLI commands and the steps that run on the Mac: SSH config,
                         #   GitHub tokens, site config, fenice proxy
    core/                # reconcile loop; combines the packages below it
    driver/              # VMM driver interface; firecracker/ now
    network/             # the nftables ruleset as templates (nft/) and their renderer (ADR 0013)
    store/  backup/  image/
    model/               # Spec, Status, VM: plain Go types with no dependencies
    keys/  version/      # pinned keys; the build version
    vmnet/               # the address prefixes kept for VMs (ADR 0013)
    oplog/               # structured log/slog operational logging and /run/fenice handoff (ADR 0023)
  buf.yaml  buf.gen.yaml # at the root; the buf module is api/
  api/fenice/v1/*.proto
  tools/buf/go.mod       # buf alone, run with `go tool -modfile=tools/buf/go.mod buf`
  tools/protoc/go.mod    # protoc-gen-go and protoc-gen-connect-go
  tools/golangci-lint/go.mod  # golangci-lint, run by make lint
  tools/govulncheck/go.mod    # govulncheck, run by make vulncheck
  os/                    # Buildroot BR2_EXTERNAL tree, name FENICE
    external.desc  Config.in  external.mk
    configs/             # qemu_test_defconfig, dell_precision_5540_defconfig, rescue_defconfig,
                         # toolchain_defconfig (decision 28), debug.fragment
    board/               # common/, qemu-test/, dell-precision-5540/, rescue/
                         # a generated Board also holds reports/*.json, linux.generated.config
                         # and firmware.list (ADR 0009)
    kernel/              # fragments by feature: kvm, hardening, efi, net, microcode, ...
                         # and rules.txt, the rules for the final config (check-kernel-config)
                         # and metrics.txt, the options on, kernel size and syscalls per Board (make kernel-metrics)
    package/             # fenice-init, guest-kernel, feniced, firecracker (pinned version and hash)
    patches/             # also the hashes of pinned packages, such as the kernel
                         # (Buildroot itself is not in git: the Makefile downloads the pinned
                         #  release into ~/.cache/fenice on the build machine and checks its hash)
  guest/
    kernel/              # Firecracker's CI config for the same LTS as the base config,
                         #  a fenice fragment (keyboard, no modules) and a rules file
    rootfs/debian/       # mmdebstrap script and overlay for the minimal base image
    setup/dev.sh         # dev setup, run over SSH by `fenice create --repo`
  tests/                 # QEMU boot test, isolation test, update tests, API integration tests
  scripts/               # hooks/pre-push, check-commits, check-kernel-config, ...
  docs/
    adr/  research/  agents/
  .github/
    workflows/  dependabot.yml  pull_request_template.md  ISSUE_TEMPLATE/
  .claude/skills/
```

### How the layout grows

- **One public repository and one Go module** for everything a user runs or
  could run themselves. The layer test (below) keeps the programs apart, not
  separate repositories.
- **A folder is added in the pull request that adds its first file**, and
  that pull request updates the layout above. No empty folders ahead of time.
- **A second Go module only when people outside the project import the
  code**, so they do not pull in the host's dependencies. `tools/` already
  uses separate modules, to keep tool dependencies out of `go.mod`.
- **No npm in the main build.** A web page is Go `html/template` served with
  `embed` first. If a frontend ever needs npm, it lives in `web/<app>/` with
  its own lockfile and CI job, and Go embeds its built files; `make cli
  agent` keeps working without Node.
- **Each area has its own CI workflow with path filters**, as `image.yml`
  does. A check that branch protection requires must still report when its
  paths did not change: the job runs, and only its steps skip.
- **Nothing private is committed here.** Private material lives in private
  repositories.

### How we work

- **Conventional Commits**, checked in CI and in `scripts/hooks/pre-push`.
- **One pull request per user-visible change**, squash merged after your
  approval (the ruleset requires it). `docs`, `chore` and `ci` changes also go
  through a pull request, because the ruleset protects `main`.
- **One git worktree per change**, made from the latest `origin/main`.
- **release-please** owns the version, tags and CHANGELOG.md. The same version
  goes into the Go binaries and the host image's `/etc/os-release`.
- **Layers, checked by a test.** An arrow means "may import". A package may
  import only packages to its right on its own line:

  ```
  cmd/feniced -> api/server -> core -> driver, network, store, backup, image -> model, keys, version, vmnet, oplog
  cmd/fenice  -> cli -> api/client -> model, keys, version, vmnet, oplog
  cmd/fenice-init -> hardening -> boot -> model, keys, version, vmnet, oplog
  ```

  - Packages in the same layer do not import each other (`backup` does not
    import `store`); `core` combines them.
  - `model`, `keys`, `version`, `vmnet` and `oplog` import no other package of
    the module.
  - `api/gen` is imported only by `api/server`, `api/client` and `cli`, so
    protobuf types never reach `core` or the packages below it.
  - The two programs stay apart: `cmd/fenice` never reaches `api/server`,
    `core` or anything below `core`, and `cmd/feniced` never reaches `cli` or
    `api/client`.
  - A package belongs to the layer of its nearest named parent:
    `internal/driver/firecracker` is in the layer of `internal/driver`.
  - `api/gen` imports no other package of the module either.
  - Test harnesses under `tests/` and Go tools under `tools/` are in no
    layer and may import anything; no other package may import them. Imports made only by `_test.go` files
    are not checked.
  - The test lives in `tests/layers/`. A new package must be added both to
    the lines above and to `tests/layers/layers.go`.
  - Linux-only packages carry `//go:build linux`. The checks build with
    `GOOS=linux go build ./...` and `GOOS=darwin go build ./cmd/fenice`.
- **GLOSSARY.md** names the domain words: Host, Host image, VM, Base image,
  Board, Spec, Status, Reconcile, Network policy, Slot, Site config, Debug
  build, Rescue image, Hardware report, Role, Clock floor, Health line, Boot
  budget, Proof, Shared pool, Dedicated cores.
- **Public repository hygiene:** no addresses, MACs, hostnames or keys of one
  home network in the repository. Each installation keeps its site config on
  the Mac in `~/.config/fenice/site.toml`.

### CI (GitHub Actions)

- Every pull request and push: `go vet`, golangci-lint, govulncheck, unit tests, `buf lint`
  and `buf breaking`, generated code up to date, commit subjects, shellcheck,
  the kernel config check script, that `os/kernel/metrics.txt` matches
  the resolved config of each Board, and the nftables ruleset loaded into
  the runner's kernel (`tests/nft/run.sh`).
- Firecracker integration tests on the runner (standard Linux runners have
  `/dev/kvm`).
- The full OS build and the QEMU boot test: on a release tag, by hand, and
  weekly. A pull request runs it with the label `build-image`. Locally with
  `make test`.
- Every job: minimal `permissions`, actions pinned to a commit SHA with a
  version comment, `persist-credentials: false`, a timeout.
- Dependabot weekly for gomod and github-actions, 7-day cooldown. It does not
  update the tool modfiles yet (no support for the `tool` directive); they
  are updated by hand.

### Releases

- Immutable GitHub Releases with the host image (`.efi`), the rescue image,
  the CLI binaries, SHA-256 sums, a CycloneDX SBOM, `legal-info`, and GitHub
  artifact attestations.
- Weekly CVE report (`cve-check` against the SBOM); kernel stable point
  releases taken on a schedule.

## 7. Versions

| Part | Version | Policy |
|---|---|---|
| Buildroot | 2026.11 | Move to 2027.02 LTS when it is released |
| Host kernel | 6.18 LTS | Supported until December 2028; take stable point releases |
| Guest kernel | 6.18 LTS, Firecracker's CI config plus a small fenice fragment; Docker options later, if needed (#322) | Ships with the host image |
| Firecracker and jailer | 1.18 | Same version for both; pinned with a hash |
| Go | latest stable (1.27) | `go` line in go.mod one release behind |
| Guest OS | Debian 13 | `unattended-upgrades` on; `fstrim` timer on |

## 8. Hardware: Dell Precision 5540

Checked 2026-12-14.

- Intel i7-9850H, 6 cores / 12 threads, VT-x. 31 GB RAM. 1 TB NVMe.
- Network: a USB Ethernet adapter, Realtek RTL8153 (`r8152`, firmware
  `rtl_nic/rtl8153a-3.fw`), in the Thunderbolt 3 port, so the Thunderbolt
  driver is needed. It disconnected once in about 13 days. When it returns it
  is a new interface, so rules match by name, never by interface index.
- No Wi-Fi card. No battery detected: a power cut stops everything, which is
  why `Writeback` and "power on after AC loss" matter.
- UEFI with Secure Boot on (turned off for testing).
- Hardware watchdog: the Intel chipset watchdog (`iTCO_wdt`), not yet proven
  to work on this laptop.
- CPU stepping 13 (906ED), microcode 0x104 (checked 2026-12-15 under
  Proxmox): no MDS, no L1TF, TSX off. CPU n and CPU n+6 are sibling threads.
- Capacity: core 0 for the host, 5 cores for VMs. By default a VM runs in
  the Shared pool with 4 vCPUs; `--cores N` takes N of the 5 cores as
  Dedicated cores, and the Shared pool keeps at least 1 (ADR 0010).
  4 GB per VM by default.

## 9. Milestones

Each milestone is a GitHub milestone in `plumarius/fenice`, named with two
digits (`M00 Foundation`, `M01b Laptop hardware check`). The issues hold the
details; this table keeps one row per milestone. Each milestone has one
"milestone check" issue that holds its "done when" and is blocked by all the
other issues of the milestone.

Done so far: milestone 0 (closed 2026-12-14) and milestone 1 (closed
2026-12-16).

The MVP (section 2) ends with milestone 9. It leaves out milestones 3b, 3c
and 7b, and parts of milestones 5 and 7; the `mvp` label marks the issues it
keeps.

Every issue says where its test runs: on the Mac (QEMU, no KVM, so no
Firecracker), on the CI runner, in the test VM on Proxmox, or on the laptop.

Milestones 0 to 7 never touch the Proxmox install, apart from the test VM,
the hardware check day in milestone 1b and one read-only probe run in
milestone 7b. The install in milestone 8 goes onto a
**new NVMe disk**; the old disk with Proxmox is kept, so nothing is final.

| # | Milestone | Done when (where) |
|---|---|---|
| 0 | **Foundation.** First task: a full Buildroot build on the OrbStack machine (decision 28). Machine account, organization settings and rulesets (decision 22). Git, immutable releases, LICENSE, AGENTS.md, GLOSSARY.md, SECURITY.md, THREAT_MODEL.md v0, the M0 ADRs, CI, commit checks, hooks, dependabot. Go module, buf, Makefile, layer test. Buildroot download with hash check. Kernel config check script | CI is green on `main`; `make os BOARD=qemu-test` gives an EFI file (Mac) |
| 1 | **Host boots in QEMU and in the test VM.** Two-stage init, cgroup2, uplink detection by name, the clock floor and SNTP, kernel fragments (built-in command line, microcode), health line on the serial console, a debug shell in debug builds only (a test checks that the normal build has none). QEMU+OVMF boot test. Test VM on Proxmox (OVMF, Secure Boot off, `--cpu host`, 3 GB; nested KVM on in Proxmox) and a script that loads an image onto it and reads its serial console | `make test` sees "HEALTHY" (Mac); the same file boots in the test VM |
| 1b | **Laptop hardware check** (human work). With a stock Debian live USB: the adapter on Thunderbolt and its reconnect, a watchdog reset, `BootNext` on the Dell firmware, power-on after AC loss. With the fenice debug build and a minimal Dell config: the microcode revision. The ADR for decision 20 from the results | Every item has a written result in `docs/research/` (laptop). Blocks only milestone 7 |
| 2 | **One Firecracker VM by hand.** Question 3 settled and the ADR for decision 9. Firecracker and jailer packages (pinned, hashed). Jailer with cgroup v2, netns, `/30` routing, NAT, the full nftables ruleset as a file that `feniced` loads later, per-VM DNS forwarder (`feniced dns-worker`, no `dnsmasq`), connection logging, CPU pinning (`--cgroup cpuset.cpus=...` together with `cpuset.mems=0`, plus `memory.max`). Guest kernel from Firecracker's CI config with `CONFIG_IP_PNP=y` (without it the `ip=` argument is silently ignored). Firecracker's 6.18 CI config already sets it; a check makes sure the fragment keeps it. No Docker options yet (#322). First Debian 13 base image. The script that starts the VMs is throwaway | The network part of the isolation test passes with two VMs (test VM) |
| 3 | **feniced and fenice, version 0.** Connect API, spec and status, SQLite on the data partition (found by label), reconcile loop, thin `internal/driver` interface, own Firecracker client with tests on the CI runner, jailer start and the core allocator, the milestone 2 network setup and `feniced dns-worker` in Go, pinned-key TLS and enrollment (designed first), adopting VMs after a restart, `console` with bounded serial output, structured `log/slog` operational logs separated from traffic logs and the unencrypted boot-state breadcrumb (ADR 0023), warnings in every command, `--json` output on every command (#181). From here on, all tests run against a build with no shell | `create`, `list`, `start`, `stop`, `delete` work from the Mac; killing feniced loses nothing; the network isolation test passes on VMs made by `feniced` (test VM) |
| 3b | **Egress allowlist and kill switch.** The ADR for `egress: allowlist` in the Network policy (#119), the allowlist by address in nftables and by name in `feniced dns-worker` (which hands resolved addresses to `feniced` so names reach nftables only through `feniced`, ADR 0013), `fenice kill` (cut the network, pause, keep disk and logs), `fenice log` per VM with JSON output, a lifetime limit per VM that ends in delete or kill (#179) | With `egress: allowlist` a VM reaches only the listed hosts, and every other connection fails and is logged; `fenice kill` cuts a VM's network in under 5 seconds and keeps its disk and logs (test VM) |
| 3c | **Snapshots, reset and fork.** Suspend and resume (#81), the ADR for reset and fork with unique random state and keys per copy (#125), `fenice snapshot`, `reset` and `fork` | Suspend, resume, snapshot, reset and fork work from the Mac; forks of one snapshot have different random state and keys and cannot reach each other (test VM) |
| 4 | **Images, storage and Mac access.** Base image build and upload (`fenice image push`, `fenice image list`), XFS reflink clones with a per-VM disk size, pre-boot setup (authorized key, host key, a fresh `/etc/machine-id`; the hostname comes from `ip=`) written into the fresh clone without mounting it (`debugfs` or `e2tools`), so the host never mounts a guest filesystem; Base images come only from the build recipe, never from a captured VM disk, and pre-boot setup never runs on a disk a guest has used (THREAT_MODEL.md section 1), `Writeback`, the `Sync` IO engine and `"discard": true`, free-space floor, capped logs, autostart. `~/.ssh/config.d/fenice` with pinned host keys and no forwarding, tested against a hostile SSH server (#298, #470), `fenice proxy` (ADR 0020), `fenice host logs`, `fenice doctor` with checks of the Mac's ssh config and terminal (#471, #472), allowlisted `fenice bugreport` (ADR 0023), a DHCP reservation for the host (#48). The `Async` (io_uring) engine is not used: in 1.18 it is a developer preview, it does not support discard, its workers run outside the jailer's cgroup, and the Host kernel has no io_uring | A VM survives a host reboot; `fenice create` then `ssh` works; the flood part of the isolation test passes (test VM). The 5-second target is measured on the laptop in milestone 8 |
| 5 | **Coding features (`--repo`).** The dev setup script (CI runs it twice; Docker added post-MVP with `#322`), the token flow over SSH and `fenice token`, Claude `/login` and its expiry in `list`, question 4, a command that lists what to revoke for a VM, code-server as an option (designed first; it gets its own certificate, never one issued by a VM's CA) | The dev setup script finishes in under 10 minutes and a second run changes nothing; the isolation test still passes (test VM) |
| 6 | **Backups.** rest-server container on the NAS (append-only, private repos, TLS), or a locked bucket (ADR 0021), question 6, restic password from the Mac, nightly pause, reflink, resume and restic, the spec in each backup, weekly `restic check --read-data-subset`, `backup` and `restore`, `--keep-within` prune on the NAS, prune tested on a real-size repository | The restore-after-host-loss test passes (test VM) |
| 7 | **Host updates.** Release workflow (release-please, host image, CLI binaries, SHA-256 sums, SBOM, `legal-info`, attestations). Disk layout and a provisioning tool (two FAT32 EFI partitions `FENICE-A` and `FENICE-B`, a 320 MiB XFS `FENICE-META` partition as ADR 0023 says, the `FENICE-DATA` partition encrypted from the start as ADR 0019 says, slot A written). `BootNext`, `fenice host update` and `confirm`, 10-minute confirmation window, the reboot after a panic, watchdog, database copy before migrations, image signature and attestation checks | The four update tests pass, automated (Mac, QEMU+OVMF) |
| 7b | **Rescue image and generated Boards** (ADR 0009). `# CONFIG_MODULES is not set` in the rules. The Hardware report and `fenice-probe`, first run read-only on the Proxmox install of the laptop, with that report kept as research input. The Rescue image kernel config and its module map. `make board-config`, with several reports per Board, and the Host firmware package. The Rescue image: the same kernel source with Debian's config, drivers as modules, an erofs root, the probe by default and a rescue shell on a key press. `qemu-test` generated from a probe in QEMU, and CI that generates every Board again | CI generates `qemu-test` from the Rescue image and finds no difference (CI runner); the full probe, KVM check included, passes in the test VM |
| 8 | **Laptop and install.** the first boot of the Rescue image (milestone 7b) on the laptop, the Dell Board generated from its Hardware report and compared with the hand-written one, vzdump backups of the old VMs on the NAS, the new NVMe disk installed with the provisioning tool, the old disk kept aside. Then every test of section 2 on the laptop, including the power pull and the uplink unplug | The rescue image boots and can read the data partition; every test in section 2 except the 30-day run passes (laptop) |
| 9 | **Switch over.** Check that the decision 22 rules are in place before any VM gets a token for the fenice repository. Push the work in the old VMs to GitHub, then create the project VMs on the new host | Project VMs run on the new host |
| 10 | **Hardening.** Secure Boot with own keys; logs to the NAS (designed first); weekly CVE report; scheduled kernel point-release rebuilds; reproducible builds (two builds, same output) | The 30-day test passes, counted from a start date written in its issue (laptop) |
| 11 | **Agent access.** For an agent on the Mac that drives VMs (`docs/research/agent-sandbox-interfaces.md`, #148): THREAT_MODEL.md section 2 for an agent that reads VM output (#182), `fenice exec` and `fenice cp` with `--json` (#183), scoped client keys that allow some calls on some VMs, with an ADR (#184), `fenice mcp`, a stdio MCP server (#185), and a fenice backend for `defending-code-reference-harness` (#186). Needs milestones 3b and 4 | An agent on the Mac creates, runs and deletes VMs through `fenice mcp` with a scoped client key, and cannot touch a VM that key did not create (test VM) |
| 12 | **Cloud: AWS** (ADR 0016). The `aws-nitro` Board, `fenice host create --cloud aws` from the Mac with the user's own credentials, access from the Mac through `feniced` (ADR 0020), backups to a versioned bucket, the rollback fallback where `BootNext` is lost, and the isolation test against the platform addresses. Needs disk encryption (ADR 0019), the VM prefix setting (ADR 0017) and `fenice proxy` (ADR 0020) | Every condition of ADR 0016 holds on an AWS instance (AWS) |
| later | Windows on Cloud Hypervisor; a guest agent (application-consistent backups); offsite backups; Hetzner and OVHcloud dedicated servers, then Google Cloud (ADR 0016); RAUC; UKI and TPM; more than one host | |

Speed and efficiency work is spread over these milestones. Its research, and the list of speed ideas fenice does not use and why, is in `docs/research/speed-and-efficiency.md`.

## 10. Open questions

1. **Watchdog and power-on.** Does `iTCO_wdt` really reset this laptop, and
   does "power on after AC loss" work with no battery? Settled in milestone 1b.
2. **Early microcode with a built-in initramfs.** The plan builds microcode
   into the kernel with `CONFIG_EXTRA_FIRMWARE`; check in milestone 1b that the
   loader applies it. The health line already shows the revision from
   `/proc/cpuinfo` (#44); in a VM it shows `none`.
3. **Network namespace layout.** Settled by ADR 0013 (and updated
   2026-12-18): filters, NAT and conntrack live in the root namespace, and
   a pure-Go per-VM DNS forwarder (`feniced dns-worker`, no `dnsmasq`) runs
   in each VM namespace with no capability.
4. **Claude login revocation.** Settled 2026-12-14: yes. claude.ai
   Settings, Account, "Where you're logged in" lists each Claude Code login
   with its own "Log out" (Claude help center, "How do I log out of all
   active sessions"). Still to check in milestone 5: whether the list shows
   which machine, so the CLI can tell the user which entry is the VM.
5. **Verified commits after key removal.** Settled 2026-12-14: yes. Since
   2024-12-10 GitHub keeps a commit "Verified" in its repository network
   after its key is removed or rotated (persistent commit signature
   verification). The other side: commits that a thief pushed with a stolen
   key stay verified too (question 9).
6. **NAS filesystem.** If the NAS volume is Btrfs, read-only snapshots of the
   backup folder would add a second protection against deletion.
7. **The Mac route on other networks.** The route belongs to the Wi-Fi
   service, so it stays active away from home. SSH to a VM address on another
   network would reach whatever answers there; the pinned host keys stop a
   login, but the connection attempt still leaks. Settled 2026-12-17 by
   ADR 0020: there is no route on the Mac; SSH goes through `feniced`.
8. **Protecting repositories from their own VMs (decision 22).** Settled
   2026-12-14. Tested on a throwaway public repository with a fine-grained
   token of the admin: a direct push to `main` was blocked, but a REST merge
   of an unapproved pull request and a `v0.0.1` tag both succeeded through
   the admin's bypass. Without the bypass the tag was blocked (HTTP 422), but
   then the owner cannot merge their own pull requests. A fine-grained token
   only reaches repositories of its own account or of an organization the
   account belongs to. So the repository moved to the `plumarius`
   organization, and VM tokens come from a separate machine account with the
   write role and no bypass. Done in milestone 0: the machine account
   `fenice-dev`, fine-grained tokens accepted by the organization, and the
   rulesets (ADR 0001).
9. **Which account holds the VM signing keys?** Settled 2026-12-18: VMs
   hold no commit signing keys by default (decision 15). VMs push unsigned
   commits to feature branches, and GitHub signs squashed merges on `main`.
   If a repository ever strictly requires signed branch pushes, keys are
   registered on the `fenice-dev` machine account, never the owner's
   personal account.

## 11. Risks

- **Kernel security updates never stop.** Point releases must be taken on a
  schedule, with automated rebuilds.
- **Downtime while testing on the laptop** (milestones 1b and 8): the Proxmox
  VMs are off while the laptop boots from USB.
- **Capacity:** the running VMs share 5 cores. Many idle VMs fit in the
  Shared pool, but busy VMs there slow each other down, and each VM with
  Dedicated cores makes the pool smaller (ADR 0010).
- **Side channels on an old CPU:** Intel's Baseline Servicing for the
  i7-9850H ended on 2026-06-30, so a new side channel may get no microcode
  fix. The Dell Board defaults to `nosmt` for the MVP (ADR 0010), closing
  sibling-thread side channels; GDS (Downfall) still needs checking on the
  fenice kernel in milestone 1b.
- **USB network adapter.** Less reliable than built-in Ethernet. Keep a spare.
- **No offsite backup in v1.**
- **A compromised VM keeps its secrets** until you revoke them by hand.
