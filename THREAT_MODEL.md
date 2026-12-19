# Threat model

Version 0, written in milestone 0, before the Host exists. It says what fenice
must protect, from whom, and how. Each control names the milestone that builds
it, or says "in place". Words such as Host, VM and Spec are defined in
`GLOSSARY.md`; the numbered decisions and questions are in `PLAN.md`.

Update this file when a milestone changes a boundary, adds a control, or
settles an unknown.

## What we protect

- **The Mac.** It holds the keys that matter most: the key that signs Host
  images, the TLS client key for `feniced`, the data partition unlock key,
  and the password manager with the restic password.
- **The Host.** `feniced` runs as root and holds the Host's TLS key and the
  restic password.
- **Every other VM**, with its code and its secrets (GitHub token, Claude
  login).
- **The home network**: the NAS, the router and every other device.
- **The backups** on the NAS.
- **This repository and its releases**, because a bad release becomes the
  Host image.

## Who we defend against

- **A hostile VM.** The main attacker. Assume root inside the VM and
  malicious code: a bad dependency, a leaked token, or a coding agent that
  does something wrong or was told to by text it read.
- **Someone on the home network**, such as another device that was
  compromised.
- **A compromised dependency or CI action** in the build of fenice itself.
- **A thief** who takes the laptop.
- **Anyone on the internet**, for a Host in the cloud (section 8).
- **Someone with the user's cloud account but not the Mac.** They can
  snapshot the disk, boot a rescue system, read the console and change
  user-data (section 8).

Out of scope: an attacker who controls the Mac (it holds every key), an
attacker with long physical access to the laptop (Secure Boot is off until
milestone 10), and GitHub or Anthropic themselves. For a Host in the cloud,
also the provider: whoever runs the hardware, the firmware and the outer
hypervisor, and anyone who can order the provider by law (section 8).

## 1. The main boundary: a VM versus everything else

A VM must not reach the Host, another VM, the Mac or the home network.

| Threat | Control | When |
|---|---|---|
| Escape from the VM into the Host | KVM and Firecracker (a small device model); the jailer runs each Firecracker process as its own uid (one per VM), in a chroot on its own small tmpfs, with Firecracker's default seccomp filters, its own network namespace and its own cgroup (ADR 0015). The default filters exist only in a release build for `x86_64-unknown-linux-musl`: a debug or glibc build silently gets an empty filter, so the package uses that build (#222) and a test checks `Seccomp: 2` on every Firecracker thread (#237). An escape from the guest lands in that process, not in root | M2 |
| Side channels between VMs on sibling threads of one CPU core | The Dell Board defaults to `nosmt` for the MVP (5 physical cores for VMs); Boards with SMT enabled give every VM its own core scheduling cookie so two VMs never run on the same core at the same time; core 0 is for the Host (decision 26, ADR 0010). The CPU (906ED) has no MDS or L1TF; TSX is off. Microcode built into the kernel (decision 27) | M2, M1 |
| Side channels between VMs through shared memory pages | No KSM, so the Host never merges equal pages of two VMs into one; `os/kernel/rules.txt` holds it off and a proof checks it (#76) | M2 |
| Attacks through nested virtualization | `kvm_intel.nested=0` (decision 27) | M1 |
| Bugs in KVM code that a guest can reach but Firecracker never uses | SMM, Hyper-V and Xen emulation and AMD support are not built into the Host kernel; rules in `os/kernel/rules.txt` keep them out | M1 |
| Kernel bugs reachable from the jailed Firecracker process | Heap memory zeroed on allocation and on free, no slab merging, a random kernel stack offset on each syscall, checked copies to and from user space; no io_uring, no 32-bit syscalls, no vsyscall page (`os/kernel/hardening.config`, checked by `os/kernel/rules.txt`); no userfaultfd (off in the default config, held off by `os/kernel/rules.txt`) | M1 |
| Root on the Host (after a second bug) reads or changes the running kernel | Lockdown in confidentiality mode from early boot; no `/dev/mem`, `/dev/port`, `/proc/kcore`, debugfs, kexec or hibernation; Yama on; a panic or an oops reboots after 10 s | M1 |
| A PCIe device plugged into the Thunderbolt port reads or writes Host memory with DMA, or sends interrupts | The IOMMU is on from boot in strict mode, with interrupt remapping, and the EFI stub stops PCI bus mastering until the kernel sets the IOMMU up | M1 |
| A process that escaped a VM (its own uid) writes into the Host's root | The root is a tmpfs mounted `mode=0755`, not the tmpfs default `1777`, and `nosuid`. It is not `nodev` yet, because the jailer creates `/dev/kvm` with `mknod` inside its jail; once each jail is its own tmpfs (ADR 0015), the root can be `nodev` | M1, M2 |
| Reaching the home network or another VM | One `/30` per VM in its own network namespace; `inet` tables that drop by default; every private, link-local, CGNAT and multicast destination dropped; the Host answers only DNS on the gateway (decision 9) | M2 |
| Faked source addresses | One source-address rule per TAP device (decision 9) | M2 |
| IPv6 paths around the rules | IPv6 off on the Host as a whole: `ipv6.disable_ipv6=1` on the built-in command line gives no interface in any network namespace an IPv6 address, and fenice-init sets the `all` and `default` `disable_ipv6` sysctls as a second layer; the health line reports `ipv6=off` (#54). Every VM-facing interface is in that set (decision 9) | M1, M2 |
| Unseen misuse of the network | nftables logs every new connection per VM; a pure-Go per-VM DNS forwarder (`feniced dns-worker`, zero-root pre-bound `:53` FDs, `CapEff=0`, no `dnsmasq`) logs every DNS lookup (decision 11, ADR 0013) | M2, M3 |
| A bug in the resolver changes the network | Each VM's resolver (`feniced dns-worker`) runs in the VM namespace as its own uid (`200000 + n`, ADR 0015) with no capability (`CapEff=0`). Only `feniced` in the root namespace writes nftables; resolved addresses for allowlist VMs reach nftables only through `feniced` (ADR 0013) | M2, M3b |
| The Host parses a file system a guest wrote, and a parser bug runs on the Host | The Host's pre-boot writes (`debugfs`) and `resize2fs` run only on fresh clones of Base images made by the build recipe, never on a disk a guest has used, and they run as the VM's uid with no capabilities. A captured VM disk is never a trusted Base image (#257, #125) | M4 |
| Known kernel or Firecracker bugs | Pinned versions with hashes; kernel point releases on a schedule, with automated rebuilds; triaged in `docs/security/advisories.md` | M2, M10 |

What is left:

- An escape bug in KVM or Firecracker together with a second bug that gets out of the jailer gives root on the Host, and with it every VM and every secret on the Host.
- A compromised Firecracker can open any file in its own jail, and connect to an abstract Unix socket in its network namespace. Nothing may listen on one there (#134).
- Outgoing traffic is open in v1 (decision 12), so a VM can send its own data anywhere. The connection log shows where; it does not stop it. Even with `egress: allowlist` (M3b), allowing a broad multi-tenant domain such as `github.com` does not stop exfiltration (for example, pushing to a repository the attacker controls).
- A guest can avoid the DNS log (by using another resolver); it cannot avoid the connection log.
- All VMs share one nftables table in the root namespace (`table inet fenice`): a mistake in a shared chain (such as `antispoof` or `forward`) reaches every VM (ADR 0013).
- Allowlist VMs depend on `feniced` to learn new addresses from DNS: while `feniced` is down, already-allowed addresses keep working until they expire, but no new resolved address enters the VM's nftables set (ADR 0013).
- Core scheduling does not stop a guest from attacking the Host through kernel code that runs on its sibling thread, and it does not help against side channels that work on one thread. GDS (Downfall) shows as "Vulnerable" under Proxmox and must be checked under the fenice kernel. Intel's Baseline Servicing for this CPU ended on 2026-06-30, so a new side channel may get no microcode fix; then the answer is SMT off.

## 2. The Mac's clients

The programs on the Mac that talk to a VM are part of the boundary: a client
that trusts the VM lets the VM reach the Mac.

| Threat | Control | When |
|---|---|---|
| The VM uses the SSH connection to reach the Mac | Plain `ssh` with `ForwardAgent no`, `ForwardX11 no` and no other forwarding; a pinned host key per VM, written before the first boot | M4 |
| A remote editor runs code on the Mac for the VM | Remote editors whose client trusts the remote side (VS Code Remote-SSH and similar) are not supported. Editing happens inside the VM, in a terminal or in code-server in the browser (decision 13) | M4, M5 |
| The Mac trusts a VM's TLS proxy for every site | A VM's proxy CA (section 3.1 of `docs/research/tls-interception-proxy.md`) is never installed in the Mac's trust store, also not to make code-server's certificate work. The Mac's browser would then trust that VM's proxy for every site. The proxy is proposed, not built; its ADR is #112 | M5 |
| A shared folder lets the VM write to the Mac | No shared folders; code lives only inside the VM (decision 13) | v1 |
| The terminal acts on output that the VM controls | The terminal that runs `ssh` must not let that output write the clipboard (OSC 52) or run actions on the Mac. No terminal server runs inside VMs | Setup on the Mac |
| A link printed by the VM leads somewhere else | The Claude `/login` flow prints a URL in the VM that you open on the Mac. A hostile VM can print any URL. Open only links whose address you checked | Your habit |

What is left:

- The route to the VMs stays on the Mac's Wi-Fi service away from home (question 7). The pinned host keys stop a login, but a connection attempt still goes out on the other network.
- A branch pushed by a VM and later checked out on the Mac can carry files that execute code on the Mac: git hooks, `Makefile`, `package.json` scripts, `.vscode/tasks.json`, `.claude/settings.json` and `.github/workflows`. Isolation inside the VM does not make reviewing pushed branches optional.

## 3. The network versus `feniced`

`feniced` runs as root and listens on all addresses.

| Threat | Control | When |
|---|---|---|
| Another device on the home network talks to `feniced` | nftables lets only the Mac's address reach its port | M3 |
| Someone fakes the Mac's address, or sits in the middle | TLS 1.3 with pinned keys on both sides, like SSH; no CA and nothing that expires (decision 19) | M3 |
| Recorded traffic is decrypted later by a quantum computer | Go's default hybrid post-quantum key exchange (`X25519MLKEM768`) stays on, and a test checks it (decision 19) | M3 |
| A quantum computer forges the pinned key | ML-DSA keys, or Ed25519 replaced by ML-DSA before 2030, when NIST deprecates EdDSA (decision 19) | M3 |
| A removed client comes back through TLS session resumption | The pin is checked in `tls.Config.VerifyConnection`, which also runs on resumed sessions, never in `VerifyPeerCertificate` (decision 19) | M3 |
| A VM talks to `feniced` | VMs reach the Host only on DNS (section 1) | M2 |
| Someone on the network path sets the Host's clock | The clock is never earlier than the clock floor, so an old expired certificate or old signed data cannot be made to look current. SNTP replies count only with our random origin, on a connected socket, and the median of up to three servers is used. Plain SNTP has no authentication: an on-path attacker can still move the clock forward, and fenice-init never marks the clock as synchronized for that reason. chrony with NTS fixes this later | M1 |
| A device on the home network sends the Host bad DHCP replies | fenice-init reads a reply only after checking every length, the transaction id and the MAC; a fuzz test covers the parser. It refuses a lease that overlaps the VM prefixes (`internal/vmnet`), is a `/32`, or is the network or broadcast address of its subnet. It drops a router that the kernel would refuse as a gateway (off the lease's subnet, the lease's own address, or the subnet's network or broadcast address), and a DNS server inside the VM prefixes. When it refuses a reply, the uplink log names the reason. A rogue DHCP server can still route the Host's traffic through itself, so everything that matters is authenticated end to end (pinned-key TLS, signed images) | M1 |

What is left:

- How a new Mac or a new Host learns the other side's key (enrollment) is not designed yet. It is designed first in milestone 3.
- A device on the home network can still flood the Host's network port.

## 4. The release chain

fenice is developed inside fenice VMs, and each such VM has a token that can
push to this repository. A VM must not be able to change `main`, create a
release, or get an image onto the Host.

| Threat | Control | When |
|---|---|---|
| A VM token merges to `main` or creates a `v*` tag | The repository is in the `plumarius` organization; VM tokens belong to the machine account `fenice-dev` (write role, no bypass). Rulesets: `main` needs a pull request, an approval by the code owner from someone other than the last pusher, squash merge, and the required checks; `v*` tags can be created only by an organization admin (decision 22, ADR 0001) | In place |
| A release is changed after it is published | Immutable releases | In place |
| A CI workflow is used to write to the repository | The workflow token is read-only by default and cannot approve pull requests; each job asks only for the permissions it needs, and checkouts keep no credentials | In place |
| A compromised CI action | Every action is pinned to a commit SHA, with Dependabot updates after a 7-day cooldown | In place |
| A changed download in the build | Buildroot itself and the kernel are checked against pinned SHA-256 hashes; Buildroot is set to refuse any download without a hash; Go modules are checked by `go.sum` | In place |
| A kernel option silently dropped or turned on | `scripts/check-kernel-config` in CI and at the end of every build. On every boot, fenice-init also tries what the hardening forbids, and the health line fails when the kernel allows it (ADR 0012) | Config check in place; proofs on boot in place for 73 options, 13 sysctls and 3 command line parameters; every other item has a reason (#87) |
| Hardening added without a test that it works, or a proof that no longer matches the hardening | Every kernel option, sysctl and command line parameter needs a **Proof** or an exception with a reason; the coverage test in `internal/hardening` fails otherwise, in `make check` and CI (ADR 0011). The proofs run on every boot (ADR 0012) | Check in place; 71 proofs in place |
| A shell or a login gets into the normal Host image | The normal image has no BusyBox and no init system; `scripts/check-rootfs` at the end of every normal build fails on a shell, a getty, a login program or an empty password. Only debug builds, for QEMU, have a shell | In place |
| A changed or malicious package in the Base image | Debian packages are checked by apt's signatures; the snapshot.debian.org date is pinned in git, so the same commit gives the same packages; the image hash is recorded at `fenice image push` (#224, #257) | M2, M4 |
| A Hardware report in a pull request turns on a driver, adds a firmware file, or exposes someone's serial numbers | Every module name must be in the Rescue image's checked module map, and every firmware name must be a file in the pinned linux-firmware package; firmware hashes come from that package, never from the report; CI runs the privacy check on every committed report; the code owner reviews the generated diff (ADR 0009) | M7b |
| A `fenice bugreport` bundle leaks secrets, traffic logs, or identifying values onto a public issue | Typed allowlist omits DNS/connection logs, tokens, keys, VM/repo names, `$HOME` paths, LAN IPs, MACs, and hardware serials/UUIDs; a built-in privacy verifier checks every bundle before writing; bundles stay local and are never auto-uploaded (ADR 0023) | M4 |
| A VM, or a compromised CI, gets an image onto the Host | The Host accepts an image only with a signature made with the Mac's key; the CLI also checks the GitHub attestation (decision 21) | M7 |

What is left:

- The owner's GitHub account has the bypass. If it is taken over, the code
  on `main` falls; the Host still refuses images that the Mac did not sign.
- A malicious new upstream release that we choose to update to passes every
  hash check. The cooldown and review are the only defense.
- In milestone 7 the release workflow needs a bypass for `v*` tags, which
  makes that workflow part of this boundary.

## 5. What a compromised VM exposes

These secrets are inside the VM, so a VM that is fully compromised gives them
away. Only VMs created with `--repo` hold them.

| Secret | Reach | Until |
|---|---|---|
| Its GitHub token | The repositories selected for this VM, with Contents, Pull requests and Issues. For repositories in `plumarius` it cannot merge or tag (section 4); for a repository under a personal account it carries that account's bypass | You revoke it, or 90 days |
| Its Claude login | The owner's Claude subscription | It ends (the CLI shows when), or you sign out this one login on claude.ai (question 4) |
| Its own code and data | Everything inside the VM | |

VMs hold no commit signing keys by default (decision 15): they push unsigned
commits to feature branches and GitHub signs squashed merges on `main`. If a
repository ever requires signed branch pushes, keys belong to the machine
account (`fenice-dev`), never the owner's personal account.

The VM can also use the home internet connection, so its traffic comes from
your address.

A secret stays valid until you revoke it by hand. In milestone 5, `fenice`
lists exactly what to revoke for a VM.

## 6. What a stolen laptop exposes

- Not the VM disks, the database or the restic password: the data
  partition is encrypted, and only the Mac holds its key (ADR 0019).
- The Host's TLS key and the unencrypted boot-state breadcrumb (Slot, image version, boot stage, and short error code only — no VM or user data; tampering with it cannot bypass the Mac's unlock confirmation because the CLI tracks its own requested reboots, ADR 0019, ADR 0023). Replace the key by enrolling a new Host.

What to do: revoke every VM's secrets (the list from `fenice`), change the
restic password, and enroll a new Host.

## 7. Resource abuse

A VM must not take the Host down or starve the other VMs.

| Threat | Control | When |
|---|---|---|
| A VM takes all memory | `memory.max` per VM in its cgroup | M2 |
| A VM takes all CPU | A VM in the Shared pool gets `cpu.weight` and a cap of its vCPU count; Dedicated cores are an exclusive cpuset partition; core 0 is for the Host (ADR 0010) | M2 |
| Files on the Host's root fill its memory | The root tmpfs has a `size=` (the image plus 64 MiB, at most a quarter of RAM) and an inode limit. Without them a tmpfs may take half of RAM, and the OOM killer cannot free that memory | M1 |
| A VM fills the disk | Create and backup refuse to run below a free-space floor; the jailer's `fsize` limit caps the size of any file Firecracker writes (ADR 0015) | M4, M2 |
| A compromised Firecracker fills the Host's memory through its jail | Each jail is its own tmpfs with a `size=` and an `nr_inodes=` limit (ADR 0015) | M2 |
| A VM fills the Host's memory or disk with logs | Capped, rate-limited logs on the data partition; a DNS flood test | M2, M4 |
| Endless serial console output | Firecracker's serial rate limiter, then bounded serial output | M2, M3 |
| A VM fills the shared conntrack table, so other VMs cannot connect | A per-VM `ct count` cap in the ruleset | M2 |

What is left:

- Network bandwidth is not limited in v1. One VM can fill the home uplink.

## 8. A Host in the cloud

ADR 0016 adds cloud targets: AWS first, then dedicated servers at
Hetzner and OVHcloud. The research is `docs/research/cloud-summary.md`.
Everything above still holds, with these changes.

**The provider is trusted.** No cloud offers a confidential VM that can
also run KVM, so fenice cannot hide a VM from the provider. AWS says in
its terms that its staff have no technical means to read an instance's
memory; Google logs most staff access (Access Transparency); on a
dedicated server the provider runs the firmware, the BMC and the network
boot, so it can change what boots before the Mac unlocks the disk. A US
provider can be ordered by US courts, also for data in EU regions.

| Threat | Control | When |
|---|---|---|
| A VM reads the cloud metadata service (`169.254.169.254`) and takes the instance's credentials | The link-local drop of section 1; no IAM role or service account; on AWS IMDSv2 with hop limit 1, and the endpoint off after first boot; the Host drops its own traffic to it after first boot (ADR 0016; `docs/research/cloud-privacy-security.md` section 7) | M12 |
| Someone on the internet reaches `feniced` | One TCP port; an unknown key is refused in the TLS handshake; new connections are rate-limited per source; the cloud firewall opens only that port (ADR 0020) | M12 |
| Someone with the cloud account copies the disk (snapshot, rescue boot) | The data partition is encrypted, and only the Mac holds the key (ADR 0019) | M7 |
| Someone with the cloud account reboots the Host into a changed image, to catch the disk key | After a reboot the CLI did not ask for, a person must confirm the unlock (ADR 0019) | M7 |
| Someone with the cloud account copies the Host TLS key from a snapshot and runs a fake Host at its address, to catch the disk key | Not stopped today: the pinned key matches. A person must confirm every unlock of a cloud Host (#441); later the TLS key lives in the TPM | M12 |
| Someone with the cloud account changes or rolls back blocks of the data partition | Not detected: no integrity on the data partition (ADR 0019, "Known gap") | after M10 |
| Someone with the cloud account puts a secret or a new pin into user-data | User-data holds only public data and is read once; the Host makes its own keys | M12 |
| The Host deletes or overwrites its backups | A bucket with versioning and Object Lock in compliance mode; the Host's key deletes only lock files; prune only from the Mac (ADR 0021) | M12 |
| A failed update when the cloud loses UEFI variables | The confirmed image is the fallback boot file; `BootNext` only tries (ADR 0022) | M7 |

What is left:

- **Side channels under nesting.** In a cloud VM the Host cannot see
  which vCPUs share a physical core, and microcode is the provider's job.
  Core scheduling still runs, but the health line reports the side-channel
  status as `unknown` (`docs/research/nested-virtualization.md`).
- **The provider's nested KVM.** A fenice VM's exits reach the provider's
  nested KVM code first. A bug there attacks the provider's host.
- **Abuse reports.** A VM's traffic comes from the Host's address. One VM
  that scans or sends mail can get the whole Host blocked, or the account
  suspended (Hetzner and OVHcloud forbid scanning). A per-VM connection
  limit and a drop of outgoing port 25 are planned in M12.
- **The bill.** On AWS and Google outgoing traffic is billed, so one VM
  can raise the bill.
- **Flooding.** Anyone can flood the Host's address; the provider's DDoS
  handling is the only defense.

## 9. Security-critical code

A bug in any component below can break a boundary in sections 1 to 8. Changes
to these paths require extra review and, where applicable, fuzzing or a boot
**Proof** (ADR 0011, ADR 0012). Planned paths name the milestone that introduces
them.

| Boundary | Code or package | Why it is critical |
|---|---|---|
| VM vs. Host kernel | Host Linux kernel (`KVM`, `virtio`/TAP, IPv4 stack, `nf_tables`, `conntrack`, `NAT`) and `os/kernel/rules.txt` | Runs directly on guest exits and guest packets; a memory-corruption bug gives Host kernel execution, and a crash bug reboots the Host |
| VM vs. Host user space | Firecracker and the jailer (`os/package/firecracker`, ADR 0002, ADR 0015), `internal/driver/firecracker` (M3) | Enforces the small MMIO device model, per-VM uid, chroot tmpfs, cgroup v2, core scheduling and seccomp filters |
| VM vs. LAN and other VMs | `internal/network` (nftables templates and renderer, ADR 0013, ADR 0024), `feniced dns-worker` (M2, M3) | Enforces per-VM `/30` isolation, anti-spoofing, IPv6 drop, conntrack caps and DNS allowlist forwarding; a mistake in the shared root table reaches every VM |
| Untrusted guest output parsed on the Host | `feniced` serial console reader, Firecracker API client (`#446`), NFLOG/DNS log readers (M3) | Parses bytes controlled by a hostile VM or a compromised Firecracker process as root |
| Host boot and hardening | `cmd/fenice-init`, `internal/boot` (mount, `switch_root`, DHCP parser, SNTP, `FENICE-META`), `internal/hardening` (boot Proofs) | Runs as PID 1 before any isolation exists; parses untrusted LAN DHCP/SNTP replies and proves every kernel hardening item on boot |
| Host control plane and storage | `feniced` TLS 1.3 pin check (`VerifyConnection`, ADR 0006, ADR 0020), `internal/api/server` auth and per-method role checks (M3, M11), data partition unlock (M7, ADR 0019), `fenice-backup` UID 65520 sandbox (M6) | Authenticates the Mac, enforces scoped client keys, unlocks VM disks and handles backup secrets |
| Host updates and release chain | Host update verification and `BootNext` rollback (M7, ADR 0022), `scripts/check-kernel-config`, `scripts/check-rootfs`, `.github/workflows/*`, `os/patches/*` hashes, `guest/rootfs/debian/*` | Prevents an unsigned image, a shell, a dropped kernel hardening option or an unverified download from reaching the Host |
| Mac-side clients | `internal/cli` writers for `~/.ssh/config.d/fenice` (M4), `fenice proxy` (M4, ADR 0020), `fenice cp` pure-Go `archive/tar` + `os.OpenRoot` extractor (M11), `fenice bugreport` allowlist and privacy verifier (M4, ADR 0023), plus the Mac terminal and `code-server` browser setup (§2) | A bug here lets a hostile VM write files on the Mac, hijack SSH options, exfiltrate secrets or execute code outside the VM |

Tracked advisories for upstream components in this table live in
`docs/security/advisories.md`.

## Unknowns

- **Which Claude login is which VM** (rest of question 4). One login can be
  signed out alone on claude.ai, but it is not yet known whether the list
  shows which machine each login is. Checked in milestone 5.
- **Enrollment.** How the Mac and the Host learn each other's key (section 3).
  Designed first in milestone 3.

Settled on 2026-12-14: question 4 (one Claude login can be signed out
alone) and question 5 (commits stay "Verified" after their key is removed).
Settled on 2026-12-18: question 9 (no per-VM signing keys by default; if
ever required, use `fenice-dev` rather than the owner's account).

## Known gaps in v1

- Secure Boot is off until milestone 10.
- Outgoing traffic is open and only logged.
- No offsite backup copy.
- A compromised VM keeps its secrets until you revoke them by hand.
