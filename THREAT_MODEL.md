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
| Known kernel or Firecracker bugs | Pinned versions with hashes; kernel point releases on a schedule, with automated rebuilds | M2, M10 |

What is left:

- An escape bug in KVM or Firecracker together with a second bug that gets out of the jailer gives root on the Host, and with it every VM and every secret on the Host.
- A compromised Firecracker can open any file in its own jail, and connect to an abstract Unix socket in its network namespace. Nothing may listen on one there (#134).
- Outgoing traffic is open in v1 (decision 12), so a VM can send its own data anywhere. The connection log shows where; it does not stop it.
- A guest can avoid the DNS log (by using another resolver); it cannot avoid the connection log.
- All VMs share one nftables table in the root namespace (`table inet fenice`): a mistake in a shared chain (such as `antispoof` or `forward`) reaches every VM (ADR 0013).
- Allowlist VMs depend on `feniced` to learn new addresses from DNS: while `feniced` is down, already-allowed addresses keep working until they expire, but no new resolved address enters the VM's nftables set (ADR 0013).
- Core scheduling does not stop a guest from attacking the Host through kernel code that runs on its sibling thread, and it does not help against side channels that work on one thread. GDS (Downfall) shows as "Vulnerable" under Proxmox and must be checked under the fenice kernel. Intel's Baseline Servicing for this CPU ended on 2026-06-30, so a new side channel may get no microcode fix; then the answer is SMT off.

## 2. The Mac's clients

The programs on the Mac that talk to a VM are part of the boundary: a client
that trusts the VM lets the VM reach the Mac.

| Threat | Control | When |
|---|---|---|
| The VM uses the SSH connection to reach the Mac | fenice writes one block per VM in `~/.ssh/config.d/fenice`, included on the first line of `~/.ssh/config`: no agent (`IdentityAgent none`), no X11, `ClearAllForwardings yes`, only fenice's own key, a pinned host key per VM written before the first boot, `StrictHostKeyChecking yes` (#298). fenice's own `ssh` calls read only that file (`ssh -F`). `fenice doctor` checks that the user's config does not change the block (#471). VM names follow one strict rule, because they are written into the file (#469) | M3, M4 |
| A bug in the `ssh` client lets the VM run code on the Mac | OpenSSH fixed server-to-client bugs in 10.4 and 10.6 (2026), and Apple fixed one in macOS 27.3. `fenice doctor` warns below a floor kept in the CLI (#471) | M4 |
| A file copied from the VM lands outside its target | `fenice cp` reads a tar stream with a strict reader, not the `scp`, `sftp` or `rsync` clients, and sets the quarantine flag (#474). Code leaves a VM through `git push` | M11 |
| A remote editor runs code on the Mac for the VM | Remote editors whose client trusts the remote side (VS Code Remote-SSH and similar) are not supported. Editing happens inside the VM, in a terminal or in code-server in the browser (decision 13) | M4, M5 |
| The Mac trusts a VM's TLS proxy for every site | A VM's proxy CA (section 3.1 of `docs/research/tls-interception-proxy.md`) is never installed in the Mac's trust store, also not to make code-server's certificate work. The Mac's browser would then trust that VM's proxy for every site. The proxy is proposed, not built; its ADR is #112 | M5 |
| A shared folder lets the VM write to the Mac | No shared folders; code lives only inside the VM (decision 13) | v1 |
| The terminal acts on output that the VM controls | The terminal that runs `ssh` must not let that output write or read the clipboard (OSC 52), answer report queries such as the title report (the VM can send a query as its last bytes, and the answer is then typed into the Mac's shell), or open files and apps from a link. Ghostty and Rex allow OSC 52 writes by default. `fenice doctor --terminal` measures the clipboard and report answers (#472); a person sets the terminal and records the result (#473). No terminal server runs inside VMs | Setup on the Mac, M4 |
| A link printed by the VM leads somewhere else | The Claude `/login` flow prints a URL in the VM that you open on the Mac. A hostile VM can print any URL. Open only links whose address you checked | Your habit |

## 3. The network versus `feniced`

`feniced` runs as root and listens on all addresses.

| Threat | Control | When |
|---|---|---|
| Another device on the home network, or anyone on the internet, talks to `feniced` | One TCP port on every address; a client without the pinned key is refused in the TLS handshake, before any request; nftables limits new connections per source address (ADR 0020) | M3 |
| Someone fakes the Mac's address, or sits in the middle | TLS 1.3 with pinned keys on both sides, like SSH; no CA and nothing that expires (decision 19) | M3 |
| Recorded traffic is decrypted later by a quantum computer | Go's default hybrid post-quantum key exchange (`X25519MLKEM768`) stays on, and a test checks it (decision 19) | M3 |
| A quantum computer forges the pinned key | ML-DSA keys, or Ed25519 replaced by ML-DSA before 2030, when NIST deprecates EdDSA (decision 19) | M3 |
| A removed client comes back through TLS session resumption | The pin is checked in `tls.Config.VerifyConnection`, which also runs on resumed sessions, never in `VerifyPeerCertificate` (decision 19) | M3 |
| A VM talks to `feniced` | VMs reach the Host only on DNS (section 1) | M2 |
| Someone on the network path sets the Host's clock | The clock is never earlier than the clock floor, so an old expired certificate or old signed data cannot be made to look current. SNTP replies count only with our random origin, on a connected socket, and the median of up to three servers is used. Plain SNTP has no authentication: an on-path attacker can still move the clock forward or back, but never earlier than the floor. The floor covers only what expired before the floor's date. Anything that expires after it, such as a scoped key, can be made valid again by setting the clock back. Every guest follows the Host clock through PTP, so this reaches apt and TLS in the guests too. fenice-init never marks the clock as synchronized for that reason. chrony with NTS fixes this later | M1 |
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
| The Host deletes or overwrites its backups | A bucket with versioning and Object Lock in compliance mode; a replaced version stays 30 days after it was replaced; the Host's key deletes only lock files; prune only from the Mac (ADR 0021) | M12 |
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

## 9. Every path in and out of a VM

Sections 1 to 8 list threats. This section lists the paths: every way
data, code or a request can cross a VM's boundary, in either direction,
and how we know each closed path is closed. A path that is allowed is
listed too, with what limits it. A new path, such as a new device, a new
CLI command or a new client on the Mac, adds a row here first.

"Proof" says where a test makes the dangerous thing happen and shows it
fails. `net-test.sh` is `tests/jail/net-test.sh` (#316): it runs two VMs
on the debug build in the Proxmox test VM. "None yet" means the control
is designed but nothing shows it works.

| Path | Direction | Allowed | Control | Proof |
|---|---|---|---|---|
| Another VM | out | no | Its own network namespace and `/30`; private destinations dropped (section 1) | `net-test.sh`: VM A's ping and TCP 22 to VM B time out |
| The Host, `feniced` included | out | only DNS on the gateway | The VM namespace's input chain and the root's `input_from_vm` drop the rest (ADR 0013) | `net-test.sh`: SYNs from inside a VM to the root's `feniced` port and TCP 22 are dropped; other gateway ports are dropped |
| The home network: router, NAS, other devices | out | no | Private, link-local, CGNAT and multicast destinations dropped | `net-test.sh`: `private_from_guest` drops them, and nothing with a VM address leaves the uplink |
| The cloud metadata service (`169.254.169.254`) | out | no | The link-local drop above; more in section 8 | None of its own yet (M12) |
| The internet | out | **yes, open** | NAT; every new connection logged; QUIC (UDP 443), DNS over TLS (TCP 853) and protocols other than TCP, UDP and ICMP refused; a per-VM connection cap | `net-test.sh`: the log names a connection; QUIC, TCP 853 and GRE are refused; the cap holds. **Nothing stops data from leaving**: the per-VM allowlist is #119, milestone 3b |
| DNS | out | yes | The VM's own resolver on its gateway, which logs every lookup (#165, not built yet) | None yet. A guest can use another resolver, or DNS over HTTPS, and skip the log |
| The internet or the home network, to the VM | in | no | `ingress: none`; NAT only; no route into the VM prefixes from outside | `net-test.sh`: a LAN host with a route through the Host cannot reach a guest's TCP 22 |
| `ssh`, `scp` and `rsync` from the Mac | in and out | yes | `fenice proxy` over pinned-key TLS; `feniced` dials from the gateway inside the VM's namespace, to TCP 22 only (ADR 0020). The VM picks the names of files copied out by hand with `scp`, `sftp` or `rsync`: only the client's own checks limit them. `fenice cp` does not use those clients (#474) | `net-test.sh` proves the gateway path in the ruleset. `fenice proxy` is not built yet (M4). None yet for copies (M11) |
| The SSH connection back to the Mac | out | no | The per-VM block: no agent, X11 or forwards, only fenice's own key, a pinned host key (section 2, #298) | None yet (M4): #470 runs `ssh` against a hostile SSH server and shows that agent, X11, forward and host key update requests fail |
| A web page the VM serves, such as code-server, in the Mac's browser | in | yes | `ssh -L` to one port (ADR 0020); never a VM's CA in the Mac's trust store (section 2) | None yet (M5). Gap: every port on `localhost` is the same site to the browser, and cookies ignore the port. Two VMs forwarded to `localhost` see each other's cookies, and one VM's page can send requests to the other's. The code-server design must give each VM its own site, such as `fowl.localhost`. Gap: Chrome does not ask before a loopback page sends requests to other loopback ports, so the page can reach every service on the Mac's `127.0.0.1` (#300) |
| Terminal output on the Mac | in | yes | The terminal must not let VM output write or read the clipboard (OSC 52), answer report queries, or run actions; open only links you checked (section 2) | None yet: `fenice doctor --terminal` (#472), and the measured result for Rex (#473) |
| Remote editors and shared folders | in and out | no | Not supported, and none exist (decision 13) | Nothing to test: there is no code for them |
| Code, in by `git clone` and out by `git push` | in and out | yes, through the internet path | One fine-grained token per VM, for the selected repositories; for `plumarius` repositories it cannot merge to `main` or tag (section 4) | The rulesets are in place. The CLI's write probe checks the token's reach (M5) |
| Secrets: the GitHub token and the Claude login | in | yes, only for `--repo` VMs | Delivered over SSH from the Mac; the Host never holds them; `fenice` lists what to revoke (section 5) | None yet (M5) |
| Settings at boot, from the Host | in | yes | The address on the guest kernel command line; pre-boot writes only into fresh clones of Base images (section 1) | None yet (M4) |
| The VM's disk, read by the Host | out | backups only | The Host never parses a file system a guest used; backups copy the disk file with a reflink; a restored disk is never a trusted Base image (section 1) | None yet (M4, M8) |
| Firecracker devices | in and out | net, block and the serial console | No vsock device and no shared file system are attached; serial output is rate-limited and bounded (section 7) | None of its own yet: no test reads the device list of a running VM |
| Shared CPU cores and memory | both | no | Core scheduling, `nosmt` on the Dell Board, no KSM (section 1) | A Proof on every boot for KSM (#76). Side channels have no test |

The three paths that matter most for a coding agent, and how they stand:

- **Data out to the internet** is open until #119. Today an agent with
  its token can send the code it reads anywhere; the log shows where, after
  the fact.
- **Pages served by the VM into the Mac's browser** need a design that
  keeps two VMs apart, before code-server ships.
- **Text from the VM in the Mac's terminal** depends on a setting that
  fenice does not check.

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
