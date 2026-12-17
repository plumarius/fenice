# A router VM instead of netfilter in the Host

Date: 2026-12-17. Research for a question from the maintainer: should
nftables, the NAT and conntrack move out of the Host into a dedicated
"router VM", the way Qubes OS uses sys-net and sys-firewall, and can
Firecracker do it? It touches ADR 0002 (Firecracker, MMIO only), ADR 0011
(hardening proofs), ADR 0013 (filters, NAT and conntrack in the root
namespace), ADR 0014 (conntrack entries go with the VM), THREAT_MODEL.md
sections 1 and 3, and #134 (the ruleset).

## Question

Today ADR 0013 puts every filter rule, the NAT and all conntrack in the
Host's root network namespace. On `main` the Host kernel does not have
netfilter turned on yet: `os/kernel/rules.txt` lines 138 to 150 turn
xtables off and say that "decision 9 uses nftables, which milestone 2
adds". PR #364 (branch `feat/host-nftables`, head `0fea152`, still open on
2026-12-17) is the change that turns it on (section 3.3). So the question
comes at the right time. Once #364 and #134 land, every guest packet
passes the Host's IP stack, conntrack, defragmentation and the NAT.

The maintainer asks:

1. Does a router VM make more sense than netfilter in the Host?
2. Is it possible with Firecracker, and since which version?
3. Has anyone done it?

## How each claim is known

- **[code]**: read in a pinned source tree. Firecracker: `_vendor/firecracker-microvm-firecracker`
  at commit `52eb633` ("chore: Bump version to 1.20.0-dev", 2026-12-16), so
  it holds everything in 1.19.0. Linux: `_vendor/linux` at `v6.18.67`, the
  Host kernel.
- **[release]**: the GitHub release `v1.19.0` of Firecracker, published
  2026-12-17T16:41:08Z (`gh release list -R firecracker-microvm/firecracker`),
  and the docs at that tag (`gh api .../contents/docs/...?ref=v1.19.0`).
- **[docs]**: a project's own documentation or mailing list, read on
  2026-12-17. URLs are in the Sources section.
- **[cve]**: the Linux kernel CVE team's record repository,
  `https://git.kernel.org/pub/scm/linux/security/vulns.git`, cloned at
  commit `4a7043c` (2026-12-17). Each record names the changed files, the
  mainline fix commit and the fix in each stable line (the `.dyad` file).
  For CVEs that other CNAs assigned in 2022 and 2023: the cve.org record
  (`https://cveawg.mitre.org/api/cve/<id>`) and the NVD API.
- **[config]**: the resolved Dell kernel config in `fenice-build`
  (`~/.cache/fenice/kernel-config/dell-precision-5540.config`, written
  2026-12-17 22:15 from the PR #364 branch) and the guest config next to
  it (`guest.config`).
- **[unverified]**: not checked against a primary source, or not tested.
- **[lab]**: run on the throwaway lab VM (Proxmox VM 105, nested KVM,
  Host kernel 6.18.67, Firecracker 1.18.0 without the jailer). The
  commands and outputs are in `docs/research/router-vm-lab.md`; this note
  only gives the result and the section there.
- Apart from the [lab] points, nothing in this note was run on a machine.
- The local `main` of this checkout is behind `origin/main`. ADRs 0016 to
  0022 are read from `origin/main` (`7e9815a`).

## Result

1. **Yes, it is possible with Firecracker, and it does not need 1.19.** A
   router VM can be built today on Firecracker 1.18 with the MMIO transport
   only, if the Host keeps the network card and joins each guest's TAP to
   one of the router VM's TAPs with tc `mirred` (layout B below). Its
   limit is 17 MMIO devices per VM on x86_64, so about 15 guests, fixed at
   the router VM's boot. One extra idea, untested, removes that limit: one
   TAP for all guests, with a VLAN tag that the Host pushes per guest.
2. **The Qubes-style layout, where the router VM owns the network card
   through VFIO, is not a fit for this Board.** Firecracker 1.19 added VFIO
   passthrough and PCIe hotplug, but both are marked "Developer Preview",
   which the release policy says "should not be used in production"
   [code, release]. They also need `--enable-pci`, which ADR 0002 forbids.
   And the Dell's uplink is a USB adapter: passing it through means passing
   a whole xHCI controller, and the one it uses after a replug exists on
   PCIe only while something is plugged in (`laptop-hardware-check.md`
   section 1.2).
3. **Nobody runs a router VM on Firecracker that I could find.** Qubes OS,
   OpenXT and Ghaf do it on Xen or QEMU. Spectrum OS gives the network card
   to a "net VM" but runs the router itself in Host user space, not in a
   VM; that series is merged (section 1).
4. **The gain is real but narrower than it looks.** The nf_tables bugs that
   make the news, such as CVE-2024-1086, need `CAP_NET_ADMIN`. On fenice no
   guest and no jailed Firecracker can get that capability, because user
   namespaces are off. What a guest can reach in ADR 0013 is the packet
   path: the IP stack, conntrack's protocol trackers, defragmentation, the
   NAT, and the rules' expressions. A router VM moves exactly that code out
   of the Host kernel. The Host keeps the TAP driver, the ingress qdisc and
   `mirred`.
5. **The costs are large for a project with one maintainer:** a second OS
   image to build and update, an agent inside it that `feniced` talks to
   over vsock, connection logs that come from a VM a guest may have taken
   over, one VM whose crash cuts every VM's network, and more copies per
   packet.
6. **Recommendation: keep ADR 0013 for milestone 2.** Track the router VM
   as a later option, but not tied to "Firecracker 1.19+". If it comes
   back, the form to try first is layout B on the MMIO transport, which
   works with the Firecracker fenice already pins. Section 8 gives the
   triggers and the first experiment.
7. **The second pass did not change the recommendation.** What it found:
   - PR #364 builds in no conntrack helper and no NAT helper. A guest
     reaches the TCP, UDP, ICMP and generic trackers, IPv4
     defragmentation, the NAT core, `nf_conncount` and the rule
     expressions (section 3.3).
   - From 2022 to now, nine CVE records hit packet-path code that #364
     builds in and that a guest can reach. None is memory corruption that could
     run code. One is a kernel crash that a single guest can cause on
     purpose (CVE-2026-80590, fragments marked as GSO by the TAP's
     virtio-net header). Every packet-path memory corruption in the
     period was in helpers or DCCP, which #364 does not build
     (section 3.4).
   - In layout B the Host can drop netfilter completely. `feniced`'s port
     needs no nftables: pinned-key TLS already refuses strangers, and a
     classic BPF socket filter can drop SYNs by source without any
     capability. What is lost is a default-drop second layer and a
     per-source limit before the TCP handshake (section 4.3).
   - ADR 0020 (`feniced` dials the guest from the VM namespace) does not
     work in layout B as written. sshd on vsock in the guest, which
     Debian 13's systemd sets up by itself, is a clean replacement
     (section 4.3).
   - A connection log the router VM cannot forge is possible: the Host
     reads each guest's SYNs from its own TAP with a packet socket,
     before `mirred` (section 6.4).
   - Spectrum merged its `spectrum-router`, and it runs in Host user
     space, not in a VM. Qubes and OpenXT pass the network card to their
     network VM by PCI class, confirmed in their source (section 1).

## 1. Prior art

| System | Hypervisor | Who owns the network card | Where the firewall and NAT run | How guests connect | Source |
|---|---|---|---|---|---|
| Qubes OS 4.2 | Xen | sys-net, by PCI passthrough of every PCI device of class `02` (network controller) | In the "net qube" of each qube, usually sys-firewall, with nftables. "Rules are implemented on the net qube" | Xen netfront in the guest, netback in the net qube, one `vif` interface per client, routed, not bridged | Qubes salt formula `qvm/sys-net.sls` line 42 and grain `_grains/pci_devs.py` lines 15 to 21 [code]; firewall and networking docs |
| OpenXT | Xen | The Network Device VM (NDVM), by PCI passthrough of class `0x0200` (Ethernet) and `0x0280` (other network, such as Wi-Fi) | In the NDVM ("bridging and routing, netback, and the Network Manager") | Netfront and netback; "packets received on vif5.0 can only come from domain 5" | `OpenXT/manager` `templates/default/service-ndvm-hvm` lines 56 to 64 [code]; XPDS16 slides, xen-users 2016-07 [docs] |
| Ghaf (TII) | QEMU (q35) or crosvm, through microvm.nix | net-vm. USB Ethernet adapters (also `r8152`) go to it through QEMU's emulated xHCI; PCI passthrough on some reference boards | net-vm, with `isGateway = true` and NAT | Every VM's TAP is on a Linux bridge `virbr0` in the Host | `modules/microvm/sysvms/netvm-base.nix` line 116, `modules/microvm/host/networking.nix` lines 77 to 120, commit `8c8221b` |
| Spectrum OS | cloud-hypervisor | A "net VM" that is a driver VM only: XDP programs forward frames, with one VLAN tag per physical interface on its single link to the router | `spectrum-router`, a program in Host user space, one per net VM, as uid `router` under bubblewrap with every namespace unshared. It is an IPv6 learning switch with no firewall and no NAT yet | vhost-user net sockets served by `spectrum-router`, one per app VM | Spectrum git `main` at `77d2389` (2026-08-06): commits `5e69c68`, `59d9caa`, `a53b58f`, `f30ad35`; `tools/router/src/router.rs`; `Documentation/doc/about/architecture.adoc` lines 73 to 89 [code] |
| Firecracker | Firecracker | The Host | The Host: "Firecracker does not perform any network traffic filtering. All egress traffic from a guest is therefore considered untrusted, and should be filtered at the host-level." | One TAP per guest | `docs/design.md` lines 101 to 103 [code] |
| firecracker-containerd, Kata | Firecracker, QEMU and others | The Host | The Host (CNI plugins) | TAP joined to a veth by tc `mirred` | `netns-layout.md` section 1.1 |

Notes on the table:

- Ghaf's own ADR for the net VM still has the status "Proposed, partially
  implemented" (`docs/src/content/docs/ghaf/overview/arch/adr/netvm.mdx`
  line 11). It says the passthrough "cannot be generalized for all hardware
  targets". Ghaf's design has a Linux bridge in the Host with all VM TAPs
  on it, which fenice turns off (`CONFIG_BRIDGE`, ADR 0013).
- Ghaf passes the same kind of USB adapter that fenice uses (`r8152`) to
  its net VM, but through QEMU's emulated xHCI and libusb, not through
  VFIO. A comment in `networking.nix` near line 110 says this "leaves the
  VM uplink flaky on cold boot (intermittent SSH timeouts in pre-merge HW
  tests)". Firecracker has no USB emulation, so this path does not exist
  for fenice.
- Spectrum: earlier posts (2021, 2025) described a router VM on
  cloud-hypervisor. The 2025-11-29 series moves the routing to Host user
  space and makes the net VM "a net-driver VM". **The series was merged.**
  The web view of the Spectrum git site sits behind a bot check (Anubis),
  but `git clone https://spectrum-os.org/git/spectrum` works. On `main`
  (`77d2389`, 2026-08-06): `5e69c68` "tools: add spectrum-router"
  (2025-11-29), `59d9caa` "host/rootfs: integrate router", `a53b58f`
  "host/rootfs: Sandbox router" (2025-12-03), `f30ad35` "host/rootfs: run
  router as non-root" (2025-12-09).
- **Spectrum has no plan on record to move the router into a VM.** The
  router stays in Host user space and is sandboxed more over time: a
  bubblewrap sandbox (`a53b58f`), a uid of its own (`f30ad35`), and in
  August 2026 a cgroup ("[PATCH v8 18/18] host/rootfs: spectrum-router:
  Run in cgroup", 2026-08-30, not yet on `main`). Its author says IPv4
  will come "later with connection tracking and network address
  translation" in the router itself (Yureka, 2025-11-24, message
  `a6ee7f3f-092a-451b-b12c-91bddc2d11b1@yuka.dev`). So Spectrum's NAT
  will be its own Rust code in a sandboxed Host process, not kernel
  netfilter and not a VM. One later message says "The router VM shouldn't
  care whether a network device is USB or not" (Alyssa Ross, 2026-05-21,
  `87h5o0diui.fsf@alyssa.is`); in that thread the words seem to mean the
  net VM, so I do not read it as a plan [unverified].
- Spectrum's net VM tags each physical interface with its own VLAN tag on
  the one link to the router, and the router side removes one tag and
  picks the interface from it (`architecture.adoc` lines 84 to 89). This
  is the same trick as section 5.2, used in the other direction, in XDP
  instead of tc. It is the closest prior art for 5.2 that I found.
- Qubes: the salt formula that creates sys-net sets
  `pcidevs: {{ salt['grains.get']('pci_net_devs', []) }}`
  (`QubesOS/qubes-mgmt-salt-dom0-virtual-machines` at `e0836d5`,
  `qvm/sys-net.sls` line 42). The grain is the list of dom0's PCI devices
  whose class starts with `02`
  (`QubesOS/qubes-mgmt-salt-base` at `1e7a340`, `_grains/pci_devs.py`
  lines 15 to 21). sys-net also gets `virt_mode: hvm` (line 38), which
  PCI passthrough needs on Xen.
- OpenXT: the NDVM's template asks for every PCI device of class
  `0x0200` and `0x0280` (`OpenXT/manager` at `09ec394`,
  `templates/default/service-ndvm-hvm` lines 56 to 64), with the flask
  label `ndvm_t` (line 54) and `provides-network-backend` (line 10). Its
  image (`OpenXT/xenclient-oe` at `525bb5a`,
  `recipes-core/images/xenclient-ndvm-image.bb` lines 42 to 70) carries
  Wi-Fi and Ethernet firmware, ModemManager, the network daemon
  `xenclient-nws` and the netback scripts `xen-vif-scripts-ndvm`.
- A web search found no project that runs a router or firewall VM on
  Firecracker, and no project that joins two Firecracker TAPs with tc.

## 2. What Firecracker can do

All facts from the Firecracker tree at `52eb633` and the `v1.19.0` tag.

| Capability | Since | Status | Detail |
|---|---|---|---|
| Network backend | always | supported | "Firecracker supports only a TUN/TAP network backend with no multi queue support" (`docs/network-setup.md` line 9). No vhost-net, no vhost-user net. All device work runs on one VMM thread (`docs/design.md` line 81) |
| vhost-user | 1.6.0 (CHANGELOG line 1302) | developer preview | block only. `docs/device-api.md` has a `vhost-user-block` column and no vhost-user net |
| MMIO device limit | 1.15.0 | supported | 17 devices on x86_64 since VMClock took one interrupt line (CHANGELOG lines 703 to 707, repeated for 1.19.0 at lines 106 to 110). Devices are fixed at boot |
| PCI transport (`--enable-pci`) | 1.13.0 (CHANGELOG lines 824 to 829) | supported (not marked preview in `README.md` or `docs/getting-started.md`) | ADR 0002 forbids it in fenice because of CVE-2026-5747 |
| PCI device limit | 1.13.0 | supported | 31. The root bus has 32 slots (`src/vmm/src/pci/bus.rs` line 31), slot 0 is the host bridge (`src/vmm/src/devices/pci/pci_segment.rs` line 89) |
| Hotplug of virtio block, pmem and net | 1.16.0 (CHANGELOG lines 576 to 581) | developer preview (`docs/device-hotplug.md` line 1, also at `v1.19.0`) | PCI only. In 1.16 the guest had to rescan the bus by hand |
| Hotplug auto-discovery, `pcie_hotplug_ports` | 1.19.0 (CHANGELOG lines 25 to 32, 98 to 100) | developer preview | Hotplug "now requires `pcie_hotplug_ports`", default 0, at most 31 (`MAX_PCIE_HOTPLUG_PORTS = MAX_PCI_BUSES - 1`, `src/vmm/src/vmm_config/machine_config.rs` line 18). Fixed at boot. About 120 ms until the guest sees a new device; unplug takes about 5 s (`docs/device-hotplug.md`) |
| VFIO PCI passthrough | 1.19.0 (CHANGELOG lines 76 to 91) | developer preview (`docs/device-passthrough.md` line 1, also at `v1.19.0`; `README.md` lines 124 to 125). The release notes and the CHANGELOG do not say "preview" | Needs `--enable-pci`, the legacy container `/dev/vfio/vfio` (`CONFIG_VFIO_CONTAINER`; iommufd "is not supported", line 37), MSI-X (line 299), all guest memory pinned (line 291), no snapshots (line 294), no balloon |
| vsock | always | supported | One device per VM. `feniced` can connect from the Host to a port in the guest through Firecracker's Unix socket (`docs/vsock.md`) |

What "developer preview" means (`docs/RELEASE_POLICY.md` lines 137 to
146): "Features in developer preview should not be used in production as
they are not supported. Firecracker team may not provide patch releases for
critical bug fixes or security issues found in features marked as developer
preview."

### 2.1 Does 31 include the root ports?

Yes. A hotplug root port takes a slot on the root bus
(`pci_segment.rs` line 264, `add_device(sbdf.device(), root_port)`), and a
device plugged in before boot takes a root bus slot too
(`next_device_sbdf`, `pci_segment.rs` lines 312 to 318). So the cold
devices and the root ports share 31 slots. A router VM with a block disk,
a vsock device and an uplink net device can have at most 28 more net
devices, cold or hot. With `pcie_hotplug_ports: 31` no slot is left for a
cold device; I read this from the code and did not run it.

### 2.2 Every Firecracker now carries VFIO code paths

Firecracker's default seccomp filter for x86_64 now allows ioctls "Needed
for VFIO device hotplug and teardown", such as `VFIO_DEVICE_RESET`
(`resources/seccomp/x86_64-unknown-linux-musl.json` lines 122, 839 to
865, 1062 to 1083). This is in every Firecracker process of 1.19, also a
guest's. Without `/dev/vfio` in the jail, the calls have nothing to act on
[unverified: not tested]. This matters when fenice moves to 1.19 at all,
router VM or not.

## 3. What a guest can reach in Host netfilter today

The question behind the router VM is: which netfilter bugs can a hostile
guest reach under ADR 0013? There are two classes.

### 3.1 The control plane: needs `CAP_NET_ADMIN`

nfnetlink checks the sender's capability on every message:
`net/netfilter/nfnetlink.c` line 661,
`if (!netlink_net_capable(skb, CAP_NET_ADMIN))` [code]. The big nf_tables
bugs live here:

- CVE-2024-1086 (nf_tables verdict, use-after-free). Its public exploit
  needs `CONFIG_USER_NS=y` and unprivileged user namespaces, so that an
  ordinary user gets `CAP_NET_ADMIN` in a new namespace (Notselwyn's
  README).
- CVE-2026-31407 (ctnetlink and SCTP netlink attributes used without
  validation), reached "through netlink, not through remote packets".

On fenice, `CONFIG_USER_NS` is off (`os/kernel/rules.txt` line 259). No
guest can send netlink to the Host. The jailed Firecracker runs as its own
uid with no capabilities (ADR 0015). Only root, that is `feniced`, can
reach this code, and root can already do everything. **So this class is
not a reason for a router VM on fenice.** It would be on a normal Linux
host with user namespaces on.

### 3.2 The packet path: no capability needed

This code runs on every packet a guest sends, under ADR 0013:

| Code | Reached because | Example bug |
|---|---|---|
| IP receive and forward (`ip_rcv`, `net/ipv4/ip_input.c` line 570), ARP, the neighbour table | The VM namespace and the root namespace route the guest's packets | (not netfilter; listed for completeness) |
| Defragmentation (`nf_defrag_ipv4`, `net/ipv4/netfilter/nf_defrag_ipv4.c` line 62) | conntrack reassembles before it tracks | CVE-2018-5391 "FragmentSmack" in IP reassembly (denial of service) |
| conntrack protocol trackers (`nf_conntrack_proto_{tcp,udp,icmp,sctp,gre,generic}.c`) | Every packet gets a lookup or a new entry | CVE-2023-39197, an out-of-bounds read in DCCP conntrack, rated network-reachable with no privileges by NVD. DCCP conntrack is gone from 6.18: there is no `nf_conntrack_proto_dccp.c` in `v6.18.67` [code] |
| conntrack core | Entries are created and removed under load | CVE-2025-38472, a crash when an uninitialised entry is removed (a race) |
| conntrack helpers | Only when built in | CVE-2026-23455 (H.323, out-of-bounds read from a packet), CVE-2026-53002 (SIP, stack out-of-bounds write), CVE-2024-26851 (H.323). **PR #364 builds in none of them** (section 3.3) |
| NAT (masquerade, port mangling) | Every outbound connection | CVE-2026-143263 (masquerade reads stack garbage, but only with a flag the rule sets; section 3.4) |
| The rule expressions in `inet fenice` | Each rule reads fields of the guest's packet | CVE-2023-52628 (`exthdr` stack write), CVE-2024-50251 (`payload` checksum): both need a rule that fenice does not write |
| `nf_conncount`, behind ADR 0013's `ct count` | Every new connection | CVE-2026-23139 (the list grows without limit under a flood) |
| IPv4 reassembly (`ip_fragment.c`, `inet_fragment.c`) | `nf_defrag_ipv4` on forward, and local delivery to the resolver in the VM namespace | CVE-2026-80590 (kernel crash from fragments that the TAP marks as GSO) |

So a router VM removes from the Host kernel the code in the table above:
everything after the TAP. That is the honest size of the gain. It is the
same kind of gain as Firecracker itself: a bug there no longer gives the
Host kernel, it gives the router VM.

### 3.3 Which netfilter code PR #364 builds in

PR #364 adds netfilter to the Host kernel for ADR 0013 and ADR 0014. Its
options are in `os/kernel/net.config` and `os/kernel/rules.txt` on the
branch `feat/host-nftables` (head `0fea152`). The resolved Dell config
built from that branch is the source for the lists below [config].

How the helpers are turned off, from `net/netfilter/Kconfig` in
`v6.18.67` [code]:

- FTP, IRC and SIP have `default m if NETFILTER_ADVANCED=n` (lines 240,
  272 and 356), and the x86 default config sets all three to `y`
  (`arch/x86/configs/x86_64_defconfig` lines 91 to 93). fenice has no
  modules, so without a rule these three would be built in.
- Amanda, H.323, SNMP, PPTP, SANE and TFTP `depends on
  NETFILTER_ADVANCED` and have no default (lines 223 to 374). NetBIOS-NS
  has neither the dependency nor a default (line 288). So they are off
  unless something asks for them.
- PR #364 needs `NETFILTER_ADVANCED=y` (`rules.txt` line 136) to make
  `NF_CONNTRACK_MARK` and `NFT_CONNLIMIT` visible. That also turns on
  SCTP and UDP-Lite tracking, which are `default y` (Kconfig lines 201 to
  215). The PR turns both off again (`rules.txt` lines 225 and 226).
- The PR's second commit, `0fea152`, adds a rule for every helper:
  FTP, IRC, SIP, TFTP, Amanda, H.323, NetBIOS-NS, SNMP, PPTP, SANE, the
  broadcast helper and GRE tracking (`rules.txt` lines 198 to 215). So a
  later change cannot turn one on by accident.
- The NAT helpers follow the conntrack helpers: `NF_NAT_FTP` and the
  others are `default NF_NAT && NF_CONNTRACK_<helper>` (Kconfig lines 427
  to 450). With every conntrack helper off, every NAT helper is off.

**Answer: no conntrack helper and no NAT helper is built in.** What a
guest packet reaches under ADR 0013 with this config:

| Part | Built in | Reached by a guest packet |
|---|---|---|
| conntrack core and protocol trackers | `nf_conntrack_core`, `_proto`, `_proto_generic`, `_proto_tcp`, `_proto_udp`, `_proto_icmp`, `_proto_icmpv6` (`net/netfilter/Makefile` lines 4 to 9). No SCTP, GRE or UDP-Lite; DCCP does not exist in 6.18 | Yes, every forwarded packet |
| Expectation and helper core | `nf_conntrack_expect.o` and `nf_conntrack_helper.o` are always part of `nf_conntrack` (Makefile line 4). With no helper registered, only ctnetlink or an `nft ct expectation` object can create an expectation, and both need `CAP_NET_ADMIN` | Only the lookup of the (empty) expectation table |
| Defragmentation | `nf_defrag_ipv4` and the shared `ip_fragment.c` and `inet_fragment.c`; `NF_DEFRAG_IPV6=y` too, because `NF_TABLES_INET` brings IPv6 | IPv4: yes. IPv6: no, because `ipv6.disable_ipv6=1` makes `ip6_rcv` drop before any hook |
| NAT | `nf_nat_core`, `nf_nat_proto`, `nf_nat_helper` (Makefile line 56), `nf_nat_masquerade` | Yes, every new outbound connection |
| nf_tables core | The expressions `payload`, `cmp`, `lookup`, `meta`, `bitwise`, `byteorder`, `range`, `immediate`, `dynset`, `exthdr`, `rt`, `inner`, `counter`, `objref`, `last` and the set types hash, bitmap, rbtree and pipapo, with its AVX2 version (Makefile lines 87 to 98) | Only the expressions and sets the ruleset uses. `feniced` writes every rule |
| Optional expressions | `NFT_CT`, `NFT_CONNLIMIT` (with `nf_conncount`), `NFT_LIMIT`, `NFT_LOG`, `NFT_REJECT`, `NFT_MASQ`, `NFT_NAT`, `NETFILTER_NETLINK_LOG` | Yes, as far as ADR 0013's ruleset uses them: `ct state`, `ct count`, `limit`, `log group`, `reject` and `masquerade` |
| Not built in | `NF_CONNTRACK_EVENTS`, `_TIMEOUT`, `_TIMESTAMP`, `_LABELS`, `_ZONES`, `_PROCFS`, `NF_TABLES_NETDEV`, `NF_FLOW_TABLE`, `NF_CONNTRACK_BRIDGE`, `BRIDGE`, xtables | No |

So the packet-path code a guest reaches is small: three protocol trackers
and the generic one, IPv4 reassembly, the NAT core, `nf_conncount`, and
the expressions in fenice's own rules.

### 3.4 Packet-path bugs from 2022 to now

This makes trigger 1 of section 8 concrete. Method: a script read every
record from 2022 on in the kernel CVE repository [cve] and kept those
whose changed files are in conntrack, NAT, defragmentation, IP
reassembly, helpers, `nf_conncount`, NFLOG or the nf_tables expressions.
That gave 151 records. I read each description and sorted them by two
questions: can a guest's packet trigger it with no capability, and does
PR #364's config build the code in? For 2022 and 2023 records from other
CNAs, I searched the NVD API for "conntrack", "netfilter" and "defrag",
and read the matches.

Limits: the sorting comes from reading descriptions, not from tests. A
record's year is the year of its CVE number, and the kernel CNA gave
numbers to some old fixes years later. The NVD search can miss records
whose text uses none of the three words [unverified completeness].

**Reachable from a guest, built in with #364** (every fix is in
`v6.18.67`):

| CVE | Code | What a guest's packets can do | Mainline fix | First 6.18 with the fix |
|---|---|---|---|---|
| CVE-2026-80590 | IPv4 reassembly | A fragment whose virtio-net header says GSO keeps that state after reassembly; `skb_segment` then hits a `BUG_ON`. Kernel crash. The record says "Two writes to a tap ... are enough". Firecracker writes the guest's whole buffer, virtio-net header included, to the TAP (`src/vmm/src/devices/virtio/net/device.rs` line 579), so the guest chooses the header | `d5dc1e69fd72` (7.3) | 6.18.48 |
| CVE-2025-38472 | conntrack core | A race removes an entry that is not fully set up. Kernel crash under load | `2d72afb34065` (6.16) | never affected (fixed before 6.18) |
| CVE-2026-23139 | `nf_conncount` | A high rate of new connections skips garbage collection, and the list grows without limit. Memory | `7811ba452402` (6.19) | 6.18.6 |
| CVE-2025-71146 | `nf_conncount` | Conntrack entries leak in error paths. The bug came with a backport in 6.18.2 | `2e2a72076688` (6.19) | 6.18.3 |
| CVE-2026-45860, CVE-2026-72418 | `nf_conncount` | The cap counts wrongly and drops valid connections | `21d033e47273` (7.0), `c8b6f36f7669` | 6.18.14, 6.18.40 |
| CVE-2026-63913 | TCP tracker | A SYN, then an RST with a wrong sequence number, forces a NAT entry to CLOSE | `bed6e04be8e6` (7.1) | 6.18.35 |
| CVE-2026-99283 | TCP tracker | An RST that does not close the connection still gets the short CLOSE timeout | `bf80e6802273` (7.3) | 6.18.61 |
| CVE-2026-97417 | TCP tracker | A 4-byte read of a TCP option that may not be aligned. x86 allows that, so likely no effect here [unverified] | `d3bf9eae4864` (7.2) | 6.18.53 |

CVE-2026-80590 is not a netfilter bug. It is in IP reassembly, which
ADR 0013 reaches twice: through `nf_defrag_ipv4` on the forward path, and
through local delivery of UDP to the resolver in the VM namespace, which
happens with or without conntrack. Layout B removes both paths from the
Host, because the Host has no IP stack on the guest's side.

**Built in, but not reachable from a guest on fenice:**

- IPv6 reassembly in conntrack: CVE-2026-139281 (a wrapped offset makes
  conntrack and local delivery see different ports), CVE-2026-72250,
  CVE-2026-64414. IPv6 is off.
- Need a sysctl only root writes, or a namespace being deleted:
  CVE-2026-99709, CVE-2026-74662, CVE-2026-23016, CVE-2025-68768,
  CVE-2026-53175, CVE-2026-97602, CVE-2026-143436. fenice deletes VM
  namespaces, so the teardown ones are worth a second look if #134 keeps
  an IP stack there [unverified].
- Need a rule that fenice does not write (writing a rule needs
  `CAP_NET_ADMIN`): CVE-2023-52628 (`exthdr`, 4-byte stack write),
  CVE-2023-53033 and CVE-2023-0179 (`payload` on VLAN headers),
  CVE-2024-50251 (`payload` checksum), CVE-2026-143263 (masquerade with a
  port offset flag), CVE-2026-100026 (`reject` in an `inet` ingress
  chain), CVE-2026-53267 (`ct` in a `raw` chain with a template).
- CVE-2026-31428: NFLOG copies 1 to 3 bytes of old heap memory into each
  record. A guest's packet triggers it, but the reader is `feniced`, which
  is root. The guest learns nothing.

**Not built in with #364:**

- H.323: CVE-2024-26851, CVE-2026-23455, CVE-2026-23456, CVE-2026-43233
  (out-of-bounds reads from packet contents).
- SIP: CVE-2026-23457, CVE-2026-31427, CVE-2026-52986, CVE-2026-53002
  (stack write, also in the Amanda NAT helper), CVE-2026-72251,
  CVE-2026-72253, CVE-2026-74569, CVE-2026-98077, CVE-2026-100070,
  CVE-2026-143265.
- IRC: CVE-2022-2663 (Red Hat CNA: "A firewall may be able to be
  bypassed"), CVE-2026-53268, CVE-2026-80603. FTP: CVE-2025-68206.
- DCCP: CVE-2023-39197 (Red Hat CNA: "a remote user" can read out of
  bounds) and CVE-2023-53333 are the same fix, `ff0a3a7d52ff` (6.5). DCCP
  tracking is gone from 6.18.
- Bridge: CVE-2024-27415.

**What this says.** In about five years, no packet-path bug that a guest
could use to run code in the Host kernel was in code that #364 builds in.
Every memory corruption on the packet path was in a helper or in DCCP.
What is left are denial-of-service and logic bugs: nine records, most of
them from 2025 and 2026. Two are kernel crashes, and one of those
(CVE-2026-80590) is a crash any single guest can cause on purpose.
Under ADR 0013 such a crash takes down the Host and every VM, and the
Host reboots after 10 s (THREAT_MODEL.md section 1). In layout B the same
bug crashes the router VM: every VM loses its network until the router
VM restarts, but the Host and the VMs keep running.

The rate is rising. The repository holds 28, 22, 68, 26 and 229 records
that touch netfilter directories for the CVE years 2022 to 2026. Many
2026 fixes quote an automated reviewer ("sashiko says"). More of these
bugs are being found, and some may be on the packet path next year.

## 4. Two candidate layouts

### 4.1 Layout A: the router VM owns the network card through VFIO

This is the Qubes, OpenXT and Ghaf layout.

```
 LAN
  |
 [physical NIC] --VFIO--> +--------------------------------------+
                          | router VM (Firecracker --enable-pci)  |
                          |   NIC driver, DHCP client for the LAN |
                          |   nftables, NAT, conntrack            |
                          |   resolver per guest, agent on vsock  |
                          |   eth1..ethN: one per guest           |
                          |   ethH: the Host's own link           |
                          +----+----------+--------------+--------+
                               | TAP      | TAP          | TAP
 Host kernel:  mirred pairs    |          |              |
                          [guest 3]  [guest 4]     [Host stack: feniced,
                                                    updates, SNTP]
```

What the Host still does:

- It binds the card to `vfio-pci` and gives `/dev/vfio/vfio` and
  `/dev/vfio/<group>` to the router VM's jail (the steps are in
  `docs/device-passthrough.md` lines 179 to 210).
- It joins each guest's TAP to one router TAP (section 5).
- The Host's own traffic goes through the router VM. The Host has a TAP to
  the router VM with a fixed private address. The router VM forwards the
  `feniced` port and nothing else from the LAN to the Host (a DNAT rule),
  and NATs the Host's outbound traffic (SNTP, updates).

Problems:

- **This Board cannot do it well.** The uplink is an RTL8153 USB adapter.
  Its USB 3 lines go to the xHCI inside the Thunderbolt controller
  (`3a:00.0`), which "exists on PCIe only while something is plugged in";
  at cold boot it ran on the chipset xHCI (`00:14.0`) instead
  (`docs/research/laptop-hardware-check.md` section 1.2). Passing
  `00:14.0` would give the router VM every internal USB device too, and
  probably the other functions in its IOMMU group [unverified: the IOMMU
  groups of this laptop were not read]. Passing `3a:00.0` means the device
  disappears from PCIe on each unplug, which happened once in 13 days, and
  Firecracker would have to unplug and plug it again through the preview
  hotplug API.
- VFIO, PCI and hotplug in Firecracker are developer preview or forbidden
  by ADR 0002 (section 2).
- The Host's management depends on a VM. If the router VM is down or
  broken, `feniced` is not reachable from the Mac and the Host cannot get
  updates. A broken router VM must never lock out the Mac. The Host would
  need a fallback, such as taking the card back after a timeout.
- A guest that takes over the router VM sits in the middle of the Host's
  traffic. Pinned-key TLS (decision 19) keeps that traffic safe, but the
  router VM can block it.
- All router VM memory is pinned (`docs/device-passthrough.md` line 291).

### 4.2 Layout B: the Host keeps the card, the router VM gets its own MAC

```
 LAN
  |
 [uplink, r8152]  Host kernel, root namespace
  |   tc ingress on the uplink:
  |     dst MAC = router's MAC   -> redirect to tap-rup
  |     broadcast, multicast     -> copy to tap-rup, then pass to the Host
  |     everything else          -> Host IP stack (feniced, SNTP, DHCP)
  |   tc ingress on tap-rup      -> redirect to the uplink
  |
  +-- tap-rup ------+--------------------------------------+
                    | router VM (Firecracker, MMIO only)    |
                    |   eth0: own MAC, own DHCP lease      |
                    |   nftables, NAT, conntrack           |
                    |   resolver per guest, agent on vsock |
                    |   eth1..eth14: one per guest slot    |
                    +----+----------+----------------------+
                         | tap-r1   | tap-r2
     tc matchall+mirred  |          |
                    tap-g3 (guest 3)  tap-g4 (guest 4)
```

What the Host still does:

- It keeps the uplink, its DHCP lease, `feniced`, SNTP and updates, the
  same as today. The Mac reaches `feniced` as today.
- The uplink must accept frames for the router VM's MAC, so it runs in
  promiscuous mode (`ip link set uplink promisc on`).
- tc on the uplink steers frames by destination MAC. This needs a
  classifier that reads the MAC, such as flower. It parses frames from the
  LAN, not from guests.
- Guest packets never reach the Host's IP stack or netfilter. They go
  TAP -> `mirred` -> TAP. The Host can keep a small nftables input table
  for its own traffic from the LAN (THREAT_MODEL.md section 3: "nftables
  lets only the Mac's address reach its port"), and guest frames never
  pass it. Or `feniced` checks the peer address in Go and the Host has no
  netfilter at all (section 4.3).
- The home router sees one more device with its own lease. Decision 10
  (the home router cannot route to the VMs) is unchanged: the router VM
  NATs, as the root namespace does today.

Why this is the better candidate for fenice:

- It needs no VFIO, no PCI and no hotplug. It works on Firecracker 1.18
  with the MMIO transport. With an initrd instead of a block disk, the
  router VM has vsock (1), the uplink link (1) and 15 guest links, all
  made at its boot. A guest that starts later gets a free slot: the TAP
  already exists, and the Host adds the two `mirred` rules.
- The uplink adapter can disconnect and come back as today. Only the tc
  rules on the new interface must be added again, the same way decision 4
  finds the uplink again.

Limits:

- 15 guests on MMIO with an initrd, 14 with a disk. Firecracker allows 17
  virtio devices: disk, vsock and 15 network interfaces boot, and a 16th
  interface fails at boot with `VMClock: Could not allocate GSI` [lab,
  section 2]. fenice's notes plan for about 20 VMs
  (`pure-go-netfilter-and-dns.md`, "RAM budget across 20 VMs"). More needs
  the PCI transport on the router VM only (28 cold-plugged links, no
  hotplug needed), which ADR 0002 forbids today, or the VLAN idea in
  section 5.2.
- The router VM is a single point of failure for every VM's network.
  When it restarts, the guests lose the network for a few seconds, but
  not necessarily their connections. In the lab, with every TAP in the
  router's namespace (section 5.1), the guests had their network back 4
  to 6 s after a router crash with no Host change, the longest gap in a
  guest's pings was 4.3 s, and one running TCP stream survived each of
  the two crashes: conntrack picks up a running connection, and the
  masquerade kept the same port [lab, section 7]. That is one stream per
  run, not a guarantee.

### 4.3 The Host with no netfilter in layout B

In layout B no guest packet reaches the Host's IP stack. The Host's IP
stack serves only the Host's own traffic on the uplink. So the question
is whether that traffic needs nftables at all.

**What the Host listens on and sends**, from PLAN.md, the ADRs and the
code on `origin/main`:

| Socket | Direction | Where | Who can reach it |
|---|---|---|---|
| `feniced`'s TCP port (milestone 3) | listens on every address | ADR 0020: "One open port on the Host" | anyone on the LAN, or the internet for a cloud Host |
| DHCP: a packet socket with a classic BPF filter while it gets a lease, then a UDP socket on port 68 bound to the uplink for renewals | listens | `internal/boot/dhcpconn.go` lines 44 to 73 and 141 to 151 | the LAN; THREAT_MODEL.md section 3 covers the parser |
| SNTP | client, connected UDP socket | `internal/boot/sntp.go` line 45 | only the server's address and port, plus the random origin check |
| DNS lookups for SNTP | client, Go's resolver | `internal/boot/clock.go` line 76 | only the resolver's replies to that socket |
| restic to the NAS, image downloads | client, TCP and TLS | decision 18, decision 21 | only the peer of each connection |
| The kernel itself | ICMP echo replies, TCP RST for closed ports, ARP | | the LAN |

There is no SSH server on the Host (decision 33: no shell, no login).
Today the only port that needs a filter is `feniced`'s. ADR 0020 already
changed its rule: it "answers on every address", an unknown client "is
refused in the TLS handshake", and "nftables limits new connections per
source address".

**What would replace nftables**, one item per job:

- **Who may connect to `feniced`.** Pinned-key TLS does it already
  (ADR 0006, ADR 0020). nftables was a second layer.
- **A per-source limit of new connections.** In Go: `feniced` counts
  accepted connections per source address and closes the extra ones at
  once, before the TLS handshake. The kernel has already finished the
  TCP handshake by then. SYN floods are handled by SYN cookies, which are
  on by default (`net->ipv4.sysctl_tcp_syncookies = 1`,
  `net/ipv4/tcp_ipv4.c` line 3616); fenice-init can hold the sysctl at 1
  with a proof.
- **A source filter in the kernel, with no netfilter and no capability.**
  A classic BPF program attached to the listening socket with
  `SO_ATTACH_FILTER` runs on every segment for that socket, a SYN
  included: `tcp_filter` (line 2368) comes before the branch for a
  listening socket (line 2378), and a dropped SYN gets no reply.
  `SO_LOCK_FILTER` stops anyone from changing it later. It needs no
  `BPF_SYSCALL`, which `rules.txt` turns off. Example, keep only
  `192.168.1.0/24` (`SKF_NET_OFF` is `-0x100000`,
  `include/uapi/linux/filter.h` line 84, so the source address is at
  `0xfff00000 + 12`):

  ```
  ld  [0xfff00000 + 12]      ; A = IPv4 source address
  and #0xffffff00
  jeq #0xc0a80100, keep, drop
  keep: ret #0xffffffff
  drop: ret #0
  ```

  This only helps at home, where the LAN prefix is known. A cloud Host
  cannot know the Mac's address (ADR 0020). [unverified: not run]
- **Forwarding.** `net.ipv4.ip_forward=0`. In layout B the Host routes
  nothing, so there is no forward path to filter. That is simpler than
  ADR 0013, where the order of `ip_forward` and the ruleset at boot can
  fail open (#134, comment on the order of steps).
- **The Host's own traffic to the VM prefixes** (#134, from
  `security-review-boot-code.md`). The Host has no address and no route
  in the VM prefixes in layout B. A packet to `10.122.0.14` leaves by the
  default route to the LAN, and never reaches a VM.
- **A forgotten listener.** nftables' default drop on `input` would hide
  a port that some future change opens by mistake. Without it, a proof at
  boot can read `/proc/net/tcp`, `/proc/net/udp` and `/proc/net/raw` and
  fail the health line if anything listens other than `feniced`'s port
  and the DHCP sockets. This finds the mistake; it does not block the
  packet.

**What is lost:**

- The default-drop second layer on `input`. The boot check above is
  weaker: it sees a listener only at the moment it runs.
- A per-source limit before the TCP handshake. A stranger can make the
  kernel finish handshakes and `feniced` start TLS handshakes. Go's
  `crypto/tls` cost per handshake is the price.
- A log of dropped packets from the LAN, if fenice ever wanted one.
- Nothing for the guests: their rules move to the router VM in both
  cases.

So yes: in layout B the Host kernel can have `# CONFIG_NETFILTER is not
set`. Nothing in the Dell config needs it (`IPVLAN_L3S`, `BRIDGE_NETFILTER`
and Smack depend on it, and all are off) [config, code]. The kernel then
has no netfilter hooks at all, and `socket(AF_NETLINK, SOCK_RAW,
NETLINK_NETFILTER)` returns `EPROTONOSUPPORT`: with modules off, an
unregistered netlink protocol fails at `net/netlink/af_netlink.c` line
677 [code; not run].

**ADR 0020 in layout B.** ADR 0020 says "`feniced` dials from inside the
VM's network namespace, from the gateway address on `tap0`, to the guest
address only." In layout B the guest's TAP is joined to the router VM by
`mirred`, and the VM namespace has no IP stack on that path. Three ways
to reach the guest's SSH port:

1. **Through the router VM's agent.** `feniced` asks the agent to open
   TCP to the guest and carry it over vsock. SSH stays end to end with
   the pinned host key, so a hostile router VM can only block or delay
   the stream, not read it. But every SSH session then depends on the
   router VM.
2. **sshd on vsock in the guest.** systemd's `systemd-ssh-generator`
   "binds a socket-activated SSH server to local AF_VSOCK" port 22 "if
   invoked in a VM with AF_VSOCK support" (systemd man page, added in
   version 256). Debian 13 ships systemd 257.13 (sources.debian.org,
   suite trixie), and fenice's guest kernel has
   `CONFIG_VIRTIO_VSOCKETS=y` [config]. `feniced` connects to the guest's
   Firecracker vsock socket and sends `CONNECT 22`
   (`docs/vsock.md` lines 80 to 83). No IP path between the Host and the
   guest exists at all, and the router VM is not involved. Each guest
   needs a vsock device (one of its MMIO slots). This is not a guest
   agent in the sense of decision 17: it is sshd, which the Base image
   already has. [unverified: not tried with Firecracker's vsock]
3. **A second TAP per guest for management.** It costs one more MMIO
   device per guest and brings back an IP stack on the Host that the
   guest reaches, which is what layout B removes.

Option 2 is the clean one. It also fits ADR 0020's tests: a forward
reaches only the named VM, because each guest has its own vsock socket.

## 5. How a guest TAP reaches a router TAP

Firecracker opens a TAP by name, and nothing else (`host_dev_name`). fenice
has no bridge, macvtap, macvlan or VLAN driver (ADR 0013), and no
vhost-user net exists in Firecracker. Two TAPs on the Host can still be
joined by tc.

### 5.1 One router TAP per guest, with `matchall` and `mirred`

```
# guest 3 -> router slot 1
tc qdisc add dev tap-g3 clsact
tc filter add dev tap-g3 ingress matchall \
    action mirred egress redirect dev tap-r1
# router slot 1 -> guest 3
tc qdisc add dev tap-r1 clsact
tc filter add dev tap-r1 ingress matchall \
    action mirred egress redirect dev tap-g3
```

"Ingress" on a TAP is what Firecracker writes into it, that is, what the
guest sends. "Egress redirect" queues the frame for the other TAP's
reader, the router VM's Firecracker. `mirred` uses `dev_queue_xmit`
(`net/sched/act_mirred.c` line 263) and finds the target device by index
in the namespace of the request (line 220), so both TAPs must be in one
namespace when the rule is added. A TUN device has no
`NETIF_F_NETNS_LOCAL` (`drivers/net/tun.c` has no match for it), so the
Host can move a TAP to another namespace after Firecracker opened it, and
Firecracker keeps working [lab, section 4].

**Which way to move the TAPs.** Keep every TAP in the router VM's
namespace. Each guest's Firecracker opens its TAP in the guest's own VM
namespace, and then the Host moves that TAP into the router's namespace
and adds the two rules. The other direction, moving the router's TAP into
the guest's namespace, carries traffic but breaks two things [lab,
section 4 and 7]:

- A restarted router VM cannot reopen that TAP, because Firecracker opens
  a TAP by name in its own namespace. Those guests stay cut off.
- Deleting the guest's namespace destroys every TAP in it, the router's
  included. That router slot is dead until the router restarts.

Moving a device to another namespace also drops its tc rules, so the Host
adds the rules after the move [lab, section 4].

```
# guest 3's Firecracker has opened tap-g3 in the namespace vm-3
ip -n vm-3 link set tap-g3 netns router
ip -n router link set tap-g3 up
# then the two rules above, with "ip netns exec router tc ..."
```

**GSO crosses `mirred` intact.** 65160-byte TCP frames went from the
guest's TAP to the router's TAP and out of the router VM with no
segmentation on the Host and no checksum error, and TCP had 0
retransmits [lab, section 5].

**Why ADR 0013's reason against `mirred` does not apply here.** ADR 0013
rejected `mirred` between the TAP and the veth because "the VM namespace
would have no IP stack, so dnsmasq would move to the root namespace, where
its own traffic passes the `output` hook and could reach the LAN". In a
router VM layout, the resolver lives in the router VM, next to the rules.
The Host has no resolver and needs no IP stack on the guest side. So the
same tool is fine here. The other cost ADR 0013 names stays: the Host
kernel needs `NET_SCH_INGRESS` (or clsact), a classifier and
`NET_ACT_MIRRED`.

Each guest has its own point-to-point link to the router VM, like a Qubes
`vif`. The router VM knows a packet's guest by its interface, so a guest
cannot pretend to be another guest.

### 5.2 One router TAP for all guests, with a VLAN tag per guest

The lab confirmed this design with the Host's `8021q` module blocked
[lab, section 6]:

- It works, and the Host needs only `act_vlan` and `flower`, not the VLAN
  driver.
- A guest's own tag becomes an inner tag, and the router VM drops the
  frame. The other guests see nothing.
- 4094 `flower` rules load in 0.19 s. 4094 VLAN devices cost the router
  VM about 185 MB of memory. 4094 running guests were not tested.
- Every guest TAP must be in the trunk TAP's namespace, the same rule as
  in section 5.1.

The design as first written:

```
# guest 3 -> router, tagged 3. No parsing of the guest's frame.
tc filter add dev tap-g3 ingress matchall \
    action vlan push id 3 \
    action mirred egress redirect dev tap-rall
# router -> guest 3: match the tag, remove it, deliver.
tc filter add dev tap-rall ingress protocol 802.1Q flower vlan_id 3 \
    action vlan pop \
    action mirred egress redirect dev tap-g3
```

The router VM uses `eth1.3`, `eth1.4` and so on, so its kernel needs the
VLAN driver; the Host's does not. `NET_ACT_VLAN` depends only on
`NET_CLS_ACT` (`net/sched/Kconfig`) [code]. This has no limit of 15 or 28.
The Host pushes the tag, so a guest cannot choose it. A guest that sends
its own tagged frame gets a second, inner tag, and the router VM must drop
it (it will, if it has no device for the inner tag) [unverified]. The
`flower` classifier parses frames, but only frames that the router VM
sends. Nobody that I found does this; it needs a test.

### 5.3 What Host kernel code still parses guest frames

In both 5.1 and 5.2:

- `tun_get_user` reads the frame and its virtio-net header
  (`drivers/net/tun.c` line 1724; `tun_vnet_hdr_to_skb` ->
  `virtio_net_hdr_to_skb`, `drivers/net/tun_vnet.h` line 183). This is the
  same code as today.
- `skb_probe_transport_header` (`tun.c` line 1909) runs the flow
  dissector over the headers. Same as today.
- The ingress qdisc, `matchall` (no parsing), `act_vlan` and `mirred`.
- GSO segmentation, if the target TAP does not accept the guest's large
  packets [unverified: both TAPs get the same offload flags from
  Firecracker, `src/vmm/src/devices/virtio/net/device.rs` lines 806 to
  824, so this may never happen].

Gone from the guest's path: `ip_rcv`, ARP and the neighbour table,
routing, defragmentation, conntrack, NAT, every nftables rule, and the
resolver's socket code.

## 6. `feniced`'s duties through an agent

The router VM needs an agent that applies what `feniced` asks. `feniced`
connects to it over vsock (Host -> guest connections go through
Firecracker's Unix socket with `CONNECT <port>`, `docs/vsock.md`).

| Duty today (ADR 0013, 0014) | Through the agent | What changes |
|---|---|---|
| Write the `inet fenice` table, one chain and its sets per VM | The agent loads the same table in the router VM | Same rules. The anti-spoof chain matches the router's interface per guest instead of the veth |
| The resolver asks `feniced` to add an address to a set (`SOCK_SEQPACKET`) | The resolver runs in the router VM and asks the agent. The agent checks it as `feniced` does today | `feniced` no longer sees each address before it is written, unless the agent forwards every request to `feniced` and waits (more latency) |
| ctnetlink deletion of a VM's entries; the short id is free only after it succeeds (ADR 0014) | The agent deletes and answers "done" | `feniced` must trust the answer. It cannot check it |
| `ct count` per VM | In the router VM | Same |
| NFLOG connection log per VM | The agent reads NFLOG and sends the records over vsock | **The log now comes from a VM.** If a guest takes over the router VM, it can forge or drop every VM's log. Today the log comes from the Host kernel. Section 6.4 gets a log of new connections from the Host instead |
| `fenice kill`, a Spec change | The agent applies it | If the router VM is taken over, it can ignore the order. `feniced` can still cut a guest by deleting the guest's `mirred` rules on the Host |

The agent's trust level: it runs as root in the router VM and holds
`CAP_NET_ADMIN` there, so it is as trusted as the router VM. And the router
VM must be treated as **untrusted by the Host**, because every guest's
packets reach its kernel. A guest that exploits a conntrack bug in the
router VM gets the router VM. From there it can see and change every
guest's traffic and reach the LAN, but it is still inside KVM and a jailed
Firecracker. So `feniced` must parse everything the agent sends as hostile
input, with the same care as any guest input. The useful property stays:
the last line that only the Host controls is the `mirred` rule per guest,
and the decision which guest gets which link.

### 6.1 The connection

- **Only `feniced` dials.** `feniced` connects to the router VM's vsock
  socket and sends `CONNECT 1024` (`docs/vsock.md` lines 80 to 83). A
  connection that the router VM starts goes to
  `<uds_path>_<port>` on the Host, and "If no such socket exists ... a
  VIRTIO_VSOCK_OP_RST packet will be sent back to the guest" (lines 92 to
  100). So the Host never listens for the router VM, and the router VM
  cannot open a second channel.
- **Framing:** a 4-byte length, then one protobuf message, as the API
  uses (ADR 0005). `feniced` refuses a frame over 64 KiB and closes the
  connection. Every request has an id; every answer repeats it.
- **State is declarative.** `feniced` sends the whole wanted state of a
  slot with a generation number, the way the reconcile loop works (ADR
  0005). After a router VM restart, `feniced` sends every slot again.
- **Two streams on one connection:** requests from `feniced` with their
  answers, and a log stream from the agent with a sequence number per
  record.

### 6.2 Messages

Shown as JSON for reading; on the wire they are protobuf.

Start, so both sides know the versions:

```
-> {"id":1,"hello":{"proto":1,"host_boot":"c0ffee..."}}
<- {"id":1,"hello":{"proto":1,"agent_build":"sha256:9f2c..."}}
```

Set one slot (one guest link), with everything ADR 0013 writes for a VM
today. `slot` is the router VM's interface number; the guest's address
comes from the VM prefixes (ADR 0017) and the short id:

```
-> {"id":17,"set_slot":{"slot":3,"gen":9,"guest":"10.122.0.14",
     "gateway":"10.122.0.13","egress":"internet","ct_limit":4096,
     "log_group":103,"log_rate":"50/second"}}
<- {"id":17,"ok":{"slot":3,"gen":9}}
```

An allowlist VM (milestone 3b) adds its sets:

```
-> {"id":18,"set_slot":{"slot":4,"gen":2,"guest":"10.122.0.18",
     "egress":"allowlist","allow":[{"cidr":"140.82.112.0/20","tcp":[443]}],
     "names":[{"set":"tcp_443","size":4096}]}}
<- {"id":18,"ok":{"slot":4,"gen":2}}
```

A name the resolver learned. ADR 0013 has `feniced` check every address
before it is written. With the resolver in the router VM, the agent can
ask `feniced` and wait, so the check stays where it is today:

```
<- {"id":7001,"name_add":{"slot":4,"set":"tcp_443","addr":"93.184.216.34"}}
-> {"id":7001,"ok":{}}
<- {"id":7002,"name_add":{"slot":4,"set":"tcp_443","addr":"192.168.1.1"}}
-> {"id":7002,"refused":"private"}
```

This is the one place where the agent asks and `feniced` answers. It
helps only while the router VM is honest: a hostile router VM can write
the address anyway. Its value is the same as today's check: a bug in the
resolver alone does not open a private address.

Clear a slot (VM deleted, or `internet` -> `allowlist`, ADR 0014):

```
-> {"id":19,"clear_slot":{"slot":3,"gen":10}}
<- {"id":19,"cleared":{"slot":3,"gen":10,"ct_deleted":112}}
```

Stop one VM's traffic at once (`fenice kill`):

```
-> {"id":20,"kill":{"slot":3}}
<- {"id":20,"ok":{}}
```

Counters, for the Status and for the check in section 6.4:

```
-> {"id":21,"counters":{}}
<- {"id":21,"counters":[{"slot":3,"ct":37,"new":1204,"log_lost":0}]}
```

The log stream (NFLOG read by the agent):

```
<- {"log":{"seq":5521,"slot":3,"t":"2026-12-17T21:40:02Z",
     "proto":"tcp","dst":"93.184.216.34","dport":443,"verdict":"accept"}}
<- {"log":{"seq":5522,"slot":3,"t":"2026-12-17T21:40:03Z",
     "proto":"udp","dst":"10.0.0.1","dport":53,"verdict":"drop_private"}}
```

### 6.3 What stays in `feniced` and the Host kernel

The router VM is a hostile VM to the Host. So every check that protects
the Host, the Mac or the LAN from the router VM must be done by `feniced`
or by the Host kernel, never by the agent.

| Check | Where | How |
|---|---|---|
| Which guest is joined to which slot | Host kernel | The `mirred` rules of section 5.1. The router VM cannot change them |
| Cutting one VM off at once | Host kernel | `feniced` deletes the guest's two `mirred` filters. This works when the agent lies or is down. The agent's `kill` is only the polite path |
| The agent's messages are hostile input | `feniced` | Length limit, a known slot only, addresses that parse, a rate limit per message type, and a closed connection on the first error |
| The router VM pretends to be the Host or the home router on the LAN | Host kernel | On `tap-rup` ingress, pass only frames whose source MAC is the router VM's MAC, and ARP only with the router VM's own sender address; drop the rest. `flower` can match both (`TCA_FLOWER_KEY_ARP_SIP`, `net/sched/cls_flower.c` line 700); the drop needs `NET_ACT_GACT`. Firecracker only counts a wrong source MAC, it does not drop it (`device.rs` lines 569 to 576) |
| The Host's own traffic | Host kernel | It never passes the router VM in layout B |
| A short id is free again (ADR 0014) | `feniced` | After the agent's `cleared` answer, with the same generation |

The last row trusts the agent. That is acceptable, and the reason is
general: the router VM's checks protect guests from each other and from
the internet. A router VM that lies about clearing a slot already
controls every guest's traffic, so the lie gives it nothing more. What
`feniced` must never trust is anything that would reach the Host.

What a hostile router VM can still do: read and change every guest's
traffic (TLS and SSH inside stay safe), reach the whole LAN as one more
device with its own lease (the NAS, the home router), drop or forge its
own log, and stop every VM's network. This is "Someone on the home
network" in THREAT_MODEL.md, plus the guests' traffic.

### 6.4 A connection log the router VM cannot forge

Today the log comes from the Host kernel (decision 11), and the threat
model relies on it: "A guest ... cannot avoid the connection log". In
layout B, the NFLOG records come from the router VM. Two ways to get
records from the Host instead:

- **tc counters per guest.** Each `mirred` action counts the bytes and
  packets it moves (`tcf_action_update_bstats`, `net/sched/act_mirred.c`
  line 457). `tc -s filter show dev tap-g3 ingress` gives the guest's
  totals in each direction. Cheap, and no new code. But it says how much,
  not where to.
- **A packet socket on each guest TAP.** A packet socket bound to
  `tap-g3` sees every frame the guest sends before tc ingress runs: the
  `ptype_all` taps (`net/core/dev.c` lines 6056 to 6067) come before
  `sch_handle_ingress` (line 6076). A classic BPF filter on the socket
  keeps only TCP SYNs without ACK and UDP datagrams, cut to 64 bytes.
  The Host then logs each new TCP connection with the guest's slot,
  destination address and port, from the Host kernel's copy of the frame.
  For UDP it keeps a small flow table in Go and logs each new
  destination. `CONFIG_PACKET=y` is already on for the DHCP client
  [config].

The packet socket is the useful one. It needs root to open, and the
parsing should not run in root `feniced`: open the socket as root,
attach and lock the filter (`SO_LOCK_FILTER`), and pass the descriptor to
a small process with its own uid and no capability, which parses in Go.

What it gives up, compared with today's log:

- **The verdict.** The Host sees the attempt, not whether the router VM
  accepted or dropped it. The router VM's own records still say that,
  but they can be forged.
- **The NAT mapping.** Which public source port a connection got is
  known only in the router VM.
- **DNS names.** The resolver runs in the router VM.
- **Cost.** A UDP-heavy guest (QUIC, video calls) sends every datagram
  through the filter to the parser. A rate limit or sampling on UDP would
  bound it, and then the UDP log is not complete.
- **Host code on the guest's bytes.** A packet socket and a classic BPF
  program run on frames the guest sent. That is far less than conntrack,
  but it is not zero.

What it adds: a cross-check. If the Host sees a SYN from slot 3 to
`198.51.100.7:22` and the router VM's log never shows it, either the log
lost records (the counters in 6.2 say so) or the router VM is lying.
`feniced` can raise that in the Status.

## 7. Tradeoffs

### 7.1 Host kernel options (new ADR 0011 items)

Layout B:

| Item | Proof or exception |
|---|---|
| `CONFIG_NET_SCHED=y`, `CONFIG_NET_CLS_ACT=y`, `CONFIG_NET_SCH_INGRESS=y`, `CONFIG_NET_CLS_MATCHALL=y`, `CONFIG_NET_ACT_MIRRED=y` | `NotHardening("joins each guest TAP to a router VM TAP")` |
| `CONFIG_NET_ACT_GACT=y` (the `drop` action, so that the router VM can send to the LAN only with its own MAC) [lab, section 9] | `NotHardening(...)`; the test is that a frame from the router VM with another source MAC does not reach the LAN |
| `CONFIG_NET_CLS_FLOWER=y`, `CONFIG_NET_ACT_VLAN=y` (only for MAC steering on the uplink and section 5.2) | `NotHardening(...)` |
| `# CONFIG_NETFILTER is not set` (the Host's own input filter done as in section 4.3) | `socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER) -> EPROTONOSUPPORT`: with no module loader, an unregistered netlink protocol fails at `net/netlink/af_netlink.c` line 677 [code; not run]. This replaces PR #364's netfilter options and their proofs |
| `net.ipv4.ip_forward=0` (written by fenice-init) | Read back, and a test: a frame from the LAN to another address on the uplink is not forwarded. In layout B the Host routes nothing |
| `net.ipv4.tcp_syncookies=1` (the default, held by fenice-init) | `NoProof("a SYN flood needs a second host; fenice-init reads the value back")` |

Layout A adds VFIO:

| Item | Proof or exception |
|---|---|
| `CONFIG_VFIO=y`, `CONFIG_VFIO_PCI=y`, `CONFIG_VFIO_CONTAINER=y` (Firecracker needs the legacy container; it defaults to `y` and selects `VFIO_IOMMU_TYPE1` on x86, `drivers/vfio/Kconfig` lines 40 to 55) | `NotHardening("gives the network card to the router VM")` |
| `# CONFIG_VFIO_NOIOMMU is not set` | Writing `/sys/module/vfio/parameters/enable_unsafe_noiommu_mode` fails because the file does not exist [unverified] |
| `vfio_iommu_type1.allow_unsafe_interrupts=0` (`docs/device-passthrough.md` line 242) | Read the parameter back. Proving that interrupt remapping blocks a hostile device needs such a device: `NoProof(...)` |
| `CONFIG_INTEL_IOMMU_DEFAULT_ON=y`, `CONFIG_IOMMU_DEFAULT_DMA_STRICT=y`, `CONFIG_IRQ_REMAP=y` | Already in `os/kernel/rules.txt` lines 211 to 214 |

### 7.2 Side by side

| | ADR 0013 (today's plan) | Layout B (Host keeps card) | Layout A (VFIO) |
|---|---|---|---|
| Firecracker needed | 1.18, MMIO | 1.18, MMIO (15 guests) | 1.19, PCI, VFIO and hotplug in preview |
| Host kernel code a guest reaches | TAP, IP stack, netfilter, conntrack, NAT | TAP, qdisc, `mirred` | TAP, qdisc, `mirred` |
| A packet-path bug gives | the Host kernel | the router VM | the router VM |
| Connection log comes from | the Host kernel | a VM, plus the Host's SYN log if built (6.4) | a VM, plus the Host's SYN log if built (6.4) |
| Host management depends on a VM | no | no | yes |
| New parts to build and update | none | router OS image, agent, vsock protocol | the same, plus VFIO setup and a fallback |
| Works with the USB uplink on this Board | yes | yes | badly or not at all |
| Copies per guest packet (guest -> LAN) | 1 (guest's Firecracker) | 3 (guest's, router in, router out) | 2 (guest's, router in) |

### 7.3 Performance

- Firecracker's own numbers: one emulation thread reaches about 25 Gbit/s
  TCP between host and guest, and adds "on average 0.06ms of network
  latency" (`docs/network-performance.md`, measured on an EC2 M5d.metal
  with a 4.14 guest).
- In layout B a packet passes two more Firecracker device paths, and all
  guests share the router VM's one VMM thread (`docs/design.md` line 81).
  The first guess here was 0.1 to 0.2 ms more latency. The nested lab
  measured more: about +1.1 ms round trip to the gateway and +1.9 ms to a
  LAN host. TCP from a guest reached 6.4 Gbit/s through the router VM
  against 12.3 Gbit/s on the ADR 0013 path, at 2.5 to 3.6 times the CPU
  per bit [lab, section 5]. Nested KVM slows both paths, so these are not
  bare-metal numbers, but the latency guess was low. The uplink is 1 Gbit/s at best
  (480 Mbit/s on the USB 2 path), well below one VMM thread's limit, so
  throughput to the internet should not change. Traffic between guests and
  the Mac (SSH) crosses the router VM too.
- The router VM costs memory and a vCPU. On core scheduling (ADR 0010) it
  needs its own cookie like any VM.

### 7.4 Cloud Hypervisor as the router VM's VMM

cloud-hypervisor has vhost-user net, VFIO and network hotplug
(`docs/research/cloud-hypervisor.md` lines 85 and 348). But the guests stay
on Firecracker, which only has TAPs, so vhost-user net does not help the
guest side. It would only give runtime-added links and a more mature VFIO,
at the price of a second VMM in the trusted base. ADR 0002 keeps Cloud
Hypervisor for Windows guests only. Not worth it for this.

### 7.5 What a move to layout B would change in fenice's documents

A list only; none of these files is edited by this note.

**THREAT_MODEL.md**

- "Who we defend against": the router VM is a hostile VM to the Host,
  like any guest, and it sits in the path of every guest's traffic.
- Section 1, "Reaching the home network or another VM": the rules run in
  the router VM. The Host enforces only one link per guest (`mirred`) and
  the router VM's source MAC and ARP address on the uplink (section 6.3).
- Section 1, "Faked source addresses": in the router VM, per link. The
  Host no longer checks guest addresses.
- Section 1, "IPv6 paths around the rules": the Host's
  `ipv6.disable_ipv6=1` no longer covers guest traffic, because the Host
  never routes it. The router VM needs IPv6 off too, with its own proof.
- Section 1, "Unseen misuse of the network": the connection log comes
  from the router VM, plus the Host's SYN log if section 6.4 is built.
  "What is left": "it cannot avoid the connection log" holds only for the
  Host's SYN log.
- Section 1, new rows: a guest takes over the router VM through a
  packet-path bug (control: KVM and a jailed Firecracker; what it gets:
  every guest's traffic and the LAN as one device); the router VM attacks
  `feniced` over vsock (control: hostile-input parsing, only `feniced`
  dials); the router VM pretends to be the Host on the LAN (control: the
  tc source checks on `tap-rup`).
- Section 1, "What is left": a router VM compromise exposes every VM's
  traffic, not only one VM's.
- Section 3, "Another device on the home network talks to `feniced`" and
  "A VM talks to `feniced`": no nftables. The first becomes TLS plus the
  Go limit and the socket filter of section 4.3. The second gets
  stronger: no guest packet reaches the Host's IP stack at all.
- Section 7, "A VM fills the shared conntrack table": the table is the
  router VM's. New row: the router VM's own memory and CPU, and what
  happens when it is down (every VM loses its network).

**ADR 0002 (Firecracker, MMIO only).** Not superseded: layout B uses only
net, vsock and the MMIO transport. Amended in two points: fenice builds
and runs a system VM of its own, and the router VM's 17 MMIO devices set
the guest limit (15, section 4.2) unless the VLAN idea of section 5.2
works. Layout A would supersede its rule "never `--enable-pci`" and "no
device passthrough".

**ADR 0011 (hardening proofs).** The rule stays. Items change: the
netfilter options of PR #364 and their proofs leave the Host; the tc
options, `# CONFIG_NETFILTER is not set`, `ip_forward=0` and the
syncookies sysctl come in (section 7.1). New question it must answer:
does the router VM's kernel config get the same proof rule? Its kernel
is now the boundary for the packet path. And its proofs would run inside
a VM whose report comes back through the agent, which may lie (ADR 0012
says the proofs run in fenice-init on the Host).

**ADR 0013 (filters, NAT and conntrack in the root namespace).**
Superseded almost entirely. The root namespace table, the VM namespace
with its gateway address, resolver and input table, the veth link and
the `SOCK_SEQPACKET` socket from the resolver to `feniced` all go. The
ruleset ideas move into the router VM unchanged: one set per VM, no
flowtables, `related` only from the uplink, anti-spoof before
defragmentation, no helpers. Its rejection of `mirred` no longer holds
(section 5.1).

**ADR 0014 (a VM's conntrack entries go with it).** Amended. The deletion
runs in the router VM, and the short id is free after the agent's
`cleared` answer (section 6.3). The ctnetlink client in `feniced` and
`NF_CT_NETLINK` in the Host kernel go away.

**Other ADRs touched:** ADR 0010 (the router VM needs its own core
scheduling cookie, and maybe a reserved core); ADR 0012 (proofs for the
router VM's kernel); ADR 0015 (the jailer for a VM with 15 TAPs and a
vsock); ADR 0017 (the VM prefixes and the DHCP overlap check move into
the router VM, which has its own lease); ADR 0020 (`feniced` cannot dial
from a VM namespace; section 4.3 proposes sshd on vsock). In PLAN.md:
decisions 9 and 11, and decision 17's "one program fewer to secure",
since the agent is a new program.

## 8. Recommendation

**Keep ADR 0013 for milestone 2.** The evidence:

- On fenice the big nf_tables bugs need `CAP_NET_ADMIN`, which no guest
  can get (section 3.1). The packet-path bugs are real, but they are fewer
  and mostly in helpers that PR #364 does not build, or in protocols 6.18
  no longer has (DCCP). From 2022 to now, the packet-path bugs a guest
  could reach in #364's config were denial of service, not code execution
  (sections 3.3 and 3.4).
- A router VM adds a second OS image, an agent, a vsock protocol, a log
  that a guest can forge, and a single point of failure. Each of these
  needs its own design and tests under ADR 0011 and the threat model.
- No project runs this on Firecracker. fenice would be the first.

**Track the router VM as a later option, but change its trigger.** "Once
fenice moves to Firecracker 1.19+" is the wrong trigger:

- Layout B works on 1.18 with MMIO only.
- Layout A needs VFIO, which is developer preview in 1.19 and does not
  fit the Dell's USB uplink.

Better triggers to revisit:

1. A packet-path bug that a guest could reach on the shipped kernel, or a
   pattern of them. Concretely, with the history of section 3.4 as the
   base line:
   - one memory-corruption bug (an out-of-bounds write, or a
     use-after-free) that a guest's packet reaches in code that the
     Host's config builds in. Section 3.4 found none from 2022 to now; or
   - more than two kernel crashes a year that a single guest can cause on
     purpose. Section 3.4 found one (CVE-2026-80590) from 2022 to now.

   "Packet path" includes IP reassembly and the Host's IP stack on the
   guest's side, not only netfilter: CVE-2026-80590 was in reassembly.
   Each new kernel CVE can be checked with the method of section 3.4
   when fenice moves to a new point release.
2. The VM count stays at 15 or fewer, or the VLAN idea of section 5.2
   works in a test. **The VLAN test passed in the lab** (section 5.2), so
   the guest limit is no longer a reason against layout B. This trigger
   alone does not move the recommendation: it removed an obstacle, it did
   not add a reason to move.
3. A future Board with a PCIe network card in its own IOMMU group, and
   Firecracker's VFIO leaving developer preview, for layout A.

**The first experiment has been run** on a throwaway lab VM
(`docs/research/router-vm-lab.md`). Layout B works on Firecracker 1.18
with MMIO only. Guest traffic made no conntrack entry on the Host, even
with `nf_conntrack` loaded. The router VM held every guest's flows and
dropped spoofed packets. Late attach, router restart and the VLAN trunk
all worked. It cost about 1 ms of latency and half the throughput in the
nested lab. The next steps, if the router VM comes back: run it under the
jailer (TAP ownership by each VM's uid), on bare metal with the Board's
USB uplink, and with NFLOG and ADR 0014's conntrack deletion inside the
router VM.

## 9. Open questions

- What are the IOMMU groups of `00:14.0` and `3a:00.0` on the Dell?
- fenice's guest kernel has `# CONFIG_VLAN_8021Q is not set` [config], so
  the router VM needs its own kernel config for section 5.2.
- The router VM and the Host cannot reach each other over the LAN, because
  the switch does not send a frame back out of the port it came from, so
  vsock is their only channel [lab, section 1]. When the Host half-closed
  a vsock connection, the router VM's next write failed with `Broken
  pipe` [lab]. The agent protocol of section 6 must not rely on a
  half-close.
- Under the jailer: each TAP is owned by its VM's uid (ADR 0015). Can the
  Host move a TAP owned by guest 3's uid into the router's namespace and
  still have the router's Firecracker read it? What does a restarted
  router do when a slot's TAP is missing? [not run]
- Does sshd on vsock (section 4.3, option 2) work with Firecracker's
  vsock and Debian 13's `systemd-ssh-generator` as shipped?
- How much CPU does the Host's SYN and UDP log of section 6.4 cost for a
  guest with heavy UDP traffic?
- Should the router VM's kernel get the ADR 0011 proof rule, and how can
  its proofs be trusted when they report through the agent (section 7.5)?
- Do the namespace-teardown bugs of section 3.4 (CVE-2026-53175 and
  others) matter for ADR 0013's VM namespaces, which `feniced` deletes
  with a VM?

## What contradicts the brief

- VFIO in Firecracker 1.19 **is** marked developer preview: in
  `docs/device-passthrough.md` line 1 at the `v1.19.0` tag and in
  `README.md` line 124. Only the release notes and the CHANGELOG leave the
  word out.
- Firecracker 1.19.0 was released on 2026-12-17, the day of this note.
- Spectrum's latest router work (2025-11-29) puts the router in Host user
  space (`spectrum-router`, a vhost-user net backend), with a net VM that
  only drives the card. The "router VM on cloud-hypervisor" is the older
  design.
- Ghaf connects its VMs through a Linux bridge in the Host, and passes USB
  network adapters through QEMU's emulated xHCI, not only PCI.
- The PCI limit of 31 counts the root ports: cold devices and hotplug
  ports share the 31 root bus slots.
- A router VM does not need PCI or 1.19 at all, if the Host keeps the card
  (layout B).
- The question assumed netfilter is not in the Host kernel yet. On `main`
  that is true, but PR #364 (open) already adds it, with every helper
  held off.
- The best-known guest-reachable crash of the period, CVE-2026-80590, is
  in IP reassembly, not in netfilter. ADR 0013 reaches it even without
  conntrack, through the resolver's IP stack in the VM namespace.
- Spectrum's router is not only "in Host user space": it is merged, it is
  an IPv6 switch with no NAT yet, and Spectrum plans its IPv4 NAT in that
  same Host process.

## Sources

Firecracker, tree `_vendor/firecracker-microvm-firecracker` at `52eb633`
and tag `v1.19.0`:

- `CHANGELOG.md` lines 21 to 125 (1.19.0), 572 to 581 (1.16.0), 703 to 707 (1.15.0), 820 to 829
  (1.13.0), 1302 (vhost-user block)
- `docs/device-passthrough.md`, `docs/device-hotplug.md`,
  `docs/design.md` lines 81 and 101 to 103, `docs/network-setup.md` line 9,
  `docs/network-performance.md`, `docs/RELEASE_POLICY.md` lines 91 to 99
  and 137 to 146, `docs/vsock.md`, `README.md` lines 122 to 125
- `src/vmm/src/pci/bus.rs` lines 31 and 135,
  `src/vmm/src/devices/pci/pci_segment.rs` lines 89, 264 and 312 to 318,
  `src/vmm/src/vmm_config/machine_config.rs` line 18,
  `src/vmm/src/devices/virtio/net/device.rs` lines 806 to 824,
  `resources/seccomp/x86_64-unknown-linux-musl.json`
- https://github.com/firecracker-microvm/firecracker/releases/tag/v1.19.0

Linux `v6.18.67` (`_vendor/linux`):

- `net/netfilter/nfnetlink.c` line 661; `net/netfilter/Kconfig` (helpers,
  no DCCP); `net/ipv4/netfilter/nf_defrag_ipv4.c` line 62;
  `net/ipv4/ip_input.c` line 570
- `net/sched/act_mirred.c` lines 220 and 263; `net/sched/Kconfig`
- `drivers/net/tun.c` lines 1724 and 1909; `drivers/net/tun_vnet.h`
  line 183
- `drivers/vfio/Kconfig` lines 40 to 55; `drivers/vfio/pci/Kconfig`

fenice: ADR 0002, 0011, 0013, 0014; THREAT_MODEL.md;
`os/kernel/rules.txt` lines 138 to 150, 211 to 214, 259;
`os/board/dell-precision-5540/linux.config` lines 41 to 56;
`docs/research/laptop-hardware-check.md` section 1.2;
`docs/research/netns-layout.md`; `docs/research/cloud-hypervisor.md`.

Prior art:

- Qubes firewall: https://doc.qubes-os.org/en/latest/user/security-in-qubes/firewall.html
- Qubes networking: https://doc.qubes-os.org/en/latest/developer/system/networking.html
- OpenXT: XPDS16 "The OpenXT Project in 2016", https://www.slideshare.net/slideshow/the-openxt-project-in-2016-christopher-clark-bae-systems/65588380 ;
  https://lists.xenproject.org/archives/html/xen-users/2016-07/msg00109.html ;
  https://github.com/OpenXT/openxt/wiki/Toolstack
- Ghaf, commit `8c8221b671f2e12dbcafc4f0a19e5b0f769f3c81`:
  https://github.com/tiiuae/ghaf/blob/8c8221b671f2e12dbcafc4f0a19e5b0f769f3c81/modules/microvm/host/networking.nix ,
  `modules/microvm/sysvms/netvm-base.nix`,
  `docs/src/content/docs/ghaf/overview/arch/adr/netvm.mdx`
- Spectrum: https://inbox.spectrum-os.org/spectrum-devel/20251129181514.20296-1-yureka@cyberchaos.dev/T/ ;
  "[PATCH nixpkgs 00/16] Inter-guest networking" (2021),
  https://spectrum-os.org/lists/archives/spectrum-devel/20210411115740.29615-8-hi@alyssa.is/T ;
  "This Week in Spectrum, 2025-W17",
  https://spectrum-os.org/lists/archives/spectrum-devel/87cycx1t3m.fsf@alyssa.is/T

Second pass (2026-12-17):

- PR #364, https://github.com/plumarius/fenice/pull/364 , branch
  `feat/host-nftables` at `0fea152`: `os/kernel/net.config`,
  `os/kernel/rules.txt` lines 136, 144, 198 to 226.
- Linux `v6.18.67`: `net/netfilter/Kconfig` lines 136 to 215, 223 to 374,
  427 to 450; `net/netfilter/Makefile` lines 4 to 9, 56, 87 to 98;
  `arch/x86/configs/x86_64_defconfig` lines 88 to 116;
  `net/ipv4/tcp_ipv4.c` lines 2176 to 2181, 2368, 2378, 3616;
  `net/netlink/af_netlink.c` lines 655 to 680; `net/core/dev.c` lines
  6056 to 6076; `net/sched/act_mirred.c` line 457;
  `net/sched/cls_flower.c` line 700; `include/uapi/linux/filter.h` line
  84; `net/Kconfig` line 165, `drivers/net/Kconfig` line 197.
- Firecracker `52eb633`: `src/vmm/src/devices/virtio/net/device.rs`
  lines 500 to 590; `docs/vsock.md` lines 80 to 118.
- fenice `origin/main` `7e9815a`: `internal/boot/dhcpconn.go`,
  `internal/boot/sntp.go` line 45, `internal/boot/clock.go` line 76; ADR
  0017, ADR 0020.
- Kernel CVE records: `https://git.kernel.org/pub/scm/linux/security/vulns.git`
  at `4a7043c`, `cve/published/<year>/<id>.json` and `.dyad`. The script
  and its output are not kept in the repository.
- cve.org: https://cveawg.mitre.org/api/cve/CVE-2022-2663 ,
  https://cveawg.mitre.org/api/cve/CVE-2023-39197 . NVD API 2.0,
  `keywordSearch` for conntrack, netfilter and defrag, 2022-01-01 to
  2024-02-15.
- systemd: https://www.freedesktop.org/software/systemd/man/latest/systemd-ssh-generator.html ;
  Debian 13 systemd version: https://sources.debian.org/api/src/systemd/?suite=trixie
- Spectrum git: `git clone https://spectrum-os.org/git/spectrum`, `main`
  at `77d2389874bb092b8dbf05ecc5b1030372e80e98`. Mailing list
  https://inbox.spectrum-os.org/spectrum-devel/ messages
  `a6ee7f3f-092a-451b-b12c-91bddc2d11b1@yuka.dev`,
  `2cf02c2f-04f9-4983-9017-80a700423bf3@yuka.dev`,
  `87h5o0diui.fsf@alyssa.is`, `20260830-cgroups-v8-18-239b09ba7013@gmail.com`.
- Qubes: https://github.com/QubesOS/qubes-mgmt-salt-dom0-virtual-machines/blob/e0836d5424d984fa4e3ba69509889efd44bb7dfe/qvm/sys-net.sls ,
  https://github.com/QubesOS/qubes-mgmt-salt-base/blob/1e7a3401260365e2943b072875a7d4ef9e3d8252/_grains/pci_devs.py
- OpenXT: https://github.com/OpenXT/manager/blob/09ec39423d176913145e7b3bb0dc70332f7aeca6/templates/default/service-ndvm-hvm ,
  https://github.com/OpenXT/xenclient-oe/blob/525bb5a8fb09274464c270dab702648c1d5e3ef2/recipes-core/images/xenclient-ndvm-image.bb

CVEs:

- CVE-2024-1086: https://github.com/notselwyn/cve-2024-1086
- CVE-2023-39197: https://ubuntu.com/security/CVE-2023-39197
- CVE-2024-26851: https://security-tracker.debian.org/tracker/CVE-2024-26851
- CVE-2025-38472: https://security-tracker.debian.org/tracker/CVE-2025-38472
- CVE-2026-23455: https://access.redhat.com/security/cve/cve-2026-23455
- CVE-2026-53002: https://access.redhat.com/security/cve/cve-2026-53002
- CVE-2026-31407: https://ratatoskr.run/linux-cve-announce/2026/04/8048277
- CVE-2018-5391: https://nvd.nist.gov/vuln/detail/CVE-2018-5391 [not
  opened for this note]
