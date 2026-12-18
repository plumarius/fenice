# Security advisories

This file tracks upstream advisories for fenice's security-critical upstream
components — primarily the Host Linux kernel (KVM, virtio/TAP, IPv4, netfilter)
and Firecracker — and records whether each one affects fenice, and why. It
follows the model of Qubes OS's XSA tracker (`docs/research/similar-projects.md`
§4.1).

Pinned versions checked here (from `os/configs/*` and `os/package/firecracker/`):
- **Host and guest Linux kernel:** `6.18.67`
- **Firecracker and jailer:** `1.18.0`

## Status values

- **Affected — open:** reachable on fenice's pinned version and config; fix or
  mitigation pending.
- **Affected — fixed:** reachable on fenice's config, fixed in the currently
  pinned version (or mitigated by a documented Host setting).
- **Not affected:** unreachable on fenice because the affected code is not built
  in (`os/kernel/rules.txt`), disabled by policy (ADRs), or fixed before the
  supported version line.

When milestone 10's weekly CVE report (`cve-check` against the release SBOM)
runs, new relevant advisories are triaged here.

## Firecracker

| Advisory | Component | Affects fenice | Why / Mitigation | Source |
|---|---|---|---|---|
| CVE-2026-5747 | Firecracker PCI transport | **Not affected** | ADR 0002 forbids `--enable-pci`; fenice uses the MMIO transport only. | ADR 0002 |

## Host Linux kernel — packet path (reachable from a VM under ADR 0013)

Triaged in `docs/research/router-vm.md` §3.4 against `v6.18.67` and the
`os/kernel/rules.txt` netfilter config.

| Advisory | Component | Affects fenice | Why / Mitigation | Source |
|---|---|---|---|---|
| CVE-2026-80590 | IPv4 reassembly (`ip_fragment.c`) | **Affected — fixed** | A guest could craft GSO-marked TAP fragments to trigger a Host `BUG_ON` crash. Fixed in Linux `6.18.48` (mainline `d5dc1e69fd72`); pinned kernel is `6.18.67`. | `docs/research/router-vm.md` §3.4 |
| CVE-2025-38472 | `nf_conntrack` core | **Not affected** | Crash on uninitialized entry removal under load; fixed in Linux `6.16` (mainline `2d72afb34065`), before fenice's `6.18` LTS line. | `docs/research/router-vm.md` §3.4 |
| CVE-2026-23139 | `nf_conncount` (`ct count`) | **Affected — fixed** | High connection rate skipped GC and grew memory without bound. Fixed in Linux `6.18.6` (mainline `7811ba452402`); pinned kernel is `6.18.67`. | `docs/research/router-vm.md` §3.4 |
| CVE-2025-71146 | `nf_conncount` | **Affected — fixed** | Conntrack entry leak on error paths (introduced in `6.18.2`). Fixed in Linux `6.18.3` (mainline `2e2a72076688`); pinned kernel is `6.18.67`. | `docs/research/router-vm.md` §3.4 |
| CVE-2026-45860 | `nf_conncount` | **Affected — fixed** | Wrong connection-limit count dropping valid connections. Fixed in Linux `6.18.14` (mainline `21d033e47273`); pinned kernel is `6.18.67`. | `docs/research/router-vm.md` §3.4 |
| CVE-2026-72418 | `nf_conncount` | **Affected — fixed** | Wrong connection-limit count dropping valid connections. Fixed in Linux `6.18.40` (mainline `c8b6f36f7669`); pinned kernel is `6.18.67`. | `docs/research/router-vm.md` §3.4 |
| CVE-2026-63913 | `nf_conntrack_proto_tcp` | **Affected — fixed** | SYN + wrong-seq RST forced NAT entry to `CLOSE`. Fixed in Linux `6.18.35` (mainline `bed6e04be8e6`); pinned kernel is `6.18.67`. | `docs/research/router-vm.md` §3.4 |
| CVE-2026-99283 | `nf_conntrack_proto_tcp` | **Affected — fixed** | Non-closing RST received short `CLOSE` timeout. Fixed in Linux `6.18.61` (mainline `bf80e6802273`); pinned kernel is `6.18.67`. | `docs/research/router-vm.md` §3.4 |
| CVE-2026-97417 | `nf_conntrack_proto_tcp` | **Affected — fixed** | Unaligned 4-byte TCP option read (benign on x86_64). Fixed in Linux `6.18.53` (mainline `d3bf9eae4864`); pinned kernel is `6.18.67`. | `docs/research/router-vm.md` §3.4 |

## Host Linux kernel — netfilter control plane, helpers and disabled subsystems

| Advisory | Component | Affects fenice | Why / Mitigation | Source |
|---|---|---|---|---|
| CVE-2024-1086 | `nf_tables` verdict UAF | **Not affected** | Requires `CAP_NET_ADMIN` via unprivileged user namespaces; `CONFIG_USER_NS` is off (`os/kernel/rules.txt`), and jailed processes run with `CapEff=0`. | `docs/research/router-vm.md` §3.1 |
| CVE-2026-31407 | `ctnetlink` / SCTP netlink attributes | **Not affected** | Requires `CAP_NET_ADMIN` netlink access (`CONFIG_USER_NS` off), and `CONFIG_NF_CT_PROTO_SCTP` is off (`os/kernel/rules.txt`). | `docs/research/router-vm.md` §3.1 |
| CVE-2026-23455, CVE-2024-26851 | `nf_conntrack_h323` helper | **Not affected** | All conntrack and NAT helpers are disabled (`# CONFIG_NF_CONNTRACK_H323 is not set` in `os/kernel/rules.txt`). | `docs/research/router-vm.md` §3.3, §3.4 |
| CVE-2026-53002 | `nf_conntrack_sip` / Amanda NAT helper | **Not affected** | All conntrack and NAT helpers are disabled (`os/kernel/rules.txt`). | `docs/research/router-vm.md` §3.3, §3.4 |
| CVE-2023-39197 | `nf_conntrack_proto_dccp` | **Not affected** | DCCP conntrack was removed before Linux `6.18`. | `docs/research/router-vm.md` §3.2, §3.4 |
| CVE-2023-52628, CVE-2024-50251, CVE-2026-143263 | `nf_tables` `exthdr` / `payload` / masquerade flags | **Not affected** | Require rule expressions or flags that fenice's ruleset does not write, and `CAP_NET_ADMIN` is root-only. | `docs/research/router-vm.md` §3.4 |
| CVE-2026-139281, CVE-2026-72250, CVE-2026-64414 | IPv6 conntrack reassembly | **Not affected** | IPv6 is disabled Host-wide (`ipv6.disable_ipv6=1`, ADR 0013). | `docs/research/router-vm.md` §3.4 |
| CVE-2024-27415 | Bridge netfilter | **Not affected** | `CONFIG_BRIDGE` and `CONFIG_NF_CONNTRACK_BRIDGE` are off (`os/kernel/rules.txt`). | `docs/research/router-vm.md` §3.3, §3.4 |
