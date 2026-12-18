# Filters, NAT and conntrack in the root namespace, and a resolver with no capability

PLAN.md question 3 asks where each VM's `/30` gateway, the NAT, conntrack,
dnsmasq and the nftables tables live, now that each VM's TAP is in its own
network namespace (decision 9). The answer: every filter rule, the NAT and
all conntrack live in the root namespace. Each VM's **VM namespace** holds
only `tap0` with the gateway address, one end of a veth pair, a pure-Go
DNS forwarder (`feniced dns-worker`) that holds no capability and never
starts as root, and a small input table with no state. Names of
the egress allowlist reach nftables only through `feniced`: the resolver
sends each address to `feniced` over a `SOCK_SEQPACKET` Unix socket, and
`feniced` checks the request and writes the element into that VM's own
set. The research behind this, with its review, is in
`docs/research/netns-layout.md` (Option 5 there).

Updated 2026-12-18: fenice drops `dnsmasq` completely and uses the pure-Go
`feniced dns-worker` from the start (pre-bound UDP/TCP `:53` FDs, zero root
startup, socket under `/run/fenice/dns/vm-<id>/dns.sock`).

Two later ADRs change details of this one. ADR 0017 makes the prefixes a
setting with the default `10.122.0.0/15`; the addresses in the examples
below (`10.200.0.0/16` for VMs, `10.201.0.0/16` for the links) show the
layout, not the default. ADR 0020 adds one stateless rule to the VM
namespace's input table, described under "The VM namespace".

```
 uplink (DHCP address)
 +--------------------------------------------------------------------+
 | root namespace                                                     |
 |   table inet fenice: anti-spoof (priority -450), input, forward,   |
 |     one chain and its sets per VM, masquerade to the uplink        |
 |   conntrack: one entry per connection; a ct count cap per VM       |
 |   feniced: the only process that writes any nftables table         |
 |   vf-3  10.201.3.0/31     route 10.200.3.0/30 via 10.201.3.1       |
 +------+-------------------------------------------------------------+
        | veth
 +------+-----------------------------------------+
 | VM namespace of VM 3 (fowl)                    |
 |   up0   10.201.3.1/31, default via 10.201.3.0  |
 |   tap0  10.200.3.1/30 (gateway), rp_filter=1   |
 |   feniced dns-worker on 10.200.3.1:53, CapEff 0|
 |   table inet fenice_vm: input only, no ct      |
 |   jailer -> firecracker, guest 10.200.3.2      |
 +------------------------------------------------+
```

The VM's own table, loaded by `feniced` from the root namespace:

```
table inet fenice_vm {
    chain input {
        type filter hook input priority filter; policy drop;
        iifname "lo" accept
        iifname "tap0" ip saddr != 10.200.3.2 drop
        iifname "tap0" ip daddr 10.200.3.1 meta l4proto { tcp, udp } th dport 53 accept
        iifname "up0" ip daddr 10.201.3.1 accept
    }
}
```

A request from `feniced dns-worker` to `feniced` (milestone 3b), and the answers:

```
"17 add names_3_tcp_443 4 93.184.216.34"   ->   "17 ok"
"18 add names_3_tcp_443 4 192.168.1.1"     ->   "18 refused private"
```

## Considered options

The numbers are those of the research note. Options 1 to 3 are the ones
#188 listed.

- **1: everything in the VM namespace, the root only routes.** The root
  namespace must still NAT to the Host's LAN address, because the home
  router cannot route to the VMs (decision 10). So each connection gets
  two conntrack entries, and each VM namespace needs its own `ct count`
  cap. dnsmasq would keep `CAP_NET_ADMIN` to write its sets.
- **2: the filter in the root, and a Go forwarder that writes the root's
  sets itself.** One conntrack entry, but the forwarder needs
  `CAP_NET_ADMIN` in the root namespace, where every VM's rules are.
- **3: a stateful filter in each VM namespace, NAT in the root.** Two
  entries per connection, and each VM namespace may hold up to
  `nf_conntrack_max` (262144) entries of its own, because the limit is
  counted per namespace (`nf_conntrack_core.c` lines 1657 to 1670).
- **4: a stateless filter in each VM namespace, state and NAT in the
  root.** One entry, but non-first fragments skip every port match, an
  expired name entry cuts long connections, and the replies to the Mac's
  SSH need a stateless hole. Its reason was to keep dnsmasq's
  `CAP_NET_ADMIN` inside one VM namespace, and that does not work: fenice
  has no user namespaces, so the capability counts in every namespace, and
  rtnetlink takes a target namespace by id or by pid. The review tested
  it: a process with only `CAP_NET_ADMIN` created a link, up, in another
  namespace and deleted a veth there. It cannot delete a physical network
  card (`EOPNOTSUPP`), but a link it creates with a name such as `eth1`
  could later be taken for the uplink (decision 4).
- **5: every filter rule, the NAT and conntrack in the root; a resolver
  with no capability that asks `feniced`** (chosen). One entry per
  connection, a stateful allowlist, whole packets in every port rule, and
  no process in a VM namespace that holds a capability.
- **tc `mirred` between the TAP and the veth** (firecracker-containerd,
  Kata). The VM namespace would have no IP stack, so dnsmasq would move to
  the root namespace, where its own traffic passes the `output` hook and
  could reach the LAN. It also needs `NET_ACT_MIRRED`, a classifier and an
  ingress qdisc.
- **eBPF maps with a write-only fd for the resolver.** It works with no
  capability, but needs `BPF_SYSCALL`, which `rules.txt` turns off, clang
  in the build and a new Go dependency.
- **A user namespace per VM namespace**, so that the capability covers only
  it. `CONFIG_USER_NS` is off by rule, and turning it on opens much more
  kernel code to every process on the Host, the jailed Firecracker
  included, than it closes.

## Consequences

### The layout

- **One conntrack entry per connection.** No rule in a VM namespace uses
  `ct`, NAT, `ct count`, flow offload or `tproxy`, so that namespace
  registers no conntrack hooks and no defragmentation.
- **One table in the root, written only by `feniced`.** Per VM it holds a
  `vm_src` element (the veth and the addresses it may send from: the
  guest's and the resolver's), an entry in the `egress` verdict map, and in
  allowlist mode one regular chain with its own sets, such as `allow_3`
  and `names_3_tcp_443`. Adding or removing a VM is one transaction. A
  mistake in a shared chain reaches every VM; a mistake in one VM's chain
  reaches only that VM. Per-VM tables are not used: each would need its
  own base chain, and every packet would pass one base chain per VM.
- **One set per VM**, never one set shared by all VMs. A shared set of
  65536 elements can be filled by one VM's resolver, and then every other
  VM's adds fail with `ENFILE`. Each VM's name sets have their own size,
  such as 4096, and a Spec change can flush them.
- **The root namespace never talks to a VM.** In `input`, everything from
  an interface that is not the uplink and not `lo` is dropped first.
  Rules never match a name pattern such as `vf-*`: they say "not the
  uplink and not `lo`", so a link with an unexpected name meets the drop.
- **Interface names use a short id** that `feniced` gives each VM, such as
  `vf-3`. A name has at most 15 characters, too few for a VM's name.
  ADR 0014 says when a deleted VM's short id may be given out again.
- **The resolver of the VMs is a public address** from the Site config.
  `feniced` refuses a private, link-local or CGNAT resolver, so the
  private-destination drop stays before the DNS rule and has no
  exception. On a network that blocks outside DNS, VM DNS fails.
- **IPv6 needs nothing new.** `ipv6.disable_ipv6=1` is copied into every
  new namespace, and `ip6_rcv` drops before any netfilter hook.

### The VM namespace

- **Its input table is part of the allowlist boundary.** The resolver matches
  an upstream reply only by id, name and server address. Without the
  table, the guest could send forged replies for a listed name to the
  resolver's upstream ports, and the resolver would ask `feniced` to open the
  forged address. The table allows only DNS on the gateway from `tap0`,
  and drops any source from `tap0` that is not the guest.
- **Forwards from the Mac (ADR 0020)** need one more rule, and it keeps
  the table stateless. `feniced` binds each forward's socket to a port
  from a range kept out of the kernel's ephemeral ports
  (`net.ipv4.ip_local_reserved_ports`), so the resolver never uses one. The
  rule accepts TCP from the guest address to that range only:

  ```
  iifname "tap0" ip saddr 10.122.3.2 tcp dport 40000-40999 accept
  ```

  A guest can then reach only sockets that a forward opened, and those
  carry its own traffic anyway.
- **`feniced` enters each VM namespace** to load this table and to set
  `rp_filter=1` on `tap0` (for example with `google/nftables`'
  `WithNetNSFd`). Nothing else in the namespace can change the table.
- **The resolver holds no capability and never starts as root.** `feniced`
  pre-binds the UDP and TCP `:53` sockets inside the VM namespace and passes
  the file descriptors (`ExtraFiles`) to `/proc/self/exe dns-worker` running
  directly as the VM's resolver uid (`200000+id`) with `CapEff 0` and
  `PR_SET_NO_NEW_PRIVS` from byte 0.

### The resolver and `feniced`

- **The socket is `SOCK_SEQPACKET`**, one per VM in its own directory,
  `/run/fenice/dns/vm-<id>/dns.sock` (directory `root:200000+id` mode `0750`,
  socket `root:200000+id` mode `0660`), preventing socket squatting while
  staying reconnectable across `feniced` restarts.
  A datagram reply cannot cross network namespaces: an autobound client
  address is abstract, and abstract addresses are looked up per
  namespace. On a connection the reply comes back, and `SO_PEERCRED`
  works as a second check. Each request carries an id.
- **`feniced` accepts** only a set of this VM's Spec, an IPv4 address that
  is not private, link-local, CGNAT, loopback or multicast, and a rate it
  allows. The answer to the guest waits for `feniced`'s reply. How long it
  may wait is measured in milestone 3b.
- **VMs with an allowlist depend on `feniced`.** While it is down, they
  learn no new address: new connections to names whose addresses change
  fail at once, and all name entries expire within the set's timeout. This
  fails closed. VMs with `egress: internet` are not affected. PLAN.md's
  "stopping `feniced` loses nothing" gets this exception.
- **Pure-Go forwarder (`feniced dns-worker`), no `dnsmasq` (settled
  2026-12-18).** DNS on `:53` is the only Host port a hostile VM can reach.
  Building a small forwarder on `golang.org/x/net/dns/dnsmessage` as a
  multi-call subcommand of `feniced` removes a C parser from the guest
  boundary, avoids packaging and maintaining a 3-file C patch on `dnsmasq`
  in Buildroot, starts with zero root instructions, enforces exact-match
  allowlists (no forced subdomain wildcarding) and RFC 4074 `NODATA` for
  `AAAA`, checks every answer against all RFC 6890 non-global ranges before
  calling `feniced`, and escapes control bytes in logs.

### Hardening items and their proofs

Every kernel option, sysctl and command line parameter below is an item
under ADR 0011. The proofs run in fenice-init (ADR 0012). `NF_TABLES`
and the other options of the ruleset are on since #312, with the proofs
that use nftables.

| Item | Proof or exception |
|---|---|
| `CONFIG_VETH=y` | `NotHardening("the link between each VM namespace and the root")` |
| `# CONFIG_MACVLAN is not set`, and the same for `MACVTAP`, `IPVLAN`, `VLAN_8021Q`, `VXLAN`, `GENEVE` and `BRIDGE` | `RTM_NEWLINK kind macvlan -> EOPNOTSUPP`, one try per kind, `asRoot` in a new network namespace. With no driver for the kind and no module loader, `rtnl_newlink` returns `EOPNOTSUPP`. These would put a VM namespace on the LAN, or join frames past the root's rules |
| `# CONFIG_NF_CONNTRACK_FTP is not set`, and the same for `IRC` and `SIP` | `ct helper "ftp" -> ENOENT`: add an nftables `ct helper` object named `ftp` (then `irc`, `sip`), `asRoot` in a new network namespace. Helpers create `related` expectations from packet contents |
| `# CONFIG_NF_FLOW_TABLE is not set` | `flowtable -> ENOENT`: add an `inet` flowtable, `asRoot` in a new network namespace. An offloaded flow skips the forward chain, so `fenice kill` and the allowlist could not cut it |
| `net.netfilter.nf_conntrack_tcp_loose=0` (root namespace, written by fenice-init) | `NoProof("a mid-stream TCP packet needs a second host; fenice-init reads the value back, and #134 tests it with a VM")` |
| `net.ipv4.conf.default.send_redirects=0` (written by fenice-init) | `new tap device as root has send_redirects 0`. The kernel sends a redirect when `all` or the device says 1, and a device made after boot, such as `vf-3`, takes `default` |
| `net.ipv4.conf.all.send_redirects=0` (written by fenice-init) | `NoProof("a redirect needs a forwarded packet that leaves by the interface it came in on; fenice-init reads it back (sysctl=ok), and the tap proof covers default")` |

The rules that `feniced` writes for each VM are not ADR 0011 items: they
are not kernel options, sysctls fenice-init writes, or command line
parameters. They follow the same rule all the same. #134 writes each one
with a test that shows the dangerous thing fails:

| Rule | Test |
|---|---|
| Anti-spoof in the root at priority -450, before defragmentation | The guest sends with another VM's address and with the veth address, also as fragments: nothing passes, no conntrack entry appears, the root's fragment queue does not grow |
| `related` accepted only from the uplink | VM A sends an ICMP error to VM B that quotes one of B's flows: B gets nothing |
| The root drops everything from a VM-facing interface in `input` | The guest reaches no address or port of the root namespace |
| No name patterns | A link with an unexpected name, added in the root, passes no packet |
| `ct count` per VM (keyed by source address, so each VM has two budgets: the guest's and the resolver's) | A VM that opens connections in a loop hits its cap, and another VM still connects |
| `rp_filter=1` on `tap0` | The guest sends ARP with many sender addresses: the neighbour count on `tap0` stays 0 |
| The VM's input table | A forged DNS reply from the guest to the resolver's upstream port is dropped |
| No conntrack in the VM namespace | `nf_conntrack_count` there stays 0 while the VM opens 100 connections; in the root it rises by 100 |
| No capability in the VM namespace | `CapEff` of every process there is `0000000000000000` |
| (M3b) `feniced`'s checks on the socket | A private address, another VM's set, an unknown set and a flood are each refused and logged; one VM that fills its set does not stop another VM's adds |

### Known limits

- All VMs and the Host share one conntrack count; the per-VM cap protects
  it.
- All VMs share the root's 4 MiB fragment queue. A VM with a valid source
  can still fill it with fragments that never complete. This costs only
  fragmented traffic; #134 may add a stateless fragment limit in the VM
  namespace.
- The VM namespace has a local IP stack that the guest reaches. The input
  table limits it to DNS on the gateway.
- Nothing in the rules above has been run through `nft -c` yet. The ICMP
  `related` hole and the forged DNS reply are known from code reading,
  not from a test.

### Other documents

- PLAN.md: question 3 is settled by this ADR; decision 9 gets ADR 0013 and
  the layout above; decision 11 says one pure-Go per-VM DNS forwarder
  (`feniced dns-worker`, no `dnsmasq`) in each VM namespace, with no
  capability; decision 12 and milestone 3b say that names reach nftables
  through `feniced`.
- THREAT_MODEL.md section 1: "dnsmasq (not root)" becomes "a resolver
  with no capability"; new rows for "a VM fills the conntrack table" and
  "a bug in the resolver changes the network"; "what is left" gains the
  shared table and the dependence of allowlist VMs on `feniced`.
- `docs/research/egress-allowlist.md` section 1.7 says that
  `CAP_NET_ADMIN` in a VM's namespace reaches "that VM's rules only". That
  is wrong on a Host without user namespaces, and this ADR replaces it.
- #134 writes the ruleset and the tests above; #165 runs one `feniced
  dns-worker` per VM with no capability; #119 designs the allowlist rules;
  #121 and #177 follow the name path above.
