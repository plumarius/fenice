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

Later decisions change details of this one. ADR 0017 makes the prefixes
a setting with the default `10.122.0.0/15`: `10.122.0.0/16` for VMs and
`10.123.0.0/16` for the links, as in the examples below. ADR 0020 adds
one stateless rule to the VM namespace's input table, described under
"The VM namespace". #134 wrote the ruleset and added rules from its
review and from a study of VM network isolation cases; they are
under "The ruleset of #134". ADR 0024 says how the rules are rendered.

```
 uplink (DHCP address)
 +--------------------------------------------------------------------+
 | root namespace                                                     |
 |   table inet fenice: anti-spoof (priority -450), input, forward,   |
 |     one chain and its sets per VM, masquerade to the uplink        |
 |   conntrack: one entry per connection; a ct count cap per VM       |
 |   feniced: the only process that writes any nftables table         |
 |   vf-3  10.123.0.6/31     route 10.122.0.12/30 via 10.123.0.7      |
 +------+-------------------------------------------------------------+
        | veth
 +------+-----------------------------------------+
 | VM namespace of VM 3 (fowl)                    |
 |   up0   10.123.0.7/31, default via 10.123.0.6  |
 |   tap0  10.122.0.13/30 (gateway), rp_filter=1  |
 |   feniced dns-worker 10.122.0.13:53, CapEff 0  |
 |   table inet fenice_vm: stateless, no ct       |
 |   jailer -> firecracker, guest 10.122.0.14     |
 +------------------------------------------------+
```

A VM's addresses come from its short id `n` alone. The VM's `/30` starts
at the VM prefix plus `4 * n`, and its link's `/31` at the link prefix plus
`2 * n`:

```
n = 3:    10.122.0.12/30, gateway .13, guest .14   link 10.123.0.6/31, root .6, up0 .7
n = 300:  10.122.4.176/30, gateway .177, guest .178   link 10.123.2.88/31, root .88, up0 .89
```

A `/16` then holds a `/30` for each id from 1 to 16383, the range that
`internal/network` accepts. The test scripts of milestone 2 in `tests/jail`
use a simpler form, `10.122.n.0/30`, for ids 1 to 99. They are not in any
image, and `feniced` does not copy that form.

The VM's own table, loaded by `feniced` from the root namespace, as
`internal/network/nft/fenice_vm.nft.tmpl` renders it for VM 3:

```
table inet fenice_vm {
    counter frag_from_guest {}
    counter options_from_guest {}
    counter spoof_to_local {}
    counter input_other {}
    counter spoof_from_guest {}
    counter private_from_guest {}
    set private4 {
        type ipv4_addr
        flags interval
        elements = {
            0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
            169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16,
            224.0.0.0/4, 240.0.0.0/4,
            192.0.0.0/24, 198.18.0.0/15, 192.0.2.0/24,
            198.51.100.0/24, 203.0.113.0/24,
        }
    }
    chain prerouting {
        type filter hook prerouting priority -450; policy accept;
        meta nfproto != ipv4 drop
        iifname "tap0" ip frag-off & 0x3fff != 0 counter name "frag_from_guest" drop
        iifname "tap0" ip hdrlength != 5 counter name "options_from_guest" drop
    }
    chain input {
        type filter hook input priority filter; policy drop;
        meta nfproto != ipv4 drop
        iifname "lo" accept
        iifname "tap0" ip saddr != 10.122.0.14 counter name "spoof_to_local" drop
        iifname "tap0" ip daddr 10.122.0.13 meta l4proto { tcp, udp } th dport 53 accept
        iifname "tap0" ip saddr 10.122.0.14 ip daddr 10.122.0.13 tcp dport 40000-40999 accept
        iifname "up0" ip daddr 10.123.0.7 accept
        counter name "input_other" drop
    }
    chain forward {
        type filter hook forward priority filter; policy accept;
        meta nfproto != ipv4 drop
        iifname "tap0" ip saddr != 10.122.0.14 counter name "spoof_from_guest" drop
        iifname "tap0" ip daddr @private4 counter name "private_from_guest" drop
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
  rule accepts TCP from the guest address to that range on the gateway only:

  ```
  iifname "tap0" ip saddr 10.122.0.14 ip daddr 10.122.0.13 tcp dport 40000-40999 accept
  ```

  A guest can then reach only sockets that a forward opened, and those
  carry its own traffic anyway.
- **`feniced` enters each VM namespace** to load this table and to set
  `rp_filter=1` on `tap0`. It starts `nft` inside the namespace (ADR 0024).
  Nothing else in the namespace can change the table.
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

### The ruleset of #134

The files are in `internal/network/nft/`. Beyond the layout above, these
rules decide behaviour, each with its reason. The comments in the
templates say the same next to each rule.

- **Invalid packets are dropped first in `forward`** (`ct state invalid
  drop`). Conntrack gives an invalid packet no entry, and NAT lets a
  packet with no entry through unchanged (`nf_nat_core.c`), so without
  the drop a guest could send packets with its private address out of the
  uplink, past the log and the caps. With `nf_conntrack_tcp_loose=0`, a
  mid-stream TCP packet is invalid too.
- **`related` from a VM is dropped**, before any VM's chain. Otherwise
  VM A's forged ICMP error that quotes one of VM B's flows would reach
  `vm_A`, and its `ct mark` rule would write A's mark on B's entry. The
  mark is set only on new connections, for the same reason.
- **A VM's chain accepts only new connections**, and opens only TCP, UDP
  and ICMP; anything else is rejected after the log. The guest gets ICMP
  protocol unreachable for GRE, ESP, AH and SCTP; for a protocol the
  kernel does not know, only when the payload's checksum is valid
  (`nf_reject_ipv4.c`).
  The GRE and SCTP trackers are off (#312), so another protocol would get
  conntrack's generic tracker: no ports, so two VMs behind the masquerade
  collide on one entry, and a 600 s timeout.
- **No ICMP redirect reaches a guest.** Conntrack counts a redirect as an
  error, so it would pass as `related` from the uplink. NAT already drops
  a redirect for a NAT'd flow (`nf_nat_proto.c`), and every VM flow is
  masqueraded; the rule is a second layer that does not depend on that.
- **The uplink cannot send from a VM or link address.** The anti-spoof
  chain drops these sources on the uplink. Masquerade means no VM address
  is ever seen outside the Host, and without the drop a LAN host could
  make `feniced` answer a guest, or join a guest's flow with a forged
  packet.
- **`private4` also holds the special-purpose ranges of RFC 6890** that
  are never routed on the internet: `192.0.0.0/24`, `198.18.0.0/15`,
  `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24`.
- **Fragments and IP options from the guest are dropped twice.** The VM
  namespace's stateless `prerouting` chain drops them from `tap0`, before
  the kernel reassembles fragments for that namespace's own addresses or
  acts on options such as record route. The root's anti-spoof chain drops
  every fragment that comes from a VM-facing interface: the VM namespace
  makes new fragments when it forwards an oversized frame with DF clear
  or a UFO frame from the TAP, and the root would reassemble them in the
  fragment memory all VMs share. Fragments from the internet to a guest
  pass: the root reassembles a large reply and splits it again for the
  veth. The VM namespace's `forward` chain repeats the root's source
  check as a second layer.
- **Private destinations are dropped twice.** The VM namespace's
  `forward` chain drops a packet from `tap0` to any range of the root's
  `private4` (counter `private_from_guest`), as a second layer under the
  root's `private_destination` rule. If the root table is missing or half
  loaded while `ip_forward` is 1, a guest packet to a LAN address still
  does not leave the Host. DNS to the gateway and `feniced`'s forwards
  end in the VM namespace's `input` chain, so the rule does not touch
  them. A set belongs to one table, so the VM table repeats the list, and
  a Go test keeps the two lists the same (#315).
- **A guest SYN that conntrack calls established is dropped.** After a
  server resets a flow, conntrack ignores a new SYN on the same 5-tuple
  and keeps the old entry (`nf_conntrack_proto_tcp.c`), so the flow would
  skip the VM's chain: no log line, no rate limit, no count. After a
  reset the old entry is in CLOSE and expires within 10 s, so the guest's
  retry gets through. The cost: when the old entry is still ESTABLISHED,
  for example because the server went silent and the guest's socket timed
  out without a RST, a SYN that reuses the same source port to the same
  destination is dropped until that entry expires (300 s with
  unacknowledged data, up to 5 days otherwise). This is rare, because the
  application's next connect picks a new source port. The counter
  `syn_on_established` shows it; #405 lets `feniced` delete such an entry.
- **The limit and the log count connections.** `ct state new` lasts until
  the first reply, so a later packet of a flow the VM's chain already
  accepted is accepted in `forward` by `ct state new ct status
  confirmed`.
- **The cap fails closed.** The add to the per-VM set both counts and
  checks; when it fails, for example while the set's garbage collection
  still holds a dead element, the connection is rejected. The set has
  room for 8 elements, though anti-spoof lets only two sources through.
  `ct count` leaves out TCP flows in CLOSE and TIME_WAIT
  (`nf_conncount.c`), so a VM's real share of the conntrack table can be
  larger than the cap; #392 and #393 size the table.
- **The VM namespace's forward ports** answer only on the gateway
  address, not on `up0`.
- **Masquerade uses ports 1024 and up** for TCP and UDP. Without a range,
  a source port below 1024 keeps a port below 1024, and one VM could use
  up the few hundred of them toward one destination (`nf_nat_core.c`).
- **Every drop has a named counter**, such as `private_destination` in
  the root, `vm3_rate` for VM 3, or `frag_from_guest` in a VM namespace.
  `nft list counters` then shows which rule refused traffic, also when a
  rule blocks legit traffic by mistake. #404 shows them in `fenice
  status` and logs refusals.
- **`feniced`'s port** answers every source (ADR 0020), with at most 32
  open connections per source address. When the per-source set is full,
  new sources are still accepted: spoofed SYNs can fill the set, and a
  full set must not lock out the Mac. The TLS handshake is the gate.
- **DHCP renewals**: `input` accepts UDP from port 67 to port 68 on the
  uplink. fenice-init renews by broadcast, so the server's reply matches
  no conntrack entry.
- **The numbers** are in the templates with their reasons: 50 new
  connections a second with a burst of 200 per VM, 4096 open connections
  per source, NFLOG group `100 + id` with a 128-byte snaplen.

What a user notices:

- Raw GRE, ESP and IP-in-IP tunnels do not work from a VM. VPNs over UDP
  (WireGuard, OpenVPN, Tailscale, IPsec with NAT traversal) do. To allow
  GRE later, turn its conntrack tracker back on first, so that two VMs do
  not collide.
- A guest cannot send ICMP errors for its own flows. Its TCP resets still
  pass.
- A guest cannot send fragmented packets or IP options. Linux guests use
  path MTU discovery for TCP, so only large UDP datagrams that the guest
  sends are affected, such as a 3000-byte ping. Large UDP replies from
  the internet reach the guest.
- A burst of more than 200 new connections waits for SYN retries: 300
  connections at once took 2.1 s in the namespace test, and the
  `vm3_rate` counter showed the 143 refused SYNs.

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
| No VM or link source from the uplink | A LAN host sends to the Host with a guest's address: dropped, no conntrack entry |
| `ct state invalid drop` in `forward` | The guest sends a mid-stream TCP packet that conntrack does not know: nothing leaves the uplink |
| `related` from a VM dropped, `ct mark` only on new | VM A's forged ICMP error that quotes B's flow leaves B's mark unchanged |
| Only TCP, UDP and ICMP from a VM | The guest opens a GRE tunnel: it gets protocol unreachable, and nothing leaves the uplink |
| No ICMP redirect to a guest | A redirect from the uplink that quotes a guest's flow does not reach the guest |
| No IP options in the VM namespace | The guest sends a packet with record route: dropped |
| No fragment from a VM-facing interface in the root | The guest sends a 3000-byte frame with DF clear, or a UFO frame, through the TAP: nothing leaves the uplink, no conntrack entry |
| A guest SYN on an established entry dropped | The server resets a flow, the guest reconnects on the same port: refused, and every new connection passes the VM's chain |
| Normal use | A large UDP reply, TCP up and down with path MTU discovery, NTP, a UDP VPN flow and 300 parallel connections work, and no drop counter rises but the rate limit's |
| `related` accepted only from the uplink | VM A sends an ICMP error to VM B that quotes one of B's flows: B gets nothing |
| The root drops everything from a VM-facing interface in `input` | The guest reaches no address or port of the root namespace |
| No name patterns | A link with an unexpected name, added in the root, passes no packet |
| `ct count` per VM (keyed by source address, so each VM has two budgets: the guest's and the resolver's) | A VM that opens connections in a loop hits its cap, and another VM still connects |
| `rp_filter=1` on `tap0` | The guest sends ARP with many sender addresses: `tap0` gets no neighbour entry but the guest's own |
| The VM's input table | A forged DNS reply from the guest to the resolver's upstream port is dropped |
| Private destinations dropped in the VM namespace too | With the root table deleted, a guest packet to a LAN address does not leave the Host, and `private_from_guest` counts it (#315) |
| No conntrack in the VM namespace | `nf_conntrack_count` there stays 0 while the VM opens 100 connections; in the root it rises by 100 |
| No capability in the VM namespace | `CapEff` of every process there is `0000000000000000` |
| (M3b) `feniced`'s checks on the socket | A private address, another VM's set, an unknown set and a flood are each refused and logged; one VM that fills its set does not stop another VM's adds |

### Known limits

- All VMs and the Host share one conntrack count; the per-VM cap protects
  it.
- All VMs share the root's 4 MiB fragment queue. A guest cannot fill it:
  the VM namespace drops every fragment from the guest (#134). Fragments
  from the uplink still use it.
- The VM namespace has a local IP stack that the guest reaches. The input
  table limits it to DNS on the gateway.
- CI loads the rules into a real kernel (`tests/nft/run.sh`), but sends
  no packet through them. The tests in the tables above run with two VMs
  in `tests/jail/net-test.sh` (#316), and the rows of the kernel review
  and of normal use in #420. `TestEveryDropHasANetTest`
  (`internal/network`) fails when a drop counter of the templates has no
  check in `net-test.sh` and no written reason, so a new rule needs its
  test.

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
