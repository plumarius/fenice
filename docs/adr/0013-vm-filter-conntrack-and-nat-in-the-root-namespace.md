# The VM network: a small namespace per VM, and the filter, conntrack and NAT in the root namespace

Status: proposed, for the maintainer to accept

PLAN.md question 3 asks where each VM's `/30` gateway, the NAT and dnsmasq
live, now that each TAP is in its own network namespace. Decision 9 (the
routed network) has waited for that answer, and so have #134 (the
ruleset), #165 (dnsmasq per VM), #120 and #121 (the egress allowlist).
This ADR answers question 3 and records decision 9.

The recommended layout (option 2 below):

- **The VM's namespace** holds the TAP, the gateway address on it, the
  VM's own dnsmasq, one end of a veth pair, and a small table with no
  state, so it uses no conntrack. Nothing in it holds `CAP_NET_ADMIN`.
- **The root namespace** holds the other end of the veth pair, a route to
  the VM's `/30`, and one `inet` table for all VMs: the filter, conntrack,
  the per-VM `ct count` cap, the connection log (NFLOG) and the NAT to the
  uplink.
- **One conntrack entry per connection.** Only the root namespace tracks
  connections.
- **No program that parses DNS holds `CAP_NET_ADMIN`.** Only `feniced`
  changes nftables. dnsmasq is built and run without nftset. For the names
  of the egress allowlist (milestone 3b), a small DNS forwarder in Go,
  without capabilities, gives each answer's addresses to `feniced`, and
  `feniced` adds them to the VM's set.

```
 Mac (route 10.200.0.0/16 via the Host)            home router -> internet
   |                                                      |
 ==+============================ LAN =====================+==========
   |
   eth0 (the uplink, DHCP address)
 +-+------------------------------------------------------------------+
 | root namespace                                                     |
 |   table inet fenice: input, forward, NAT (masquerade on the uplink)|
 |   conntrack: one entry per connection; a ct count cap per VM       |
 |   feniced: the only program with CAP_NET_ADMIN; reads NFLOG        |
 |   route 10.200.3.0/30 via 10.200.3.1 dev veth-fowl onlink          |
 +-------- veth-fowl -------------------------- veth-scratch ---------+
              |                                       |
 +----------- vf0 (no address) -------+   +---------- vf0 ----------+
 | namespace vm-fowl                  |   | namespace vm-scratch    |
 |   default via 169.254.1.1 onlink   |   |   the same shape,       |
 |   tap0  10.200.3.1/30 (gateway)    |   |   10.200.7.0/30         |
 |   dnsmasq on 10.200.3.1:53         |   |                         |
 |   table inet vm: no state,         |   |                         |
 |     no conntrack                   |   |                         |
 |   jailer -> firecracker (uid 10003)|   |                         |
 |     guest eth0 10.200.3.2/30       |   |                         |
 +------------------------------------+   +-------------------------+
```

The names (`vm-fowl`, `veth-fowl`, `vf0`) are examples. An interface name
has at most 15 characters, so `feniced` uses a short id, not the VM's name.

## Why

Three facts decide it. Each was checked in the Linux 6.18 tree (6.18.67)
or in Firecracker v1.18.0.

### 1. The root namespace must do NAT, so it has conntrack in any layout

The VMs' addresses (`10.200.0.0/16`) are not on the LAN. A packet that
leaves the uplink with source `10.200.3.2` can only get an answer if the
home router routes `10.200.0.0/16` back to the Host. Decision 10 says the
home router cannot set static routes. Proxy ARP does not help either: the
router never asks for an address outside its own LAN subnet. So the root
namespace must translate the VMs' addresses to its own LAN address.

NAT needs conntrack. `nft_masq.c` line 70 and `nft_nat.c` line 257 call
`nf_ct_netns_get()`, and so do `ct` expressions (`nft_ct.c` line 520) and
`ct count` (`nft_connlimit.c` line 82). `nf_ct_netns_get()`
(`nf_conntrack_proto.c` line 585) registers the conntrack hooks for the
whole namespace (`nf_ct_netns_do_get()`, line 441, calls
`nf_register_net_hooks()`). From then on every packet in that namespace is
tracked, not only the packets of the rule that asked for it.

So the root namespace tracks every VM connection. A layout that also has a
`ct` rule or a NAT rule in the VM's namespace makes two entries for each
connection. Firecracker's own guide for clones has this shape: a
masquerade in each clone's namespace and a second one in the root
namespace (`docs/snapshotting/network-for-clones.md`, "iptables rules for
VM egress connectivity").

### 2. `CAP_NET_ADMIN` in a VM's namespace is not limited to that namespace

`docs/research/egress-allowlist.md` section 1.7 says that dnsmasq built
with nftset keeps `CAP_NET_ADMIN`, and that in the VM's own namespace this
reaches "that VM's rules only". The first part holds for dnsmasq 2.93
(`src/dnsmasq.c` lines 357 to 363). It also opens its route socket as
root, before it changes user (`netlink_init()` at line 368, `setuid` at
line 787). The second part does not hold on the Host:

- The Host has no user namespaces (`# CONFIG_USER_NS is not set`). Every
  network namespace is owned by the initial user namespace. A capability
  is checked against the user namespace that owns the target namespace,
  so a process with `CAP_NET_ADMIN` has it for every network namespace.
- rtnetlink accepts a target namespace in a request. `RTM_NEWLINK`,
  `RTM_SETLINK` and `RTM_DELLINK` take `IFLA_TARGET_NETNSID`,
  `IFLA_NET_NS_PID` or `IFLA_NET_NS_FD` (`net/core/rtnetlink.c`
  `rtnl_link_get_net_by_nlattr()`, lines 2625 to 2641). The only check is
  `CAP_NET_ADMIN` in the user namespace that owns the target
  (`rtnl_get_net_ns_capable()`, lines 2407 to 2424, and
  `rtnl_link_get_net_capable()`, lines 2643 to 2660).
  `get_net_ns_by_pid()` checks nothing at all (`net/core/net_namespace.c`
  lines 782 to 801).
- A veth makes the target easy to name. When the kernel describes a veth
  whose peer is in another namespace, it gives that namespace an id
  (`rtnl_fill_link_netnsid()`, `rtnetlink.c` lines 1873 to 1892, calls
  `peernet2id_alloc()`, `net_namespace.c` lines 314 to 349). So inside
  `vm-fowl`, the root namespace has an id as soon as anyone lists the
  links.

So a memory bug in a dnsmasq with nftset, in `vm-fowl`, gives the attacker
more than fowl's rules. Through `RTM_DELLINK` with `IFLA_TARGET_NETNSID`
(`rtnl_dellink()`, lines 3589 to 3600) it can delete another VM's veth in
the root namespace, which cuts that VM off. Through `RTM_NEWLINK` it can
create interfaces in the root namespace (line 4093). It also controls every
route, address and table of fowl's own namespace. Without user namespaces
I found no setting that keeps the capability inside one namespace.

This changes what the layouts can offer. A layout that put dnsmasq's set
in the VM's own namespace to keep dnsmasq's reach small (options 1, 3 and
4 below) does not get that small reach. So in every layout, the program
that parses DNS should hold no capability, and `feniced` should write the
sets.

### 3. Each namespace counts its own entries against one global limit

`__nf_conntrack_alloc()` counts entries per namespace (`cnet->count`) and
compares that count with the one global `nf_conntrack_max`
(`nf_conntrack_core.c` lines 1657 to 1669). Only the initial namespace can
change `nf_conntrack_max` and `nf_conntrack_buckets`
(`nf_conntrack_standalone.c` lines 1041 to 1045). All namespaces share one
hash table (`nf_conntrack_hash`, line 63) and one slab cache, and that
cache is not charged to a memory cgroup (no `SLAB_ACCOUNT`, line 2666).

`docs/research/speed-and-efficiency.md` says one table of 262144 entries
is shared by all VMs. More exactly:

- With conntrack only in the root namespace, all VMs and the Host share
  one count of 262144. One VM can fill it. The per-VM `ct count` cap is
  what stops that.
- With conntrack in each VM's namespace too, each VM namespace may hold up
  to 262144 entries of its own, in Host memory that no cgroup limits. Then
  each VM's namespace needs its own cap as well.

## The layout in commands

`feniced` does this in Go through netlink. The `ip` commands show the same
steps. VM fowl has uid 10003 and the `/30` `10.200.3.0`.

```
ip netns add vm-fowl
ip link add veth-fowl type veth peer name vf0 netns vm-fowl
ip -n vm-fowl tuntap add tap0 mode tap user 10003 group 10003
ip -n vm-fowl addr add 10.200.3.1/30 dev tap0
ip -n vm-fowl link set tap0 up
ip -n vm-fowl link set vf0 up
ip link set veth-fowl up

# No ARP on the veth: each side knows the other's MAC address.
ip -n vm-fowl neigh add 169.254.1.1 lladdr <MAC of veth-fowl> dev vf0 nud permanent
ip -n vm-fowl route add default via 169.254.1.1 dev vf0 onlink src 10.200.3.1
ip neigh add 10.200.3.1 lladdr <MAC of vf0> dev veth-fowl nud permanent
ip route add 10.200.3.0/30 via 10.200.3.1 dev veth-fowl onlink

# In vm-fowl: forwarding on, strict reverse path check.
ip netns exec vm-fowl sysctl -w net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=1

jailer --id fowl --uid 10003 --gid 10003 --netns /run/netns/vm-fowl ...
```

- `169.254.1.1` is only a name for the next hop. No interface has that
  address. The kernel accepts an `onlink` gateway on an interface without
  an address, as long as the gateway is not a local address
  (`net/ipv4/fib_semantics.c` lines 1185 to 1207).
- Neither veth end has an address. The guest's packets keep their source
  `10.200.3.2` up to the root namespace, so the root's rules and the
  connection log see the real VM address.
- dnsmasq's own queries to its upstream resolver leave with source
  `10.200.3.1` (the `src` of the default route). The root namespace lets
  that address reach only the resolvers in the Site config, on port 53.
- A guest cannot send with the gateway's address or with another VM's
  address. The VM namespace refuses a source that is one of its own
  addresses, and with `rp_filter=1` also a source that would not be
  routed back through `tap0` (`net/ipv4/fib_frontend.c`
  `__fib_validate_source()`, from line 345). The root namespace checks the
  source again, by interface and address.

### The tables

A sketch for #134. The syntax is not yet checked with `nft -c`.

The root namespace, one table for all VMs:

```
table inet fenice {
    set killed      { type ifname; }                  # fenice kill
    map vm_from     { type ifname . ipv4_addr : verdict; }
    set guests      { type ipv4_addr; }                # 10.200.3.2, 10.200.7.2, ...
    set conn_per_vm { type ipv4_addr; size 1024; flags dynamic; }

    chain input {
        type filter hook input priority filter; policy drop;
        ct state established,related accept
        iifname "lo" accept
        iifname "eth0" ip saddr $MAC tcp dport $FENICED_PORT accept
        # Nothing from a veth: a VM reaches no address of the root namespace.
    }

    chain forward {
        type filter hook forward priority filter; policy drop;
        iifname @killed drop
        oifname @killed drop
        ct state established,related accept
        ct state invalid drop
        iifname . ip saddr vmap @vm_from
        iifname "eth0" ip saddr $MAC ip daddr @guests tcp dport 22 accept
    }

    # vm_from holds, per VM:
    #   "veth-fowl" . 10.200.3.2 : jump vm_fowl
    #   "veth-fowl" . 10.200.3.1 : jump dns_upstream

    chain vm_fowl {
        ip daddr @blocked drop          # private, link-local, CGNAT, multicast (decision 9)
        udp dport 443 reject            # #114
        tcp dport 853 reject with tcp reset
        add @conn_per_vm { ip saddr ct count over 4096 } reject
        log group 1 prefix "vm-fowl "   # the connection log, through NFLOG
        accept                          # egress: internet
    }

    chain dns_upstream {
        ip daddr @resolvers meta l4proto { udp, tcp } th dport 53 accept
    }

    chain postrouting {
        type nat hook postrouting priority srcnat;
        oifname "eth0" ip saddr 10.200.0.0/16 masquerade
    }
}
```

`eth0` stands for the uplink. It is found by name at boot and can come
back as a new interface (PLAN.md section 8), so `feniced` rewrites these
rules then.

The VM's namespace, one small table with no `ct` expression, so it
registers no conntrack hooks:

```
table inet vm {
    chain input {
        type filter hook input priority filter; policy drop;
        iifname "lo" accept
        iifname "tap0" ip daddr 10.200.3.1 meta l4proto { udp, tcp } th dport 53 accept
        iifname "vf0" ip daddr 10.200.3.1 accept   # answers to dnsmasq; the root filtered them
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        iifname "tap0" oifname "vf0" ip saddr 10.200.3.2 accept
        iifname "vf0" oifname "tap0" ip daddr 10.200.3.2 accept
    }
}
```

## The options

Some things are the same in every option:

- **The jailer.** It joins the namespace given with `--netns` before it
  sets up cgroups and the chroot (`src/jailer/src/env.rs` lines 658 to
  662). Firecracker then opens `/dev/net/tun` and attaches to the TAP by
  name (`src/vmm/src/devices/virtio/net/tap.rs` lines 125 to 143). The
  kernel looks the name up in the namespace of the process that opened
  `/dev/net/tun` (`drivers/net/tun.c` lines 3132 and 2799). So the TAP must
  already exist in the VM's namespace. Firecracker has no capabilities, so
  the TAP must belong to the VM's uid (`tun_permitted()`, lines 525 to
  537); creating a new one needs `CAP_NET_ADMIN` (line 2845). The path
  given to `--netns` must not be writable by other users
  (`docs/prod-host-setup.md` lines 99 to 103).
- **The Mac (decision 10).** The Mac sends `10.200.0.0/16` to the Host's
  LAN address. The root namespace routes each `/30` into its VM's
  namespace. The masquerade matches only the uplink as the output, so the
  Mac's SSH connection is not translated.
- **`fenice kill`** can always set the root end of the veth down, which
  cuts every packet at once.

Summary (details below):

| | Filter and conntrack | NAT | dnsmasq | Entries per connection | Also needs |
|---|---|---|---|---|---|
| 1 | VM namespace | VM namespace and root | VM namespace, nftset | 2 | |
| **2 (chosen)** | **root** | **root** | **VM namespace, no nftset** | **1** | |
| 3 | VM namespace | root | VM namespace, nftset | 2 | |
| 4 | root, plus stateless name sets in the VM namespace | root | VM namespace, nftset | 1 | |
| 5 | root | root | root | 1 | a bridge in the kernel |
| 6 | VM namespace | none on the Host | VM namespace, nftset | 1 | a route on the home router |

### Option 1: everything per VM, the root namespace only routes

- **Where:** the TAP, the gateway, dnsmasq, the filter table, conntrack and
  a masquerade to the veth address, all in the VM's namespace. The root
  namespace routes, and must masquerade a second time (fact 1).
- **Entries:** 2 per internet connection. An SSH connection from the Mac
  also gets 2, because the root namespace tracks all packets once it has
  the NAT.
- **dnsmasq with nftset:** holds `CAP_NET_ADMIN`; reaches fowl's whole
  namespace and can delete or create interfaces in the root namespace
  (fact 2).
- **`ct count`:** needed in each VM namespace and in the root (fact 3).
- **Kill and allowlist:** replace the VM's own table in one transaction;
  this is the cleanest part of this option. Delete conntrack entries in
  both namespaces.
- **Extra:** the VM's address is hidden behind its own NAT. That would let
  forks of one snapshot keep the same guest address (#125), as Firecracker's
  clone guide does.

### Option 2 (chosen): filter, conntrack and NAT in the root namespace

- **Where:** the TAP, the gateway, dnsmasq and a small table with no state in
  the VM's namespace. The filter for all VMs, conntrack, the cap, NFLOG and
  the masquerade in the root namespace.
- **Entries:** 1.
- **dnsmasq:** no nftset, no capability. If it is taken over, it is a
  process with its own uid in fowl's namespace. It can send DNS to the Site
  config's resolvers, which the guest can do anyway.
- **`ct count`:** one cap per VM, in the root namespace, by guest address.
- **Kill:** one transaction adds the VM's veth to `@killed` (checked before
  `established`), then the veth goes down, then `feniced` deletes the
  VM's conntrack entries through ctnetlink (`NF_CT_NETLINK`), by source
  `10.200.3.2` and `10.200.3.1`.
- **Allowlist:** the VM's chain and its sets (`fowl_allow_prefixes`,
  `fowl_names_tcp_443`) live in the shared table, under the VM's name. A
  change replaces that chain and those sets in one transaction, then
  deletes the VM's conntrack entries (as in
  `docs/research/egress-allowlist.md` section 4.6). Names come through the
  Go forwarder and `feniced` (see Consequences).
- **Cost:** all VMs' rules are in one table. A wrong rule in a shared chain
  hits every VM, so each rule needs its test (#134). All VMs share one
  conntrack count, so the cap must work. dnsmasq's `--nftset` cannot be
  used, and milestone 3b needs a DNS forwarder in Go.

### Option 3: filter per VM, NAT in the root namespace

- **Where:** like option 1, but the VM's namespace does not translate; the
  root namespace does the only NAT.
- **Entries:** 2, for the same reason as option 1.
- **dnsmasq, `ct count`, kill, allowlist:** as in option 1.
- **Against option 1:** the root namespace sees the real VM addresses, so
  the root can also log and cap by VM. It gives up option 1's hidden
  address. It still pays for two entries and two caps.

### Option 4: stateful filter in the root, stateless name sets per VM

- **Where:** like option 2, plus a table in the VM's namespace that holds
  only the allowlist sets, filled by dnsmasq with nftset, and checks each
  outgoing packet against them with no `ct` expression.
- **Entries:** 1. A table without `ct`, NAT or `ct count` registers no
  conntrack hooks (fact 1).
- **Why it falls:** it existed only to keep dnsmasq's reach small, and
  fact 2 shows the reach is not small. A stateless check also cuts a long
  connection when its name's set element expires, which the stateful
  design avoids (`egress-allowlist.md` section 1.6), and it cannot match
  later fragments of a packet by port.

### Option 5: the VM's namespace as a plain wire

- **Where:** a bridge in the VM's namespace joins `tap0` and `vf0`. The
  gateway address is on the root end of the veth, and dnsmasq, the filter,
  conntrack and NAT are in the root namespace.
- **Entries:** 1. dnsmasq needs no namespace of its own.
- **Why not:** every Ethernet frame from the guest goes through the bridge
  code first. That is new kernel code that a guest reaches, for no gain
  over option 2. The VM's namespace in option 2 has no address that a
  guest can use except DNS on the gateway, so the bridge buys nothing.

### Option 6: no NAT on the Host

- **Where:** like option 3, and the root namespace only routes. The home
  router has a static route `10.200.0.0/16 via <Host>` and does the NAT.
- **Entries:** 1, in the VM's namespace, if the root namespace has no
  conntrack. Its own input rules would then need `notrack` for the VMs'
  traffic, or no `ct` at all.
- **Why not:** the home router cannot set static routes (decision 10). It
  would also make the VMs' addresses known to the LAN's router. On a
  network whose router can route, this option is worth a second look.

### Also looked at, not weighed further

- **A TAP in the root namespace.** The TAP must be in Firecracker's
  namespace (see "The jailer" above), and decision 9 gives each VM its own.
- **SNAT in the VM's namespace straight to the Host's LAN address**, with
  a port range per VM and policy routing to send the answers back. It
  avoids conntrack in the root namespace, but ICMP errors (such as "packet
  too big") carry no port, so the root namespace cannot send them to the
  right VM.
- **macvlan or ipvlan on the uplink per VM.** Each VM namespace would get
  its own LAN address, the VMs would be on the LAN, the Mac would need a
  route per VM, and all of them break when the USB adapter comes back as a
  new interface.

## Consequences

### PLAN.md

- **Question 3:** settled, with a link to this ADR: the gateway and
  dnsmasq in the VM's namespace, the filter, conntrack and NAT in the root
  namespace, joined by a veth pair.
- **Decision 9:** "Routed network: one `/30` per VM; the TAP, its gateway
  and the VM's dnsmasq in the VM's own netns, joined to the root namespace
  by a veth pair; one `inet` table in the root namespace with every VM's
  filter (a `vmap` keyed by interface and source), conntrack and the NAT;
  one conntrack entry per connection; a `ct count` cap per VM; drop all
  private, link-local, CGNAT and multicast destinations; a source check
  per VM; IPv6 off on every VM-facing interface". ADR column: 0013.
- **Decision 11:** dnsmasq runs one per VM, in the VM's netns, as its own
  uid, with no capabilities; nftables logs new connections through NFLOG
  in the root namespace.
- **Decision 12 and milestone 3b (section 9, row 3b):** names of the
  allowlist go through a fenice DNS forwarder in Go and `feniced`, not
  through dnsmasq's nftset.
- **Section 3 (how the parts fit):** "dnsmasq for the VMs (not root)"
  becomes "one dnsmasq per VM, in its netns (not root, no capabilities)".
- **Section 9, row 2:** "Question 3 settled (ADR 0013)", and the veth pair
  and the small table of each VM's namespace in the list of work.
- **Section 9, row 3:** "the milestone 2 network setup in Go" includes the
  veth pair, the static neighbours and the per-VM elements of the root
  table.

### THREAT_MODEL.md section 1

- **"Reaching the home network or another VM":** name the layout: the VM's
  traffic leaves its namespace only through a veth into the root
  namespace, where one table with default drop checks every VM.
- **"Escape from the VM into the Host":** an escaped Firecracker process
  is in a namespace with no route but the veth, and the root namespace
  filters that veth.
- **A new row, "A VM fills the conntrack table":** a `ct count` cap per VM
  in the root namespace (M2). (Also asked for by
  `docs/research/speed-and-efficiency.md`.)
- **A new row, "A bug in the VM's DNS program changes the network":** the
  DNS program has no capability; only `feniced` changes nftables (M2, M3b).
- **"Unseen misuse of the network":** the connection log is NFLOG in the
  root namespace.
- **"What is left":** add "every VM's rules are in one table; a mistake in
  a shared chain reaches every VM, and only the tests of #134 guard
  against it" and "the VMs and the Host share one conntrack count; the
  per-VM cap protects it".
- **Section 3, "A VM talks to feniced":** VMs reach no address of the root
  namespace at all; DNS is answered in the VM's own namespace.

### Issues

- **#134 (the ruleset):** the root table `inet fenice` as sketched above,
  and the `inet vm` table, with no state, in each VM namespace. `nf_conntrack_tcp_loose`
  is 1 by default (`nf_conntrack_proto_tcp.c` line 1640,
  `Documentation/networking/nf_conntrack-sysctl.rst` lines 115 to 120);
  set it to 0 in the root namespace, the only one that tracks. Kernel
  options on top of the list in #134: `VETH` (and `NET_NS`, `TUN`, if not
  yet on). Rules that keep `NF_FLOW_TABLE`, `BRIDGE`, `MACVLAN` and
  `IPVLAN` off. New tests, each showing the dangerous thing fails:
  `nf_conntrack_count` in the VM's namespace stays 0 while the VM has open
  connections; a guest that sends with source `10.200.3.1` gets nothing
  through; nothing in a VM's namespace holds `CAP_NET_ADMIN` (read
  `CapEff` of every process there).
- **#165 (dnsmasq per VM):** one dnsmasq per VM, in the VM's namespace,
  listening on the gateway, as its own uid, with no capabilities. The
  "decide first" question is answered: one per VM.
- **#121 (allowlist by name):** a fenice DNS forwarder in Go, one per VM,
  in the VM's namespace, with its own uid and no capabilities. It
  forwards only listed names, sends each answer's addresses to `feniced`
  over a Unix socket, and answers the guest only after `feniced` has added
  them to the VM's set. This also closes the TCP race of
  `egress-allowlist.md` section 1.5. The tests stay as they are.
  #177 (dnsmasq with nftset) is then not needed.
- **#120 (allowlist by address):** the VM's chain and sets go into the
  root table, named after the VM, not into a table in the VM's namespace.
  One transaction per change, then a conntrack delete by guest address.
- **#114 and #178:** the two refusals go into each VM's chain in the root
  table; the conntrack delete of #178 runs in the root namespace only.
- **#125 (fork):** left open. Forks of one snapshot share a guest address.
  A stateless 1:1 address rewrite in each fork's namespace could give each
  fork its own address without conntrack; #125 decides.

### Research notes

- `docs/research/egress-allowlist.md` sections 1.7 and 4.1: the reach of
  `CAP_NET_ADMIN` in a VM's namespace is wider than the note says (fact 2).
- `docs/research/speed-and-efficiency.md`, "NAT and nftables": the limit
  is counted per namespace (fact 3).
