# Where the gateway, NAT, conntrack, dnsmasq and the rules live

Date: 2026-12-16, updated on 2026-12-17 after an independent review.
Research for the ADR #188 (PLAN.md question 3 and decision 9). It also
touches decisions 4, 10 and 11, milestones 2, 3b and 8, the issues #134,
#165, #119 and #121, and THREAT_MODEL.md sections 1 and 7.

## Question

Each VM has its own network namespace, because the jailer joins one with
`--netns` and opens its TAP there. Where do the VM's `/30` gateway, the NAT,
conntrack, dnsmasq and the nftables tables live: in that namespace, or in
the root namespace? Two earlier notes pull in different directions:

- `speed-and-efficiency.md` ("NAT and nftables"): conntrack and NAT in one
  namespace only, so a connection costs one conntrack entry, not two.
- `egress-allowlist.md` section 1.7: dnsmasq built with nftset keeps
  `CAP_NET_ADMIN` after it drops root. So it must live in the VM's own
  namespace, where (the note says) a memory bug reaches only that VM's
  rules.
- Decision 10: the home router cannot route to the VMs, so the NAT to the
  Host's LAN address must happen in the namespace that holds the uplink,
  which is the root namespace.

The main session proposed "Option 4": the root namespace holds the uplink,
the NAT, `ct state`, the per-VM `ct count` cap and the NFLOG connection log;
the VM's namespace holds the TAP, the gateway, dnsmasq and a filter with no
`ct` expressions that drops by address only. This note checks that
proposal and answers five questions:

1. How do other systems lay this out?
2. Is Option 4 sound, in the kernel source?
3. Can the name allowlist work without giving the resolver
   `CAP_NET_ADMIN`?
4. Does an eBPF design remove the conflict, and at what cost?
5. A recommendation for #188.

## How each claim is known

- **[code]**: read in the source at a pinned version. Linux facts come from
  the 6.18.67 release tarball (`linux-6.18.67.tar.xz`, SHA-256
  `5101aecb9198c8153f6915b5f5186333b8e5f01b7f19ae465f39c14dc3a0a54c`,
  checked against kernel.org's `sha256sums.asc`), which is tag `v6.18.67`.
  dnsmasq facts come from 2.93, and nft facts from nftables 1.1.7, the
  same trees as `egress-allowlist.md`. Other projects are cited with their
  commit in the Sources section.
- **[docs]**: from a project's own documentation, read on 2026-12-16.
- **[paper]**: from a first-party paper or whitepaper.
- **[tested]**: run on a machine. The review's experiments ran on the
  OrbStack build machine (kernel 7.2.12, not 6.18.67), in throwaway
  namespaces, and removed everything afterwards. Where a [tested] claim
  matters, the 6.18.67 code shows the same path [code].
- The first version of this note ran nothing. Two subagents read the prior
  art (section 1) and the Cilium, Calico and BPF code (sections 1, 3 and
  4), and I checked their kernel citations that this note depends on.
- An independent review on 2026-12-17 read the kernel and dnsmasq
  citations again, ran four experiments, and found errors in sections 3.1,
  3.3 and 5. This version corrects them, and I checked each correction in
  the source myself. Section 8 lists what the review confirmed, what it
  corrected, and what nobody has checked yet.

## Result

1. **Option 4 is sound, but it is not the best layout.** A namespace whose
   rules have no `ct`, NAT, `ct count` or flow offload expression has no
   conntrack hooks and no IPv4 defragmentation [code]. But a stateless
   per-VM filter brings three new problems: non-first IP fragments skip
   every port match, an allowlist checked per packet cuts long connections
   when a name's set element expires, and the replies to the Mac's SSH
   need a stateless hole (section 2).
2. **The reason for Option 4 is weaker than the egress note says.**
   `CAP_NET_ADMIN` held by dnsmasq in the VM's namespace is not limited to
   that namespace. fenice has no user namespaces (`CONFIG_USER_NS` is off),
   so the capability is in the initial user namespace, and rtnetlink lets
   it act on any namespace it can name. A process in the VM's namespace can
   name the root namespace in two ways: listing the veth makes the kernel
   assign an id, and `IFLA_NET_NS_PID` takes the pid of any process it can
   see. With that, a dnsmasq memory bug can create links in the root
   namespace, already up, and delete another VM's veth [code, tested]. It
   cannot delete a physical network card (the kernel returns
   `EOPNOTSUPP`), and it cannot change an existing link, the nftables,
   the addresses or the routes of the root namespace [code, tested]. But a
   link it creates there with a name such as `eth1` could later be taken
   for the uplink, because decision 4 finds the uplink by name pattern and
   carrier (section 3.1).
3. **The conflict goes away if the resolver holds no capability.** A
   dnsmasq patch can send "add this address to this set" to `feniced` over
   a Unix socket of type `SOCK_SEQPACKET` and wait for the reply. A
   datagram socket does not work here: `feniced` cannot send the reply
   across namespaces [code, tested]. The patch touches three places, not
   one: `src/nftset.c`, the line in `src/dnsmasq.c` that asks for
   `CAP_NET_ADMIN` when nftsets are configured, and the build flags, so
   that dnsmasq no longer links libnftables [code]. `feniced` checks each
   request and writes the element into that VM's own set in the root
   namespace, next to conntrack and NAT. Nothing else gives a resolver with
   no capability a way to write an nftables set: nfnetlink checks the
   sender's capability on every message, so a socket passed to it does not
   help, and user namespaces are off [code].
4. **Prior art agrees with one conntrack entry and policy in the root
   namespace.** firecracker-containerd, Kata, libvirt nwfilter and Calico
   all filter and NAT on the host side, keyed by interface, with one
   conntrack entry per connection. E2B and Firecracker's own clone guide
   NAT in both namespaces and so take two entries. Cilium avoids
   netfilter with its own BPF conntrack, and its DNS proxy hands addresses
   to the agent, which writes the BPF maps; it holds the DNS answer up to
   100 ms until they are written [code, docs].
5. **eBPF removes the conflict too, but costs more than it saves.** A
   write-only BPF map fd lets a resolver with no capability add addresses
   [code]. But fenice turns `BPF_SYSCALL` off on purpose, and the design
   needs clang at build time and a new Go dependency (`cilium/ebpf`).
6. **Recommendation (Option 5): every filter rule, the NAT and all
   conntrack in the root namespace; the VM's namespace holds the TAP, the
   gateway, a veth and a dnsmasq with no capability, plus a small
   stateless input table.** One conntrack entry per connection, a stateful
   allowlist, reassembled fragments, and no process in the VM's namespace
   that holds a capability. The costs: a dnsmasq patch carried in
   `os/package` (or a Go forwarder instead; #119 chooses, section 3.4), a
   small socket service in `feniced`, every VM's chains and sets in one
   shared table that only `feniced` may write, and VMs with an allowlist
   that need `feniced` running to learn new addresses (section 5).
7. **A correction to the speed note.** The conntrack limit counts each
   namespace separately: a namespace's own count is compared with the
   global `nf_conntrack_max` [code]. So with conntrack in each VM's
   namespace (Option 3), a VM fills only its own count, but up to 262144
   entries per VM in one shared hash table. In the root namespace, all VMs
   share one count, which is why the per-VM `ct count` cap matters.
8. **The ruleset outline had holes.** Some exist in every option: ICMP
   errors accepted as `related` from a VM, conntrack helpers left on, the
   neighbour (ARP) table that all namespaces share, a private upstream
   resolver, interface names. Others are details of Option 5: the
   anti-spoof chain must run before defragmentation, and the rules must
   not depend on the `vf-*` name pattern. Section 6 lists them for #134.

## 1. Prior art

### 1.1 Layouts

| System | Namespaces per guest | NAT | Filter | Conntrack entries per connection | Who sets egress policy |
|---|---|---|---|---|---|
| Firecracker `network-setup.md` | none, all in root | root | root | 1 | an admin, by hand |
| Firecracker `network-for-clones.md` | 1 (TAP and veth) | in the netns and in root | `FORWARD ACCEPT` in both | 2 (inferred) | an admin, by hand |
| firecracker-containerd with `tc-redirect-tap` | 1 (veth and TAP joined by tc `mirred`) | root (CNI `ipMasq`) | root (CNI `firewall`, `ctstate`) | 1 (inferred) | CNI plugins |
| Kata Containers 4.4.0 (tcfilter) | pod netns (veth and TAP joined by tc) | host side, by the CNI | host side, by the CNI | 1 (inferred) | the CNI or the engine |
| gVisor runsc (netstack) | the container netns (veth, AF_PACKET) | host side, by the runtime | host side; optional user-space iptables in the sentry | 1 in the kernel (inferred) | the host runtime |
| libvirt nwfilter | none, all in root | not nwfilter | root, nft `bridge` tables or iptables and ebtables; `statematch` on by default | 1 | libvirtd, root |
| Calico (open source 3.33.1) | pod netns, policy not in it | root | root, chains keyed by the `cali*` interface | 1 | Felix |
| Cilium 1.20.5 | pod netns, policy not in it | BPF | BPF on the host side | 0 netfilter entries with BPF host routing and BPF masquerade (inferred) | cilium-agent |
| E2B infra 2026.30 | 1 (TAP and veth) | SNAT and DNAT in the netns, MASQUERADE in root | netns: `ct state` and sets for non-TCP; root: TCP `REDIRECT` to a proxy | 2 (inferred) | the orchestrator |
| AWS Lambda | "a dedicated namespace" | not stated | "iptables and routing tables" | not stated | not stated |
| Fly.io Machines, Modal | not stated | not stated | Fly: nftables per Machine | not stated | not stated |

"Inferred" means read from the code plus two kernel facts, not tested:

- A conntrack entry belongs to one namespace: the lookup requires
  `net_eq(net, nf_ct_net(ct))` (`nf_conntrack_core.c` lines 700 to 713)
  [code].
- A packet that crosses a veth into another namespace loses its conntrack
  reference: veth uses `__dev_forward_skb` (`drivers/net/veth.c` line 322),
  which calls `skb_scrub_packet(skb, !net_eq(...))`
  (`include/linux/netdevice.h` line 4393), which calls `nf_reset_ct` and,
  across namespaces, clears `skb->mark` (`net/core/skbuff.c` lines 6261
  to 6281) [code]. So NAT or a `ct` rule in two namespaces on the path
  means two entries. It also means a mark cannot carry "which VM" from the
  VM's namespace to the root namespace; the root must key on the
  interface name.

The tc designs (firecracker-containerd, Kata) join the veth and the TAP
with a tc `mirred` redirect. A redirected packet returns
`TC_ACT_CONSUMED` and never reaches the IP stack of that namespace
(`net/sched/act_mirred.c` lines 299 to 336, `net/core/dev.c` lines 4547
to 4555 and 6072 to 6085) [code]. So the per-guest namespace has no
routing and no netfilter at all; everything happens on the host side.

The review checked the Firecracker, firecracker-containerd,
tc-redirect-tap, Kata and E2B rows against their sources, and all match.
One detail: the firecracker-containerd demo uses a bridge (`fc-br0`), not
a routed setup. Nobody has checked the gVisor and libvirt rows a second
time.

### 1.2 Answer to "does any get one entry with per-guest policy?"

Yes, and most do. firecracker-containerd, Kata, libvirt and Calico all
keep one entry by putting the per-guest policy in the root namespace,
keyed by the guest's interface. None of them puts a stateless filter in
the guest's namespace in front of a stateful root, as Option 4 does. The
two that put state in the guest's namespace (E2B, Firecracker's clone
guide) pay two entries. The clone guide says itself: "we don't claim this
is a performant or secure setup" (lines 7 to 9) [docs].

### 1.3 Who resolves names, and with what privilege

Nobody has checked this section a second time: the review did not have the
Cilium and Calico trees.

- **Cilium.** By default the DNS proxy runs inside cilium-agent
  (`values.yaml` line 4341) [docs]. BPF marks DNS packets for the proxy
  (`bpf/lib/proxy.h` lines 201 to 213) and TPROXY delivers them [code].
  The learned address goes into the ipcache as a `/32` with an identity;
  the policy maps are updated first, then the ipcache BPF map
  (`pkg/ipcache/metadata.go` lines 597 to 620,
  `pkg/datapath/ipcache/listener.go` line 157) [code]. The agent holds
  `NET_ADMIN`, `NET_RAW`, `SYS_ADMIN`, `SYS_MODULE` and more
  (`values.yaml` lines 361 to 397) [docs].
- **Cilium's standalone DNS proxy** (alpha, off by default,
  `values.yaml` lines 4559 to 4564) [docs] is the closest match to the
  design in section 3.3. It sends each name and address to the agent over
  gRPC (`UpdateMappingRequest`, `standalone-dns-proxy.proto` lines 10 to
  25), and the agent writes the maps [code]. It still holds `NET_ADMIN`
  and `NET_RAW` (`daemonset.yaml` lines 76 to 78) [code], I think for
  `IP_TRANSPARENT` and `SO_MARK` (not verified).
- **The race.** Cilium waits for the datapath before it releases the DNS
  answer, at most `--tofqdns-proxy-response-max-delay`, 100 ms by default
  (`pkg/defaults/defaults.go` line 141; `message_handler.go` lines 365 to
  368) [code]. After the timeout it releases the answer anyway.
- **Calico.** Open-source Calico 3.33.1 has no domain rules: `EntityRule`
  has no domains field (`policy_common.go` lines 152 to 229) [code].
  Calico Enterprise has them; its Felix daemon captures DNS answers with
  NFQUEUE and "delays any DNS response until related IPSets are
  programmed" [docs].

What fenice can take from this: in every product that filters by name,
the resolver hands addresses to the one privileged daemon that owns the
datapath, and the answer waits until the address is in place.

## 2. Is Option 4 sound?

### 2.1 Conntrack stays off in a namespace with no `ct` rules

- Conntrack hooks are registered per namespace in `nf_ct_netns_do_get`
  (`nf_conntrack_proto.c` lines 441 to 534): the first user in a
  namespace turns on IPv4 defragmentation (`nf_defrag_ipv4_enable`, line
  454) and registers the hooks (line 460) [code]. Confirmed by the review.
- The callers in nf_tables are: every `ct` expression that reads or sets
  (`nft_ct.c` lines 520 and 632), `ct timeout`, `ct helper` and
  `ct expectation` objects (lines 953, 1086, 1340), `ct count`
  (`nft_connlimit.c` line 82), `masquerade` (`nft_masq.c` line 70), `snat`
  and `dnat` (`nft_nat.c` line 257), `redirect` (`nft_redir.c` line 74),
  `flow add` (`nft_flow_offload.c` line 177) and `synproxy`
  (`nft_synproxy.c` line 171) [code]. The xtables callers do not matter;
  fenice has no xtables. The review found one more: `tproxy` turns on
  defragmentation without conntrack (`nft_tproxy.c` lines 229 and 243)
  [code]. No layout here uses `tproxy`.
- `reject`, `log` (also `log group`), sets, `limit`, `counter` and
  payload matches do not call it [code, by grep].
- The jailer does not create the namespace; it only joins one with
  `setns(fd, CLONE_NEWNET)` (`docs/jailer.md` lines 77, 78 and 212 to
  215) [docs]. So "a namespace created by the jailer" is not a special
  case.
- **One exception:** the `nf_conntrack.enable_hooks` parameter turns the
  hooks on in every new namespace (`nf_conntrack_standalone.c` lines 28 to
  30 and 1108 to 1112) [code]. It defaults to off. fenice builds
  conntrack in (no modules), so it could only come from the kernel
  command line, which is built in and cannot be changed at boot
  (decision 24).
- **Who can turn it back on:** any process with `CAP_NET_ADMIN` in that
  namespace, by loading one rule with `ct`. In Option 4 that is dnsmasq.

A test for this: in the VM's namespace,
`cat /proc/sys/net/netfilter/nf_conntrack_count` stays `0` while the VM
opens connections (the sysctl is per namespace,
`nf_conntrack_standalone.c` line 655) [code].

### 2.2 Fragments without defragmentation

Without conntrack, nothing reassembles forwarded fragments in that
namespace, and the forward chain sees each fragment:

- nf_tables sets `fragoff` from the IP header
  (`include/net/netfilter/nf_tables_ipv4.h` line 18) [code].
- Any transport header match (`th dport`, `udp dport`, `tcp dport`) on a
  packet with `fragoff != 0` breaks out of the rule: the rule does not
  match (`nft_payload.c` lines 189 to 192 and 79) [code].
- `ip daddr` and `meta l4proto` still match on every fragment [code].

What this means:

- An **accept** rule with a port does not accept a non-first fragment.
  With `policy drop`, such fragments are dropped. This fails closed, but
  it also drops real fragmented traffic to an allowed name.
- A **drop** rule with a port does not drop a non-first fragment. A rule
  such as `udp dport 443 jump refuse` (#114) lets the later fragments
  through. They are useless without their first fragment, which is
  dropped.
- Address-only rules are not affected.
- The input chain is not affected: `ip_local_deliver` reassembles before
  the `LOCAL_IN` hook (`net/ipv4/ip_input.c` lines 261 to 266) [code]. So
  `udp dport 53 accept` on input sees whole packets.
- Overlapping fragments cannot rewrite a port: the destination port is in
  the first 8 bytes of the transport header, which only a fragment at
  offset 0 carries, and Linux discards a datagram with overlapping
  fragments (`ip_fragment.c` lines 383 to 386, `inet_fragment.c` lines
  478 and 506) [code].
- The orphan fragments then reach the root namespace, which reassembles
  for conntrack. Its reassembly memory is per namespace, 4 MiB by default
  (`ip_fragment.c` line 677) [code], and in Option 4 all VMs share it. One
  VM can send fragments that never complete and push out other VMs'
  fragments. A fix is to drop all fragments from the TAP:
  `ip frag-off & 0x3fff != 0 drop`. That breaks large UDP datagrams from
  the guest.

### 2.3 Other weak points of a stateless filter in front of a stateful root

- **Long connections.** The allowlist is checked on every packet. When a
  name's element expires (`timeout 1h` in `egress-allowlist.md` 6.3), an
  open connection to that address stops, also an HTTP/2 connection that a
  client keeps for hours without a new lookup. With `ct state established
  accept` first, as the egress note planned, this does not happen
  (section 1.6 of that note). A fix exists: refresh the element from the
  packet path, `ip daddr @names_tcp_443 update @names_tcp_443 { ip daddr }
  accept`. `update` restarts the timeout of an element that is there
  (`nft_dynset.c` lines 103 to 110) [code], but it also adds an element
  that is not there, so the lookup must come first. I did not test this.
- **The Mac's SSH.** The guest's replies to the Mac go to a private
  address. A stateless filter must let `ip daddr $MAC tcp sport 22`
  through, which also lets the guest start connections from port 22 to
  any port on the Mac. The root's conntrack stops those, so the root
  must keep its own private-destination rule.
- **The VM's namespace cannot be the boundary.** dnsmasq holds
  `CAP_NET_ADMIN` there (section 3.1), so it can remove the anti-spoof
  rule. The root must check each veth's source addresses itself, and
  before `ct state established,related accept`. Otherwise a spoofed
  packet that matches another VM's connection is accepted as established.
- **`ct invalid`** and TCP window checks happen only in the root.

So in Option 4 the root namespace has to do everything that matters for
isolation, and the VM's namespace adds only the allowlist. The allowlist
is exactly what a compromised dnsmasq can remove.

## 3. The name allowlist without `CAP_NET_ADMIN`

### 3.1 What `CAP_NET_ADMIN` in the VM's namespace really reaches

`egress-allowlist.md` section 1.7 says: "If it runs in the VM's own
namespace, it is that VM's rules only." That is not true on this Host.

- fenice has no user namespaces (`os/kernel/rules.txt` line 248). So the
  VM's namespace belongs to the initial user namespace, and the capability
  dnsmasq keeps is a capability there.
- rtnetlink accepts `IFLA_TARGET_NETNSID` to act on another namespace. It
  checks `CAP_NET_ADMIN` in the user namespace that owns the target
  (`rtnl_get_net_ns_capable`, `net/core/rtnetlink.c` lines 2407 to 2423)
  [code]. That is the initial one, which dnsmasq has.
- The namespace id comes for free: when a process lists a veth whose peer
  is in another namespace, `rtnl_fill_link_netnsid` calls
  `peernet2id_alloc`, which assigns an id for the peer namespace if there
  is none (`rtnetlink.c` lines 1873 to 1883, `net_namespace.c` lines 313
  to 348) [code]. Listing links needs no capability.
- No id is needed at all: `RTM_NEWLINK` also takes `IFLA_NET_NS_PID`, the
  pid of any process the sender can see, and the target is that process's
  namespace (`rtnetlink.c` lines 2599 and 2600, and 2643 to
  2646) [code, tested].

The review ran this. A process with uid 65534 and only `CAP_NET_ADMIN`, in
a throwaway namespace, in the initial user namespace [tested]:

```
CapEff: 0000000000001000
own netns link up0 has IFLA_LINK_NETNSID=0
dump links of peer netns via nsid: OK ['eth0', 'fenicetest-v0', 'fenicetest0', 'fenicetest3', 'lo']
RTM_NEWLINK dummy fenicetest1 (up) in peer netns via nsid: OK
RTM_NEWLINK dummy fenicetest2 in netns of pid 2595843 (no nsid needed): OK
RTM_DELLINK fenicetest0 in peer netns via nsid: OK
RTM_SETLINK fenicetest3 down, named with target nsid: ENODEV
open /proc/2595843/ns/net: EACCES
```

The same process with no capability got `EPERM` on every write, and still
saw the namespace id [tested]. So, for a process in the VM's namespace that
holds `CAP_NET_ADMIN`:

- **It can create links in the root namespace** (`rtnl_newlink`, line
  4093) [code, tested]. A new link can be up from the start. With
  `IFLA_LINK_NETNSID` it can name a lower device there (lines 4100 to
  4115) [code]. With a driver such as macvlan, that would put an
  interface on the home LAN into the VM's namespace, past every root
  rule. In the `.config` of a qemu-test build from 2026-12-16, `MACVLAN`,
  `IPVLAN`, `VLAN_8021Q`, `DUMMY` and `VETH` are all off. No rule in
  `os/kernel/rules.txt` keeps them off yet.
- **It can delete a link in the root namespace only if the link's driver
  has `rtnl_link_ops`**: `rtnl_delete_link` returns `-EOPNOTSUPP`
  otherwise (`rtnetlink.c` lines 3557 to 3559) [code]. A veth has them,
  so it can delete another VM's veth and cut that VM off. Physical
  drivers do not: `virtio_net.c` (the qemu-test uplink) and `r8152.c` (the
  laptop's USB adapter) do not mention `rtnl_link_ops` in 6.18.67 [code].
  So the first version of this note was wrong to say it can delete the
  Host's uplink.
- **It cannot change an existing link in the root namespace.**
  `RTM_SETLINK` looks the device up in the sender's own namespace (line
  3497), and the review's test got `ENODEV` [code, tested]. `RTM_SETLINK`
  with `IFLA_NET_NS_PID` can still move one of its own links into the
  root namespace (line 3486) [code; not run].
- **It cannot change the root's nftables** (nfnetlink works only in the
  socket's namespace), and it cannot add addresses or routes there
  (`IFA_TARGET_NETNSID` is used only for dumps, `devinet.c` lines 1734
  and 1820) [code].
- `setns` and opening `/proc/<pid>/ns/net` are refused (`EACCES` in the
  test), but the attack does not need them [tested].

What makes a created link dangerous on fenice:

- A link created in the root namespace with a name outside `vf-*` skips
  every rule that matches `iifname "vf-*"` (section 6.4).
- Decision 4 finds the uplink by name pattern and carrier, and milestone 8
  finds it again after the adapter is unplugged
  (`internal/boot/uplink.go` lines 35 to 37). A link named `eth1` that a
  VM made, up and with carrier, could be taken for the uplink. Then the
  Host would ask for its DHCP lease on a link the attacker controls.

So a dnsmasq bug in Option 4 can cut other VMs off and can plant links in
the root namespace. It cannot take the physical uplink down. That is less
than the first version of this note said, but still more than the egress
note assumed, and still enough to reject Option 4.

### 3.2 The ways out that do not work here

| Way | Why not |
|---|---|
| A user namespace that owns the VM's network namespace, so the capability covers only it | `CONFIG_USER_NS` is off by rule (`rules.txt` line 248) |
| `feniced` opens an nfnetlink socket in the namespace and passes it to dnsmasq with `SCM_RIGHTS` | Every nfnetlink message checks `CAP_NET_ADMIN` (`nfnetlink.c` lines 661 to 664), and the check includes the sender's own capability, not only the socket opener's (`af_netlink.c` lines 849 to 855) [code] |
| `NFT_TABLE_F_OWNER` on the table | dnsmasq must write the set, and a set lives in the table (`egress-allowlist.md` 1.7) |
| A Go DNS forwarder that writes the set itself | Needs `CAP_NET_ADMIN` to write the set; only the parser language changes. A Go forwarder that asks `feniced`, as in section 3.3, needs no capability: that is Option 5 with another resolver (section 3.4) |
| An unpatched dnsmasq option that reports answers | I found none in 2.93: `--ipset`, `--nftset` and `--connmark-allowlist` all write from the dnsmasq process and need the capability (`dnsmasq.c` lines 215 to 222, 345 to 363) [code]. The query log is asynchronous and drops lines (#165), so it would race |
| A write-only BPF map fd (section 4) | Works with no capability, but needs `BPF_SYSCALL`, which fenice turns off |

### 3.3 The way that works: dnsmasq asks `feniced`

dnsmasq already sends set updates from its TCP children to the parent
through a pipe (`rfc1035.c` lines 1032 to 1039), and the netlink part is
one function, `add_to_nftset` in `src/nftset.c` (lines 40 to 98) [code].
A patch replaces that function's body with a request to `feniced`:

```
dnsmasq -> feniced:  "17 add names_3_tcp_443 4 93.184.216.34"
feniced -> dnsmasq:  "17 ok"
                     "17 refused private"
```

The number is a request id. Without it, a late reply to request 16 could
be read as the reply to request 17. That would only make dnsmasq log a
wrong "added" line, because the kernel set is the truth, but the id costs
nothing.

**The socket is `SOCK_SEQPACKET`, not a datagram socket.**

- A Unix socket with a path works across network namespaces: the lookup
  is by inode, while abstract names are per namespace (`net/unix/af_unix.c`
  `unix_find_bsd` line 1212, `unix_find_abstract` lines 1282 to 1292, and
  `__unix_find_socket_byname` lines 425 to 438, which searches the
  namespace's own table) [code]. So dnsmasq in the VM's namespace reaches
  `feniced` in the root namespace.
- The first version said "send a datagram, wait for a one-byte reply".
  That does not work. A datagram client that wants a reply needs an
  address of its own. An unbound or autobound client gets an abstract
  address, and `feniced` in the root namespace cannot find it [code,
  tested]. The review's experiment, with the server in the machine's
  namespace and the client in a new namespace as uid 65534:

  ```
  server DGRAM got b'add names_tcp_443 4 93.184.216.34' from b'\x00fbe5b'
  server DGRAM reply failed: ECONNREFUSED
  server SEQPACKET got b'add ...' SO_PEERCRED pid,uid,gid = (2595905, 65534, 65534)
  ```

- With `SOCK_SEQPACKET` the reply goes back on the connection, message
  borders are kept, and `SO_PEERCRED` works. On an unconnected datagram
  socket `SO_PEERCRED` means nothing.
- One socket per VM, such as `/run/fenice/dns/3.sock`, mode 0600, owned by
  that VM's dnsmasq uid. `feniced` knows the VM from the socket it
  accepted on, and checks `SO_PEERCRED` as a second check.

**The patch touches three places.** The first version said "about 60
lines in `src/nftset.c`", and that `need_cap_net_admin` then stays 0. It
does not. The capability is asked for in `src/dnsmasq.c` lines 357 to 365,
whenever an `nftset=` line is in the config [code]:

```c
#ifdef HAVE_NFTSET
  if (daemon->nftsets)
    {
      nftset_init();
#  ifdef HAVE_LINUX_NETWORK
      need_cap_net_admin = 1;
#  endif
    }
#endif
```

The patch keeps the `nftset=` syntax, so `daemon->nftsets` is set, and
dnsmasq would keep `CAP_NET_ADMIN` (lines 576 to 582) [code]. It would
also still call `nft_ctx_new` (`nftset.c` line 33) and still link
libnftables, because the `Makefile` (lines 70 and 71) follows
`HAVE_NFTSET` [code]. So the patch must change:

1. `src/nftset.c`: the include, `nftset_init` (open the socket, no
   libnftables) and `add_to_nftset` (the request above).
2. `src/dnsmasq.c` line 362: do not set `need_cap_net_admin`.
3. The build flags: `HAVE_NFTSET` without libnftables, or a new define,
   so the Makefile does not add `nft_cflags` and `nft_libs`.

Test 5 of section 7 (`CapEff` is zero) catches a patch that misses the
second place.

**After the patch, dnsmasq holds no capability.** The review read the
drop [code]: `data` is zeroed at line 574; `CAP_SETUID` is added only for
the `setuid` call and removed at lines 793 to 801; with `bind-interfaces`,
port 53 is bound before the drop. Nothing after the drop needs a
capability: `SO_BINDTODEVICE` is used only with `server=...@iface`
(line 517), and `SO_MARK` only with `--conntrack` (`forward.c` lines 117
and 2095). Two limits:

- The drop runs only when dnsmasq starts as root and without `-d` (line
  734). `feniced` must start it that way, and test 5 checks it.
- dnsmasq keeps a route netlink socket open (`src/netlink.c` line 74).
  So "no process in the VM's namespace that can touch netlink", as the
  first version said, was too strong. Without a capability, that socket
  can only read its own namespace, and the root namespace's id, as the
  test above shows.

**Then:**

- It no longer links libnftables. Today dnsmasq builds a text command and
  runs it through the full nft parser in its own process.
- `feniced` accepts only: a set that belongs to this VM's Spec, an IPv4
  address that is not private, link-local, CGNAT, loopback or multicast,
  and a rate it allows. Then it adds the address to that VM's set.
- The answer waits for the reply, as in Cilium and Calico Enterprise. So
  the "no race over UDP" property of `egress-allowlist.md` 1.5 stays.
- **How long to wait** is open. The first version said 50 ms. If
  `feniced` is slower, dnsmasq answers anyway, and the guest's first SYN
  gets `reject`: the guest sees "connection refused", not a retry. That
  fails closed, but it will look flaky. A longer wait only stalls that one
  VM's DNS. Cilium waits up to 100 ms. Milestone 3b should measure it.
- **TCP queries.** The race of `egress-allowlist.md` 1.5 stays, and gets
  wider: the TCP child passes the address to the parent through a pipe
  (`cache.c` lines 1118 to 1147), and now the parent also waits for
  `feniced`. A patch could send the request from the child itself, on its
  own connection to the socket; I have not checked that this is safe in
  the child.
- **If `feniced` is down**, the add fails, dnsmasq still answers, and the
  first connection is refused. This fails closed. But it is a new cost:
  PLAN.md says that stopping `feniced` leaves the VMs running and loses
  nothing. With Option 5, while `feniced` is down, a VM with an allowlist
  learns no new address. New connections to names whose addresses change
  fail at once, and all its name entries expire within the set's timeout
  (1 h). VMs with `egress: internet` are not affected. In Option 4,
  dnsmasq wrote the kernel set itself and did not need `feniced`. A way
  out is a tiny separate set-writer process, at the price of one more
  privileged program. I do not propose it for v1.
- **What a dnsmasq bug gives now:** the attacker can ask `feniced` to add
  public addresses to its own VM's sets, up to the set's size and the
  rate limit. That is the same outcome the egress note already accepted,
  with no write access to netlink at all. It cannot fill another VM's
  set, because each VM has its own.

**One set per VM, not one shared set.** The first version proposed one
`names_tcp_443` for all VMs, keyed by `VM address . destination`, with
`size 65536`. A compromised dnsmasq may ask for its own VM's addresses
only, but a rate limit alone does not stop it from filling 65536 elements
within the 1 h timeout. Then every other VM's adds fail with `ENFILE`,
and their listed names stop working. So each VM gets its own sets, in the
one root table, used only by that VM's own chain (section 5.1):

```
set names_3_tcp_443 {      # VM 3 (fowl) only
    type ipv4_addr         # the destination
    flags timeout
    timeout 1h
    size 4096
}
```

The set no longer needs the VM's address in its key: only VM 3's chain
reads it, and that chain is reached only from VM 3's veth, whose source
addresses the anti-spoof chain has already checked. A Spec change can
flush the VM's own sets, as step 1 of `egress-allowlist.md` 4.6 says;
with one shared set it would have to list and delete this VM's elements.

The dnsmasq config of `egress-allowlist.md` 6.2 keeps its syntax:
`nftset=/api.anthropic.com/4#inet#fenice#names_3_tcp_443`. Only the
meaning of the target changes: `feniced` reads it as "this VM's set
`names_3_tcp_443`" and refuses any other.

### 3.4 Patched dnsmasq or a Go forwarder

Section 3.3 removes the reason that the first version gave against a Go
forwarder ("still needs `CAP_NET_ADMIN` to write the set"). A Go
forwarder that sends the same socket request needs no capability either.
So the real choice for milestone 3b is between:

- **A patched dnsmasq:** a patch across three files, carried in
  `os/package`, in C code that parses input from the guest and from the
  internet. dnsmasq already does the name matching (`address=/#/`,
  `server=/name/`) and the query log.
- **A small Go forwarder** with no capability, one per VM, that speaks the
  same socket protocol. It forwards only listed names and answers the
  rest with `NXDOMAIN`. It is new code to write and test, but in the
  project's own language, with no patch to carry.

This choice does not change the layout: both run in the VM's namespace
with no capability, and both ask `feniced`. Milestone 2 has no allowlist,
so dnsmasq writes no set there. #119 owns this choice.

## 4. An eBPF design

How it would look: a tcx program on each VM's TAP (or veth) checks source
and destination against BPF maps; the NAT and conntrack stay in nftables in
the root namespace; dnsmasq gets a write-only fd to its VM's map.

What the kernel source says:

- A map write checks only that the fd was opened for writing
  (`kernel/bpf/syscall.c` lines 1783 to 1803 and 991 to 1000) [code].
  `unprivileged_bpf_disabled` limits only map creation and program loading
  (lines 1449 to 1457 and 2921 to 2929) [code]. So a resolver with no
  capability can write a map through an `O_WRONLY` fd passed with
  `SCM_RIGHTS`.
- Two catches [code]: `BPF_MAP_FREEZE` needs only a writable fd, so the
  resolver could freeze the map and block `feniced`'s own writes (lines
  2251 to 2280); and `BPF_OBJ_PIN` does not check the fd mode, so a
  resolver that can write any bpffs folder can pin the map and open it
  again read-write (lines 3148 to 3161).
- tcx needs `CONFIG_BPF_SYSCALL`, which selects `NET_XGRESS`
  (`kernel/bpf/Kconfig` lines 27 to 37) [code]. Loading a `SCHED_CLS`
  program needs `CAP_BPF` and `CAP_NET_ADMIN` (`syscall.c` lines 2776 to
  2779 and 2934 to 2941) [code]. LPM trie maps need `CAP_BPF` to create
  (lines 1459 to 1496) [code].
- To read netfilter conntrack from BPF, the kfuncs `bpf_skb_ct_lookup` and
  others are in 6.18 (`net/netfilter/nf_conntrack_bpf.c` lines 323 to 531)
  [code], but they need BTF (`DEBUG_INFO_BTF`), which needs pahole at
  build time.
- `cilium/ebpf` is pure Go, so `CGO_ENABLED=0` works; but `bpf2go` runs
  clang at `go generate` time (`cmd/bpf2go/main.go` lines 30 and 107)
  [code].

What it would cost fenice:

- Reverse a rule: `rules.txt` line 112 turns `BPF_SYSCALL` off because
  nothing uses BPF. Turning it on adds the BPF verifier and JIT to the
  kernel, reachable by root, with `unprivileged_bpf_disabled=2` and a
  proof for it (ADR 0011).
- clang in the build (Buildroot `host-clang` and LLVM), or prebuilt
  bytecode checked in.
- A new Go dependency, and a second packet-filter language next to nft.
- The freeze and pin catches above need their own tests.

It removes the conflict, but section 3.3 removes it too, with nftables
only and no kernel change. Not for v1. Nobody has checked this section a
second time.

## 5. Recommendation for #188

### 5.1 Option 5: every filter rule in the root namespace

| Part | Where |
|---|---|
| TAP `tap0`, gateway `10.200.3.1/30` | VM's namespace |
| veth (`up0` in the VM, `vf-3` in root) | both ends |
| dnsmasq on the gateway, no capability | VM's namespace |
| A small input table with no `ct` (DNS on the gateway only, anti-spoof on `tap0`), and `rp_filter=1` on `tap0` | VM's namespace |
| Anti-spoof per VM-facing interface, before defragmentation | root, prerouting at priority -450 |
| `ct state`, private-destination drop, `ct count`, connection log | root, forward |
| Allowlist chains and sets, one of each per VM | root |
| NAT to the uplink | root, postrouting |

Setup for VM `fowl`, which has the short id `3` (addresses are examples):

```
ip netns add fowl
ip -n fowl tuntap add tap0 mode tap user fc-fowl
ip -n fowl addr add 10.200.3.1/30 dev tap0
ip link add vf-3 type veth peer name up0 netns fowl
ip addr add 10.201.3.0/31 dev vf-3
ip -n fowl addr add 10.201.3.1/31 dev up0
ip -n fowl route add default via 10.201.3.0
ip route add 10.200.3.0/30 via 10.201.3.1 dev vf-3
ip netns exec fowl sysctl -w net.ipv4.ip_forward=1
ip netns exec fowl sysctl -w net.ipv4.conf.tap0.rp_filter=1
```

- An interface name has at most 15 characters (`IFNAMSIZ` is 16 with the
  final zero). `vf-<name>` would leave 12 characters for the VM's name, so
  the interface uses a short id, not the name.
- `rp_filter=1` on `tap0` stops the guest from filling the neighbour
  table (section 6.5), and drops a forwarded packet whose source would
  not be routed back through `tap0`. A new namespace starts with
  `rp_filter=0` [tested].

The Mac's route (decision 10) points `10.200.0.0/16` at the Host's LAN
address, and the root routes each `/30` to its veth. Only traffic to the
uplink is masqueraded, so the Mac sees the VM's real address.

The VM's namespace, stateless:

```
table inet fenice_vm {
    chain input {
        type filter hook input priority filter; policy drop;
        iifname "lo" accept
        iifname "tap0" ip saddr != 10.200.3.2 drop
        iifname "tap0" ip daddr 10.200.3.1 meta l4proto { tcp, udp } th dport 53 accept
        # dnsmasq's upstream replies; the root lets only replies through
        iifname "up0" ip daddr 10.201.3.1 accept
    }
}
```

**This table is part of the allowlist boundary.** The first version said
(old test 2) that with this table deleted every isolation test still
passes, so "the root alone is the boundary". That is true for isolation,
not for the allowlist. dnsmasq reads upstream replies on sockets with
random ports, and matches a reply only by its id, name and server address
(`src/forward.c` lines 1159 to 1186) [code]. Without this table, the guest
could send forged "replies from 9.9.9.9" to those ports for a listed name,
and dnsmasq would ask `feniced` to open the forged address. The guest can
make as many upstream lookups as it wants, with subdomains of a listed
name, so it can try many times. The input rules above block this: from
`tap0`, only port 53 on the gateway. The `ip saddr != 10.200.3.2` rule is
a second layer. This is code reading; nobody has run the attack.

Something must load this table in each VM's namespace, so `feniced` does
need to enter it. The first version said it would not. With
`google/nftables`, `WithNetNSFd` opens the netlink socket in the given
namespace (`conn.go` lines 102 to 106). With no process in the VM's
namespace that holds `CAP_NET_ADMIN`, `feniced` is the only writer of this
table.

The root namespace, in outline:

```
table inet fenice {
    set vm_src {          # what each VM's veth may send: the guest and dnsmasq
        type ifname . ipv4_addr
        elements = { "vf-3" . 10.200.3.2, "vf-3" . 10.201.3.1 }
    }
    set vm_conns { type ipv4_addr; size 65535; flags dynamic; }
    map egress { type ifname : verdict; }   # "vf-3" : jump internet, or jump allow_3
    # set private4: the private, link-local, CGNAT and multicast ranges (#134)

    chain antispoof {
        # -450 is NF_IP_PRI_RAW_BEFORE_DEFRAG: before the shared fragment queue
        type filter hook prerouting priority -450; policy accept;
        iifname { $UPLINK, "lo" } accept
        iifname . ip saddr != @vm_src drop
    }

    chain input {
        type filter hook input priority filter; policy drop;
        iifname != { $UPLINK, "lo" } drop      # the root never talks to a VM
        ct state established accept
        iifname $UPLINK ct state related accept
        iifname "lo" accept
        # ... the Mac to feniced's port (#134)
    }

    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state established accept
        iifname $UPLINK ct state related accept
        ct state invalid drop
        iifname != $UPLINK jump from_vm
        iifname $UPLINK ip saddr $MAC ip daddr 10.200.0.0/16 tcp dport 22 accept
    }

    chain from_vm {
        ip daddr @private4 drop
        add @vm_conns { ip saddr ct count over 4096 } reject
        ip saddr 10.201.0.0/16 ip daddr $RESOLVER meta l4proto { tcp, udp } th dport 53 log group 1 accept
        ip saddr 10.201.0.0/16 drop
        iifname vmap @egress
    }

    chain internet {
        log group 1 accept
    }

    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname $UPLINK masquerade
    }
}
```

This is an outline for #134, not a tested ruleset. `nft -c -f` must check
it. Notes on it:

- **No name patterns.** The rules say "every interface that is not the
  uplink and not `lo`", not `iifname "vf-*"`. An interface with an
  unexpected name then meets the anti-spoof chain (no `vm_src` element,
  so it is dropped) and `from_vm` (no `egress` entry, so it falls to the
  policy drop). `$UPLINK` changes when the uplink comes back as a new
  interface (milestone 8), so `feniced` rewrites those rules then.
- **Fragments.** The anti-spoof chain runs at -450, before
  defragmentation at -400 (`include/uapi/linux/netfilter_ipv4.h` lines 32
  to 36) [code]. It matches only `iifname` and `ip saddr`, which every
  fragment has. After defragmentation, every other rule in the root sees
  whole packets, and port rules work.
- **The connection log** comes from `log group 1` on the first packet of
  each accepted connection. NFLOG passes the input interface, so
  `feniced` maps `vf-3` to the VM. The refused-packet log of
  `egress-allowlist.md` 4.3 moves to the root too, so one NFLOG socket is
  enough.
- **Anti-spoof before conntrack** means `fenice kill` can remove the VM's
  `vm_src` elements and every packet from it stops at once, open
  connections included. `feniced` then deletes the VM's conntrack entries
  through ctnetlink (`NF_CT_NETLINK`, already in #134's list).
- **dnsmasq's upstream traffic** comes from the veth address
  (`10.201.x.x`) and may go only to the resolver on port 53. In allowlist
  mode the guest's own address cannot reach the resolver, which is the
  point of `address=/#/`. The resolver must be a public address
  (section 6.6).
- **The allowlist** (M03b) becomes, per VM, a regular chain and its own
  sets:

  ```
  chain allow_3 {
      ip daddr . meta l4proto . th dport @allow_3_prefixes log group 1 accept
      tcp dport 443 ip daddr @names_3_tcp_443 log group 1 accept
      jump refuse
  }
  ```

  The `egress` map sends `vf-3` to it. With `ct state established accept`
  first, it is checked once per connection, as `egress-allowlist.md`
  assumed. Section 4.6 of that note (cutting open connections when the
  Spec shrinks) still applies: delete the conntrack entries.
- **Per-VM chains, not per-VM tables.** Per-VM tables in the root
  namespace are possible, but each needs its own base chain, and every
  packet would then pass one base chain per VM. That breaks the rule of
  #134 that the cost per packet does not grow with the number of VMs.
  Per-VM regular chains and sets, reached through one `vmap` lookup, keep
  a mistake in one VM's chain to that VM at a constant cost.

### 5.2 What this costs

- **A dnsmasq patch** (section 3.3) in three places, carried in
  `os/package` with the `HAVE_NFTSET` build change of #177, plus its own
  tests; or a Go forwarder instead (section 3.4, decided in #119).
  Upstream may or may not take the patch. Milestone 2 needs neither:
  without the allowlist, dnsmasq writes no set.
- **A socket service in `feniced`** that checks and writes elements. Its
  checks are a security boundary and need tests (a bad set name, another
  VM's set, a private address, a flood).
- **VMs with an allowlist depend on `feniced`.** While it is down, they
  learn no new address (section 3.3).
- **One shared table.** Every VM's chains and sets are in it, and only
  `feniced` may write it. Per-VM parts are a `vm_src` element, an
  `egress` map entry, and in allowlist mode one chain and its sets, so
  adding a VM is one transaction (as the speed note asked). A mistake in
  a shared chain reaches every VM; a mistake in one VM's chain reaches
  only that VM.
- **The root namespace's conntrack count is shared** by all VMs, so the
  `ct count` cap is required (THREAT_MODEL.md section 7), with its test.
- **Fragment memory in the root is shared** (4 MiB). The anti-spoof chain
  at -450 stops spoofed fragments. A VM that sends fragments with its own
  valid source that never complete can still push out others' fragments.
  This costs only fragmented traffic, which is rare (section 6.3).
- **The VM's namespace still has a local IP stack** reachable by the
  guest. The input table limits it to DNS on the gateway, and it is part
  of the allowlist boundary.

### 5.3 Compared with the other options

| | Conntrack entries | Stateful allowlist | Resolver capability | Fragments | Shared root count |
|---|---|---|---|---|---|
| 1: all in the VM's namespace, root only routes | 2 (the root must still NAT to the LAN address, decision 10) | yes | `CAP_NET_ADMIN` | fine | yes |
| 2: root filter, names by a Go forwarder that writes root sets itself | 1 | yes | `CAP_NET_ADMIN` in root, all VMs | fine | yes |
| 3: filter with `ct` per VM, NAT in root | 2 | yes | `CAP_NET_ADMIN` | fine | yes, and up to 262144 more per VM |
| 4: stateless filter per VM, state in root | 1 | no; expiry cuts long connections unless refreshed | `CAP_NET_ADMIN`, can plant links in root and delete other VMs' veths | port rules skipped | yes |
| 5: all filter rules in root, the resolver asks `feniced` | 1 | yes | none | fine | yes |

Points for Option 5 that the first version did not make (from the review):

- With no `CAP_NET_ADMIN` process in the VM's namespace, `feniced` is the
  only writer of that namespace's table, so the table can be trusted as a
  second layer.
- The VM's namespace is a network jail for dnsmasq. A compromised dnsmasq
  can only send from `10.201.x.1` to the resolver's port 53. With the tc
  `mirred` layout, the VM's namespace has no IP stack, so dnsmasq would
  sit in the root namespace, where its own traffic passes the `output`
  hook and could reach the LAN unless new per-uid rules stop it. `mirred`
  also needs `NET_ACT_MIRRED`, a classifier and the ingress qdisc. It is
  not simpler for fenice.
- IPv6 needs nothing new: `ipv6.disable_ipv6=1` is copied into every new
  namespace (`net/ipv6/addrconf.c` lines 7484 to 7486), and `ip6_rcv`
  drops before any netfilter hook (`net/ipv6/ip6_input.c` lines 169 to
  175) [code].

If neither a dnsmasq patch nor a Go forwarder is possible, the next best
is Option 4 with: fragments dropped at the TAP, the `update` refresh for
name sets, the root doing anti-spoof and every isolation rule by itself, a
kernel rule that keeps macvlan, ipvlan, VLAN, macvtap, VXLAN and Geneve
off, an uplink search that ignores links it did not expect, and
THREAT_MODEL.md saying that a dnsmasq bug can cut other VMs off.

### 5.4 Changes to other documents and issues

- `egress-allowlist.md` section 1.7 and 4.1: the claim "that VM's rules
  only" is wrong on a Host without user namespaces (section 3.1). With
  Option 5, the requirement "the table dnsmasq writes holds no other VM's
  rules" falls away, because dnsmasq writes no table.
- `speed-and-efficiency.md`: the conntrack limit is per namespace
  (`nf_conntrack_core.c` lines 1657 to 1670), in one global hash table
  (line 63) [code]. The `ct count` advice stands.
- #134: the ruleset outline above, and the holes of section 6. The kernel
  needs `VETH`, which the build of 2026-12-16 does not have.
- #165: one dnsmasq per VM, in the VM's namespace, with no capability.
- #119: patched dnsmasq or a Go forwarder (section 3.4).
- #121 and #177: the name path of section 3.3.
- THREAT_MODEL.md section 1: "dnsmasq (not root)" becomes "dnsmasq with
  no capability".

## 6. Holes in the ruleset outline (for #134)

The review found these. Most exist in every layout. Each is a rule that
#134 must write, with its own test; a comment on #134 lists them too.

### 6.1 `related` from a VM

Conntrack marks an ICMP error as `related` when the packet quoted inside
it matches any entry and the outer destination is that entry's endpoint
(`net/netfilter/nf_conntrack_proto_icmp.c` lines 123 to 171) [code]. The
root table holds every VM's flows and the Host's own. With a plain
`ct state established,related accept` first, VM A can send an ICMP error
to VM B, to the Mac or to the Host's LAN address, if it guesses the
source port of one of their flows. Flows that are NATed are not exposed;
flows that are not (the Mac to a VM, the Mac to `feniced`) are. The real
damage is small, because Linux TCP ignores an ICMP error whose sequence
number is outside the window. But it is a packet from one VM that reaches
another VM's stack.

The fix, already in the outline: accept `related` only from the uplink,
and in `input`, drop everything from a VM-facing interface first. A
guest's own ICMP errors to the internet are then dropped, which costs
little.

```
ct state established accept
iifname $UPLINK ct state related accept
```

Status: code reading. Not run.

### 6.2 Conntrack helpers

The x86 default config sets `NF_CONNTRACK_FTP`, `NF_CONNTRACK_IRC` and
`NF_CONNTRACK_SIP` to `y` (`arch/x86/configs/x86_64_defconfig` lines 91
to 93) [code], and they are on in the build of 2026-12-16. No fenice
fragment or rule turns them off. They do nothing unless a rule attaches
them, but they create `related` expectations from packet contents, so
`rules.txt` should turn them off (#195 proposes the same).

### 6.3 Fragments before the anti-spoof chain

Defragmentation runs at -400, and the `raw` priority at -300
(`include/uapi/linux/netfilter_ipv4.h` lines 32 to 35) [code]. With the
anti-spoof chain at `raw`, a spoofing VM, or a VM that `fenice kill` has
cut, could still fill the root's shared 4 MiB fragment queue. The kernel
has a slot for this, `NF_IP_PRI_RAW_BEFORE_DEFRAG = -450` (line 32), and
the outline now uses it. A VM with a valid source can still fill the
queue. A stateless rule in the VM's namespace, such as a drop or a limit
on `ip frag-off & 0x1fff != 0`, would stop that; #134 decides.

### 6.4 Name patterns

`iifname "vf-*"` fails open on a naming mistake: an interface with
another name skips the anti-spoof rule and `from_vm`. Section 3.1 shows
one way such an interface could appear. The outline now says "not the
uplink and not `lo`", and the Mac's SSH rule now also needs
`iifname $UPLINK`.

### 6.5 The neighbour table

The ARP table (`arp_tbl`) is one table for all namespaces, with one
limit, `gc_thresh3 = 1024` (`net/ipv4/arp.c` line 183;
`net/core/neighbour.c` lines 508 to 518) [code]. An ARP request for the
gateway creates an entry for whatever sender address it claims (`arp.c`
line 853) [code]. `inet` tables never see ARP, so nothing in the outline
stops it. The review measured this in two throwaway namespaces [tested]:

```
rp_filter in new netns: all=0 tap0=0
gc_thresh3 visible in the test netns: No such file or directory
neighbor entries on tap0 after 20 ARP requests with 20 fake sender addresses, rp_filter off: 20
same with rp_filter=1 on tap0: 0
```

So one guest can keep the table full with about 200 ARP frames per
second. When the table is full, forced collection removes entries that
were not updated in the last 5 seconds (`neighbour.c` lines 253 to 290),
which can include the Host's entry for its router. The review sent only
20 frames, on purpose, so nobody has filled the table.

The fix in the outline: `rp_filter=1` on `tap0` in each VM's namespace.
Another way is a `netdev` ingress chain on `tap0` that checks the guest's
MAC and sender address; that needs `NETFILTER_INGRESS` and
`NF_TABLES_NETDEV`.

### 6.6 A private resolver

`ip daddr @private4 drop` comes before the dnsmasq rule in `from_vm`. If
the Site's resolver is the home router, which is the usual DHCP answer,
VM DNS is dropped. Moving the dnsmasq rule first would let a compromised
dnsmasq reach the router's port 53. The ADR must choose: a public
resolver only, or that one exception. Section 5.1 assumes a public
resolver.

### 6.7 Interface names

`IFNAMSIZ` leaves 15 characters, so `vf-<vm name>` leaves 12 for the
name. The outline now uses a short id (`vf-3`).

### 6.8 `ct count` is keyed by the source address

So each VM gets two budgets, one for the guest's address and one for
dnsmasq's. That is harmless, but #134 should say so next to the rule.

## 7. Tests for #134 and #165 that follow from this

1. In the VM's namespace, `nf_conntrack_count` stays 0 while the VM opens
   100 connections; in the root it rises by 100, not 200.
2. With the VM's namespace table deleted, every isolation test of #134
   still passes: the root alone is the boundary for isolation. With the
   table in place, a forged DNS reply from the guest to dnsmasq's
   upstream port is dropped: the table is part of the allowlist boundary.
3. The guest sends with another VM's address, and with the veth address:
   nothing passes, and no conntrack entry is created. The same with
   fragments: the root's fragment queue does not grow.
4. `fenice kill` stops an open TCP connection within 5 seconds.
5. dnsmasq's `/proc/<pid>/status` shows `CapEff: 0000000000000000`.
6. VM A sends an ICMP error to VM B, quoting one of VM B's flows. VM B
   gets nothing.
7. The guest sends ARP requests with many sender addresses. The neighbour
   count on `tap0` stays 0.
8. A link with a name outside the VM pattern, added in the root
   namespace, passes no packet to the uplink.
9. (M03b) dnsmasq's socket asks for a private address, another VM's set
   and an unknown set: `feniced` refuses each one and logs it.
10. (M03b) One VM fills its own name set. Another VM can still add to its
    own.
11. (M03b) A connection to a listed name stays open past the set timeout.

## 8. What the review confirmed, and what nobody has checked

### Confirmed by the review, in the source or by a test

- Conntrack on demand (section 2.1), with the one omission `nft_tproxy.c`.
- The veth scrub (section 1.1): conntrack is always reset, the mark only
  across namespaces.
- The `CAP_NET_ADMIN` escape of section 3.1, by code and by test, with
  the corrections there.
- nfnetlink checks the sender's capability (section 3.2).
- Fragments: the payload break, the priorities, reassembly before input,
  4 MiB per namespace (section 2.2).
- The conntrack limit per namespace (Result 7).
- A Unix socket path works across namespaces; abstract names do not.
- `IFA_TARGET_NETNSID` is used only in dumps.
- The x86 default config sets no `MACVLAN`, `IPVLAN`, `VLAN_8021Q` or
  `VETH`.
- The prior-art rows for Firecracker, firecracker-containerd,
  tc-redirect-tap, Kata and E2B.

### Corrected after the review

- A datagram reply across namespaces fails; the socket is
  `SOCK_SEQPACKET` (section 3.3).
- The dnsmasq patch touches three places, not one (section 3.3).
- One set per VM, not one shared set (section 3.3).
- The VM's input table is part of the allowlist boundary, needs an
  anti-spoof rule on `tap0`, and `feniced` must enter the namespace to
  load it (section 5.1).
- A dnsmasq bug in Option 4 cannot delete a physical uplink, but it can
  plant links, such as `eth1`, in the root namespace (section 3.1).
- VMs with an allowlist depend on `feniced` running (section 3.3).
- The Go forwarder is not ruled out by the capability (section 3.4).
- The ruleset holes of section 6.

### Not checked by anyone

- The Cilium, Calico and cilium/ebpf citations (sections 1.3 and 4), and
  the gVisor and libvirt rows. None of them carries the recommendation.
- Who runs CNI in firecracker-containerd and Kata, and with what
  privilege; how E2B runs its orchestrator in production.
- Fly.io, Modal and AWS Lambda publish nothing on where NAT or conntrack
  live. Lambda's whitepaper says only "dedicated namespace" and "iptables
  and routing tables".
- Whether a Cilium pod's own namespace gets netfilter conntrack entries
  under BPF host routing, and why Cilium's standalone DNS proxy keeps
  `NET_ADMIN`.
- Calico Enterprise is closed source; its behaviour comes from its docs.
- The conntrack counts in the prior-art table are inferred from code, not
  measured.
- Every nft rule in this note, including the `update` refresh of section
  2.3: nothing was run through `nft -c`. The build machine has no `nft`.
- The ICMP `related` hole (6.1) and the forged DNS reply (5.1): code
  reading, not run.
- The full ARP flood (6.5): only 20 entries were made.
- `RTM_SETLINK` with `IFLA_NET_NS_PID` (moving a link into the root
  namespace): read, not run.
- Whether `WithNetNSFd` really opens its socket in the given namespace:
  read in its option code only.
- Whether a dnsmasq TCP child can safely send its own request to
  `feniced` (section 3.3).
- How long dnsmasq should wait for `feniced` (section 3.3).
- The `.config` facts come from one qemu-test build of 2026-12-16, not
  from a Dell build.

## Sources

Linux 6.18.67 (release tarball, SHA-256
`5101aecb9198c8153f6915b5f5186333b8e5f01b7f19ae465f39c14dc3a0a54c`; tag
`v6.18.67`), https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/?h=v6.18.67 :

- `net/netfilter/nf_conntrack_proto.c`: `nf_ct_netns_do_get`, lines 441 to 534; `nf_ct_netns_get`, 585 to 610
- `net/netfilter/nf_conntrack_standalone.c`: `enable_hooks`, 28 to 30 and 1108 to 1112; sysctls read-only outside the initial namespace, 1041 to 1045; `nf_conntrack_count`, 655
- `net/netfilter/nf_conntrack_core.c`: global hash, 63; per-namespace lookup, 700 to 713; limit check, 1657 to 1670
- `net/netfilter/nf_conntrack_proto_icmp.c`, 123 to 171
- `net/netfilter/nft_ct.c` 520, 632, 953, 1086, 1340; `nft_connlimit.c` 82; `nft_masq.c` 70; `nft_nat.c` 257; `nft_redir.c` 74; `nft_flow_offload.c` 177; `nft_synproxy.c` 171; `nft_tproxy.c` 229 and 243
- `net/netfilter/nft_payload.c`, 79 and 189 to 192; `include/net/netfilter/nf_tables_ipv4.h`, 8 to 19
- `net/netfilter/nft_dynset.c`, 90 to 121
- `net/netfilter/nfnetlink.c`, 661 to 664; `net/netlink/af_netlink.c`, 849 to 855 and 900 to 903
- `net/ipv4/ip_input.c`, 255 to 268; `net/ipv4/ip_fragment.c`, 383 to 386 and 677; `net/ipv4/inet_fragment.c`, 478 and 506
- `include/uapi/linux/netfilter_ipv4.h`, 32 to 36
- `net/ipv4/arp.c`, 183 and 853; `net/core/neighbour.c`, 253 to 290 and 508 to 518
- `net/core/rtnetlink.c`: `rtnl_fill_link_netnsid`, 1873 to 1891; `rtnl_get_net_ns_capable`, 2407 to 2423; `rtnl_link_get_net_by_nlattr`, 2599 and 2600; `rtnl_link_get_net_capable`, 2643 to 2661; `rtnl_setlink`, 3486 and 3497; `rtnl_delete_link`, 3557 to 3559; `rtnl_dellink`, 3589 to 3593; `rtnl_newlink`, 4093 to 4115
- `net/core/net_namespace.c`: `peernet2id_alloc`, 313 to 348; `rtnl_net_newid`, 846 to 900
- `net/ipv4/devinet.c`, 107, 1734 and 1820
- `net/ipv6/addrconf.c`, 7484 to 7486; `net/ipv6/ip6_input.c`, 169 to 175
- `net/core/skbuff.c`, 6261 to 6281; `include/linux/netdevice.h`, 4393; `drivers/net/veth.c`, 322
- `drivers/net/virtio_net.c` and `drivers/net/usb/r8152.c`: no `rtnl_link_ops`
- `net/sched/act_mirred.c`, 299 to 336; `net/core/dev.c`, 4547 to 4555 and 6072 to 6085
- `net/unix/af_unix.c`, 425 to 438, 1212 and 1282 to 1292
- `kernel/bpf/syscall.c`, 991 to 1000, 1449 to 1496, 1783 to 1803, 2251 to 2280, 2776 to 2779, 2921 to 2941, 3148 to 3161; `kernel/bpf/Kconfig`, 27 to 37; `net/netfilter/nf_conntrack_bpf.c`, 323 to 544
- `arch/x86/configs/x86_64_defconfig`, 91 to 93

dnsmasq 2.93 (tag `v2.93`, commit `3ff66da573a77c8783deca10ec8c6bba07cd85e6`):

- `src/nftset.c`, 28 to 98; `src/rfc1035.c`, 1025 to 1040; `src/cache.c`, 1118 to 1147; `src/forward.c`, 117, 1159 to 1186 and 2095; `src/netlink.c`, 74; `src/dnsmasq.c`, 63 to 65, 215 to 222, 345 to 364, 508 to 536, 555 to 584, 734 and 793 to 801; `Makefile`, 70, 71 and 84; `man/dnsmasq.8`, 610 to 645

nftables 1.1.7: `doc/payload-expression.txt` 93, 117 and 935 to 937; `tests/shell/testcases/sets/dumps/0062set_connlimit_0.nft`.

Firecracker v1.18.0 (commit `eaf83bb718a559d324613d566eaf776b31a62340`):
`docs/jailer.md` 77, 78, 145, 146, 212 to 215; `docs/network-setup.md` 24 to 33, 81 to 109, 279 and 280; `docs/snapshotting/network-for-clones.md` 7 to 9, 42 to 60, 93 to 128, 215 and 216.
https://github.com/firecracker-microvm/firecracker/tree/v1.18.0/docs

Other projects:

- awslabs/tc-redirect-tap at `34bf829e9a5c99df47318c7feeb637576df239fc`: `cmd/tc-redirect-tap/main.go` 238 to 268; `internal/netlink.go` 131 to 147
- firecracker-containerd at `6052d721aea61a8cad3c347b0c07504ac95d869c`: `docs/networking.md` 331 to 361; `tools/demo/fcnet.conflist`
- containernetworking/plugins v1.10.0 (`4c10b2c33ccb476edab5dcc4bf58c090177d6ca3`): `plugins/main/ptp/ptp.go` 232 to 239; `plugins/main/bridge/bridge.go` 714 to 721; `plugins/meta/firewall/iptables.go` 32 and 72
- Kata Containers 4.4.0 (`f9cbda4d235b345340bf461e4aaba8c89e841d8d`): `src/runtime/virtcontainers/network.go` 119 to 122; `network_linux.go` 1186 to 1212; `docs/design/architecture/networking.md` 7 to 51
- gVisor `release-20261207.4` (`45c1d7d9be43d6c6f93656c5abe3b507d6073f59`): `g3doc/architecture_guide/networking.md` 21 to 64; `pkg/tcpip/stack/conntrack.go` 267 to 282
- libvirt v12.10.0 (`8c4175b49a135d2bb5764582934abca2a2e07d57`): `src/nwfilter/nwfilter_nftables_driver.c` 42 to 198 and 953 to 983; `docs/formatnwfilter.rst` 499, 500 and 1265 to 1343
- E2B infra 2026.30 (`f32ee8a2a50052f32e3632ceb451111a98dd5104`), under `packages/orchestrator/`: `pkg/sandbox/network/network.go` 126 to 355; `pkg/sandbox/network/firewall.go` 25 to 326; `pkg/sandbox/network/v2/ns_nat.go` 14 to 128; `host_firewall.go` 25 to 287
- Cilium v1.20.5 (`150121410c147fad575ac5dcbce6de923be69042`): `install/kubernetes/cilium/values.yaml` 361 to 397, 719 to 724, 4341, 4559 to 4564; `templates/standalone-dns-proxy/daemonset.yaml` 50 and 76 to 78; `api/v1/standalone-dns-proxy/standalone-dns-proxy.proto` 10 to 25; `bpf/lib/proxy.h` 201 to 213; `pkg/ipcache/metadata.go` 597 to 620; `pkg/datapath/ipcache/listener.go` 157; `pkg/fqdn/messagehandler/message_handler.go` 351 to 368; `pkg/defaults/defaults.go` 141; `Documentation/operations/performance/tuning.rst` 171 to 187 and 354 to 388
- Calico v3.33.1 (`d95e175f6be5a0e8ed29645ac8faedf08bd800e7`): `api/pkg/apis/projectcalico/v3/policy_common.go` 152 to 229; `felix/rules/static.go` 612 and 660 to 673
- Calico Enterprise docs: https://docs.tigera.io/calico-enterprise/latest/network-policy/domain-based-policy and https://docs.tigera.io/calico-enterprise/latest/reference/resources/felixconfig
- cilium/ebpf v0.22.0 (`e55144e17360b60cc4583229c35c2dbf0935b308`): `README.md` 7; `cmd/bpf2go/main.go` 30 and 107; `link/tcx.go` 13 and 29
- google/nftables at `97a5c85e1ae2e837069eeba7c29accccc69d0ac9`: `conn.go` 102 to 106

Papers and first-party docs:

- Agache et al., "Firecracker: Lightweight Virtualization for Serverless Applications", NSDI 2020, sections 3.4.1 and 4: https://www.usenix.org/conference/nsdi20/presentation/agache
- AWS, "Security Overview of AWS Lambda": https://docs.aws.amazon.com/pdfs/whitepapers/latest/security-overview-aws-lambda/security-overview-aws-lambda.pdf
- Fly.io Infra Log, "Stuck nftables reload blocked flyd startup": https://fly.io/infra-log/nftables-reload-flyd/
- Modal sandbox networking: https://modal.com/docs/guide/sandbox-networking

fenice: `os/kernel/rules.txt` lines 112 and 248; `internal/boot/uplink.go` lines 35 to 37; `docs/research/egress-allowlist.md` sections 1.5 to 1.7, 4.1, 4.3, 4.6 and 6; `docs/research/speed-and-efficiency.md`, "NAT and nftables".
