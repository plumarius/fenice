# Where the gateway, NAT, conntrack, dnsmasq and the rules live

Date: 2026-12-16. Research for the ADR #188 (PLAN.md question 3 and
decision 9). It also touches decisions 10 and 11, milestones 2 and 3b,
the issues #134, #165 and #121, and THREAT_MODEL.md sections 1 and 7.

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
- Nothing was built, run or measured. Two subagents read the prior art
  (section 1) and the Cilium, Calico and BPF code (sections 1, 3 and 4).
  I checked their kernel citations that this note depends on.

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
   it act on any namespace it can name. Any process in the VM's namespace
   can get a name for the root namespace: listing the veth makes the
   kernel assign one. With that, a dnsmasq memory bug can delete the Host's
   uplink or another VM's veth, and create links in the root namespace
   [code]. It cannot change the root namespace's nftables, addresses or
   routes.
3. **The conflict goes away if the resolver holds no capability.** A small
   dnsmasq patch (about 60 lines in `src/nftset.c`) can send "add this
   address to this set" to `feniced` over a Unix socket and wait for the
   reply. `feniced` checks it and writes the element. Then the name sets
   can live in the root namespace, keyed by the VM's address, next to
   conntrack and NAT. Nothing else gives a capless resolver a way to
   write an nftables set: nfnetlink checks the sender's capability on every
   message, so a socket passed to it does not help, and user namespaces are
   off [code].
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
6. **Recommendation (Option 5): every nftables rule and all conntrack in
   the root namespace; the VM's namespace holds the TAP, the gateway, a
   veth and a dnsmasq with no capability, plus a small stateless input
   table.** One conntrack entry per connection, a stateful allowlist,
   reassembled fragments, and no process in the VM's namespace that can
   touch netlink. The costs: a dnsmasq patch carried in `os/package`, a
   small socket service in `feniced`, and every VM's rules in one shared
   table, so `feniced` must write them carefully (section 5).
7. **A correction to the speed note.** The conntrack limit counts each
   namespace separately: a namespace's own count is compared with the
   global `nf_conntrack_max` [code]. So with conntrack in each VM's
   namespace (Option 3), a VM fills only its own count, but up to 262144
   entries per VM in one shared hash table. In the root namespace, all VMs
   share one count, which is why the per-VM `ct count` cap matters.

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
  reference: veth uses `__dev_forward_skb` (`drivers/net/veth.c` line 323),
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

### 1.2 Answer to "does any get one entry with per-guest policy?"

Yes, and most do. firecracker-containerd, Kata, libvirt and Calico all
keep one entry by putting the per-guest policy in the root namespace,
keyed by the guest's interface. None of them puts a stateless filter in
the guest's namespace in front of a stateful root, as Option 4 does. The
two that put state in the guest's namespace (E2B, Firecracker's clone
guide) pay two entries. The clone guide says itself: "we don't claim this
is a performant or secure setup" (lines 7 to 9) [docs].

### 1.3 Who resolves names, and with what privilege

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
  454) and registers the hooks (line 460) [code].
- The callers in nf_tables are: every `ct` expression that reads or sets
  (`nft_ct.c` lines 520 and 632), `ct timeout`, `ct helper` and
  `ct expectation` objects (lines 953, 1086, 1340), `ct count`
  (`nft_connlimit.c` line 82), `masquerade` (`nft_masq.c` line 70), `snat`
  and `dnat` (`nft_nat.c` line 257), `redirect` (`nft_redir.c` line 74),
  `flow add` (`nft_flow_offload.c` line 177) and `synproxy`
  (`nft_synproxy.c` line 171) [code]. The xtables callers do not matter;
  fenice has no xtables.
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
- With that id, from code reading (not tested):
  - `RTM_DELLINK` deletes a link in the root namespace: the uplink, or
    another VM's veth (`rtnl_dellink`, lines 3589 to 3593) [code].
  - `RTM_NEWLINK` creates a link in the root namespace (`rtnl_newlink`,
    line 4093), and `IFLA_LINK_NETNSID` can name a lower device there
    (lines 4100 to 4115) [code]. With a driver such as macvlan, that
    would put an interface on the home LAN into the VM's namespace, past
    every root rule. The x86 default config fenice starts from does not
    set `MACVLAN`, `IPVLAN` or `VLAN_8021Q`; I did not check the final
    `.config`.
  - `RTM_SETLINK` with `IFLA_NET_NS_PID` moves its own links into another
    namespace (line 3486) [code].
- It cannot change the root's nftables (nfnetlink works only in the
  socket's namespace), and it cannot add addresses or routes there
  (`IFA_TARGET_NETNSID` is used only for dumps, `devinet.c` lines 1734
  and 1820) [code].

So a dnsmasq bug in Option 4 can take the Host's network down and may
reach the LAN, depending on drivers. That is more than the egress note
assumed.

### 3.2 The ways out that do not work here

| Way | Why not |
|---|---|
| A user namespace that owns the VM's network namespace, so the capability covers only it | `CONFIG_USER_NS` is off by rule (`rules.txt` line 248) |
| `feniced` opens an nfnetlink socket in the namespace and passes it to dnsmasq with `SCM_RIGHTS` | Every nfnetlink message checks `CAP_NET_ADMIN` (`nfnetlink.c` lines 661 to 664), and the check includes the sender's own capability, not only the socket opener's (`af_netlink.c` lines 849 to 855) [code] |
| `NFT_TABLE_F_OWNER` on the table | dnsmasq must write the set, and a set lives in the table (`egress-allowlist.md` 1.7) |
| A Go DNS forwarder instead of dnsmasq | Still needs `CAP_NET_ADMIN` to write the set; only the parser language changes |
| An unpatched dnsmasq option that reports answers | I found none in 2.93: `--ipset`, `--nftset` and `--connmark-allowlist` all write from the dnsmasq process and need the capability (`dnsmasq.c` lines 215 to 222, 345 to 363) [code]. The query log is asynchronous and drops lines (#165), so it would race |
| A write-only BPF map fd (section 4) | Works with no capability, but needs `BPF_SYSCALL`, which fenice turns off |

### 3.3 The way that works: dnsmasq asks `feniced`

dnsmasq already sends set updates from its TCP children to the parent
through a pipe (`rfc1035.c` lines 1032 to 1039), and the whole netlink
part is one function, `add_to_nftset` in `src/nftset.c` (lines 40 to 98)
[code]. A patch replaces that function's body:

```
send a datagram to /run/fenice/dns/<vm>.sock:  "names_tcp_443 4 93.184.216.34"
wait up to 50 ms for a one-byte reply
return 0 on "ok", -1 otherwise (dnsmasq logs the error)
```

Then:

- dnsmasq keeps no capability. With `bind-interfaces`, no DHCP, no D-Bus
  and no `--nftset` handling of its own, `need_cap_net_admin`,
  `need_cap_net_raw` and `need_cap_net_bind_service` all stay 0
  (`dnsmasq.c` lines 63 to 65 and 508 to 536) [code]. It binds port 53
  as root at start, then drops to its uid.
- It no longer links libnftables (`Makefile` lines 70, 71 and 84) [code].
  Today dnsmasq builds a text command and runs it through the full nft
  parser in its own process.
- A Unix socket with a path works across network namespaces: the lookup
  is by inode, while abstract names are per namespace (`net/unix/af_unix.c`
  `unix_find_bsd` line 1212 and `unix_find_abstract` line 1282) [code].
  dnsmasq in the VM's namespace reaches `feniced` in the root namespace.
- `feniced` knows the VM from the socket path (one socket per VM, mode
  0600, owned by that VM's dnsmasq uid; `SO_PEERCRED` as a second check).
  It accepts only: a set name from that VM's Spec, an IPv4 address that is
  not private, link-local, CGNAT, loopback or multicast, and a rate it
  allows. Then it adds `<VM address> . <address>` to the set.
- The answer waits for the reply, as in Cilium and Calico Enterprise. So
  the "no race over UDP" property of `egress-allowlist.md` 1.5 stays.
- If `feniced` is down, the add fails, dnsmasq still answers, and the
  first connection is refused. This fails closed.
- What a dnsmasq bug gives now: the attacker can ask `feniced` to add
  public addresses to its own VM's sets. That is the same outcome the
  egress note already accepted, with no netlink access at all.

Example of the set in the root namespace, one for all VMs:

```
set names_tcp_443 {
    type ipv4_addr . ipv4_addr      # VM address . destination
    flags timeout
    timeout 1h
    size 65536
}
```

The dnsmasq config of `egress-allowlist.md` 6.2 keeps its syntax:
`nftset=/api.anthropic.com/4#inet#fenice#names_tcp_443`. Only the meaning
of the target changes.

The cost: a patch to carry in `os/package/dnsmasq` (or a new option
offered upstream, such as `--nftset-socket`), and a socket service in
`feniced`, which milestone 3b would need to write and test anyway.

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
only and no kernel change. Not for v1.

## 5. Recommendation for #188

### 5.1 Option 5: every rule in the root namespace

| Part | Where |
|---|---|
| TAP `tap0`, gateway `10.200.3.1/30` | VM's namespace |
| veth (`up0` in the VM, `vf-<vm>` in root) | both ends |
| dnsmasq on the gateway, no capability | VM's namespace |
| A small input table with no `ct` (DNS on the gateway only) | VM's namespace |
| Anti-spoof per veth, before conntrack | root, prerouting at `raw` priority |
| `ct state`, private-destination drop, `ct count`, connection log | root, forward |
| Allowlist sets (addresses and names), keyed by VM address | root |
| NAT to the uplink | root, postrouting |

Setup for VM `fowl` (addresses are examples):

```
ip netns add fowl
ip -n fowl tuntap add tap0 mode tap user fc-fowl
ip -n fowl addr add 10.200.3.1/30 dev tap0
ip link add vf-fowl type veth peer name up0 netns fowl
ip addr add 10.201.3.0/31 dev vf-fowl
ip -n fowl addr add 10.201.3.1/31 dev up0
ip -n fowl route add default via 10.201.3.0
ip route add 10.200.3.0/30 via 10.201.3.1 dev vf-fowl
ip netns exec fowl sysctl -w net.ipv4.ip_forward=1
```

The Mac's route (decision 10) points `10.200.0.0/16` at the Host's LAN
address, and the root routes each `/30` to its veth. Only traffic to the
uplink is masqueraded, so the Mac sees the VM's real address.

The VM's namespace, stateless:

```
table inet fenice_vm {
    chain input {
        type filter hook input priority filter; policy drop;
        iifname "lo" accept
        iifname "tap0" ip daddr 10.200.3.1 meta l4proto { tcp, udp } th dport 53 accept
        # dnsmasq's upstream replies; the root lets only replies through
        iifname "up0" ip daddr 10.201.3.1 accept
    }
}
```

The root namespace, in outline:

```
table inet fenice {
    set vm_src {          # what each veth may send: the guest and dnsmasq
        type ifname . ipv4_addr
        elements = { "vf-fowl" . 10.200.3.2, "vf-fowl" . 10.201.3.1 }
    }
    set vm_conns { type ipv4_addr; size 65535; flags dynamic; }
    # set private4: the private, link-local, CGNAT and multicast ranges (#134)

    chain prerouting {
        type filter hook prerouting priority raw; policy accept;
        iifname "vf-*" iifname . ip saddr != @vm_src drop
    }

    chain input {
        type filter hook input priority filter; policy drop;
        ct state established,related accept
        iifname "vf-*" drop
        # ... the Mac to feniced's port (#134)
    }

    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state established,related accept
        ct state invalid drop
        iifname "vf-*" jump from_vm
        ip saddr $MAC ip daddr 10.200.0.0/16 tcp dport 22 accept
    }

    chain from_vm {
        ip daddr @private4 drop
        add @vm_conns { ip saddr ct count over 4096 } reject
        ip saddr 10.201.0.0/16 ip daddr $RESOLVER meta l4proto { tcp, udp } th dport 53 log group 1 accept
        ip saddr 10.201.0.0/16 drop
        iifname vmap @egress      # "vf-fowl" : jump internet, or jump allow_fowl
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

- **Fragments.** Defragmentation runs at priority -400, before `raw`
  (-300) and conntrack (-200) (`include/uapi/linux/netfilter_ipv4.h`
  lines 33 to 36) [code]. So every rule in the root sees whole packets,
  and port rules work.
- **The connection log** comes from `log group 1` on the first packet of
  each accepted connection. NFLOG passes the input interface, so
  `feniced` maps `vf-fowl` to the VM. The refused-packet log of
  `egress-allowlist.md` 4.3 moves to the root too, so one NFLOG socket is
  enough.
- **Anti-spoof before conntrack** means `fenice kill` can remove the VM's
  `vm_src` elements and every packet from it stops at once, open
  connections included. `feniced` then deletes the VM's conntrack entries
  through ctnetlink (`NF_CT_NETLINK`, already in #134's list).
- **dnsmasq's upstream traffic** comes from the veth address
  (`10.201.x.x`) and may go only to the resolver on port 53. In allowlist
  mode the guest's own address cannot reach the resolver, which is the
  point of `address=/#/`.
- **The allowlist** (M03b) becomes, per VM, a chain like:

  ```
  chain allow_fowl {
      ip saddr . ip daddr . meta l4proto . th dport @allow_prefixes log group 1 accept
      tcp dport 443 ip saddr . ip daddr @names_tcp_443 log group 1 accept
      jump refuse
  }
  ```

  With `ct state established,related accept` first, it is checked once
  per connection, as `egress-allowlist.md` assumed. Section 4.6 of that
  note (cutting open connections when the Spec shrinks) still applies:
  delete the conntrack entries.

### 5.2 What this costs

- **A dnsmasq patch** (section 3.3), about 60 lines, carried in
  `os/package` with the `HAVE_NFTSET` build change of #177, plus its own
  tests. Upstream may or may not take it. Milestone 2 does not need it:
  without the allowlist, dnsmasq writes no set.
- **A socket service in `feniced`** that checks and writes elements. Its
  checks are a security boundary and need tests (a bad set name, a
  private address, a flood).
- **One shared table.** A mistake in one VM's rules can affect others, and
  only `feniced` must write the table. Per-VM parts are set elements and
  `vmap` entries, so adding a VM is one transaction (as the speed note
  asked). A VM's allowlist set elements carry its address, so they open
  nothing for another VM.
- **The root namespace's conntrack count is shared** by all VMs, so the
  `ct count` cap is required (THREAT_MODEL.md section 7), with its test.
- **Fragment memory in the root is shared** (4 MiB). A VM that sends
  fragments that never complete can push out others' fragments. This
  costs only fragmented traffic, which is rare.
- **The VM's namespace still has a local IP stack** reachable by the
  guest. The input table limits it to DNS on the gateway.

### 5.3 Compared with the other options

| | Conntrack entries | Stateful allowlist | Resolver capability | Fragments | Shared root count |
|---|---|---|---|---|---|
| 1: all in the VM's namespace, root only routes | 2 (the root must still NAT to the LAN address, decision 10) | yes | `CAP_NET_ADMIN` | fine | yes |
| 2: root filter, names by a Go forwarder writing root sets | 1 | yes | `CAP_NET_ADMIN` in root, all VMs | fine | yes |
| 3: filter with `ct` per VM, NAT in root | 2 | yes | `CAP_NET_ADMIN` | fine | yes, and up to 262144 more per VM |
| 4: stateless filter per VM, state in root | 1 | no; expiry cuts long connections unless refreshed | `CAP_NET_ADMIN`, reaches root links | port rules skipped | yes |
| 5: all rules in root, dnsmasq asks `feniced` | 1 | yes | none | fine | yes |

If the dnsmasq patch is refused, the next best is Option 4 with:
fragments dropped at the TAP, the `update` refresh for name sets, the
root doing anti-spoof and every isolation rule by itself, a kernel rule
that keeps macvlan, ipvlan, VLAN, macvtap, VXLAN and Geneve off, and
THREAT_MODEL.md saying that a dnsmasq bug can take down the Host's
network.

### 5.4 Changes to other documents and issues

- `egress-allowlist.md` section 1.7 and 4.1: the claim "that VM's rules
  only" is wrong on a Host without user namespaces (section 3.1). With
  Option 5, the requirement "the table dnsmasq writes holds no other VM's
  rules" falls away, because dnsmasq writes no table.
- `speed-and-efficiency.md`: the conntrack limit is per namespace
  (`nf_conntrack_core.c` lines 1657 to 1670), in one global hash table
  (line 63) [code]. The `ct count` advice stands.
- #134: the ruleset outline above; the root does anti-spoof in prerouting.
- #165: one dnsmasq per VM, in the VM's namespace, with no capability.
- #121 and #177: the name path of section 3.3.
- THREAT_MODEL.md section 1: "dnsmasq (not root)" becomes "dnsmasq with
  no capability".

## 6. Tests for #134 and #165 that follow from this

1. In the VM's namespace, `nf_conntrack_count` stays 0 while the VM opens
   100 connections; in the root it rises by 100, not 200.
2. With the VM's namespace table deleted, every isolation test of #134
   still passes. This shows the root alone is the boundary.
3. The guest sends with another VM's address, and with the veth address:
   nothing passes, and no conntrack entry is created.
4. `fenice kill` stops an open TCP connection within 5 seconds.
5. dnsmasq's `/proc/<pid>/status` shows `CapEff: 0000000000000000`.
6. (M03b) dnsmasq's socket asks for a private address, another VM's set
   and an unknown set: `feniced` refuses each one and logs it.
7. (M03b) A connection to a listed name stays open past the set timeout.

## Could not verify

- The `RTM_DELLINK` and `RTM_NEWLINK` paths with `IFLA_TARGET_NETNSID`
  from a process in another namespace were read, not run. The macvlan
  path also depends on the final kernel `.config`, which I did not check.
- The conntrack counts in the prior-art table are inferred from code and
  the kernel facts in 1.1, not measured.
- Who runs CNI in firecracker-containerd and Kata, and with what
  privilege; how E2B runs its orchestrator in production.
- Fly.io, Modal and AWS Lambda publish nothing on where NAT or conntrack
  live. Lambda's whitepaper says only "dedicated namespace" and "iptables
  and routing tables".
- Whether a Cilium pod's own namespace gets netfilter conntrack entries
  under BPF host routing.
- Why Cilium's standalone DNS proxy keeps `NET_ADMIN`.
- Calico Enterprise is closed source; its behaviour comes from its docs.
- The nft `update` refresh of section 2.3, and the exact nft syntax of
  section 5.1, were not run through `nft -c`.
- That `google/nftables`' `WithNetNSFd` (`conn.go` lines 102 to 106 at
  commit `97a5c85e`) opens its socket in the given namespace was read in
  its option code only. With Option 5 `feniced` does not need it.

## Sources

Linux 6.18.67 (release tarball, SHA-256
`5101aecb9198c8153f6915b5f5186333b8e5f01b7f19ae465f39c14dc3a0a54c`; tag
`v6.18.67`), https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/?h=v6.18.67 :

- `net/netfilter/nf_conntrack_proto.c`: `nf_ct_netns_do_get`, lines 441 to 534; `nf_ct_netns_get`, 585 to 610
- `net/netfilter/nf_conntrack_standalone.c`: `enable_hooks`, 28 to 30 and 1108 to 1112; sysctls read-only outside the initial namespace, 1041 to 1045; `nf_conntrack_count`, 655
- `net/netfilter/nf_conntrack_core.c`: global hash, 63; per-namespace lookup, 700 to 713; limit check, 1657 to 1670
- `net/netfilter/nft_ct.c` 520, 632, 953, 1086, 1340; `nft_connlimit.c` 82; `nft_masq.c` 70; `nft_nat.c` 257; `nft_redir.c` 74; `nft_flow_offload.c` 177; `nft_synproxy.c` 171
- `net/netfilter/nft_payload.c`, 79 and 189 to 192; `include/net/netfilter/nf_tables_ipv4.h`, 8 to 19
- `net/netfilter/nft_dynset.c`, 90 to 121
- `net/netfilter/nfnetlink.c`, 661 to 664; `net/netlink/af_netlink.c`, 849 to 855 and 900 to 903
- `net/ipv4/ip_input.c`, 255 to 268; `net/ipv4/ip_fragment.c`, 383 to 386 and 677; `net/ipv4/inet_fragment.c`, 478 and 506
- `include/uapi/linux/netfilter_ipv4.h`, 33 to 36
- `net/core/rtnetlink.c`: `rtnl_fill_link_netnsid`, 1873 to 1891; `rtnl_get_net_ns_capable`, 2407 to 2423; `rtnl_link_get_net_capable`, 2643 to 2661; `rtnl_setlink`, 3486; `rtnl_dellink`, 3589 to 3593; `rtnl_newlink`, 4093 to 4115
- `net/core/net_namespace.c`: `peernet2id_alloc`, 313 to 348; `rtnl_net_newid`, 846 to 900
- `net/ipv4/devinet.c`, 107, 1734 and 1820
- `net/core/skbuff.c`, 6261 to 6281; `include/linux/netdevice.h`, 4393; `drivers/net/veth.c`, 323
- `net/sched/act_mirred.c`, 299 to 336; `net/core/dev.c`, 4547 to 4555 and 6072 to 6085
- `net/unix/af_unix.c`, 1212 and 1282
- `kernel/bpf/syscall.c`, 991 to 1000, 1449 to 1496, 1783 to 1803, 2251 to 2280, 2776 to 2779, 2921 to 2941, 3148 to 3161; `kernel/bpf/Kconfig`, 27 to 37; `net/netfilter/nf_conntrack_bpf.c`, 323 to 544

dnsmasq 2.93 (tag `v2.93`, commit `3ff66da573a77c8783deca10ec8c6bba07cd85e6`):

- `src/nftset.c`, 28 to 98; `src/rfc1035.c`, 1025 to 1040; `src/dnsmasq.c`, 63 to 65, 215 to 222, 345 to 363, 508 to 536, 555 to 584; `Makefile`, 70, 71 and 84; `man/dnsmasq.8`, 610 to 645

nftables 1.1.7: `doc/payload-expression.txt` 93, 117 and 935 to 937; `tests/shell/testcases/sets/dumps/0062set_connlimit_0.nft`.

Firecracker v1.18.0 (commit `eaf83bb718a559d324613d566eaf776b31a62340`):
`docs/jailer.md` 77, 78, 145, 146, 212 to 215; `docs/network-setup.md` 24 to 33, 81 to 109, 279 and 280; `docs/snapshotting/network-for-clones.md` 7 to 9, 42 to 60, 93 to 128, 215 and 216.
https://github.com/firecracker-microvm/firecracker/tree/v1.18.0/docs

Other projects:

- awslabs/tc-redirect-tap at `34bf829e9a5c99df47318c7feeb637576df239fc`: `cmd/tc-redirect-tap/main.go` 238 to 268; `internal/netlink.go` 131 to 143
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

fenice: `os/kernel/rules.txt` lines 112 and 248; `docs/research/egress-allowlist.md` sections 1.5 to 1.7, 4.1, 4.3, 4.6 and 6; `docs/research/speed-and-efficiency.md`, "NAT and nftables".
