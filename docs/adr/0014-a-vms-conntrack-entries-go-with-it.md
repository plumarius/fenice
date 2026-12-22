# A VM's conntrack entries go with it, and its short id waits for that

This ADR supersedes ADR 0013 (filters, NAT and conntrack in the root
namespace) in one point that 0013 left open: what happens to a VM's
conntrack entries when the VM is deleted, or when its Spec changes from
`internet` to `allowlist`. The rest of ADR 0013 stands.

## The hole in ADR 0013

ADR 0013 puts all conntrack in the root namespace, and its `forward` chain
accepts `ct state established` before the VM's own chain. So an entry
outlives the rules that let it in. Each VM gets a short id, such as `vf-3`,
and the short id fixes the VM's `/30` addresses. When a deleted VM's short
id goes to a new VM, the new VM has the same addresses. It can then send on
an old UDP entry of the deleted VM, past its own allowlist and its log, for
as long as the entry lives (120 s for a UDP stream).

Example: VM A (`vf-3`, `egress: internet`) has a UDP flow from
`10.122.0.14:5000` to `203.0.113.9:53`. A is deleted. VM B is created with
`egress: allowlist`, gets `vf-3`, and so gets `10.122.0.14`. B sends from
port 5000 to `203.0.113.9:53`: the packet matches A's entry and passes.

## Decision

- **Each VM's flows carry its short id in `ct mark`.** The VM's root chain
  stamps every new flow with `ct state new ct mark set <id>` (`vm-add.nft.tmpl`,
  #134). That covers every flow of the VM regardless of direction: flows from
  the guest, flows from its resolver (`feniced dns-worker`), and any inbound
  flow to the VM (such as an SSH flow opened from the Mac, were one routed
  through the root namespace).
- **Deleting a VM deletes its conntrack entries by mark.** `feniced` first
  removes the VM's rules and `vm_src` elements, so nothing from it passes the
  anti-spoof rule again. Then it sends one ctnetlink `IPCTNL_MSG_CT_DELETE`
  message carrying `CTA_MARK` (`<id>`) and `CTA_MARK_MASK` (`0xffffffff`),
  which asks the kernel to flush every entry with that mark in a single call.
  Filtering by original source address would miss flows opened *to* the VM
  (whose original source is the remote peer, not the VM), which could survive
  for the established TCP timeout (5 days by default).
- **A Spec change from `internet` to `allowlist` does the same deletion,**
  as does an allowlist that shrinks.
- **A short id is free again only after that deletion succeeds.** The check
  that confirms no entries remain for the VM filters by the same `ct mark`. If
  the ctnetlink call fails, `feniced` keeps the id reserved, says so in the
  Status, and tries again. It never gives the id to a new VM in the meantime.
- **On adoption after a restart, `feniced` does not delete the entries** of
  the VMs it adopts.

## Consequences

ADR 0013's rules test table gains two rows, each with a test that shows the
dangerous thing fails:

| Rule | The test |
| --- | --- |
| Conntrack entries go with the VM | Delete a VM with an open UDP flow (and, where applicable, an inbound TCP flow), create a VM with `egress: allowlist` that gets the same short id, and send on the old 5-tuple: the packet is dropped and logged, and `conntrack -L -m <id>` shows no entry of the old VM. The same after a Spec change from `internet` to `allowlist` |
| A short id is reused only after the deletion | With ctnetlink deletion made to fail, a new VM does not get the deleted VM's short id |

`feniced` needs ctnetlink (`CONFIG_NF_CT_NETLINK`, #134) and conntrack marks
(`CONFIG_NF_CONNTRACK_MARK`, #312) in the Host kernel, and a Go netlink client
for it, without cgo.
