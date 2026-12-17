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
`10.200.0.14:5000` to `203.0.113.9:53`. A is deleted. VM B is created with
`egress: allowlist`, gets `vf-3`, and so gets `10.200.0.14`. B sends from
port 5000 to `203.0.113.9:53`: the packet matches A's entry and passes.

## Decision

- **Deleting a VM deletes its conntrack entries.** `feniced` first removes
  the VM's `vm_src` element, so nothing from it passes the anti-spoof rule
  again. Then it deletes, through ctnetlink, every entry whose original
  source is the guest's address or dnsmasq's veth address.
- **A Spec change from `internet` to `allowlist` does the same deletion,**
  as does an allowlist that shrinks.
- **A short id is free again only after that deletion succeeds.** If the
  ctnetlink call fails, `feniced` keeps the id reserved, says so in the
  Status, and tries again. It never gives the id to a new VM in the
  meantime.
- **On adoption after a restart, `feniced` does not delete the entries** of
  the VMs it adopts.

## Consequences

ADR 0013's rules test table gains two rows, each with a test that shows the
dangerous thing fails:

| Rule | The test |
| --- | --- |
| Conntrack entries go with the VM | Delete a VM with an open UDP flow, create a VM with `egress: allowlist` that gets the same short id, and send on the old 5-tuple: the packet is dropped and logged, and `conntrack -L` shows no entry of the old VM. The same after a Spec change from `internet` to `allowlist` |
| A short id is reused only after the deletion | With ctnetlink deletion made to fail, a new VM does not get the deleted VM's short id |

`feniced` needs ctnetlink (`CONFIG_NF_CT_NETLINK`, already in #134's list) in
the Host kernel, and a Go netlink client for it, without cgo.
