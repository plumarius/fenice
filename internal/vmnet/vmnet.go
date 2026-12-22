// Package vmnet holds the address prefixes that fenice keeps for its VMs.
// ADR 0013 lays out these addresses, and these are the defaults of ADR 0017;
// #346 makes them a setting. The nftables ruleset (internal/network) takes
// them as values when it is rendered. tests/jail/vm.sh is not Go, so it must
// use the same prefixes by hand.
package vmnet

import "net/netip"

var (
	// VMs holds one /30 per VM on the guest side, such as 10.122.0.12/30:
	// the gateway on tap0 and the guest.
	VMs = netip.MustParsePrefix("10.122.0.0/16")
	// Namespaces holds one /31 per VM, such as 10.123.0.6/31: the veth link
	// from the root namespace to the VM namespace.
	Namespaces = netip.MustParsePrefix("10.123.0.0/16")
)

// Reserved lists every prefix that fenice keeps for its VMs.
var Reserved = []netip.Prefix{VMs, Namespaces}

// Overlap returns the reserved prefix that p overlaps, and false when p
// overlaps none. p need not be masked.
func Overlap(p netip.Prefix) (netip.Prefix, bool) {
	for _, r := range Reserved {
		if r.Overlaps(p) {
			return r, true
		}
	}
	return netip.Prefix{}, false
}

// Contains reports whether a is inside a reserved prefix.
func Contains(a netip.Addr) bool {
	_, ok := Overlap(netip.PrefixFrom(a, a.BitLen()))
	return ok
}
