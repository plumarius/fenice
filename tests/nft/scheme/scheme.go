// Package scheme gives the values of VM N in the default prefixes of
// ADR 0017: 10.122.0.0/16 for the VMs and 10.123.0.0/16 for the links.
// tests/nft/render writes its example files with them, and
// tests/jail/nftgen renders the files that tests/jail/vm.sh loads, so
// both use the same addresses. VM N's addresses hold N in their third
// byte, so N fits in a byte.
package scheme

import (
	"fmt"
	"net/netip"

	"github.com/plumarius/fenice/internal/network"
)

// FenicedPort is feniced's port in the rendered root table.
const FenicedPort = 8443

// The forward port range of ADR 0020.
const (
	ForwardFirst = 40000
	ForwardLast  = 40999
)

// Root returns the root table's values with the uplink named uplink.
func Root(uplink string) network.Root {
	return network.Root{
		Uplink:      uplink,
		FenicedPort: FenicedPort,
		VMPrefix:    netip.MustParsePrefix("10.122.0.0/16"),
		LinkPrefix:  netip.MustParsePrefix("10.123.0.0/16"),
	}
}

// VM returns VM id's parts in the root table: the veth vf-ID, the guest
// 10.122.ID.2 and the resolver 10.123.ID.1.
func VM(id byte) network.VM {
	return network.VM{
		ID:       int(id),
		Veth:     fmt.Sprintf("vf-%d", id),
		Guest:    netip.AddrFrom4([4]byte{10, 122, id, 2}),
		Resolver: netip.AddrFrom4([4]byte{10, 123, id, 1}),
	}
}

// Namespace returns the values of VM id's namespace table: the gateway
// 10.122.ID.1 on tap0, next to VM's guest and resolver.
func Namespace(id byte) network.VMNamespace {
	v := VM(id)
	return network.VMNamespace{
		Guest:        v.Guest,
		Gateway:      netip.AddrFrom4([4]byte{10, 122, id, 1}),
		Resolver:     v.Resolver,
		ForwardFirst: ForwardFirst,
		ForwardLast:  ForwardLast,
	}
}
