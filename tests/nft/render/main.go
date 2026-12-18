// Command render writes the nftables files that tests/nft/run.sh loads:
// the root table, VMs 3 and 4 added, VM 3 removed, and VM 3's namespace
// table. It renders them with internal/network, the code feniced uses, so
// the test loads what feniced would load. The values are examples inside
// the default prefixes of ADR 0017.
//
// Usage: go run ./tests/nft/render DIR
package main

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/plumarius/fenice/internal/network"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: render DIR")
		os.Exit(2)
	}
	if err := write(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "render:", err)
		os.Exit(1)
	}
}

// vm returns the example values of the VM with short id id.
func vm(id int) network.VM {
	return network.VM{
		ID:       id,
		Veth:     fmt.Sprintf("vf-%d", id),
		Guest:    netip.AddrFrom4([4]byte{10, 122, byte(id), 2}),
		Resolver: netip.AddrFrom4([4]byte{10, 123, byte(id), 1}),
	}
}

func write(dir string) error {
	steps := []struct {
		name   string
		render func() ([]byte, error)
	}{
		{"fenice.nft", func() ([]byte, error) {
			return network.RenderRoot(network.Root{
				Uplink:      "eth0",
				FenicedPort: 8443,
				VMPrefix:    netip.MustParsePrefix("10.122.0.0/16"),
				LinkPrefix:  netip.MustParsePrefix("10.123.0.0/16"),
			})
		}},
		{"vm-add-3.nft", func() ([]byte, error) { return network.RenderVMAdd(vm(3)) }},
		{"vm-add-4.nft", func() ([]byte, error) { return network.RenderVMAdd(vm(4)) }},
		{"vm-del-3.nft", func() ([]byte, error) { return network.RenderVMDel(vm(3)) }},
		{"fenice_vm.nft", func() ([]byte, error) {
			return network.RenderVMNamespace(network.VMNamespace{
				Guest:        vm(3).Guest,
				Gateway:      netip.AddrFrom4([4]byte{10, 122, 3, 1}),
				Resolver:     vm(3).Resolver,
				ForwardFirst: 40000,
				ForwardLast:  40999,
			})
		}},
	}
	for _, s := range steps {
		b, err := s.render()
		if err != nil {
			return fmt.Errorf("%s: %w", s.name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, s.name), b, 0o644); err != nil {
			return err
		}
	}
	return nil
}
