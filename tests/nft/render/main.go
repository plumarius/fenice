// Command render writes the nftables files that tests/nft/run.sh loads:
// the root table, VMs 3 and 4 added, VM 3 removed, and VM 3's namespace
// table. It renders them with internal/network, the code feniced uses, so
// the test loads what feniced would load. The values are examples inside
// the default prefixes of ADR 0017, from tests/nft/scheme.
//
// Usage: go run ./tests/nft/render DIR
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/plumarius/fenice/internal/network"
	"github.com/plumarius/fenice/tests/nft/scheme"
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

func write(dir string) error {
	steps := []struct {
		name   string
		render func() ([]byte, error)
	}{
		{"fenice.nft", func() ([]byte, error) { return network.RenderRoot(scheme.Root("eth0")) }},
		{"vm-add-3.nft", func() ([]byte, error) { return network.RenderVMAdd(scheme.VM(3)) }},
		{"vm-add-4.nft", func() ([]byte, error) { return network.RenderVMAdd(scheme.VM(4)) }},
		{"vm-del-3.nft", func() ([]byte, error) { return network.RenderVMDel(scheme.VM(3)) }},
		{"fenice_vm.nft", func() ([]byte, error) { return network.RenderVMNamespace(scheme.Namespace(3)) }},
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
