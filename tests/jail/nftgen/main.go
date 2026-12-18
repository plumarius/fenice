// Command nftgen prints the nftables text that tests/jail/vm.sh loads with
// "nft -f". internal/network renders it, the code feniced will use, from
// the addresses of tests/nft/scheme. The debug build has no Go and no
// template tool, so make jail-tools builds this for linux/amd64, and
// tests/jail/stage puts it on the staging disk. It is test code: nothing
// of tests/jail is in a Host image.
//
// Usage:
//
//	nftgen root UPLINK   the root table inet fenice, with no VM in it
//	nftgen add N         VM N's parts in the root table
//	nftgen del N         the reverse of add
//	nftgen ns N          the table inet fenice_vm of VM N's namespace
//
// N is the VM's short id, 1 to 99, as vm.sh allows: it is the third byte
// of VM N's addresses. For example, "nftgen add 3" adds the veth vf-3, the
// guest 10.122.3.2 and the resolver 10.123.3.1.
//
// Exit status: 0 when it printed the text, 1 when rendering failed, 2 on
// bad usage.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/plumarius/fenice/internal/network"
	"github.com/plumarius/fenice/tests/nft/scheme"
)

const usage = "usage: nftgen root UPLINK | add N | del N | ns N (N is 1 to 99)\n"

var errUsage = errors.New("bad usage")

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is main with its arguments and output passed in, for the tests.
func run(args []string, stdout, stderr io.Writer) int {
	b, err := render(args)
	if errors.Is(err, errUsage) {
		_, _ = io.WriteString(stderr, usage)
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "nftgen: %v\n", err)
		return 1
	}
	if _, err := stdout.Write(b); err != nil {
		_, _ = fmt.Fprintf(stderr, "nftgen: %v\n", err)
		return 1
	}
	return 0
}

func render(args []string) ([]byte, error) {
	if len(args) != 2 {
		return nil, errUsage
	}
	if args[0] == "root" {
		// No feniced runs yet in milestone 2, so its port in the rule
		// is only a placeholder: nothing listens there.
		return network.RenderRoot(scheme.Root(args[1]))
	}
	n, err := shortID(args[1])
	if err != nil {
		return nil, err
	}
	switch args[0] {
	case "add":
		return network.RenderVMAdd(scheme.VM(n))
	case "del":
		return network.RenderVMDel(scheme.VM(n))
	case "ns":
		return network.RenderVMNamespace(scheme.Namespace(n))
	}
	return nil, errUsage
}

// shortID takes 1 to 99 written as vm.sh writes it, with no sign and no
// leading zero, so "07" or "+7" cannot name VM 7 by another name.
func shortID(s string) (byte, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 99 || strconv.Itoa(n) != s {
		return 0, errUsage
	}
	return byte(n), nil
}
