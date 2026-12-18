// Package network renders the nftables ruleset of ADR 0013: the root
// namespace's table, one VM's parts in it, and a VM namespace's table.
// The rules live as text/template files in nft/, and feniced loads the
// rendered text with "nft -f".
//
// The templates are rendered only from the typed values below, and each
// value is checked first: a short id in a fixed range, IPv4 addresses and
// /16 prefixes as netip values, ports as numbers, and interface names that
// hold only lowercase letters, digits and "-". So no value can add nft
// syntax to a rendered file.
package network

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"text/template"
)

//go:embed nft/*.nft.tmpl
var files embed.FS

var templates = template.Must(template.New("").Option("missingkey=error").ParseFS(files, "nft/*.nft.tmpl"))

const (
	// MinID and MaxID bound a VM's short id. 0 is left out because a ct
	// mark of 0 is the mark of every flow that has none (ADR 0014). 16383
	// keeps the NFLOG group and the veth name small.
	MinID = 1
	MaxID = 16383
	// groupBase + the short id is the VM's NFLOG group: one group per VM.
	groupBase = 100
)

// An interface name: at most 15 bytes (IFNAMSIZ less the NUL), starting
// with a letter. No quote, space or pattern character such as "*".
var ifname = regexp.MustCompile(`^[a-z][a-z0-9-]{0,14}$`)

// Root holds the values of the root namespace's table.
type Root struct {
	Uplink      string       // the uplink's interface name
	FenicedPort uint16       // feniced's TCP port (ADR 0020)
	VMPrefix    netip.Prefix // the /16 of the VMs (ADR 0017)
	LinkPrefix  netip.Prefix // the /16 of the links to the VM namespaces
}

// VM holds the values of one VM's parts in the root namespace's table.
type VM struct {
	ID       int        // the short id, MinID to MaxID
	Veth     string     // the root end of the VM's veth, such as vf-3
	Guest    netip.Addr // the guest's address
	Resolver netip.Addr // the VM namespace's end of the veth
}

// VMNamespace holds the values of one VM namespace's table.
type VMNamespace struct {
	Guest    netip.Addr // the guest's address
	Gateway  netip.Addr // the gateway's address on tap0
	Resolver netip.Addr // the address of up0
	// The port range that feniced's forwards bind to (ADR 0020).
	ForwardFirst, ForwardLast uint16
}

// RenderRoot returns the root namespace's table, with no VM in it.
func RenderRoot(r Root) ([]byte, error) {
	err := errors.Join(
		checkIfname("uplink", r.Uplink),
		checkPort("feniced port", r.FenicedPort),
		checkPrefix("VM prefix", r.VMPrefix),
		checkPrefix("link prefix", r.LinkPrefix),
	)
	if err == nil && r.VMPrefix == r.LinkPrefix {
		err = fmt.Errorf("the VM prefix and the link prefix are both %v", r.VMPrefix)
	}
	if err != nil {
		return nil, err
	}
	return render("fenice.nft.tmpl", r)
}

// vmData is what the VM templates see: the VM and its NFLOG group.
type vmData struct {
	VM
	Group int
}

// RenderVMAdd returns the commands that add one VM's parts to the root
// namespace's table, in one transaction.
func RenderVMAdd(v VM) ([]byte, error) {
	if err := v.check(); err != nil {
		return nil, err
	}
	return render("vm-add.nft.tmpl", vmData{v, groupBase + v.ID})
}

// RenderVMDel returns the commands that remove one VM's parts from the
// root namespace's table, in one transaction.
func RenderVMDel(v VM) ([]byte, error) {
	if err := v.check(); err != nil {
		return nil, err
	}
	return render("vm-del.nft.tmpl", vmData{v, groupBase + v.ID})
}

// RenderVMNamespace returns one VM namespace's table.
func RenderVMNamespace(n VMNamespace) ([]byte, error) {
	err := errors.Join(
		checkAddr("guest", n.Guest),
		checkAddr("gateway", n.Gateway),
		checkAddr("resolver", n.Resolver),
		checkPort("first forward port", n.ForwardFirst),
		checkPort("last forward port", n.ForwardLast),
	)
	if err == nil && n.ForwardFirst > n.ForwardLast {
		err = fmt.Errorf("forward ports: %d is above %d", n.ForwardFirst, n.ForwardLast)
	}
	if err != nil {
		return nil, err
	}
	return render("fenice_vm.nft.tmpl", n)
}

func (v VM) check() error {
	var err error
	if v.ID < MinID || v.ID > MaxID {
		err = fmt.Errorf("short id %d is not in %d to %d", v.ID, MinID, MaxID)
	}
	return errors.Join(err,
		checkIfname("veth", v.Veth),
		checkAddr("guest", v.Guest),
		checkAddr("resolver", v.Resolver),
	)
}

func render(name string, data any) ([]byte, error) {
	var b bytes.Buffer
	if err := templates.ExecuteTemplate(&b, name, data); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func checkIfname(what, name string) error {
	if !ifname.MatchString(name) {
		return fmt.Errorf("%s: %q is not an interface name fenice uses (%s)", what, name, ifname)
	}
	return nil
}

func checkPort(what string, port uint16) error {
	if port == 0 {
		return fmt.Errorf("%s: 0 is not a port", what)
	}
	return nil
}

// checkAddr refuses anything but a plain IPv4 address. An IPv4 address
// mapped into IPv6 is refused too: nft would print it in IPv6 form.
func checkAddr(what string, a netip.Addr) error {
	if !a.Is4() {
		return fmt.Errorf("%s: %v is not an IPv4 address", what, a)
	}
	return nil
}

// privateRanges are the ranges ADR 0017 allows the prefixes in. The root
// table's private4 set holds them, and that is what stops traffic from
// one VM to another.
var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

// checkPrefix wants an IPv4 /16 with no host bits, as ADR 0017 lays out
// the VMs and the links, inside one of privateRanges.
func checkPrefix(what string, p netip.Prefix) error {
	if !p.Addr().Is4() || p.Bits() != 16 || p.Masked() != p {
		return fmt.Errorf("%s: %v is not an IPv4 /16", what, p)
	}
	for _, r := range privateRanges {
		if r.Contains(p.Addr()) {
			return nil
		}
	}
	return fmt.Errorf("%s: %v is not inside %v", what, p, privateRanges)
}
