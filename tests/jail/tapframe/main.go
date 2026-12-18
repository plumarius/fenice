// Command tapframe writes one crafted frame into a VM's TAP device, as a
// hostile guest could. A guest kernel sends few of these frames, but
// Firecracker passes the guest's virtio-net header to the tap as it is,
// so a guest that controls its own driver can send any of them. The
// debug build has no Python, so this stands in for that guest in
// tests/jail/host-test.sh (#315) and in the ruleset tests of #316. make
// jail-tools builds it for linux/amd64 with no cgo. It is test code:
// nothing of tests/jail is in a Host image.
//
// Usage, inside the VM namespace of a VM that Firecracker does not use
// (vm.sh start N --no-config):
//
//	ip netns exec vm-3 tapframe [-uid U -gid G] DEV FRAME [ARGS]
//
// It opens DEV as Firecracker does (IFF_TAP, IFF_NO_PI, IFF_VNET_HDR,
// and a 12-byte virtio-net header), as uid U and gid G when given, and
// writes one frame from the guest's MAC address to DEV's own. vm.sh gives
// the guest of the VM whose tap0 has the address 10.122.N.1 the MAC
// 06:00:0a:7a:XX:02, with XX the hex of N. FRAME is one of:
//
//	attach               only open and attach DEV, then exit
//	udp SRC DST DPORT    a plain UDP packet with a right checksum
//	csum SRC DST DPORT   checksum offload with the checksum written over
//	                     the destination port: DPORT on the wire, another
//	                     port in the frame; it prints both
//	big SRC DST          3000 bytes of IPv4 with DF clear
//	ufo SRC DST          a UFO frame (VIRTIO_NET_HDR_GSO_UDP), 3000
//	                     bytes, gso_size 1000
//	frag SRC DST         a first IPv4 fragment: more fragments, offset 0
//	ipopt SRC DST        an IPv4 packet with the record route option
//
// SRC and DST are IPv4 addresses. For example, the checksum offload frame
// of #315 from VM 3's guest, as VM 3's uid:
//
//	ip netns exec vm-3 tapframe -uid 100003 -gid 100003 tap0 csum 10.122.3.2 1.1.1.1 443
//
// Exit status: 0 when the frame was written (or, for attach, DEV was
// attached), 1 when a step failed, with the errno's name, such as EPERM,
// and 2 on bad usage.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"syscall"
)

const usage = "usage: tapframe [-uid U -gid G] DEV attach | udp SRC DST DPORT | csum SRC DST DPORT | big SRC DST | ufo SRC DST | frag SRC DST | ipopt SRC DST\n"

// The number of arguments after FRAME, by frame.
var frameArgs = map[string]int{
	"attach": 0,
	"udp":    3,
	"csum":   3,
	"big":    2,
	"ufo":    2,
	"frag":   2,
	"ipopt":  2,
}

// A Linux interface name: at most 15 bytes, no "/" and no space.
var ifname = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

// request is what the command line asks for. uid and gid are -1 when the
// process keeps its own.
type request struct {
	uid, gid int
	dev      string
	kind     string
	src, dst netip.Addr
	dport    uint16
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is main with its arguments and output passed in, for the tests.
func run(args []string, stdout, stderr io.Writer) int {
	r, err := parse(args)
	if err != nil {
		say(stderr, "tapframe: %v\n%s", err, usage)
		return 2
	}
	t, err := attach(r.dev, r.uid, r.gid)
	if err != nil {
		say(stderr, "tapframe: %s\n", describe(err))
		return 1
	}
	defer t.close()
	if r.kind == "attach" {
		say(stdout, "attached to %s as uid %d, gid %d\n", r.dev, os.Geteuid(), os.Getegid())
		return 0
	}
	mac, gw, err := t.addrs()
	if err != nil {
		say(stderr, "tapframe: %s\n", describe(err))
		return 1
	}
	f, err := build(r, guestMAC(gw), mac)
	if err != nil {
		say(stderr, "tapframe: %v\n", err)
		return 1
	}
	if err := t.write(f.data); err != nil {
		say(stderr, "tapframe: %s\n", describe(err))
		return 1
	}
	say(stdout, "wrote %d bytes to %s: %s\n", len(f.data), r.dev, f.note)
	return 0
}

func parse(args []string) (request, error) {
	fs := flag.NewFlagSet("tapframe", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	r := request{}
	fs.IntVar(&r.uid, "uid", -1, "the uid to open DEV as")
	fs.IntVar(&r.gid, "gid", -1, "the gid to open DEV as")
	if err := fs.Parse(args); err != nil {
		return r, err
	}
	if (r.uid < 0) != (r.gid < 0) {
		return r, errors.New("give both -uid and -gid, or neither")
	}
	rest := fs.Args()
	if len(rest) < 2 {
		return r, errors.New("no DEV or FRAME")
	}
	r.dev, r.kind = rest[0], rest[1]
	if !ifname.MatchString(r.dev) {
		return r, fmt.Errorf("%q is not an interface name", r.dev)
	}
	n, ok := frameArgs[r.kind]
	if !ok {
		return r, fmt.Errorf("no frame %q", r.kind)
	}
	if len(rest)-2 != n {
		return r, fmt.Errorf("%s takes %d arguments, not %d", r.kind, n, len(rest)-2)
	}
	if n == 0 {
		return r, nil
	}
	var err error
	if r.src, err = addr4(rest[2]); err != nil {
		return r, err
	}
	if r.dst, err = addr4(rest[3]); err != nil {
		return r, err
	}
	if n == 3 {
		p, err := strconv.ParseUint(rest[4], 10, 16)
		if err != nil || p == 0 {
			return r, fmt.Errorf("%q is not a port", rest[4])
		}
		r.dport = uint16(p)
	}
	return r, nil
}

func addr4(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return netip.Addr{}, fmt.Errorf("%q is not an IPv4 address", s)
	}
	return a, nil
}

// describe adds the errno's name to an error, so a test can look for
// "EPERM" whatever the message's wording.
func describe(err error) string {
	var e syscall.Errno
	if !errors.As(err, &e) {
		return err.Error()
	}
	names := map[syscall.Errno]string{
		syscall.EPERM:  "EPERM",
		syscall.ENOENT: "ENOENT",
		syscall.EACCES: "EACCES",
		syscall.EBUSY:  "EBUSY",
		syscall.ENODEV: "ENODEV",
		syscall.EINVAL: "EINVAL",
		syscall.EIO:    "EIO",
	}
	name, ok := names[e]
	if !ok {
		name = "errno " + strconv.Itoa(int(e))
	}
	return fmt.Sprintf("%v (%s)", err, name)
}

// say prints to the terminal; there is nothing to do when that fails.
func say(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}
