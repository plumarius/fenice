package boot

// A DHCP client for the uplink (RFC 2131, options from RFC 2132). This file
// has no build tag: it only builds and reads messages, so its tests also run
// on the Mac. dhcpconn.go sends them.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/plumarius/fenice/internal/vmnet"
)

// DHCP message types, the value of option 53.
const (
	dhcpDiscover = 1
	dhcpOffer    = 2
	dhcpRequest  = 3
	dhcpAck      = 5
	dhcpNak      = 6
)

// DHCP options (RFC 2132).
const (
	optMask      = 1
	optRouter    = 3
	optDNS       = 6
	optMTU       = 26
	optRequested = 50
	optLeaseTime = 51
	optType      = 53
	optServer    = 54
	optParams    = 55
	optEnd       = 255
)

var magicCookie = []byte{99, 130, 83, 99}

// The client sends from port 68 to the server's port 67, by broadcast.
var (
	dhcpClientPort = netip.AddrPortFrom(netip.IPv4Unspecified(), 68)
	dhcpServerPort = netip.AddrPortFrom(netip.AddrFrom4([4]byte{255, 255, 255, 255}), 67)
)

// minLease is the shortest lease the client accepts.
const minLease = time.Minute

// minMTU is the smallest MTU the client takes from a lease: every IPv4 host
// must accept a datagram of 576 bytes (RFC 791), so a smaller link MTU
// would break IPv4 itself.
const minMTU = 576

var errDHCPNak = errors.New("the DHCP server refused the address (NAK)")

// errOtherClient is a reply that is not for this client. The network has
// many of those, so await does not report them.
var errOtherClient = errors.New("a reply to another client")

// A Lease is what the DHCP server gave the Host.
type Lease struct {
	Addr     netip.Prefix // the address and the subnet, such as 10.0.2.15/24
	Router   netip.Addr   // the default gateway; not valid when there is none
	DNS      []netip.Addr
	Server   netip.Addr // the DHCP server that gave the lease
	Duration time.Duration
	MTU      int // the interface MTU (option 26); 0 when the lease has none
}

// dhcpConn sends DHCP messages on one interface and receives the replies.
type dhcpConn interface {
	Send(msg []byte) error
	// Receive returns the next message. At the deadline it returns an error
	// that wraps os.ErrDeadlineExceeded.
	Receive(deadline time.Time) ([]byte, error)
}

type dhcpClient struct {
	// unbound is used while the interface has no address: in dhcpconn.go a
	// packet socket, because a UDP socket misses some replies then.
	unbound dhcpConn
	// bound is used to renew, while the leased address is on the interface.
	bound  dhcpConn
	mac    net.HardwareAddr
	xid    func() uint32        // a new random transaction id
	jitter func() time.Duration // a random -1 s to +1 s; nil adds nothing
}

// requestWaits are the waits for an ACK in Acquire: the REQUEST goes four
// times, about 60 s in all, before the client starts over with a DISCOVER
// (RFC 2131 section 3.1 step 5, and the doubling of section 4.1).
var requestWaits = []time.Duration{4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second}

// Acquire gets a new lease: discover, offer, request, ack. It waits up to
// wait for the offer, then sends the request up to four times. began is
// when the client began to look for a lease, for the secs field.
func (c *dhcpClient) Acquire(wait time.Duration, began time.Time) (Lease, error) {
	xid := c.xid()
	discover := c.message(dhcpDiscover, xid, netip.Addr{}, netip.Addr{}, netip.Addr{})
	setSecs(discover, began)
	if err := c.unbound.Send(discover); err != nil {
		return Lease{}, err
	}
	offer, err := c.await(c.unbound, xid, c.deadline(wait), dhcpOffer)
	if err != nil {
		return Lease{}, fmt.Errorf("no offer: %w", err)
	}
	req := c.message(dhcpRequest, xid, netip.Addr{}, offer.lease.Addr.Addr(), offer.lease.Server)
	// The request MUST carry the discover's secs, so that relay agents send
	// it to the same servers (RFC 2131 section 3.1 step 3).
	copy(req[8:10], discover[8:10])
	return c.request(c.unbound, req, xid, requestWaits)
}

// Renew asks the server to extend lease (RFC 2131 section 4.3.2). It
// broadcasts the request, as the REBINDING state does, and never sends it
// to the server alone as RENEWING does: so one socket, bound to the device,
// is enough. The server that gave the lease answers either way. It sends
// the request once; the caller decides when to try again. began is when
// the client began to renew, for the secs field.
func (c *dhcpClient) Renew(lease Lease, wait time.Duration, began time.Time) (Lease, error) {
	xid := c.xid()
	req := c.message(dhcpRequest, xid, lease.Addr.Addr(), netip.Addr{}, netip.Addr{})
	setSecs(req, began)
	return c.request(c.bound, req, xid, []time.Duration{wait})
}

// request sends req once for each wait, until an ACK or a NAK comes.
func (c *dhcpClient) request(conn dhcpConn, req []byte, xid uint32, waits []time.Duration) (Lease, error) {
	var err error
	for _, wait := range waits {
		if err := conn.Send(req); err != nil {
			return Lease{}, err
		}
		var r dhcpReply
		r, err = c.await(conn, xid, c.deadline(wait), dhcpAck, dhcpNak)
		if err != nil {
			continue
		}
		if r.kind == dhcpNak {
			return Lease{}, errDHCPNak
		}
		return r.lease, nil
	}
	return Lease{}, fmt.Errorf("no ack: %w", err)
}

// setSecs fills in secs, the seconds since the client began (RFC 2131
// section 2). secs is never 0: systemd found servers that do not answer
// then.
func setSecs(msg []byte, began time.Time) {
	secs := max(1, min(time.Since(began)/time.Second, 0xffff))
	binary.BigEndian.PutUint16(msg[8:], uint16(secs))
}

// deadline is wait from now, with the random part that RFC 2131 section
// 4.1 asks for, so that many clients that start together do not send
// together again.
func (c *dhcpClient) deadline(wait time.Duration) time.Time {
	if c.jitter != nil {
		wait += c.jitter()
	}
	return time.Now().Add(wait)
}

// await returns the first reply to xid of one of kinds. Other messages on the
// network, such as replies to other clients, are skipped. When none comes,
// the error also names the last reply that the client refused, such as a
// lease inside the VM prefixes: otherwise the log would show only a
// timeout.
func (c *dhcpClient) await(conn dhcpConn, xid uint32, deadline time.Time, kinds ...byte) (dhcpReply, error) {
	var refused error
	for {
		b, err := conn.Receive(deadline)
		if err != nil {
			if refused != nil {
				return dhcpReply{}, fmt.Errorf("%w; refused a reply: %v", err, refused)
			}
			return dhcpReply{}, err
		}
		r, err := parseDHCPReply(b, xid, c.mac)
		switch {
		case err == nil && slices.Contains(kinds, r.kind):
			return r, nil
		case err != nil && !errors.Is(err, errOtherClient):
			refused = err
		}
	}
}

// message builds a client message. ciaddr, requested and server are left
// out when they are not valid.
func (c *dhcpClient) message(kind byte, xid uint32, ciaddr, requested, server netip.Addr) []byte {
	b := make([]byte, 240, 300)
	b[0] = 1 // BOOTREQUEST
	b[1] = 1 // Ethernet
	b[2] = 6 // the length of a MAC address
	binary.BigEndian.PutUint32(b[4:], xid)
	// The broadcast flag: the Host has no address yet, so the server must
	// broadcast its reply.
	b[10] = 0x80
	if ciaddr.IsValid() {
		copy(b[12:16], ciaddr.AsSlice())
	}
	copy(b[28:], c.mac)
	copy(b[236:], magicCookie)
	b = append(b, optType, 1, kind)
	if requested.IsValid() {
		b = append(append(b, optRequested, 4), requested.AsSlice()...)
	}
	if server.IsValid() {
		b = append(append(b, optServer, 4), server.AsSlice()...)
	}
	b = append(b, optParams, 5, optMask, optRouter, optDNS, optLeaseTime, optMTU, optEnd)
	// Some servers drop messages shorter than a BOOTP message, 300 bytes
	// (RFC 1542 section 2.1).
	return append(b, make([]byte, max(0, 300-len(b)))...)
}

type dhcpReply struct {
	kind  byte
	lease Lease // not set for a NAK
}

// parseDHCPReply reads a server's reply to the client with xid and mac. Any
// device on the network can send one, so it checks every length.
func parseDHCPReply(b []byte, xid uint32, mac net.HardwareAddr) (dhcpReply, error) {
	if len(b) < 240 {
		return dhcpReply{}, errors.New("too short")
	}
	if b[0] != 2 {
		return dhcpReply{}, errors.New("not a reply")
	}
	if binary.BigEndian.Uint32(b[4:]) != xid || !bytes.Equal(b[28:34], mac) {
		return dhcpReply{}, errOtherClient
	}
	opts, err := dhcpOptions(b)
	if err != nil {
		return dhcpReply{}, err
	}
	if len(opts[optType]) != 1 {
		return dhcpReply{}, errors.New("no message type")
	}
	r := dhcpReply{kind: opts[optType][0]}
	if r.kind == dhcpNak {
		return r, nil
	}

	yiaddr := netip.AddrFrom4([4]byte(b[16:20]))
	if !yiaddr.IsGlobalUnicast() {
		return dhcpReply{}, fmt.Errorf("address %v is not a unicast address", yiaddr)
	}
	mask, ok := addr4(opts[optMask])
	if !ok {
		return dhcpReply{}, errors.New("no subnet mask")
	}
	ones, bits := net.IPMask(mask.AsSlice()).Size()
	if bits == 0 || ones == 0 {
		return dhcpReply{}, fmt.Errorf("bad subnet mask %v", mask)
	}
	// A router must be on the client's subnet (RFC 2132 section 3.5), and
	// a /32 has no room for one.
	if ones == 32 {
		return dhcpReply{}, fmt.Errorf("lease %v/32: a /32 lease can have no router on its subnet", yiaddr)
	}
	prefix := netip.PrefixFrom(yiaddr, ones)
	if !hostAddr(prefix, yiaddr) {
		return dhcpReply{}, fmt.Errorf("lease %v: the address is the network or broadcast address of its subnet", prefix)
	}
	// A lease inside the VM prefixes would break the routes to the VMs.
	if r, ok := vmnet.Overlap(prefix); ok {
		return dhcpReply{}, fmt.Errorf("lease %v overlaps %v, which fenice keeps for its VMs", prefix, r)
	}
	server, ok := addr4(opts[optServer])
	if !ok {
		return dhcpReply{}, errors.New("no server id")
	}
	if len(opts[optLeaseTime]) != 4 {
		return dhcpReply{}, errors.New("no lease time")
	}
	// A shorter lease would make the client renew all the time.
	duration := time.Duration(binary.BigEndian.Uint32(opts[optLeaseTime])) * time.Second
	if duration < minLease {
		return dhcpReply{}, fmt.Errorf("lease of %v, shorter than %v", duration, minLease)
	}
	r.lease = Lease{
		Addr:     prefix,
		Server:   server,
		Duration: duration,
	}
	// The default route needs a router on the lease's subnet (RFC 2132
	// section 3.5); with any other, adding it fails. The lease does not
	// overlap the VM prefixes, so a router on its subnet is outside them.
	for _, a := range addrList(opts[optRouter]) {
		if usableRouter(prefix, a) {
			r.lease.Router = a
			break
		}
	}
	// A DNS server inside the VM prefixes would be a VM or its gateway.
	for _, a := range addrList(opts[optDNS]) {
		if !vmnet.Contains(a) {
			r.lease.DNS = append(r.lease.DNS, a)
		}
	}
	// Option 26 is exactly 2 bytes (RFC 2132 section 5.1). A bad or too
	// small value leaves MTU at 0, so the uplink keeps the MTU it has: the
	// lease itself is still good.
	if v := opts[optMTU]; len(v) == 2 {
		if mtu := int(binary.BigEndian.Uint16(v)); mtu >= minMTU {
			r.lease.MTU = mtu
		}
	}
	return r, nil
}

// mtuToSet returns the MTU to set on the uplink for lease, and whether to
// set one at all. last is the MTU that apply last tried to set, 0 before
// the first. A lease without an MTU leaves the uplink's MTU
// alone, and a renewal with the same MTU does not set it again.
func mtuToSet(lease Lease, last int) (int, bool) {
	return lease.MTU, lease.MTU != 0 && lease.MTU != last
}

// usableRouter reports whether a can be the gateway for lease. The kernel
// refuses an address off the subnet, the lease's own address, and the
// subnet's network and broadcast addresses.
func usableRouter(lease netip.Prefix, a netip.Addr) bool {
	return lease.Contains(a) && a != lease.Addr() && hostAddr(lease, a)
}

// hostAddr reports whether a, inside p, can be a host's address: on a
// subnet larger than a /31 the network and broadcast addresses cannot (RFC
// 1122 section 3.2.1.3); a /31 has neither (RFC 3021).
func hostAddr(p netip.Prefix, a netip.Addr) bool {
	if p.Bits() >= 31 {
		return true
	}
	network := p.Masked().Addr()
	b := network.As4()
	binary.BigEndian.PutUint32(b[:], binary.BigEndian.Uint32(b[:])|(1<<(32-p.Bits())-1))
	return a != network && a != netip.AddrFrom4(b)
}

// dhcpOptions reads the options of a message of at least 240 bytes: code ->
// value. When a code comes twice, the first one counts.
func dhcpOptions(b []byte) (map[byte][]byte, error) {
	if !bytes.Equal(b[236:240], magicCookie) {
		return nil, errors.New("no DHCP magic cookie")
	}
	opts := map[byte][]byte{}
	for i := 240; i < len(b); {
		code := b[i]
		switch {
		case code == 0: // padding
			i++
			continue
		case code == optEnd:
			return opts, nil
		case i+1 >= len(b) || i+2+int(b[i+1]) > len(b):
			return nil, fmt.Errorf("option %d goes past the end of the message", code)
		}
		n := int(b[i+1])
		if _, seen := opts[code]; !seen {
			opts[code] = b[i+2 : i+2+n]
		}
		i += 2 + n
	}
	return opts, nil
}

// addr4 reads a 4-byte option as an address.
func addr4(v []byte) (netip.Addr, bool) {
	if len(v) != 4 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte(v)), true
}

// addrList reads an option that lists addresses, keeping the unicast ones.
func addrList(v []byte) []netip.Addr {
	var list []netip.Addr
	for i := 0; i+4 <= len(v); i += 4 {
		if a := netip.AddrFrom4([4]byte(v[i : i+4])); a.IsGlobalUnicast() {
			list = append(list, a)
		}
	}
	return list
}
