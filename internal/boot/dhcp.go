package boot

// A DHCP client for the uplink (RFC 2131, options from RFC 2132). This file
// has no build tag: it only builds and reads messages, so its tests also run
// on the Mac. uplink.go sends them.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"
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
	optRequested = 50
	optLeaseTime = 51
	optType      = 53
	optServer    = 54
	optParams    = 55
	optEnd       = 255
)

var magicCookie = []byte{99, 130, 83, 99}

// minLease is the shortest lease the client accepts.
const minLease = time.Minute

var errDHCPNak = errors.New("the DHCP server refused the address (NAK)")

// A Lease is what the DHCP server gave the Host.
type Lease struct {
	Addr     netip.Prefix // the address and the subnet, such as 10.0.2.15/24
	Router   netip.Addr   // the default gateway; not valid when there is none
	DNS      []netip.Addr
	Server   netip.Addr // the DHCP server that gave the lease
	Duration time.Duration
}

// dhcpConn sends DHCP messages on one interface and receives the replies.
type dhcpConn interface {
	Send(msg []byte) error
	// Receive returns the next message. At the deadline it returns an error
	// that wraps os.ErrDeadlineExceeded.
	Receive(deadline time.Time) ([]byte, error)
}

type dhcpClient struct {
	conn dhcpConn
	mac  net.HardwareAddr
	xid  func() uint32 // a new random transaction id
}

// Acquire gets a new lease: discover, offer, request, ack. It waits at most
// wait for each reply.
func (c *dhcpClient) Acquire(wait time.Duration) (Lease, error) {
	xid := c.xid()
	if err := c.conn.Send(c.message(dhcpDiscover, xid, netip.Addr{}, netip.Addr{}, netip.Addr{})); err != nil {
		return Lease{}, err
	}
	offer, err := c.await(xid, time.Now().Add(wait), dhcpOffer)
	if err != nil {
		return Lease{}, fmt.Errorf("no offer: %w", err)
	}
	req := c.message(dhcpRequest, xid, netip.Addr{}, offer.lease.Addr.Addr(), offer.lease.Server)
	return c.request(req, xid, wait)
}

// Renew asks the server to extend lease (RFC 2131 section 4.3.2). It
// broadcasts the request, as the REBINDING state does, and never sends it
// to the server alone as RENEWING does: so one socket, bound to the device,
// is enough. The server that gave the lease answers either way.
func (c *dhcpClient) Renew(lease Lease, wait time.Duration) (Lease, error) {
	xid := c.xid()
	return c.request(c.message(dhcpRequest, xid, lease.Addr.Addr(), netip.Addr{}, netip.Addr{}), xid, wait)
}

func (c *dhcpClient) request(req []byte, xid uint32, wait time.Duration) (Lease, error) {
	if err := c.conn.Send(req); err != nil {
		return Lease{}, err
	}
	r, err := c.await(xid, time.Now().Add(wait), dhcpAck, dhcpNak)
	if err != nil {
		return Lease{}, fmt.Errorf("no ack: %w", err)
	}
	if r.kind == dhcpNak {
		return Lease{}, errDHCPNak
	}
	return r.lease, nil
}

// await returns the first reply to xid of one of kinds. Other messages on the
// network, such as replies to other clients, are skipped.
func (c *dhcpClient) await(xid uint32, deadline time.Time, kinds ...byte) (dhcpReply, error) {
	for {
		b, err := c.conn.Receive(deadline)
		if err != nil {
			return dhcpReply{}, err
		}
		r, err := parseDHCPReply(b, xid, c.mac)
		if err == nil && slices.Contains(kinds, r.kind) {
			return r, nil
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
	b = append(b, optParams, 4, optMask, optRouter, optDNS, optLeaseTime, optEnd)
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
	if b[0] != 2 || b[1] != 1 || b[2] != 6 {
		return dhcpReply{}, errors.New("not a reply for Ethernet")
	}
	if binary.BigEndian.Uint32(b[4:]) != xid || !bytes.Equal(b[28:34], mac) {
		return dhcpReply{}, errors.New("a reply to another client")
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
		Addr:     netip.PrefixFrom(yiaddr, ones),
		Server:   server,
		Duration: duration,
	}
	if routers := addrList(opts[optRouter]); len(routers) > 0 {
		r.lease.Router = routers[0]
	}
	r.lease.DNS = addrList(opts[optDNS])
	return r, nil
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
