package boot

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"reflect"
	"testing"
	"time"
)

var (
	testMAC    = net.HardwareAddr{0x52, 0x54, 0x00, 0x12, 0x34, 0x56}
	testServer = netip.MustParseAddr("10.0.2.2")
	testAddr   = netip.MustParseAddr("10.0.2.15")
)

// serverMsg builds a reply as a DHCP server sends it (RFC 2131 section 2).
// Each option is its code, then its value.
func serverMsg(kind byte, xid uint32, mac net.HardwareAddr, yiaddr netip.Addr, opts ...[]byte) []byte {
	b := make([]byte, 240)
	b[0] = 2 // BOOTREPLY
	b[1] = 1 // Ethernet
	b[2] = 6
	binary.BigEndian.PutUint32(b[4:], xid)
	copy(b[16:20], yiaddr.AsSlice())
	copy(b[28:], mac)
	copy(b[236:], magicCookie)
	b = append(b, optType, 1, kind)
	for _, o := range opts {
		b = append(b, o[0], byte(len(o)-1))
		b = append(b, o[1:]...)
	}
	return append(b, 255)
}

// The options of a normal offer or ack: mask /24, router, DNS, server id,
// lease time of one day.
func leaseOpts() [][]byte {
	return [][]byte{
		{optMask, 255, 255, 255, 0},
		{optRouter, 10, 0, 2, 2},
		{optDNS, 10, 0, 2, 3, 1, 1, 1, 1},
		{optServer, 10, 0, 2, 2},
		{optLeaseTime, 0, 1, 0x51, 0x80}, // 86400 s
	}
}

var wantLease = Lease{
	Addr:     netip.MustParsePrefix("10.0.2.15/24"),
	Router:   netip.MustParseAddr("10.0.2.2"),
	DNS:      []netip.Addr{netip.MustParseAddr("10.0.2.3"), netip.MustParseAddr("1.1.1.1")},
	Server:   testServer,
	Duration: 24 * time.Hour,
}

// fakeConn plays a DHCP server: answer gets every message the client sends
// and returns the replies to queue.
type fakeConn struct {
	sent    [][]byte
	queue   [][]byte
	answer  func(msg []byte) [][]byte
	timeout bool // a Receive found the queue empty
}

func (f *fakeConn) Send(msg []byte) error {
	f.sent = append(f.sent, msg)
	f.queue = append(f.queue, f.answer(msg)...)
	return nil
}

func (f *fakeConn) Receive(time.Time) ([]byte, error) {
	if len(f.queue) == 0 {
		f.timeout = true
		return nil, os.ErrDeadlineExceeded
	}
	m := f.queue[0]
	f.queue = f.queue[1:]
	return m, nil
}

// server answers a discover with an offer and a request with ack (or
// with the message that ack returns).
func server(t *testing.T, ack func(xid uint32) []byte) func([]byte) [][]byte {
	return func(msg []byte) [][]byte {
		xid := binary.BigEndian.Uint32(msg[4:])
		opts, err := dhcpOptions(msg)
		if err != nil {
			t.Fatalf("client sent a bad message: %v", err)
		}
		switch opts[optType][0] {
		case dhcpDiscover:
			return [][]byte{serverMsg(dhcpOffer, xid, testMAC, testAddr, leaseOpts()...)}
		case dhcpRequest:
			return [][]byte{ack(xid)}
		}
		t.Fatalf("client sent message type %d", opts[optType][0])
		return nil
	}
}

func newTestClient(conn dhcpConn) *dhcpClient {
	return &dhcpClient{conn: conn, mac: testMAC, xid: func() uint32 { return 0x1234abcd }}
}

func TestDHCPAcquireGetsALease(t *testing.T) {
	conn := &fakeConn{}
	conn.answer = server(t, func(xid uint32) []byte {
		return serverMsg(dhcpAck, xid, testMAC, testAddr, leaseOpts()...)
	})
	lease, err := newTestClient(conn).Acquire(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(lease, wantLease) {
		t.Errorf("lease = %+v, want %+v", lease, wantLease)
	}

	// What the client sent: a broadcast discover, then a request that names
	// the offered address and the server.
	if len(conn.sent) != 2 {
		t.Fatalf("client sent %d messages, want 2", len(conn.sent))
	}
	discover := conn.sent[0]
	if discover[0] != 1 || discover[1] != 1 || discover[2] != 6 {
		t.Errorf("op, htype, hlen = % x, want 01 01 06", discover[:3])
	}
	if got := binary.BigEndian.Uint32(discover[4:]); got != 0x1234abcd {
		t.Errorf("xid = %#x", got)
	}
	if discover[10]&0x80 == 0 {
		t.Error("the broadcast flag is not set: a server would answer to an address the Host does not have yet")
	}
	if !bytes.Equal(discover[28:34], testMAC) {
		t.Errorf("chaddr = % x, want the MAC", discover[28:34])
	}
	opts, err := dhcpOptions(conn.sent[1])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opts[optRequested], testAddr.AsSlice()) || !bytes.Equal(opts[optServer], testServer.AsSlice()) {
		t.Errorf("request: requested address % x, server % x", opts[optRequested], opts[optServer])
	}
}

func TestDHCPAcquireIgnoresRepliesForOthers(t *testing.T) {
	other := net.HardwareAddr{0x52, 0x54, 0x00, 0, 0, 1}
	conn := &fakeConn{}
	conn.answer = func(msg []byte) [][]byte {
		xid := binary.BigEndian.Uint32(msg[4:])
		opts, _ := dhcpOptions(msg)
		kind := byte(dhcpOffer)
		if opts[optType][0] == dhcpRequest {
			kind = dhcpAck
		}
		return [][]byte{
			serverMsg(kind, xid+1, testMAC, netip.MustParseAddr("10.0.2.99"), leaseOpts()...),
			serverMsg(kind, xid, other, netip.MustParseAddr("10.0.2.98"), leaseOpts()...),
			{1, 2, 3},
			serverMsg(kind, xid, testMAC, testAddr, leaseOpts()...),
		}
	}
	lease, err := newTestClient(conn).Acquire(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if lease.Addr != wantLease.Addr {
		t.Errorf("address = %v, want %v", lease.Addr, wantLease.Addr)
	}
}

func TestDHCPAcquireFailsOnNak(t *testing.T) {
	conn := &fakeConn{}
	conn.answer = server(t, func(xid uint32) []byte {
		return serverMsg(dhcpNak, xid, testMAC, netip.IPv4Unspecified(), []byte{optServer, 10, 0, 2, 2})
	})
	if _, err := newTestClient(conn).Acquire(time.Second); !errors.Is(err, errDHCPNak) {
		t.Errorf("err = %v, want errDHCPNak", err)
	}
}

func TestDHCPAcquireTimesOut(t *testing.T) {
	conn := &fakeConn{answer: func([]byte) [][]byte { return nil }}
	_, err := newTestClient(conn).Acquire(time.Second)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("err = %v, want a timeout", err)
	}
}

func TestDHCPRenew(t *testing.T) {
	conn := &fakeConn{}
	conn.answer = server(t, func(xid uint32) []byte {
		return serverMsg(dhcpAck, xid, testMAC, testAddr, leaseOpts()...)
	})
	lease, err := newTestClient(conn).Renew(wantLease, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(lease, wantLease) {
		t.Errorf("lease = %+v", lease)
	}
	// RFC 2131 section 4.3.2: a renewing client puts its address in ciaddr
	// and leaves out the requested address and the server id.
	req := conn.sent[0]
	if !bytes.Equal(req[12:16], testAddr.AsSlice()) {
		t.Errorf("ciaddr = % x, want the leased address", req[12:16])
	}
	opts, _ := dhcpOptions(req)
	if opts[optRequested] != nil || opts[optServer] != nil {
		t.Errorf("a renewal has option 50 or 54: %v", opts)
	}
}

// A reply comes from any device on the home network, so a bad one must give
// an error, never a panic or a strange lease.
func TestParseDHCPReplyRejectsBadReplies(t *testing.T) {
	good := serverMsg(dhcpAck, 7, testMAC, testAddr, leaseOpts()...)
	if _, err := parseDHCPReply(good, 7, testMAC); err != nil {
		t.Fatalf("the good reply: %v", err)
	}
	cases := map[string][]byte{
		"too short":            good[:100],
		"a request, not reply": append([]byte{1}, good[1:]...),
		"no magic cookie":      append(append(append([]byte{}, good[:236]...), 0, 0, 0, 0), good[240:]...),
		"option past the end":  append(append([]byte{}, good[:len(good)-1]...), optDNS, 40, 1, 2),
		"no message type":      serverMsg(0, 7, testMAC, testAddr, leaseOpts()...)[:240],
		"mask with holes":      serverMsg(dhcpAck, 7, testMAC, testAddr, []byte{optMask, 255, 0, 255, 0}, []byte{optServer, 10, 0, 2, 2}, []byte{optLeaseTime, 0, 0, 1, 0}),
		"no lease time":        serverMsg(dhcpAck, 7, testMAC, testAddr, []byte{optMask, 255, 255, 255, 0}, []byte{optServer, 10, 0, 2, 2}),
		"lease of 10 s":        serverMsg(dhcpAck, 7, testMAC, testAddr, []byte{optMask, 255, 255, 255, 0}, []byte{optServer, 10, 0, 2, 2}, []byte{optLeaseTime, 0, 0, 0, 10}),
		"no server id":         serverMsg(dhcpAck, 7, testMAC, testAddr, []byte{optMask, 255, 255, 255, 0}, []byte{optLeaseTime, 0, 0, 1, 0}),
		"no address":           serverMsg(dhcpAck, 7, testMAC, netip.IPv4Unspecified(), leaseOpts()...),
		"broadcast address":    serverMsg(dhcpAck, 7, testMAC, netip.MustParseAddr("255.255.255.255"), leaseOpts()...),
	}
	for name, b := range cases {
		if r, err := parseDHCPReply(b, 7, testMAC); err == nil {
			t.Errorf("%s: no error, got %+v", name, r)
		}
	}
}

func FuzzParseDHCPReply(f *testing.F) {
	f.Add(serverMsg(dhcpAck, 7, testMAC, testAddr, leaseOpts()...))
	f.Add(serverMsg(dhcpNak, 7, testMAC, netip.IPv4Unspecified()))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := parseDHCPReply(b, 7, testMAC)
		if err == nil && r.kind == dhcpAck && !r.lease.Addr.IsValid() {
			t.Errorf("an ack with no address: %+v", r)
		}
	})
}
