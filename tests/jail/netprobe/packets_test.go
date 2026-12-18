package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/plumarius/fenice/tests/jail/internal/pkt"
)

var (
	guestA = [4]byte{10, 122, 1, 2}
	guestB = [4]byte{10, 122, 2, 2}
	public = [4]byte{8, 8, 8, 8}
	mac    = [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}
)

// packetsOf builds raw KIND from VM A's guest to the internet address.
func packetsOf(t *testing.T, kind string) [][]byte {
	t.Helper()
	r := rawPacket{kind: kind, src: guestA, dst: public, dport: 53,
		qsrc: guestB, qsport: 40000, qdst: public, qdport: 53, seq: 0x01020304, ack: 0x0a0b0c0d}
	if kind == "icmperr" {
		r.dst = guestB
	}
	p, err := r.build()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// checkIPv4 checks the header checksum and the total length of p, and
// returns its header length.
func checkIPv4(t *testing.T, p []byte) int {
	t.Helper()
	hl := int(p[0]&0x0f) * 4
	if p[0]>>4 != 4 || hl < pkt.IPLen || len(p) < hl {
		t.Fatalf("not an IPv4 header: %x", p)
	}
	if pkt.Fold(pkt.Sum(p[:hl], 0)) != 0xffff {
		t.Errorf("the IPv4 header checksum is wrong: %x", p[:hl])
	}
	if n := int(binary.BigEndian.Uint16(p[2:])); n != len(p) {
		t.Errorf("IPv4 total length %d, but the packet has %d bytes", n, len(p))
	}
	if id := binary.BigEndian.Uint16(p[4:]); id != ipID {
		t.Errorf("IPv4 id %#x, want %#x", id, ipID)
	}
	if p[8] != pkt.TTL {
		t.Errorf("TTL %d, want %d", p[8], pkt.TTL)
	}
	return hl
}

// checkL4 checks the checksum of a whole UDP or TCP segment, with its
// pseudo header, or of an ICMP message, by adding it up again.
func checkL4(t *testing.T, src, dst [4]byte, proto byte, l4 []byte) {
	t.Helper()
	var acc uint32
	if proto != protoICMP {
		acc = uint32(pkt.PseudoSum(src, dst, proto, len(l4)))
	}
	if pkt.Fold(pkt.Sum(l4, acc)) != 0xffff {
		t.Errorf("the protocol %d checksum is wrong: %x", proto, l4)
	}
}

func TestEveryChecksumVerifies(t *testing.T) {
	for _, kind := range []string{"udp", "ipopt", "syn", "ack", "icmperr"} {
		t.Run(kind, func(t *testing.T) {
			ps := packetsOf(t, kind)
			if len(ps) != 1 {
				t.Fatalf("%d packets, want 1", len(ps))
			}
			p := ps[0]
			hl := checkIPv4(t, p)
			checkL4(t, [4]byte(p[12:16]), [4]byte(p[16:20]), p[9], p[hl:])
			if binary.BigEndian.Uint16(p[6:]) != 0 {
				t.Errorf("flags and offset %#x, want 0 (DF clear)", binary.BigEndian.Uint16(p[6:]))
			}
		})
	}
}

func TestUDPPacket(t *testing.T) {
	p := packetsOf(t, "udp")[0]
	u := p[pkt.IPLen:]
	if p[9] != pkt.ProtoUDP || len(u) != pkt.UDPLen+16 {
		t.Fatalf("protocol %d, %d bytes of UDP; want UDP with 16 bytes of payload", p[9], len(u))
	}
	if sp, dp := binary.BigEndian.Uint16(u), binary.BigEndian.Uint16(u[2:]); sp != srcPort || dp != 53 {
		t.Errorf("ports %d -> %d, want %d -> 53", sp, dp, srcPort)
	}
}

func TestFragments(t *testing.T) {
	one := packetsOf(t, "frag1")
	two := packetsOf(t, "frags")
	if len(one) != 1 || len(two) != 2 {
		t.Fatalf("frag1 has %d packets and frags %d, want 1 and 2", len(one), len(two))
	}
	if !bytes.Equal(one[0], two[0]) {
		t.Errorf("the first fragment of frags is not frag1")
	}
	first, second := two[0], two[1]
	checkIPv4(t, first)
	checkIPv4(t, second)
	if f := binary.BigEndian.Uint16(first[6:]); f != flagMF {
		t.Errorf("first fragment: flags and offset %#x, want %#x (more fragments, offset 0)", f, flagMF)
	}
	if f := binary.BigEndian.Uint16(second[6:]); f != 9 {
		t.Errorf("second fragment: flags and offset %#x, want 9 (offset 72 bytes, more fragments clear)", f)
	}
	if len(first) != pkt.IPLen+pkt.UDPLen+64 || len(second) != pkt.IPLen+64 {
		t.Errorf("fragments of %d and %d bytes, want %d and %d", len(first), len(second), pkt.IPLen+pkt.UDPLen+64, pkt.IPLen+64)
	}
	if n := binary.BigEndian.Uint16(first[pkt.IPLen+4:]); n != 136 {
		t.Errorf("UDP length %d, want 136", n)
	}
	// The second fragment's data continues the first: together they are
	// the datagram, and its checksum covers both.
	dg := append(append([]byte(nil), first[pkt.IPLen:]...), second[pkt.IPLen:]...)
	if !bytes.Equal(dg[pkt.UDPLen:], pkt.Pattern(128)) {
		t.Errorf("the fragments do not carry the payload in order")
	}
	checkL4(t, guestA, public, pkt.ProtoUDP, dg)
}

func TestIPOption(t *testing.T) {
	p := packetsOf(t, "ipopt")[0]
	if ihl := p[0] & 0x0f; ihl != 8 {
		t.Errorf("IHL %d, want 8", ihl)
	}
	if got := hex.EncodeToString(p[pkt.IPLen:32]); got != "07"+"0b"+"04"+strings.Repeat("00", 9) {
		t.Errorf("options %s, want record route 07 0b 04, two empty slots and end of options", got)
	}
}

func TestTCPPackets(t *testing.T) {
	syn := packetsOf(t, "syn")[0][pkt.IPLen:]
	if len(syn) != tcpLen || syn[13] != tcpSYN || syn[12] != 0x50 {
		t.Errorf("syn: %d bytes, flags %#x, offset %#x; want 20 bytes, SYN only, offset 5 words", len(syn), syn[13], syn[12])
	}
	if w := binary.BigEndian.Uint16(syn[14:]); w != 64240 {
		t.Errorf("syn: window %d, want 64240", w)
	}
	if s := binary.BigEndian.Uint32(syn[4:]); s != 0x01020304 {
		t.Errorf("syn: seq %#x, want the one given", s)
	}
	ack := packetsOf(t, "ack")[0][pkt.IPLen:]
	if len(ack) != tcpLen+20 || ack[13] != tcpACK {
		t.Errorf("ack: %d bytes, flags %#x; want 40 bytes, ACK only", len(ack), ack[13])
	}
	if a := binary.BigEndian.Uint32(ack[8:]); a != 0x0a0b0c0d {
		t.Errorf("ack: ack %#x, want the one given", a)
	}
}

func TestGREPacket(t *testing.T) {
	p := packetsOf(t, "gre")[0]
	checkIPv4(t, p)
	g := p[pkt.IPLen:]
	if p[9] != protoGRE || !bytes.Equal(g[:greLen], []byte{0, 0, 0x08, 0x00}) {
		t.Fatalf("protocol %d, GRE header %x; want 47 and 00000800", p[9], g[:greLen])
	}
	inner := g[greLen:]
	hl := checkIPv4(t, inner)
	if hl != pkt.IPLen {
		t.Errorf("inner header of %d bytes, want 20", hl)
	}
}

func TestICMPErrorQuotesAValidHeader(t *testing.T) {
	p := packetsOf(t, "icmperr")[0]
	m := p[pkt.IPLen:]
	if m[0] != 3 || m[1] != 3 {
		t.Fatalf("ICMP %d/%d, want 3/3", m[0], m[1])
	}
	q := m[icmpLen:]
	if len(q) != pkt.IPLen+8 {
		t.Fatalf("quotes %d bytes, want a header and 8 bytes", len(q))
	}
	if pkt.Fold(pkt.Sum(q[:pkt.IPLen], 0)) != 0xffff {
		t.Errorf("the quoted header's checksum is wrong: %x", q[:pkt.IPLen])
	}
	if q[9] != pkt.ProtoUDP || [4]byte(q[12:16]) != guestB || [4]byte(q[16:20]) != public {
		t.Errorf("quoted header %x, want UDP from VM B's guest to 8.8.8.8", q[:pkt.IPLen])
	}
	if sp, dp := binary.BigEndian.Uint16(q[pkt.IPLen:]), binary.BigEndian.Uint16(q[pkt.IPLen+2:]); sp != 40000 || dp != 53 {
		t.Errorf("quoted ports %d -> %d, want 40000 -> 53", sp, dp)
	}
	// The quoted UDP checksum is that of the whole datagram it came from.
	checkL4(t, guestB, public, pkt.ProtoUDP, append(append([]byte(nil), q[pkt.IPLen:]...), payload...))
}

func TestARPRequestBytes(t *testing.T) {
	target := [4]byte{10, 122, 1, 2}
	for i, sender := range map[int]string{0: "0ac80001", 251: "0ac80102"} {
		want := strings.Join([]string{
			"ffffffffffff", "02aabbccddee", "0806", // Ethernet: broadcast, from DEV, ARP
			"0001", "0800", "06", "04", "0001", // Ethernet, IPv4, lengths, request
			"02aabbccddee", sender, // sender: DEV's MAC and 10.200.X.Y
			"000000000000", "0a7a0102", // target: unknown MAC, who has 10.122.1.2
		}, "")
		if got := hex.EncodeToString(arpRequest(mac, i, target)); got != want {
			t.Errorf("request %d:\n got %s\nwant %s", i, got, want)
		}
	}
}

func TestARPSendersStayOutOfGuestNets(t *testing.T) {
	seen := map[[4]byte]bool{}
	for i := range maxARP {
		s := arpSender(i)
		if s[0] != 10 || s[1] != 200 || s[3] == 0 || s[3] > 250 || seen[s] {
			t.Fatalf("sender %d is %v", i, s)
		}
		seen[s] = true
	}
}

// The tests run on little-endian machines, as the Host does: the netlink
// header and attribute headers are in the host's byte order.
func TestNflogBindBytes(t *testing.T) {
	want := strings.Join([]string{
		"1c000000", "0104", "0500", // 28 bytes, NFULNL_MSG_CONFIG of NFNL_SUBSYS_ULOG, REQUEST|ACK
		"07000000", "00000000", // seq 7, port id 0
		"00", "00", "0102", // AF_UNSPEC, NFNETLINK_V0, group 258 in network order
		"0500", "0100", "01000000", // NFULA_CFG_CMD: NFULNL_CFG_CMD_BIND, padded
	}, "")
	if got := hex.EncodeToString(nflogBind(7, 258)); got != want {
		t.Errorf("bind:\n got %s\nwant %s", got, want)
	}
	want = strings.Join([]string{
		"20000000", "0104", "0500", "08000000", "00000000", "00000001",
		"0a00", "0200", "0000ffff", "02", "00", "0000", // NFULA_CFG_MODE: range 0xffff, NFULNL_COPY_PACKET
	}, "")
	if got := hex.EncodeToString(modeBytes(8, 1)); got != want {
		t.Errorf("mode:\n got %s\nwant %s", got, want)
	}
}

// modeBytes is the mode request nflog sends.
func modeBytes(seq uint32, group uint16) []byte {
	return nflogMode(seq, group, 0xffff)
}

// record returns an NFULNL_MSG_PACKET message as __build_packet_message
// writes one for pkt: the header attribute, a prefix, then the payload,
// which is left out when pkt is nil.
func record(group uint16, pkt []byte) []byte {
	attr := func(typ uint16, data []byte) []byte {
		a := binary.LittleEndian.AppendUint16(nil, uint16(nlaHdrLen+len(data)))
		a = binary.LittleEndian.AppendUint16(a, typ)
		a = append(a, data...)
		return append(a, make([]byte, align4(len(a))-len(a))...)
	}
	body := []byte{2, 0} // AF_INET, NFNETLINK_V0
	body = binary.BigEndian.AppendUint16(body, group)
	body = append(body, attr(1, []byte{0x08, 0x00, 3, 0})...) // NFULA_PACKET_HDR
	body = append(body, attr(10, []byte("vm-a\x00"))...)      // NFULA_PREFIX
	if pkt != nil {
		body = append(body, attr(nfulaPayload, pkt)...)
	}
	m := binary.LittleEndian.AppendUint32(nil, uint32(nlmsgHdrLen+len(body)))
	m = binary.LittleEndian.AppendUint16(m, nfulnlMsgPacket)
	m = append(m, make([]byte, 10)...) // flags, seq, port id
	return append(m, body...)
}

func TestNflogRecords(t *testing.T) {
	var buf []byte
	pkts := []struct {
		pkt  []byte
		want string
	}{
		{pkt.IPv4(guestA, public, protoTCP, ipID, 0, nil, tcp(guestA, public, 40001, 443, 1, 0, tcpSYN, nil)),
			"group 1 tcp 10.122.1.2:40001 -> 8.8.8.8:443"},
		{pkt.IPv4(guestA, public, pkt.ProtoUDP, ipID, 0, nil, pkt.UDP(guestA, public, 40002, 53, payload, true)),
			"group 1 udp 10.122.1.2:40002 -> 8.8.8.8:53"},
		{pkt.IPv4(guestA, guestB, protoICMP, ipID, 0, nil, echoRequest(1, 1, payload)),
			"group 1 icmp 10.122.1.2 -> 10.122.2.2 type 8"},
		{packetsOf(t, "gre")[0], "group 1 proto 47 10.122.1.2 -> 8.8.8.8"},
		{packetsOf(t, "frags")[1], "group 1 proto 17 10.122.1.2 -> 8.8.8.8"},
	}
	for _, p := range pkts {
		buf = append(buf, record(1, p.pkt)...)
		buf = append(buf, make([]byte, align4(len(buf))-len(buf))...)
	}
	// A batch ends with NLMSG_DONE, which is skipped.
	done := binary.LittleEndian.AppendUint32(nil, nlmsgHdrLen+nfgenLen)
	done = binary.LittleEndian.AppendUint16(done, nlmsgDone)
	buf = append(append(buf, done...), make([]byte, 14)...)
	ms := splitNetlink(buf)
	if len(ms) != len(pkts)+1 {
		t.Fatalf("%d messages, want %d", len(ms), len(pkts)+1)
	}
	for i, p := range pkts {
		got, ok := nflogLine(ms[i])
		if !ok || got != p.want {
			t.Errorf("record %d: %q, %v; want %q", i, got, ok, p.want)
		}
	}
	if got, ok := nflogLine(ms[len(pkts)]); ok {
		t.Errorf("NLMSG_DONE printed %q", got)
	}
	if got, ok := nflogLine(splitNetlink(record(9, nil))[0]); ok {
		t.Errorf("a record without a payload printed %q", got)
	}
	if got, _ := nflogLine(splitNetlink(record(258, pkts[0].pkt))[0]); !strings.HasPrefix(got, "group 258 ") {
		t.Errorf("group 258 printed %q", got)
	}
}

func TestAckErrno(t *testing.T) {
	m := nlmsg{typ: nlmsgError, seq: 3, body: binary.LittleEndian.AppendUint32(nil, uint32(0xffffffff))} // -EPERM
	if e, ok := ackErrno(m); !ok || e != 1 {
		t.Errorf("ackErrno = %d, %v; want 1, true", e, ok)
	}
	m.body = make([]byte, 20)
	if e, ok := ackErrno(m); !ok || e != 0 {
		t.Errorf("ack: ackErrno = %d, %v; want 0, true", e, ok)
	}
	if _, ok := ackErrno(nlmsg{typ: nfulnlMsgPacket, body: make([]byte, 20)}); ok {
		t.Errorf("a record taken for an ack")
	}
}

func TestEchoReplyAndUnreachable(t *testing.T) {
	reply := echoRequest(0x4242, 1, payload)
	reply[0] = icmpEchoReply
	p := pkt.IPv4(public, guestA, protoICMP, ipID, 0, nil, reply)
	if !isEchoReply(p, public, 0x4242) {
		t.Errorf("the echo reply was not seen")
	}
	if isEchoReply(p, public, 0x4243) || isEchoReply(p, guestB, 0x4242) {
		t.Errorf("an echo reply with another id or source was taken")
	}
	// An ICMP protocol unreachable from the gateway that quotes the GRE
	// packet, as the Host's reject sends it.
	gw := [4]byte{10, 122, 1, 1}
	sent := packetsOf(t, "gre")[0]
	m := append([]byte{3, 2, 0, 0, 0, 0, 0, 0}, sent[:pkt.IPLen+8]...)
	binary.BigEndian.PutUint16(m[2:], ^pkt.Fold(pkt.Sum(m, 0)))
	got, ok := unreachableFor(pkt.IPv4(gw, guestA, protoICMP, ipID, 0, nil, m), protoGRE, public)
	if !ok || got != "icmp 3/2 from 10.122.1.1" {
		t.Errorf("unreachableFor = %q, %v", got, ok)
	}
	if _, ok := unreachableFor(pkt.IPv4(gw, guestA, protoICMP, ipID, 0, nil, m), protoGRE, guestB); ok {
		t.Errorf("an error about another destination was taken")
	}
}
