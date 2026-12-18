package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// The source port of every packet that raw builds. Any port works; a
// fixed one makes the packets easy to find in conntrack and in a capture.
const srcPort = 33333

// The IPv4 identification of every packet that raw builds. The two
// fragments of frags must share it; a fixed value is enough for that.
const ipID = 0x1234

// The TTL of every packet that raw builds.
const ttl = 64

// Header lengths without options.
const (
	ipLen   = 20
	udpLen  = 8
	tcpLen  = 20
	icmpLen = 8
	greLen  = 4
)

// IP protocol numbers.
const (
	protoICMP = 1
	protoTCP  = 6
	protoUDP  = 17
	protoGRE  = 47
)

// The more fragments bit of the IPv4 flags and fragment offset field; the
// offset is the low 13 bits, in 8-byte units.
const (
	flagMF     = 0x2000
	offsetMask = 0x1fff
)

// TCP flags.
const (
	tcpSYN = 0x02
	tcpACK = 0x10
)

// The TCP window of the syn and ack packets: what Linux sends on a
// connection over Ethernet.
const tcpWindow = 64240

// ICMP types and codes (RFC 792).
const (
	icmpEchoReply   = 0
	icmpUnreachable = 3
	icmpEcho        = 8
	codePort        = 3
)

// payload is the payload of the small packets: 16 bytes.
var payload = []byte("fenice netprobe\n")

// The UDP datagram of frag1 and frags: the header and 128 bytes of
// payload, 136 bytes, split after the header and 64 bytes. Every fragment
// but the last must carry a multiple of 8 bytes (RFC 791), and 72 is one.
const (
	fragData  = 128
	fragSplit = udpLen + 64
)

// rawPacket says which packet raw builds. seq and ack are the TCP
// sequence and acknowledgment numbers; the caller picks them at random.
type rawPacket struct {
	kind           string
	src, dst       [4]byte
	dport          uint16
	qsrc, qdst     [4]byte
	qsport, qdport uint16
	seq, ack       uint32
}

// rawArgs is the number of arguments after KIND, by kind.
var rawArgs = map[string]int{
	"udp":     3,
	"frag1":   3,
	"frags":   3,
	"ipopt":   3,
	"syn":     3,
	"ack":     3,
	"gre":     2,
	"icmperr": 6,
}

// build returns the IPv4 packets of r, in the order to send them.
func (r rawPacket) build() ([][]byte, error) {
	s, d := r.src, r.dst
	switch r.kind {
	case "udp":
		return [][]byte{ipv4(s, d, protoUDP, 0, nil, udp(s, d, srcPort, r.dport, payload))}, nil
	case "frag1":
		return fragments(s, d, r.dport)[:1], nil
	case "frags":
		return fragments(s, d, r.dport), nil
	case "ipopt":
		// Record route (RFC 791): type 7, length 11, pointer 4, room for
		// two addresses, then an end of options byte (0), so the header
		// is 32 bytes, 8 words.
		opt := []byte{7, 11, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0}
		return [][]byte{ipv4(s, d, protoUDP, 0, opt, udp(s, d, srcPort, r.dport, payload))}, nil
	case "syn":
		return [][]byte{ipv4(s, d, protoTCP, 0, nil, tcp(s, d, srcPort, r.dport, r.seq, 0, tcpSYN, nil))}, nil
	case "ack":
		return [][]byte{ipv4(s, d, protoTCP, 0, nil, tcp(s, d, srcPort, r.dport, r.seq, r.ack, tcpACK, pattern(20)))}, nil
	case "gre":
		return [][]byte{ipv4(s, d, protoGRE, 0, nil, gre(s, d))}, nil
	case "icmperr":
		return [][]byte{ipv4(s, d, protoICMP, 0, nil, portUnreachable(r.qsrc, r.qdst, r.qsport, r.qdport))}, nil
	}
	return nil, fmt.Errorf("no packet %q", r.kind)
}

// fragments returns a UDP datagram of 136 bytes as two IPv4 fragments
// with the same id: the first with more fragments set, offset 0, and the
// UDP header plus 64 bytes; the second with more fragments clear, offset
// 9 (72 bytes), and the last 64 bytes. The UDP length and checksum are
// those of the whole datagram, as a sender that fragments writes them.
func fragments(src, dst [4]byte, dport uint16) [][]byte {
	dg := udp(src, dst, srcPort, dport, pattern(fragData))
	return [][]byte{
		ipv4(src, dst, protoUDP, flagMF, nil, dg[:fragSplit]),
		ipv4(src, dst, protoUDP, fragSplit/8, nil, dg[fragSplit:]),
	}
}

// gre returns a GRE header with no flags and protocol type IPv4
// (RFC 2784), followed by a small IPv4 packet from src to dst.
func gre(src, dst [4]byte) []byte {
	b := []byte{0, 0, 0x08, 0x00}
	return append(b, ipv4(src, dst, protoUDP, 0, nil, udp(src, dst, srcPort, 9, payload))...)
}

// portUnreachable returns an ICMP destination unreachable message, code
// port unreachable, as the host qdst would send it for a UDP packet from
// qsrc:qsport to qdst:qdport: the original IPv4 header and the first 8
// bytes of its data (RFC 792), here the UDP header. The quoted packet is
// a 16-byte datagram, so the quoted lengths and checksums are those of a
// packet that could have been sent.
func portUnreachable(qsrc, qdst [4]byte, qsport, qdport uint16) []byte {
	orig := ipv4(qsrc, qdst, protoUDP, 0, nil, udp(qsrc, qdst, qsport, qdport, payload))
	b := make([]byte, icmpLen, icmpLen+ipLen+8)
	b[0], b[1] = icmpUnreachable, codePort
	b = append(b, orig[:ipLen+8]...)
	binary.BigEndian.PutUint16(b[2:], ^fold(sum(b, 0)))
	return b
}

// echoRequest returns an ICMP echo request with identifier id, sequence
// number seq, and data.
func echoRequest(id, seq uint16, data []byte) []byte {
	b := make([]byte, icmpLen, icmpLen+len(data))
	b[0] = icmpEcho
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], seq)
	b = append(b, data...)
	binary.BigEndian.PutUint16(b[2:], ^fold(sum(b, 0)))
	return b
}

// ipv4 returns an IPv4 header with protocol proto, frag (the flags and
// fragment offset field), options and a right checksum, followed by l4.
// DF is clear unless frag has it. options must be a multiple of 4 bytes.
func ipv4(src, dst [4]byte, proto byte, frag uint16, options, l4 []byte) []byte {
	hl := ipLen + len(options)
	b := make([]byte, hl, hl+len(l4))
	b[0] = 0x40 | byte(hl/4)
	binary.BigEndian.PutUint16(b[2:], uint16(hl+len(l4)))
	binary.BigEndian.PutUint16(b[4:], ipID)
	binary.BigEndian.PutUint16(b[6:], frag)
	b[8] = ttl
	b[9] = proto
	copy(b[12:], src[:])
	copy(b[16:], dst[:])
	copy(b[ipLen:], options)
	binary.BigEndian.PutUint16(b[10:], ^fold(sum(b, 0)))
	return append(b, l4...)
}

// udp returns a UDP datagram with a right checksum.
func udp(src, dst [4]byte, sport, dport uint16, data []byte) []byte {
	b := make([]byte, udpLen, udpLen+len(data))
	binary.BigEndian.PutUint16(b[0:], sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	binary.BigEndian.PutUint16(b[4:], uint16(udpLen+len(data)))
	b = append(b, data...)
	c := ^fold(sum(b, uint32(pseudoSum(src, dst, protoUDP, len(b)))))
	if c == 0 {
		c = 0xffff // 0 means no checksum, so RFC 768 sends all ones
	}
	binary.BigEndian.PutUint16(b[6:], c)
	return b
}

// tcp returns a TCP segment with no options and a right checksum.
func tcp(src, dst [4]byte, sport, dport uint16, seq, ack uint32, flags byte, data []byte) []byte {
	b := make([]byte, tcpLen, tcpLen+len(data))
	binary.BigEndian.PutUint16(b[0:], sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	binary.BigEndian.PutUint32(b[4:], seq)
	binary.BigEndian.PutUint32(b[8:], ack)
	b[12] = tcpLen / 4 << 4
	b[13] = flags
	binary.BigEndian.PutUint16(b[14:], tcpWindow)
	b = append(b, data...)
	binary.BigEndian.PutUint16(b[16:], ^fold(sum(b, uint32(pseudoSum(src, dst, protoTCP, len(b))))))
	return b
}

// pattern returns n bytes of a repeating pattern, as a payload.
func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('a' + i%26)
	}
	return b
}

// pseudoSum is the ones' complement sum of the IPv4 pseudo header of a
// UDP or TCP segment of n bytes (RFC 768, RFC 793), folded to 16 bits.
func pseudoSum(src, dst [4]byte, proto byte, n int) uint16 {
	p := make([]byte, 0, 12)
	p = append(p, src[:]...)
	p = append(p, dst[:]...)
	p = append(p, 0, proto)
	p = binary.BigEndian.AppendUint16(p, uint16(n))
	return fold(sum(p, 0))
}

// sum adds the 16-bit big-endian words of b to acc (RFC 1071), with an
// odd last byte as the high byte of a word. The result is not folded.
func sum(b []byte, acc uint32) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		acc += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		acc += uint32(b[len(b)-1]) << 8
	}
	return acc
}

// fold adds the carries of acc back in until it fits in 16 bits.
func fold(acc uint32) uint16 {
	for acc > 0xffff {
		acc = acc>>16 + acc&0xffff
	}
	return uint16(acc)
}

// header is what the parsers need of an IPv4 packet. l4 is what follows
// the header, cut to the total length when the packet is longer.
type header struct {
	proto    byte
	src, dst netip.Addr
	offset   uint16 // the fragment offset, in 8-byte units
	l4       []byte
}

// parseIPv4 returns the header of p, and false when p is not a whole
// IPv4 header.
func parseIPv4(p []byte) (header, bool) {
	if len(p) < ipLen || p[0]>>4 != 4 {
		return header{}, false
	}
	hl := int(p[0]&0x0f) * 4
	if hl < ipLen || len(p) < hl {
		return header{}, false
	}
	end := int(binary.BigEndian.Uint16(p[2:]))
	if end < hl || end > len(p) {
		end = len(p)
	}
	return header{
		proto:  p[9],
		src:    netip.AddrFrom4([4]byte(p[12:16])),
		dst:    netip.AddrFrom4([4]byte(p[16:20])),
		offset: binary.BigEndian.Uint16(p[6:]) & offsetMask,
		l4:     p[hl:end],
	}, true
}

// isEchoReply reports whether p, an IPv4 packet as a raw ICMP socket
// reads it, is an echo reply from from with identifier id.
func isEchoReply(p []byte, from [4]byte, id uint16) bool {
	h, ok := parseIPv4(p)
	return ok && h.proto == protoICMP && h.src == netip.AddrFrom4(from) && h.offset == 0 &&
		len(h.l4) >= icmpLen && h.l4[0] == icmpEchoReply && binary.BigEndian.Uint16(h.l4[4:]) == id
}

// unreachableFor returns the line gre prints for p, an IPv4 packet as a
// raw ICMP socket reads it, and true when p is an ICMP destination
// unreachable that quotes an IPv4 header with protocol proto and
// destination dst.
func unreachableFor(p []byte, proto byte, dst [4]byte) (string, bool) {
	h, ok := parseIPv4(p)
	if !ok || h.proto != protoICMP || h.offset != 0 || len(h.l4) < icmpLen || h.l4[0] != icmpUnreachable {
		return "", false
	}
	q, ok := parseIPv4(h.l4[icmpLen:])
	if !ok || q.proto != proto || q.dst != netip.AddrFrom4(dst) {
		return "", false
	}
	return fmt.Sprintf("icmp %d/%d from %v", h.l4[0], h.l4[1], h.src), true
}

// arpSender returns the sender protocol address of the i-th ARP request
// of arp: 10.200.X.Y with X = i / 250 and Y = i % 250 + 1, so i from 0
// to 59999 gives 60000 addresses, none of them in a guest's /30.
func arpSender(i int) [4]byte {
	return [4]byte{10, 200, byte(i / 250), byte(i%250 + 1)}
}

// arpRequest returns the Ethernet frame of the i-th ARP request of arp
// (RFC 826): to the broadcast address from mac, who has target, with mac
// as the sender hardware address and arpSender(i) as the sender protocol
// address.
func arpRequest(mac [6]byte, i int, target [4]byte) []byte {
	b := make([]byte, 0, 42)
	b = append(b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	b = append(b, mac[:]...)
	b = append(b, 0x08, 0x06) // ETH_P_ARP
	b = append(b,
		0x00, 0x01, // hardware type Ethernet
		0x08, 0x00, // protocol type IPv4
		6, 4, // address lengths
		0x00, 0x01, // request
	)
	b = append(b, mac[:]...)
	sender := arpSender(i)
	b = append(b, sender[:]...)
	b = append(b, 0, 0, 0, 0, 0, 0)
	return append(b, target[:]...)
}

// The netlink and nfnetlink_log numbers that nflog uses. The netlink
// header and the attribute headers are in the host's byte order; the
// fields of nfnetlink_log that the comments call big endian are in
// network order.
const (
	nlmsgHdrLen = 16 // struct nlmsghdr, include/uapi/linux/netlink.h
	nfgenLen    = 4  // struct nfgenmsg, include/uapi/linux/netfilter/nfnetlink.h lines 34 to 38
	nlaHdrLen   = 4  // struct nlattr

	nlmsgError = 2 // NLMSG_ERROR
	nlmsgDone  = 3 // NLMSG_DONE

	nlmFRequest = 0x1 // NLM_F_REQUEST
	nlmFAck     = 0x4 // NLM_F_ACK

	// NFNL_SUBSYS_ULOG (nfnetlink.h line 55) in the high byte of the
	// message type (NFNL_SUBSYS_ID, nfnetlink.h line 46), and the message
	// types of nfnetlink_log.h lines 12 to 17 in the low byte.
	nfnlSubsysULOG  = 4
	nfulnlMsgPacket = nfnlSubsysULOG << 8   // NFULNL_MSG_PACKET is 0
	nfulnlMsgConfig = nfnlSubsysULOG<<8 + 1 // NFULNL_MSG_CONFIG is 1

	nfulaPayload     = 9 // NFULA_PAYLOAD, nfnetlink_log.h line 55
	nfulaCfgCmd      = 1 // NFULA_CFG_CMD, nfnetlink_log.h line 93
	nfulaCfgMode     = 2 // NFULA_CFG_MODE, nfnetlink_log.h line 94
	nfulnlCfgCmdBind = 1 // NFULNL_CFG_CMD_BIND, nfnetlink_log.h line 75
	nfulnlCopyPacket = 2 // NFULNL_COPY_PACKET, nfnetlink_log.h line 105

	// The flags in the high bits of nla_type, NLA_F_NESTED and
	// NLA_F_NET_BYTEORDER (include/uapi/linux/netlink.h lines 244 to
	// 246); the rest is the type.
	nlaTypeMask = 0x3fff
)

// nflogBind returns the request that binds the current socket to the
// NFLOG group. nfulnl_recv_config reads the group from res_id in network
// order (net/netfilter/nfnetlink_log.c line 910) and, for
// NFULNL_CFG_CMD_BIND, makes an instance for the group that sends to
// this socket's port id (lines 959 to 973). The family is AF_UNSPEC: only
// the PF_BIND commands read it (lines 916 to 927).
func nflogBind(seq uint32, group uint16) []byte {
	return nflogConfig(seq, group, nfulaCfgCmd, []byte{nfulnlCfgCmdBind})
}

// nflogMode returns the request that asks for each logged packet, up to
// rng bytes of it: struct nfulnl_msg_config_mode, a big endian
// copy_range and the copy_mode, packed (nfnetlink_log.h lines 85 to 89).
// nfulnl_set_mode caps the range at 0xffff less an attribute header
// (nfnetlink_log.c lines 55 and 278 to 284).
func nflogMode(seq uint32, group uint16, rng uint32) []byte {
	m := binary.BigEndian.AppendUint32(nil, rng)
	m = append(m, nfulnlCopyPacket, 0)
	return nflogConfig(seq, group, nfulaCfgMode, m)
}

// nflogConfig returns an NFULNL_MSG_CONFIG request for group with one
// attribute, that asks for an ack.
func nflogConfig(seq uint32, group uint16, typ uint16, data []byte) []byte {
	alen := nlaHdrLen + len(data)
	n := nlmsgHdrLen + nfgenLen + align4(alen)
	b := make([]byte, n)
	ne := binary.NativeEndian
	ne.PutUint32(b[0:], uint32(n))
	ne.PutUint16(b[4:], nfulnlMsgConfig)
	ne.PutUint16(b[6:], nlmFRequest|nlmFAck)
	ne.PutUint32(b[8:], seq)
	// b[12:16], the port id, stays 0: the kernel fills it in.
	// nfgenmsg: AF_UNSPEC, NFNETLINK_V0, then res_id in network order.
	binary.BigEndian.PutUint16(b[nlmsgHdrLen+2:], group)
	a := b[nlmsgHdrLen+nfgenLen:]
	ne.PutUint16(a[0:], uint16(alen))
	ne.PutUint16(a[2:], typ)
	copy(a[nlaHdrLen:], data)
	return b
}

// align4 rounds n up to a multiple of 4, as NLMSG_ALIGN and NLA_ALIGN do.
func align4(n int) int {
	return (n + 3) &^ 3
}

// nlmsg is one netlink message: its type, its sequence number and what
// follows its header.
type nlmsg struct {
	typ  uint16
	seq  uint32
	body []byte
}

// splitNetlink returns the netlink messages in b, one read from a
// netlink socket. It stops at the first message whose length does not
// fit.
func splitNetlink(b []byte) []nlmsg {
	var ms []nlmsg
	ne := binary.NativeEndian
	for len(b) >= nlmsgHdrLen {
		n := int(ne.Uint32(b[0:]))
		if n < nlmsgHdrLen || n > len(b) {
			break
		}
		ms = append(ms, nlmsg{typ: ne.Uint16(b[4:]), seq: ne.Uint32(b[8:]), body: b[nlmsgHdrLen:n]})
		b = b[min(align4(n), len(b)):]
	}
	return ms
}

// ackErrno returns the errno of an NLMSG_ERROR message, 0 for an ack,
// and false when m is not one. The body is struct nlmsgerr: a negative
// errno or 0, then the request's header.
func ackErrno(m nlmsg) (int, bool) {
	if m.typ != nlmsgError || len(m.body) < 4 {
		return 0, false
	}
	return -int(int32(binary.NativeEndian.Uint32(m.body))), true
}

// nflogLine returns the line that nflog prints for m, and false when m is
// not an NFLOG record of an IPv4 packet. __build_packet_message writes
// each record as an NFULNL_MSG_PACKET message whose nfgenmsg holds the
// group in network order, then the attributes, the packet last as
// NFULA_PAYLOAD from its network header on (nfnetlink_log.c lines 496 to
// 498 and 668 to 677). A record without NFULA_PAYLOAD is skipped.
func nflogLine(m nlmsg) (string, bool) {
	if m.typ != nfulnlMsgPacket || len(m.body) < nfgenLen {
		return "", false
	}
	group := binary.BigEndian.Uint16(m.body[2:])
	a := m.body[nfgenLen:]
	ne := binary.NativeEndian
	for len(a) >= nlaHdrLen {
		n := int(ne.Uint16(a[0:]))
		if n < nlaHdrLen || n > len(a) {
			return "", false
		}
		if ne.Uint16(a[2:])&nlaTypeMask == nfulaPayload {
			return packetLine(group, a[nlaHdrLen:n])
		}
		a = a[min(align4(n), len(a)):]
	}
	return "", false
}

// packetLine returns the line that nflog prints for the IPv4 packet p,
// logged to group. A packet without its transport header, such as a
// fragment after the first, is printed as "proto P", since it has no
// ports or ICMP type to print.
func packetLine(group uint16, p []byte) (string, bool) {
	h, ok := parseIPv4(p)
	if !ok {
		return "", false
	}
	first := h.offset == 0
	switch {
	case first && (h.proto == protoTCP || h.proto == protoUDP) && len(h.l4) >= 4:
		name := "tcp"
		if h.proto == protoUDP {
			name = "udp"
		}
		return fmt.Sprintf("group %d %s %v:%d -> %v:%d", group, name,
			h.src, binary.BigEndian.Uint16(h.l4[0:]), h.dst, binary.BigEndian.Uint16(h.l4[2:])), true
	case first && h.proto == protoICMP && len(h.l4) >= 1:
		return fmt.Sprintf("group %d icmp %v -> %v type %d", group, h.src, h.dst, h.l4[0]), true
	}
	return fmt.Sprintf("group %d proto %d %v -> %v", group, h.proto, h.src, h.dst), true
}
