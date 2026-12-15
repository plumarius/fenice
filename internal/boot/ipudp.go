package boot

// IPv4 and UDP headers, for the DHCP packet socket in dhcpconn.go: it sends
// and receives whole IP packets, so the client must build and read the
// headers that the kernel's UDP socket would. This file has no build tag,
// so its tests also run on the Mac.

import (
	"encoding/binary"
	"net/netip"
)

const protoUDP = 17

// checksum is the Internet checksum of RFC 1071: the complement of the
// one's complement sum of 16-bit words. sum is a sum to start from, such as
// the UDP pseudo-header's.
func checksum(b []byte, sum uint32) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// ipv4UDP builds an IPv4 packet with a UDP datagram that carries payload.
// payload must fit in one packet: DHCP messages do.
func ipv4UDP(from, to netip.AddrPort, payload []byte) []byte {
	b := make([]byte, 28, 28+len(payload))
	b[0] = 0x45 // version 4, a header of 5 words
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)+len(payload)))
	b[8] = 64 // TTL
	b[9] = protoUDP
	src, dst := from.Addr().As4(), to.Addr().As4()
	copy(b[12:16], src[:])
	copy(b[16:20], dst[:])
	binary.BigEndian.PutUint16(b[10:], checksum(b[:20], 0))

	udpLen := 8 + len(payload)
	binary.BigEndian.PutUint16(b[20:], from.Port())
	binary.BigEndian.PutUint16(b[22:], to.Port())
	binary.BigEndian.PutUint16(b[24:], uint16(udpLen))
	b = append(b, payload...)
	// The UDP checksum also covers a pseudo-header: the two addresses, the
	// protocol and the UDP length (RFC 768).
	pseudo := uint32(protoUDP + udpLen)
	for _, a := range [][4]byte{src, dst} {
		pseudo += uint32(binary.BigEndian.Uint16(a[0:])) + uint32(binary.BigEndian.Uint16(a[2:]))
	}
	c := checksum(b[20:], pseudo)
	if c == 0 {
		c = 0xffff // 0 means "no checksum" in UDP
	}
	binary.BigEndian.PutUint16(b[26:], c)
	return b
}

// parseIPv4UDP reads an IPv4 packet with a UDP datagram. It returns false
// for anything else: another protocol, a fragment, a bad header checksum,
// or lengths that do not fit.
//
// It does not check the UDP checksum. A packet that another interface of
// the same machine sent, such as a veth peer, can carry a checksum that the
// kernel has not finished (checksum offload). udhcpc asks the kernel for
// that state; this client relies on the Ethernet frame check and on the
// DHCP checks instead.
func parseIPv4UDP(b []byte) (from, to netip.AddrPort, payload []byte, ok bool) {
	if len(b) < 20 || b[0]>>4 != 4 || b[9] != protoUDP {
		return from, to, nil, false
	}
	hl := int(b[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(b[2:]))
	fragment := binary.BigEndian.Uint16(b[6:])&0x3fff != 0 // more fragments, or an offset
	if hl < 20 || total > len(b) || total < hl+8 || fragment || checksum(b[:hl], 0) != 0 {
		return from, to, nil, false
	}
	udp := b[hl:total]
	udpLen := int(binary.BigEndian.Uint16(udp[4:]))
	if udpLen < 8 || udpLen > len(udp) {
		return from, to, nil, false
	}
	from = netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[12:16])), binary.BigEndian.Uint16(udp[0:]))
	to = netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[16:20])), binary.BigEndian.Uint16(udp[2:]))
	return from, to, udp[8:udpLen], true
}
