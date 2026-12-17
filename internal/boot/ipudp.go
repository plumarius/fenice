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

// parseIPv4UDP returns the UDP payload of an IPv4 packet. The socket's
// filter has already kept only UDP that is not a fragment. This checks the
// version and the lengths: a header shorter than 20 bytes would put the UDP
// header inside the IP header, and a bad length could make it read past the
// end.
//
// It checks no checksum. The Ethernet frame check covers the wire, and the
// DHCP parser refuses a reply that is not for this client. A packet from
// another interface of the same machine, such as a veth peer, can also
// carry a UDP checksum that the kernel has not finished (checksum offload).
func parseIPv4UDP(b []byte) ([]byte, bool) {
	if len(b) < 20 {
		return nil, false
	}
	if b[0]>>4 != 4 || b[0]&0x0f < 5 {
		return nil, false
	}
	hl := int(b[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(b[2:]))
	if total > len(b) || total < hl+8 {
		return nil, false
	}
	udp := b[hl:total]
	udpLen := int(binary.BigEndian.Uint16(udp[4:]))
	if udpLen < 8 || udpLen > len(udp) {
		return nil, false
	}
	return udp[8:udpLen], true
}
