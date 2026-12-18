package main

import (
	"encoding/binary"
	"fmt"
)

// The guest's source port in every frame. Any port works; a fixed one
// makes the frames easy to find in conntrack and in a capture.
const srcPort = 33333

// The IPv4 identification of every packet. Only frag uses it, and a fixed
// value is enough for one fragment.
const ipID = 0x1234

// The total IPv4 length of the big and ufo packets, as #316 asks: larger
// than up0's MTU of 1500, so the VM namespace must split them.
const bigLen = 3000

// The gso_size of the ufo frame, as #316 asks.
const ufoSegment = 1000

// payload is the UDP payload of the small frames.
var payload = []byte("fenice tapframe\n")

// vnetHdrLen is the length of struct virtio_net_hdr_v1 (12 bytes,
// include/uapi/linux/virtio_net.h lines 152 to 192), the header that
// Firecracker v1.18.0 puts before each frame: it sets TUNSETVNETHDRSZ to
// its size (src/vmm/src/devices/virtio/net/device.rs lines 52 to 54 and
// 366). The fields are little endian: the kernel reads them so on x86
// (tun_vnet16_to_cpu in drivers/net/tun_vnet.h).
const vnetHdrLen = 12

// The virtio-net header's flag and GSO types (virtio_net.h lines 153 and
// 158 to 160).
const (
	needsCsum = 1
	gsoNone   = 0
	gsoUDP    = 3
)

// vnetHdr is struct virtio_net_hdr_v1 without num_buffers, which a guest
// never sets on a frame it sends.
type vnetHdr struct {
	flags, gsoType                         uint8
	hdrLen, gsoSize, csumStart, csumOffset uint16
}

func (h vnetHdr) bytes() []byte {
	b := make([]byte, vnetHdrLen)
	b[0], b[1] = h.flags, h.gsoType
	binary.LittleEndian.PutUint16(b[2:], h.hdrLen)
	binary.LittleEndian.PutUint16(b[4:], h.gsoSize)
	binary.LittleEndian.PutUint16(b[6:], h.csumStart)
	binary.LittleEndian.PutUint16(b[8:], h.csumOffset)
	return b
}

// Offsets in the frame after the virtio-net header: the Ethernet header
// is 14 bytes, and the IPv4 header without options 20.
const (
	ethLen  = 14
	ipLen   = 20
	udpLen  = 8
	udpOffs = ethLen + ipLen
)

// The IPv4 flags and fragment offset field.
const (
	flagMF = 0x2000
)

// guestMAC is the MAC address vm.sh gives the guest of the VM whose tap0
// has the address gw: 06:00 and then the guest's address, gw + 1. For
// VM 3, with tap0 at 10.122.3.1, it is 06:00:0a:7a:03:02. 06 is a locally
// administered unicast address.
func guestMAC(gw [4]byte) [6]byte {
	return [6]byte{0x06, 0x00, gw[0], gw[1], gw[2], gw[3] + 1}
}

// frame is one write to the tap: the virtio-net header, then the
// Ethernet frame. note says what the frame is, for the output.
type frame struct {
	data []byte
	note string
}

// build makes the frame of r, from the guest's MAC src to the tap's own
// MAC dst.
func build(r request, src, dst [6]byte) (frame, error) {
	s, d := r.src.As4(), r.dst.As4()
	eth := func(h vnetHdr, ip []byte) []byte {
		b := h.bytes()
		b = append(b, dst[:]...)
		b = append(b, src[:]...)
		b = append(b, 0x08, 0x00)
		return append(b, ip...)
	}
	switch r.kind {
	case "udp":
		u := udp(s, d, srcPort, r.dport, payload, true)
		return frame{eth(vnetHdr{}, ipv4(s, d, 0, nil, u)),
			fmt.Sprintf("udp %v:%d -> %v:%d, %d bytes of payload", r.src, srcPort, r.dst, r.dport, len(payload))}, nil
	case "csum":
		u, inFrame := csumUDP(r.dport)
		h := vnetHdr{flags: needsCsum, csumStart: udpOffs, csumOffset: 2}
		return frame{eth(h, ipv4(s, d, 0, nil, u)),
			fmt.Sprintf("csum %v:%d -> %v: destination port %d in the frame, %d once the kernel writes the checksum over it",
				r.src, srcPort, r.dst, inFrame, r.dport)}, nil
	case "big":
		// tap0's MTU is 1500 too, but a write to a tap is not checked
		// against it: the only uses of the MTU in drivers/net/tun.c are
		// where the device is set up (lines 1343, 1367 and 1368). So a
		// guest can hand Firecracker a frame this large, and it reaches
		// the VM namespace as it is.
		u := udp(s, d, srcPort, 9, pattern(bigLen-ipLen-udpLen), true)
		return frame{eth(vnetHdr{}, ipv4(s, d, 0, nil, u)),
			fmt.Sprintf("big %v:%d -> %v:9, %d bytes of IPv4 with DF clear, no offload", r.src, srcPort, r.dst, bigLen)}, nil
	case "ufo":
		u := udp(s, d, srcPort, 9, pattern(bigLen-ipLen-udpLen), false)
		// Like a guest that uses UFO: the kernel writes the UDP checksum,
		// so the field holds the sum of the pseudo header only (see
		// csumUDP for the arithmetic).
		binary.BigEndian.PutUint16(u[6:], pseudoSum(s, d, len(u)))
		h := vnetHdr{flags: needsCsum, gsoType: gsoUDP, hdrLen: udpOffs + udpLen, gsoSize: ufoSegment,
			csumStart: udpOffs, csumOffset: 6}
		return frame{eth(h, ipv4(s, d, 0, nil, u)),
			fmt.Sprintf("ufo %v:%d -> %v:9, %d bytes of IPv4, gso_size %d", r.src, srcPort, r.dst, bigLen, ufoSegment)}, nil
	case "frag":
		// The first fragment carries the UDP header and 64 bytes, a
		// multiple of 8 as every fragment but the last must be. The UDP
		// length counts a second fragment that never comes, and the
		// checksum is 0 (none), because it would cover that fragment too.
		u := udp(s, d, srcPort, 9, pattern(128), false)
		return frame{eth(vnetHdr{}, ipv4(s, d, flagMF, nil, u[:udpLen+64])),
			fmt.Sprintf("frag %v:%d -> %v:9, the first fragment: more fragments set, offset 0", r.src, srcPort, r.dst)}, nil
	case "ipopt":
		// Record route (RFC 791) with room for 9 addresses, as ping -R
		// sends it: type 7, length 39, pointer 4, then an end of options
		// byte, so the header is 60 bytes, 15 words.
		opt := make([]byte, 40)
		opt[0], opt[1], opt[2] = 7, 39, 4
		u := udp(s, d, srcPort, 9, payload, true)
		return frame{eth(vnetHdr{}, ipv4(s, d, 0, opt, u)),
			fmt.Sprintf("ipopt %v:%d -> %v:9, with record route: header length %d words", r.src, srcPort, r.dst, (ipLen+len(opt))/4)}, nil
	}
	return frame{}, fmt.Errorf("no frame %q", r.kind)
}

// ipv4 returns an IPv4 header with flags (the flags and fragment offset
// field) and options, and a right checksum, followed by l4, a UDP
// segment. DF is clear unless flags has it.
func ipv4(src, dst [4]byte, flags uint16, options, l4 []byte) []byte {
	hl := ipLen + len(options)
	b := make([]byte, hl, hl+len(l4))
	b[0] = 0x40 | byte(hl/4)
	binary.BigEndian.PutUint16(b[2:], uint16(hl+len(l4)))
	binary.BigEndian.PutUint16(b[4:], ipID)
	binary.BigEndian.PutUint16(b[6:], flags)
	b[8] = 64 // TTL
	b[9] = 17 // UDP
	copy(b[12:], src[:])
	copy(b[16:], dst[:])
	copy(b[ipLen:], options)
	binary.BigEndian.PutUint16(b[10:], ^fold(sum(b, 0)))
	return append(b, l4...)
}

// udp returns a UDP segment. With withSum, its checksum is right;
// without, it is 0, which means "no checksum" in IPv4.
func udp(src, dst [4]byte, sport, dport uint16, data []byte, withSum bool) []byte {
	b := make([]byte, udpLen, udpLen+len(data))
	binary.BigEndian.PutUint16(b[0:], sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	binary.BigEndian.PutUint16(b[4:], uint16(udpLen+len(data)))
	b = append(b, data...)
	if withSum {
		c := ^fold(sum(b, uint32(pseudoSum(src, dst, len(b)))))
		if c == 0 {
			c = 0xffff // 0 means no checksum, so RFC 768 sends all ones
		}
		binary.BigEndian.PutUint16(b[6:], c)
	}
	return b
}

// csumUDP returns the UDP segment of the csum frame and the destination
// port in it.
//
// With VIRTIO_NET_HDR_F_NEEDS_CSUM, the kernel takes the frame as
// CHECKSUM_PARTIAL (include/linux/virtio_net.h lines 239 to 247). When a
// device without checksum offload sends it, skb_checksum_help
// (net/core/dev.c lines 3595 to 3616) adds up every 16-bit word from
// csum_start to the end of the packet, in ones' complement, and writes
// the complement of that sum at csum_start + csum_offset, or 0xffff for
// 0. The words it adds include the one it then overwrites. A normal
// guest puts the sum of the pseudo header there, the "partial sum" that
// virtio expects, and the result is the UDP checksum. The kernel itself
// adds no pseudo header: it only sums from csum_start on.
//
// Here csum_start is the UDP header and csum_offset is 2, so the word is
// the destination port. Let S be the sum of all the other words of the
// segment, with the checksum field 0, and P the port in the frame. The
// kernel writes W = ~(S + P), where + is the ones' complement sum (add,
// then add the carry back in). W should be DPORT, so S + P = ~DPORT,
// and P = ~DPORT + ~S: in ones' complement, adding ~S takes S away.
// The pseudo header is not in the sum, so P does not depend on the
// addresses.
//
// If P came out equal to DPORT, the test could not tell the two apart,
// so the last payload byte changes until it does not. The checksum
// field stays 0: the packet on the wire has no UDP checksum, which IPv4
// allows, so nothing drops it for a wrong one.
func csumUDP(dport uint16) ([]byte, uint16) {
	data := append([]byte(nil), payload...)
	for k := 0; ; k++ {
		data[len(data)-1] = byte(k)
		b := udp([4]byte{}, [4]byte{}, srcPort, 0, data, false)
		p := fold(uint32(^dport) + uint32(^fold(sum(b, 0))))
		if p != dport {
			binary.BigEndian.PutUint16(b[2:], p)
			return b, p
		}
	}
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
// UDP segment of n bytes (RFC 768), folded to 16 bits.
func pseudoSum(src, dst [4]byte, n int) uint16 {
	p := make([]byte, 0, 12)
	p = append(p, src[:]...)
	p = append(p, dst[:]...)
	p = append(p, 0, 17)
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
