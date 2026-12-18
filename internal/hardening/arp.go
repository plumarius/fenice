package hardening

// The ARP frames of the ARP proofs (arp_linux_amd64.go), and how they read
// the neighbour table. No build tag: the code only builds and reads bytes,
// so its tests run on the Mac.

import (
	"encoding/binary"
	"strings"
)

// From linux/if_ether.h and linux/if_arp.h.
const (
	ethPARP      = 0x0806 // ETH_P_ARP
	ethPIP       = 0x0800 // ETH_P_IP
	arpHrdEther  = 1      // ARPHRD_ETHER
	arpOpRequest = 1      // ARPOP_REQUEST
	arpOpReply   = 2      // ARPOP_REPLY
)

// arpFrame is one Ethernet frame to dst that holds an ARP message for IPv4
// over Ethernet, from the sender sender, senderIP. The frame's source
// address is the sender's. A request asks for targetIP and leaves the
// target hardware address 0. A reply is sent to targetIP at dst, so its
// target hardware address is dst. The frame has no padding up to the
// Ethernet minimum: a veth pair does not need it, and arp_rcv reads only
// the 28 bytes of the ARP message.
func arpFrame(op uint16, dst, sender [6]byte, senderIP, targetIP [4]byte) []byte {
	b := make([]byte, 0, 42)
	b = append(b, dst[:]...)
	b = append(b, sender[:]...)
	b = binary.BigEndian.AppendUint16(b, ethPARP)
	b = binary.BigEndian.AppendUint16(b, arpHrdEther)
	b = binary.BigEndian.AppendUint16(b, ethPIP)
	b = append(b, 6, 4)
	b = binary.BigEndian.AppendUint16(b, op)
	b = append(b, sender[:]...)
	b = append(b, senderIP[:]...)
	var tha [6]byte
	if op == arpOpReply {
		tha = dst
	}
	b = append(b, tha[:]...)
	return append(b, targetIP[:]...)
}

// arpSender is the i-th sender of a batch of ARP frames: its IPv4 address
// is base plus i+1, counted in the last two bytes, and its MAC address is
// 02:fe, the batch, 0, and i+1 in two bytes. The MAC is locally
// administered and unicast, and no two senders of the proofs share one.
func arpSender(base [4]byte, batch byte, i int) (mac [6]byte, ip [4]byte) {
	n := uint16(i + 1)
	ip = base
	binary.BigEndian.PutUint16(ip[2:], binary.BigEndian.Uint16(base[2:])+n)
	return [6]byte{0x02, 0xfe, batch, 0, byte(n >> 8), byte(n)}, ip
}

// neighbours lists the IPv4 addresses of the neighbour entries on the
// device dev, from data, the text of /proc/net/arp. The first line is the
// heading; then each entry has six columns, and the last is the device.
func neighbours(data []byte, dev string) []string {
	var ips []string
	lines := strings.Split(string(data), "\n")
	for _, line := range lines[1:] {
		if f := strings.Fields(line); len(f) == 6 && f[5] == dev {
			ips = append(ips, f[0])
		}
	}
	return ips
}
