//go:build linux

package boot

// The two sockets of the DHCP client, both implementations of dhcpConn.
//
// Before the uplink has an address, a UDP socket on port 68 misses replies
// (docs/research/dhcp-client.md, section 1):
//
//  1. A reply that the server sends to the offered address, not broadcast,
//     is dropped: the kernel has no route for it yet.
//  2. With rp_filter=1, even a broadcast reply is dropped: there is no
//     route back to the server.
//  3. Once another interface has an address, such as a VM's TAP device,
//     the discover leaves from that address, not from 0.0.0.0 as RFC 2131
//     asks.
//
// So the client gets its lease through a packet socket that builds the IP
// and UDP headers itself, as udhcpc, systemd-networkd and dhcpcd do. It
// renews through the UDP socket, once the address is on the interface.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"
	"unsafe"
)

// packetDHCP sends and receives whole IPv4 packets on one interface. It
// needs CAP_NET_RAW.
type packetDHCP struct {
	f       *os.File
	rc      syscall.RawConn
	ifindex int
}

// dhcpFilter is a classic BPF program. It keeps the IPv4 UDP datagrams to
// port 68 that are not fragments, so the socket does not queue the Host's
// other traffic. With SOCK_DGRAM, offset 0 is the IP header.
var dhcpFilter = []syscall.SockFilter{
	{Code: syscall.BPF_LD | syscall.BPF_B | syscall.BPF_ABS, K: 9},                                     // A = the protocol
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, Jf: 6, K: protoUDP},                      // not UDP: drop
	{Code: syscall.BPF_LD | syscall.BPF_H | syscall.BPF_ABS, K: 6},                                     // A = the flags and fragment offset
	{Code: syscall.BPF_JMP | syscall.BPF_JSET | syscall.BPF_K, Jt: 4, K: 0x1fff},                       // a later fragment: drop
	{Code: syscall.BPF_LDX | syscall.BPF_B | syscall.BPF_MSH, K: 0},                                    // X = the IP header length
	{Code: syscall.BPF_LD | syscall.BPF_H | syscall.BPF_IND, K: 2},                                     // A = the UDP destination port
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, Jf: 1, K: uint32(dhcpClientPort.Port())}, // not port 68: drop
	{Code: syscall.BPF_RET | syscall.BPF_K, K: 0xffff},                                                 // keep
	{Code: syscall.BPF_RET | syscall.BPF_K, K: 0},                                                      // drop
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func listenPacketDHCP(ifindex int) (*packetDHCP, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, int(htons(syscall.ETH_P_IP)))
	if err != nil {
		return nil, fmt.Errorf("dhcp packet socket: %w", err)
	}
	// The filter goes on before bind, so no other packet queues up first.
	// syscall.AttachLsf does the same, but it is deprecated.
	prog := syscall.SockFprog{Len: uint16(len(dhcpFilter)), Filter: &dhcpFilter[0]}
	if _, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_ATTACH_FILTER,
		uintptr(unsafe.Pointer(&prog)), unsafe.Sizeof(prog), 0); e != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("dhcp packet socket filter: %w", e)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_IP), Ifindex: ifindex}); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("dhcp packet socket bind: %w", err)
	}
	// The socket is non-blocking, so the runtime poller takes it, and read
	// deadlines work as on a net.UDPConn.
	f := os.NewFile(uintptr(fd), "dhcp-packet")
	rc, err := f.SyscallConn()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &packetDHCP{f: f, rc: rc, ifindex: ifindex}, nil
}

func (p *packetDHCP) Close() error { return p.f.Close() }

// Send broadcasts msg from 0.0.0.0:68 to 255.255.255.255:67. With
// SOCK_DGRAM the kernel adds the Ethernet header.
func (p *packetDHCP) Send(msg []byte) error {
	pkt := ipv4UDP(dhcpClientPort, dhcpServerPort, msg)
	to := &syscall.SockaddrLinklayer{
		Protocol: htons(syscall.ETH_P_IP),
		Ifindex:  p.ifindex,
		Halen:    6,
		Addr:     [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	}
	var serr error
	err := p.rc.Write(func(fd uintptr) bool {
		serr = syscall.Sendto(int(fd), pkt, 0, to)
		return serr != syscall.EAGAIN
	})
	return errors.Join(err, serr)
}

// Receive returns the UDP payload of the next packet from port 67 to port
// 68.
func (p *packetDHCP) Receive(deadline time.Time) ([]byte, error) {
	if err := p.f.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	buf := make([]byte, 1500)
	for {
		n, err := p.f.Read(buf)
		if err != nil {
			return nil, err
		}
		from, to, payload, ok := parseIPv4UDP(buf[:n])
		if ok && from.Port() == dhcpServerPort.Port() && to.Port() == dhcpClientPort.Port() {
			return payload, nil
		}
	}
}

// udpDHCP sends and receives DHCP messages on port 68 of one interface,
// through the kernel's UDP. The client uses it to renew. The socket stays
// open from the start: without it, a reply sent to the address the Host
// already has would get an ICMP "port unreachable" back.
type udpDHCP struct{ c *net.UDPConn }

func listenDHCP(ifname string) (*udpDHCP, error) {
	c, err := listenBroadcastUDP(ifname, dhcpClientPort)
	if err != nil {
		return nil, fmt.Errorf("dhcp socket on %s: %w", ifname, err)
	}
	return &udpDHCP{c: c}, nil
}

// listenBroadcastUDP opens a UDP socket on addr that only uses ifname and
// may send to the broadcast address.
func listenBroadcastUDP(ifname string, addr netip.AddrPort) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		var err error
		cerr := rc.Control(func(fd uintptr) {
			err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
			if err == nil {
				err = syscall.BindToDevice(int(fd), ifname)
			}
		})
		return errors.Join(cerr, err)
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp4", addr.String())
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

func (u *udpDHCP) Send(msg []byte) error {
	_, err := u.c.WriteToUDPAddrPort(msg, dhcpServerPort)
	return err
}

func (u *udpDHCP) Receive(deadline time.Time) ([]byte, error) {
	if err := u.c.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	buf := make([]byte, 1500)
	for {
		n, from, err := u.c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return nil, err
		}
		if from.Port() == dhcpServerPort.Port() {
			return buf[:n], nil
		}
	}
}
