package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"time"
)

// errTimeout is what recvUntil returns when the deadline passed.
var errTimeout = errors.New("timeout")

// socket makes a socket with close-on-exec set.
func socket(family, typ, proto int) (int, error) {
	fd, err := syscall.Socket(family, typ|syscall.SOCK_CLOEXEC, proto)
	if err != nil {
		return -1, fmt.Errorf("socket(%d, %d, %d): %w", family, typ, proto, err)
	}
	return fd, nil
}

func closeFD(fd int) {
	_ = syscall.Close(fd)
}

// recvUntil reads one message from the blocking socket fd into buf, and
// returns errTimeout once the deadline has passed. SO_RCVTIMEO bounds
// each read; a timeout of 0 would mean none, so it is at least 1 ms.
func recvUntil(fd int, buf []byte, deadline time.Time) (int, error) {
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return 0, errTimeout
		}
		tv := syscall.NsecToTimeval(max(left, time.Millisecond).Nanoseconds())
		if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
			return 0, fmt.Errorf("setsockopt SO_RCVTIMEO: %w", err)
		}
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		switch {
		case err == nil:
			return n, nil
		case errors.Is(err, syscall.EAGAIN), errors.Is(err, syscall.EINTR):
			continue
		}
		return 0, err
	}
}

// ping sends one echo request to dst and waits up to wait for its reply.
// A raw ICMP socket reads every ICMP packet the namespace receives, IPv4
// header included (raw_rcv_skb in net/ipv4/raw.c line 330), so the
// reply is picked by its source and identifier. The identifier is the
// process id, as ping's is. The agent's commands share it, so two pings
// at once to the same address can take each other's reply; the tests do
// not do that.
func ping(dst [4]byte, wait time.Duration) (bool, error) {
	fd, err := socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_ICMP)
	if err != nil {
		return false, err
	}
	defer closeFD(fd)
	id := uint16(os.Getpid() & 0xffff)
	deadline := time.Now().Add(wait)
	if err := syscall.Sendto(fd, echoRequest(id, 1, payload), 0, &syscall.SockaddrInet4{Addr: dst}); err != nil {
		return false, fmt.Errorf("send echo request to %v: %w", net.IP(dst[:]), err)
	}
	buf := make([]byte, 65536)
	for {
		n, err := recvUntil(fd, buf, deadline)
		if err == errTimeout {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("read ICMP: %w", err)
		}
		if isEchoReply(buf[:n], dst, id) {
			return true, nil
		}
	}
}

// sendRaw sends each packet, a whole IPv4 packet, to dst. An
// IPPROTO_RAW socket implies IP_HDRINCL (inet_create in
// net/ipv4/af_inet.c line 346), so the kernel sends the header as it is,
// source address included. It only writes the total length and the
// checksum again, which are the same, and keeps the id, which is not 0
// (raw_send_hdrinc in net/ipv4/raw.c lines 407 to 414).
func sendRaw(dst [4]byte, pkts [][]byte) (int, error) {
	fd, err := socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		return 0, err
	}
	defer closeFD(fd)
	for i, p := range pkts {
		if err := syscall.Sendto(fd, p, 0, &syscall.SockaddrInet4{Addr: dst}); err != nil {
			return i, fmt.Errorf("send packet %d of %d to %v: %w", i+1, len(pkts), net.IP(dst[:]), err)
		}
	}
	return len(pkts), nil
}

// greProbe sends msg, a GRE header and its payload, to dst through a raw
// GRE socket, so the kernel writes the IPv4 header with the real source
// address. It returns the line of the first ICMP destination unreachable
// that quotes a GRE packet to dst, or "nothing" after wait. The ICMP
// socket is open before the send, so it cannot miss the answer.
func greProbe(dst [4]byte, msg []byte, wait time.Duration) (string, error) {
	icmp, err := socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_ICMP)
	if err != nil {
		return "", err
	}
	defer closeFD(icmp)
	fd, err := socket(syscall.AF_INET, syscall.SOCK_RAW, protoGRE)
	if err != nil {
		return "", err
	}
	defer closeFD(fd)
	deadline := time.Now().Add(wait)
	if err := syscall.Sendto(fd, msg, 0, &syscall.SockaddrInet4{Addr: dst}); err != nil {
		return "", fmt.Errorf("send GRE to %v: %w", net.IP(dst[:]), err)
	}
	buf := make([]byte, 65536)
	for {
		n, err := recvUntil(icmp, buf, deadline)
		if err == errTimeout {
			return "nothing", nil
		}
		if err != nil {
			return "", fmt.Errorf("read ICMP: %w", err)
		}
		if line, ok := unreachableFor(buf[:n], protoGRE, dst); ok {
			return line, nil
		}
	}
}

// ethPARP is ETH_P_ARP in network byte order, as AF_PACKET wants the
// protocol in socket and in struct sockaddr_ll.
var ethPARP = binary.NativeEndian.Uint16([]byte{0x08, 0x06})

// sendARP sends count ARP requests for target on dev, from dev's MAC.
// A packet socket that is bound sends to its device and protocol when
// write gives no address (packet_snd in net/packet/af_packet.c lines
// 3046 to 3048).
//
// The device's queue can fill up with thousands of frames at once; the
// kernel then drops the frame and the write fails with ENOBUFS
// (af_packet.c lines 3165 to 3170). The same frame is written again a
// little later.
func sendARP(dev string, count int, target [4]byte) error {
	ifi, err := net.InterfaceByName(dev)
	if err != nil {
		return err
	}
	if len(ifi.HardwareAddr) != 6 {
		return fmt.Errorf("%s has no Ethernet address", dev)
	}
	mac := [6]byte(ifi.HardwareAddr)
	fd, err := socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(ethPARP))
	if err != nil {
		return err
	}
	defer closeFD(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: ethPARP, Ifindex: ifi.Index}); err != nil {
		return fmt.Errorf("bind to %s: %w", dev, err)
	}
	for i := 0; i < count; {
		_, err := syscall.Write(fd, arpRequest(mac, i, target))
		switch {
		case err == nil:
			i++
		case errors.Is(err, syscall.ENOBUFS):
			time.Sleep(time.Millisecond)
		case errors.Is(err, syscall.EINTR):
		default:
			return fmt.Errorf("send ARP request %d on %s: %w", i, dev, err)
		}
	}
	return nil
}

// The receive buffer nflog asks for, so a burst of records fits.
const nflogRcvbuf = 4 << 20

// nflog binds to each NFLOG group in the current network namespace,
// prints ready, then prints a line per record for wait.
//
// nfnetlink takes a request only from a socket with CAP_NET_ADMIN in the
// namespace (nfnetlink_rcv in net/netfilter/nfnetlink.c line 661), and
// netlink_rcv_skb acks a request with NLM_F_ACK by an NLMSG_ERROR whose
// error is 0 (net/netlink/af_netlink.c). A group that another socket has
// bound gives EPERM, and one this socket has bound EBUSY
// (nfulnl_recv_config, net/netfilter/nfnetlink_log.c lines 930 to 934 and
// 960 to 964).
//
// The kernel sends the records of a group in batches, at the latest every
// second (NFULNL_TIMEOUT_DEFAULT, nfnetlink_log.c line 52), and ends a
// batch of more than one with NLMSG_DONE (lines 367 to 377), which is
// skipped. A record that comes before every group is bound is dropped
// while the acks are read.
func nflog(groups []uint16, wait time.Duration, out io.Writer) error {
	fd, err := socket(syscall.AF_NETLINK, syscall.SOCK_RAW, syscall.NETLINK_NETFILTER)
	if err != nil {
		return err
	}
	defer closeFD(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fmt.Errorf("bind netlink: %w", err)
	}
	// SO_RCVBUF is capped at net.core.rmem_max; SO_RCVBUFFORCE is not,
	// but needs CAP_NET_ADMIN. Either is enough when it works.
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, nflogRcvbuf)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUFFORCE, nflogRcvbuf)
	buf := make([]byte, 1<<18)
	seq := uint32(0)
	for _, g := range groups {
		for _, req := range []func(uint32, uint16) []byte{nflogBind, modePacket} {
			seq++
			if err := request(fd, req(seq, g), seq, buf); err != nil {
				return fmt.Errorf("NFLOG group %d: %w", g, err)
			}
		}
	}
	say(out, "ready\n")
	deadline := time.Now().Add(wait)
	for {
		n, err := recvUntil(fd, buf, deadline)
		switch {
		case err == errTimeout:
			return nil
		case errors.Is(err, syscall.ENOBUFS):
			say(out, "overrun\n")
			continue
		case err != nil:
			return fmt.Errorf("read NFLOG: %w", err)
		}
		for _, m := range splitNetlink(buf[:n]) {
			if line, ok := nflogLine(m); ok {
				say(out, "%s\n", line)
			}
		}
	}
}

// modePacket is nflogMode with the whole packet asked for.
func modePacket(seq uint32, group uint16) []byte {
	return nflogMode(seq, group, 0xffff)
}

// request sends one netlink request and waits up to 5 seconds for its
// ack.
func request(fd int, req []byte, seq uint32, buf []byte) error {
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fmt.Errorf("send: %w", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		n, err := recvUntil(fd, buf, deadline)
		switch {
		case err == errTimeout:
			return errors.New("no ack")
		case errors.Is(err, syscall.ENOBUFS):
			continue
		case err != nil:
			return fmt.Errorf("read ack: %w", err)
		}
		for _, m := range splitNetlink(buf[:n]) {
			if e, ok := ackErrno(m); ok && m.seq == seq {
				if e != 0 {
					return syscall.Errno(e)
				}
				return nil
			}
		}
	}
}
