//go:build linux

package boot

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"
	"time"
)

// rtnl is a route netlink socket, the kernel's interface for links,
// addresses and routes (rtnetlink(7)). Netlink uses the machine's byte order.
type rtnl struct {
	fd  int
	seq uint32
}

func openRtnl() (*rtnl, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	return &rtnl{fd: fd}, nil
}

func (n *rtnl) close() { _ = syscall.Close(n.fd) }

// linkUp sets the interface up, as "ip link set up" does.
func (n *rtnl) linkUp(index int) error {
	// struct ifinfomsg: family, pad, type, index, flags, change.
	b := make([]byte, syscall.SizeofIfInfomsg)
	b[0] = syscall.AF_UNSPEC
	binary.NativeEndian.PutUint32(b[4:], uint32(index))
	binary.NativeEndian.PutUint32(b[8:], syscall.IFF_UP)
	binary.NativeEndian.PutUint32(b[12:], syscall.IFF_UP)
	return n.do(syscall.RTM_NEWLINK, 0, b)
}

// setMTU sets the interface's MTU, as "ip link set mtu" does. The kernel
// refuses a value above the driver's max_mtu with EINVAL.
func (n *rtnl) setMTU(index, mtu int) error {
	b := make([]byte, syscall.SizeofIfInfomsg)
	b[0] = syscall.AF_UNSPEC
	binary.NativeEndian.PutUint32(b[4:], uint32(index))
	var v [4]byte
	binary.NativeEndian.PutUint32(v[:], uint32(mtu))
	b = rtattr(b, syscall.IFLA_MTU, v[:])
	return n.do(syscall.RTM_SETLINK, 0, b)
}

// addAddr adds the address, or keeps it when it is already there.
func (n *rtnl) addAddr(index int, p netip.Prefix) error {
	return n.do(syscall.RTM_NEWADDR, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, addrMsg(index, p))
}

// delAddr removes the address, and with it the routes through it.
func (n *rtnl) delAddr(index int, p netip.Prefix) error {
	return n.do(syscall.RTM_DELADDR, 0, addrMsg(index, p))
}

func addrMsg(index int, p netip.Prefix) []byte {
	// struct ifaddrmsg: family, prefix length, flags, scope, index.
	b := make([]byte, syscall.SizeofIfAddrmsg)
	b[0] = syscall.AF_INET
	b[1] = byte(p.Bits())
	binary.NativeEndian.PutUint32(b[4:], uint32(index))
	a := p.Addr().As4()
	b = rtattr(b, syscall.IFA_LOCAL, a[:])
	b = rtattr(b, syscall.IFA_ADDRESS, a[:])
	if p.Bits() < 31 {
		var brd [4]byte
		binary.BigEndian.PutUint32(brd[:], binary.BigEndian.Uint32(a[:])|^uint32(0)>>p.Bits())
		b = rtattr(b, syscall.IFA_BROADCAST, brd[:])
	}
	return b
}

// addDefaultRoute sets the default route through gw, replacing any other.
func (n *rtnl) addDefaultRoute(index int, gw netip.Addr) error {
	// struct rtmsg: family, dst_len, src_len, tos, table, protocol, scope,
	// type, flags.
	b := make([]byte, syscall.SizeofRtMsg)
	b[0] = syscall.AF_INET
	b[4] = syscall.RT_TABLE_MAIN
	b[5] = syscall.RTPROT_DHCP
	b[6] = syscall.RT_SCOPE_UNIVERSE
	b[7] = syscall.RTN_UNICAST
	g := gw.As4()
	b = rtattr(b, syscall.RTA_GATEWAY, g[:])
	var oif [4]byte
	binary.NativeEndian.PutUint32(oif[:], uint32(index))
	b = rtattr(b, syscall.RTA_OIF, oif[:])
	return n.do(syscall.RTM_NEWROUTE, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, b)
}

// rtattr appends one attribute, padded to 4 bytes.
func rtattr(b []byte, typ uint16, data []byte) []byte {
	b = binary.NativeEndian.AppendUint16(b, uint16(syscall.SizeofRtAttr+len(data)))
	b = binary.NativeEndian.AppendUint16(b, typ)
	b = append(b, data...)
	return append(b, make([]byte, (4-len(data)%4)%4)...)
}

// do sends one request and returns the kernel's answer to it.
func (n *rtnl) do(typ, flags uint16, body []byte) error {
	n.seq++
	msg := binary.NativeEndian.AppendUint32(nil, uint32(syscall.NLMSG_HDRLEN+len(body)))
	msg = binary.NativeEndian.AppendUint16(msg, typ)
	msg = binary.NativeEndian.AppendUint16(msg, flags|syscall.NLM_F_REQUEST|syscall.NLM_F_ACK)
	msg = binary.NativeEndian.AppendUint32(msg, n.seq)
	msg = binary.NativeEndian.AppendUint32(msg, 0) // port id: the kernel fills it in
	msg = append(msg, body...)
	if err := syscall.Sendto(n.fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 8192)
	for {
		size, _, err := syscall.Recvfrom(n.fd, buf, 0)
		if err != nil {
			return err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:size])
		if err != nil {
			return err
		}
		for _, m := range msgs {
			if m.Header.Seq != n.seq || m.Header.Type != syscall.NLMSG_ERROR {
				continue
			}
			if len(m.Data) < 4 {
				return errors.New("netlink: short answer")
			}
			if e := int32(binary.NativeEndian.Uint32(m.Data)); e != 0 {
				return syscall.Errno(-e)
			}
			return nil
		}
	}
}

// linkEvents is a route netlink socket that gets a message from the kernel
// each time a link changes, such as when it gets carrier (the group
// RTNLGRP_LINK, rtnetlink(7)). The wait for carrier uses it to wake at once instead of on
// its next poll (#161).
type linkEvents struct{ fd int }

func openLinkEvents() (*linkEvents, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: 1 << (syscall.RTNLGRP_LINK - 1)}); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	return &linkEvents{fd: fd}, nil
}

func (e *linkEvents) close() { _ = syscall.Close(e.fd) }

// wait waits until a link changes, at most max, and reports whether one
// did. It reads and drops every message waiting: the caller checks the links
// itself, so what the messages say does not matter.
func (e *linkEvents) wait(max time.Duration) bool {
	deadline := time.Now().Add(max)
	buf := make([]byte, 8192)
	err := error(syscall.EINTR)
	// A signal ends the read early, also one that the Go runtime sends to
	// itself. Then wait for the time that is left.
	for left := max; err == syscall.EINTR && left > 0; left = time.Until(deadline) {
		tv := syscall.NsecToTimeval(left.Nanoseconds())
		if tv.Sec == 0 && tv.Usec == 0 {
			tv.Usec = 1 // zero would mean no limit
		}
		if err = syscall.SetsockoptTimeval(e.fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err == nil {
			_, _, err = syscall.Recvfrom(e.fd, buf, 0)
		}
	}
	switch err {
	case nil, syscall.ENOBUFS:
		// ENOBUFS: the kernel dropped messages because the queue was full,
		// so links did change.
	case syscall.EAGAIN, syscall.EINTR:
		return false
	default:
		// A broken socket would return at once on every call; the limit
		// keeps the caller's loop from spinning.
		time.Sleep(time.Until(deadline))
		return false
	}
	for {
		if _, _, err := syscall.Recvfrom(e.fd, buf, syscall.MSG_DONTWAIT); err != nil && err != syscall.ENOBUFS {
			return true
		}
	}
}
