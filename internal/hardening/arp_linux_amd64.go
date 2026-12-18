package hardening

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"syscall"
	"time"
	"unsafe"
)

// The proofs of the ARP sysctls: a LAN host or a guest must not be able to
// add entries to the neighbour table, which is one table for the whole
// Host. Each proof runs as root in a new network namespace, with a veth
// pair: fp0 has an address, and an AF_PACKET socket on fp1 sends forged
// ARP frames to it. devinet_init_net copies the root's IPv4 all and default
// settings into a new namespace (net/ipv4/devinet.c:2790-2796, while
// net.core.devconf_inherit_init_net is 0, its default). So the try sees
// the Host's values, and what the proof writes changes only the
// namespace's own copy, not the Host's. The entries the proof makes go
// away with the namespace's devices when the child exits.

const (
	// arpDev has arpAddr and answers ARP; arpPeer sends the frames.
	arpDev  = "fp0"
	arpPeer = "fp1"
	// arpFrames is the number of frames in a try, and arpControlMin the
	// number of entries that a control must see from as many frames. The
	// research for #134 saw 298 entries from 300 frames.
	arpFrames     = 300
	arpControlMin = 250
)

// arpAddr is the address of arpDev, with prefix length 16.
var arpAddr = [4]byte{10, 99, 0, 1}

// An arpLink is the veth pair of an ARP proof, in this thread's network
// namespace.
type arpLink struct {
	pkt       int     // an AF_PACKET socket that sends on arpPeer
	peerIndex int     // arpPeer's index
	mac       [6]byte // arpDev's MAC address
}

// newARPLink moves this thread into a new network namespace and sets up
// the veth pair. rp_filter must not be what stops the frames, so it is 0
// on arpDev and in all; the kernel uses the larger of the two
// (IN_DEV_RPFILTER is IN_DEV_MAXCONF). all is written too because a
// stock Ubuntu sets it to 2, which drops a sender with no route back.
// Every error is a control error.
func newARPLink() (*arpLink, error) {
	l, err := setupARPLink()
	if err != nil {
		return nil, fmt.Errorf("control: %w", err)
	}
	return l, nil
}

func setupARPLink() (*arpLink, error) {
	if err := newNetns(); err != nil {
		return nil, err
	}
	errno, err := nlTalk(syscall.NETLINK_ROUTE, rtNewVeth(1, arpDev, arpPeer), 1)
	if err == nil && errno != 0 {
		err = errno
	}
	if err != nil {
		return nil, fmt.Errorf("new veth: %w", err)
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = syscall.Close(fd) }()
	var ifr [40]byte // struct ifreq: the name, then the index or the address
	ifreq := func(name string, req uintptr) error {
		ifr = [40]byte{}
		copy(ifr[:], name)
		if err := ioctl(fd, req, &ifr); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		return nil
	}
	if err := ifreq(arpDev, syscall.SIOCGIFINDEX); err != nil {
		return nil, err
	}
	devIndex := *(*int32)(unsafe.Pointer(&ifr[16]))
	// The address is a struct sockaddr: the family, then the MAC.
	if err := ifreq(arpDev, syscall.SIOCGIFHWADDR); err != nil {
		return nil, err
	}
	l := &arpLink{pkt: -1}
	copy(l.mac[:], ifr[18:24])
	if err := ifreq(arpPeer, syscall.SIOCGIFINDEX); err != nil {
		return nil, err
	}
	l.peerIndex = int(*(*int32)(unsafe.Pointer(&ifr[16])))
	errno, err = nlTalk(syscall.NETLINK_ROUTE, rtNewAddr(2, devIndex, arpAddr, 16), 2)
	if err == nil && errno != 0 {
		err = errno
	}
	if err != nil {
		return nil, fmt.Errorf("new address: %w", err)
	}
	for _, name := range []string{arpDev, arpPeer} {
		if err := ifreq(name, syscall.SIOCGIFFLAGS); err != nil {
			return nil, err
		}
		*(*uint16)(unsafe.Pointer(&ifr[16])) |= syscall.IFF_UP
		if err := ioctl(fd, syscall.SIOCSIFFLAGS, &ifr); err != nil {
			return nil, fmt.Errorf("%s up: %w", name, err)
		}
	}
	for _, dev := range []string{arpDev, "all"} {
		if err := writeIPv4Conf(dev, "rp_filter", "0"); err != nil {
			return nil, err
		}
	}
	// Protocol 0: the socket only sends, so it gets none of the frames
	// that arrive on arpPeer.
	l.pkt, err = syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return l, nil
}

func (l *arpLink) close() { _ = syscall.Close(l.pkt) }

// ipv4Conf is the file of the IPv4 setting name of dev, such as all, in
// this thread's network namespace: /proc/sys follows the thread.
func ipv4Conf(dev, name string) string { return "/proc/sys/net/ipv4/conf/" + dev + "/" + name }

// writeIPv4Conf writes one IPv4 setting and reads it back. It never
// creates a file.
func writeIPv4Conf(dev, name, value string) error {
	path := ipv4Conf(dev, name)
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString(value)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := judgeParam(b, value); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// send sends n ARP frames of type op to arpDev, each for arpAddr, from the
// senders of batch with addresses from base on (arpSender).
func (l *arpLink) send(op uint16, base [4]byte, batch byte, n int) error {
	to := &syscall.SockaddrLinklayer{
		Protocol: 0x0608, // ETH_P_ARP in network byte order, read on x86-64
		Ifindex:  l.peerIndex,
		Halen:    6,
	}
	copy(to.Addr[:], l.mac[:])
	for i := range n {
		mac, ip := arpSender(base, batch, i)
		if err := syscall.Sendto(l.pkt, arpFrame(op, l.mac, mac, ip, arpAddr), 0, to); err != nil {
			return fmt.Errorf("send: %w", err)
		}
	}
	return nil
}

// entries lists the addresses of arpDev's neighbour entries. The file is
// that of this thread: /proc/self/net would show the network namespace of
// the process's main thread.
func entries() ([]string, error) {
	data, err := os.ReadFile("/proc/thread-self/net/arp")
	if err != nil {
		return nil, err
	}
	return neighbours(data, arpDev), nil
}

// madeAfter is how many entries arpDev has now beyond before. It waits
// 300 ms first, so that frames the kernel has not handled yet count too.
func madeAfter(before int) (int, error) {
	time.Sleep(300 * time.Millisecond)
	ips, err := entries()
	return len(ips) - before, err
}

// waitEntries waits up to 1 s until ok says yes to arpDev's entries.
func waitEntries(ok func([]string) bool) ([]string, error) {
	deadline := time.Now().Add(time.Second)
	for {
		ips, err := entries()
		if err != nil || ok(ips) || time.Now().After(deadline) {
			return ips, err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// inSubnet is the control at the start of both proofs: one ARP request for
// arpAddr from 10.99.0.2, a sender in arpDev's subnet, must make an entry.
// It shows that the frames arrive and that the kernel handles them. It
// gives the number of entries after it.
func (l *arpLink) inSubnet() (int, error) {
	if err := l.send(arpOpRequest, [4]byte{10, 99, 0, 1}, 0, 1); err != nil {
		return 0, fmt.Errorf("control: %w", err)
	}
	ips, err := waitEntries(func(ips []string) bool { return slices.Contains(ips, "10.99.0.2") })
	if err == nil && !slices.Contains(ips, "10.99.0.2") {
		err = errors.New("a request from 10.99.0.2 made no neighbour entry")
	}
	if err != nil {
		return 0, fmt.Errorf("control: %w", err)
	}
	return len(ips), nil
}

// madeByControl sends a batch of frames that must make entries now that
// the proof has turned the setting back to what lets them in. It shows
// that the try could have failed.
func (l *arpLink) madeByControl(op uint16, base [4]byte, batch byte, what string) error {
	ips, err := entries()
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	before := len(ips)
	if err := l.send(op, base, batch, arpFrames); err != nil {
		return fmt.Errorf("control: %w", err)
	}
	ips, err = waitEntries(func(ips []string) bool { return len(ips)-before >= arpControlMin })
	if err == nil && len(ips)-before < arpControlMin {
		err = fmt.Errorf("%d of %d %s made a neighbour entry, want at least %d",
			len(ips)-before, arpFrames, what, arpControlMin)
	}
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	return nil
}

// tryARPIgnore sends ARP requests for arpAddr from senders outside arpDev's
// subnet, each with its own MAC. With arp_ignore 2 in all, the kernel
// does not answer them, and arp_process makes no entry, because it calls
// neigh_event_ns only when dont_send is 0 (net/ipv4/arp.c:849-853). With
// 0, every request makes an entry. The second control writes 0 to all in
// this namespace and sends new senders: their entries must appear.
func tryARPIgnore() error {
	l, err := newARPLink()
	if err != nil {
		return err
	}
	defer l.close()
	before, err := l.inSubnet()
	if err != nil {
		return err
	}
	if err := l.send(arpOpRequest, [4]byte{10, 100, 0, 0}, 1, arpFrames); err != nil {
		return fmt.Errorf("control: %w", err)
	}
	made, err := madeAfter(before)
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	if made != 0 {
		return fmt.Errorf("%d of %d requests made a neighbour entry", made, arpFrames)
	}
	if err := writeIPv4Conf("all", "arp_ignore", "0"); err != nil {
		return fmt.Errorf("control: %w", err)
	}
	return l.madeByControl(arpOpRequest, [4]byte{10, 101, 0, 0}, 2, "requests with arp_ignore 0")
}

// tryARPAccept sends ARP replies to arpAddr that nothing asked for, from
// senders inside arpDev's subnet, each with its own MAC. With arp_accept 0
// in all and on arpDev, the kernel makes no entry for a sender it has
// none for (net/ipv4/arp.c:900-913). It uses the larger of all and the
// device (IN_DEV_ARP_ACCEPT is IN_DEV_MAXCONF). arpDev was made after the
// namespace copied the root's settings, so it took default, and the proof
// covers both. The second control writes 1 to all in this namespace and
// sends new senders: their entries must appear.
func tryARPAccept() error {
	l, err := newARPLink()
	if err != nil {
		return err
	}
	defer l.close()
	before, err := l.inSubnet()
	if err != nil {
		return err
	}
	devAccept, err := os.ReadFile(ipv4Conf(arpDev, "arp_accept"))
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	if err := l.send(arpOpReply, [4]byte{10, 99, 1, 0}, 1, arpFrames); err != nil {
		return fmt.Errorf("control: %w", err)
	}
	made, err := madeAfter(before)
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	if made != 0 || judgeParam(devAccept, "0") != nil {
		return fmt.Errorf("%d of %d replies made a neighbour entry; %s has arp_accept %s, from default",
			made, arpFrames, arpDev, bytes.TrimSpace(devAccept))
	}
	if err := writeIPv4Conf("all", "arp_accept", "1"); err != nil {
		return fmt.Errorf("control: %w", err)
	}
	return l.madeByControl(arpOpReply, [4]byte{10, 99, 3, 0}, 2, "replies with arp_accept 1")
}
