//go:build linux

package boot

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"
)

// UplinkPatternFile holds the Board's uplink pattern, such as "eth*"
// (decision 4). It comes from the board folder, through the image's
// rootfs overlay.
const UplinkPatternFile = "/etc/fenice/uplink"

// resolvConf is where /etc/resolv.conf points in the image.
const resolvConf = "/run/resolv.conf"

// KeepUplink finds the uplink, gets an address with DHCP, and keeps the
// lease. It never returns, unless a setup step fails: reading the pattern
// file, or opening the netlink or the DHCP socket.
//
// The uplink is the first interface, by name, that matches the pattern and
// has carrier. Finding it again after an unplug while the Host runs is
// milestone 8.
func KeepUplink(say func(string)) {
	pattern, err := readUplinkPattern(UplinkPatternFile)
	if err != nil {
		say("error: uplink: " + err.Error())
		return
	}
	rt, err := openRtnl()
	if err != nil {
		say("error: uplink: netlink: " + err.Error())
		return
	}
	ifi := waitForUplink(rt, pattern, say)
	conn, err := listenDHCP(ifi.Name)
	if err != nil {
		say("error: uplink: " + err.Error())
		return
	}
	u := &uplink{rt: rt, ifi: ifi, client: &dhcpClient{conn: conn, mac: ifi.HardwareAddr, xid: randomXID}, say: say}
	for {
		lease, start := u.acquire()
		if err := u.apply(lease); err != nil {
			say("error: uplink: " + err.Error())
			time.Sleep(10 * time.Second)
			continue
		}
		say("uplink=" + ifi.Name + " address=ok")
		router := "none"
		if lease.Router.IsValid() {
			router = lease.Router.String()
		}
		say(fmt.Sprintf("uplink: %s %v router=%s dns=%v lease=%v", ifi.Name, lease.Addr, router, lease.DNS, lease.Duration))
		u.keep(lease, start)
	}
}

// uplink is the interface that carries the Host's traffic, with what keeps
// its lease.
type uplink struct {
	rt     *rtnl
	ifi    net.Interface
	client *dhcpClient
	say    func(string)
}

// readUplinkPattern reads the first line that is not empty and not a
// comment.
func readUplinkPattern(file string) (string, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }() // read only
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, err := path.Match(line, ""); err != nil {
			return "", fmt.Errorf("%s: %q: %w", file, line, err)
		}
		return line, nil
	}
	return "", fmt.Errorf("%s: no pattern", file)
}

// waitForUplink sets every matching Ethernet interface up, then waits until
// one has carrier. The kernel reports carrier only for an interface that is
// up.
func waitForUplink(rt *rtnl, pattern string, say func(string)) net.Interface {
	waiting := false
	for {
		ifaces, err := net.Interfaces()
		if err != nil {
			say("error: uplink: " + err.Error())
		}
		slices.SortFunc(ifaces, func(a, b net.Interface) int { return strings.Compare(a.Name, b.Name) })
		var names []string
		for _, ifi := range ifaces {
			if ok, _ := path.Match(pattern, ifi.Name); !ok || len(ifi.HardwareAddr) != 6 {
				continue
			}
			names = append(names, ifi.Name)
			if err := rt.linkUp(ifi.Index); err != nil {
				say("error: uplink: " + ifi.Name + " up: " + err.Error())
				continue
			}
			if carrier, _ := os.ReadFile("/sys/class/net/" + ifi.Name + "/carrier"); strings.TrimSpace(string(carrier)) == "1" {
				return ifi
			}
		}
		if !waiting {
			// tests/boot/run.sh waits for this line to plug the cable in.
			say(fmt.Sprintf("uplink: waiting for carrier, pattern %q matches %v", pattern, names))
			waiting = true
		}
		time.Sleep(time.Second)
	}
}

// acquire gets a lease, and tries again until it does. It also returns
// when the attempt that worked began: the lease counts from then (RFC 2131
// section 4.4.1). The wait doubles from 4 s to 64 s (section 4.1).
func (u *uplink) acquire() (Lease, time.Time) {
	wait := 4 * time.Second
	logged := false
	for {
		start := time.Now()
		lease, err := u.client.Acquire(wait)
		if err == nil {
			return lease, start
		}
		if !logged {
			u.say("uplink: dhcp: " + err.Error() + "; trying again")
			logged = true
		}
		wait = min(2*wait, 64*time.Second)
	}
}

// keep renews the lease from half its time on. After a failure it tries
// again when half of the time left has passed, but at least a minute later
// (RFC 2131 section 4.4.5). It returns after a NAK or when the lease ends,
// with the address removed.
func (u *uplink) keep(lease Lease, start time.Time) {
	for {
		end := start.Add(lease.Duration)
		time.Sleep(time.Until(start.Add(lease.Duration / 2)))
		for {
			sent := time.Now()
			renewed, err := u.client.Renew(lease, 10*time.Second)
			if err == nil {
				if renewed.Addr != lease.Addr {
					_ = u.rt.delAddr(u.ifi.Index, lease.Addr) // apply adds the new one
				}
				if err := u.apply(renewed); err != nil {
					u.say("error: uplink: " + err.Error())
				}
				lease, start = renewed, sent
				break
			}
			left := time.Until(end)
			if errors.Is(err, errDHCPNak) || left <= 0 {
				if err := u.rt.delAddr(u.ifi.Index, lease.Addr); err != nil {
					u.say("error: uplink: remove address: " + err.Error())
				}
				u.say("uplink: lease ended: " + err.Error())
				return
			}
			time.Sleep(min(max(left/2, time.Minute), left))
		}
	}
}

// apply sets the address, the default route and the DNS servers.
func (u *uplink) apply(lease Lease) error {
	if err := u.rt.addAddr(u.ifi.Index, lease.Addr); err != nil {
		return fmt.Errorf("add address %v: %w", lease.Addr, err)
	}
	if lease.Router.IsValid() {
		if err := u.rt.addDefaultRoute(u.ifi.Index, lease.Router); err != nil {
			return fmt.Errorf("add route via %v: %w", lease.Router, err)
		}
	}
	return writeResolvConf(lease.DNS)
}

// writeResolvConf replaces the file in one step, so Go's resolver never
// reads half of it. Everyone may read it.
func writeResolvConf(servers []netip.Addr) error {
	var b strings.Builder
	b.WriteString("# Written by fenice-init from the DHCP lease.\n")
	for _, s := range servers {
		fmt.Fprintf(&b, "nameserver %v\n", s)
	}
	tmp := resolvConf + ".new"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o644); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o644); err != nil { // the umask removed the bits for others
		return err
	}
	return os.Rename(tmp, resolvConf)
}

func randomXID() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:]) // never fails on Linux (crypto/rand)
	return binary.BigEndian.Uint32(b[:])
}

// udpDHCP sends and receives DHCP messages on port 68 of one interface. The
// interface has no address yet, so the socket is bound to the device and
// sends to the broadcast address.
type udpDHCP struct{ c *net.UDPConn }

var dhcpServerPort = netip.AddrPortFrom(netip.AddrFrom4([4]byte{255, 255, 255, 255}), 67)

func listenDHCP(ifname string) (*udpDHCP, error) {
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
	pc, err := lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:68")
	if err != nil {
		return nil, fmt.Errorf("dhcp socket on %s: %w", ifname, err)
	}
	return &udpDHCP{c: pc.(*net.UDPConn)}, nil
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
		if from.Port() == 67 {
			return buf[:n], nil
		}
	}
}
