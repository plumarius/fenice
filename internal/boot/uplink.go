//go:build linux

package boot

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path"
	"slices"
	"strings"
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
// file, or opening the netlink or a DHCP socket. It calls addressed with
// the uplink's name once, after the first lease. After a panic it can run
// again: it closes what it opened.
//
// The uplink is the first interface, by name, that matches the pattern and
// has carrier. Finding it again after an unplug while the Host runs is
// milestone 8.
func KeepUplink(say func(string), addressed func(ifname string)) {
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
	defer rt.close()
	ifi := waitForUplink(rt, pattern, say)
	bound, err := listenDHCP(ifi.Name)
	if err != nil {
		say("error: uplink: " + err.Error())
		return
	}
	defer func() { _ = bound.c.Close() }()
	unbound, err := listenPacketDHCP(ifi.Index)
	if err != nil {
		say("error: uplink: " + err.Error())
		return
	}
	defer func() { _ = unbound.f.Close() }()
	client := &dhcpClient{unbound: unbound, bound: bound, mac: ifi.HardwareAddr, xid: randomXID, jitter: randomJitter}
	u := &uplink{rt: rt, ifi: ifi, client: client, say: say, setDNS: writeResolvConf}
	for {
		lease, start := u.acquire()
		if err := u.apply(lease); err != nil {
			say("error: uplink: " + err.Error())
			time.Sleep(10 * time.Second)
			continue
		}
		if addressed != nil {
			addressed(ifi.Name)
			addressed = nil
		}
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
	rt     addrRoutes
	ifi    net.Interface
	client *dhcpClient
	say    func(string)
	setDNS func([]netip.Addr) error // writeResolvConf, or a fake in tests
	// mtu is the MTU that apply last tried to set, 0 before the first. A
	// refused MTU is not tried again until a lease brings another one.
	mtu int
}

// addrRoutes is the part of rtnl that apply and keep use. Tests put a fake
// in its place, to make a netlink call fail.
type addrRoutes interface {
	setMTU(index, mtu int) error
	addAddr(index int, p netip.Prefix) error
	delAddr(index int, p netip.Prefix) error
	addDefaultRoute(index int, gw netip.Addr) error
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
	// Opened before the first check, so a change between the check and the
	// wait is not lost. Without it, the loop polls once a second, as before
	// #161.
	ev, err := openLinkEvents()
	if err != nil {
		say("error: uplink: link events: " + err.Error())
	} else {
		defer ev.close()
	}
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
				say("uplink: " + ifi.Name + " has carrier")
				return ifi
			}
		}
		if !waiting {
			// tests/boot/run.sh waits for this line to plug the cable in.
			say(fmt.Sprintf("uplink: waiting for carrier, pattern %q matches %v", pattern, names))
			waiting = true
		}
		// The limit is a second check in case a message is lost.
		if ev != nil {
			ev.wait(time.Second)
		} else {
			time.Sleep(time.Second)
		}
	}
}

// acquire gets a lease, and tries again until it does. It also returns
// when the attempt that worked began: the lease counts from then (RFC 2131
// section 4.4.1). The wait for an offer doubles from 4 s to 64 s, and the
// client adds a random part to each wait (section 4.1).
func (u *uplink) acquire() (Lease, time.Time) {
	wait := 4 * time.Second
	logged := false
	began := time.Now()
	for {
		start := time.Now()
		lease, err := u.client.Acquire(wait, began)
		if err == nil {
			return lease, start
		}
		if !logged {
			u.say("uplink: dhcp: " + err.Error() + "; trying again")
			logged = true
		}
		// A send fails at once, for example while the link is down. Wait
		// as if no offer came, so PID 1 does not spin.
		time.Sleep(time.Until(start.Add(wait)))
		wait = min(2*wait, 64*time.Second)
	}
}

// keep renews the lease from half its time on. After a failure it tries
// again when half of the time left has passed, but at least a minute later
// (RFC 2131 section 4.4.5). It returns after a NAK, when the lease ends, or
// when the address or route of a renewed lease cannot be set, with the
// address removed. The caller then gets a new lease at once: a renewal that
// is not applied must not leave the uplink without an address or route until
// half of the new lease.
func (u *uplink) keep(lease Lease, start time.Time) {
	for {
		end := start.Add(lease.Duration)
		time.Sleep(time.Until(start.Add(lease.Duration / 2)))
		began := time.Now()
		for {
			sent := time.Now()
			renewed, err := u.client.Renew(lease, 10*time.Second, began)
			if err == nil {
				if renewed.Addr != lease.Addr {
					_ = u.rt.delAddr(u.ifi.Index, lease.Addr) // apply adds the new one
				}
				err := u.apply(renewed)
				if errors.Is(err, errSetDNS) {
					// The address and the route work. Removing them would
					// break the VMs' connections and fix nothing.
					u.say("error: uplink: " + err.Error())
				} else if err != nil {
					// apply may have failed before it added the address,
					// so an error here says nothing new.
					_ = u.rt.delAddr(u.ifi.Index, renewed.Addr)
					u.say("error: uplink: " + err.Error() + "; getting a new lease")
					return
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

// errSetDNS is in apply's error when the address and the route are set, and
// only the DNS servers are not.
var errSetDNS = errors.New("set DNS servers")

// apply sets the MTU, the address, the default route and the DNS servers.
// A refused MTU does not fail the lease: the uplink keeps its old MTU.
func (u *uplink) apply(lease Lease) error {
	if mtu, ok := mtuToSet(lease, u.mtu); ok {
		u.mtu = mtu
		if err := u.rt.setMTU(u.ifi.Index, mtu); err != nil {
			u.say(fmt.Sprintf("error: uplink: set mtu %d: %v; keeping the old mtu", mtu, err))
		}
	}
	if err := u.rt.addAddr(u.ifi.Index, lease.Addr); err != nil {
		return fmt.Errorf("add address %v: %w", lease.Addr, err)
	}
	if lease.Router.IsValid() {
		if err := u.rt.addDefaultRoute(u.ifi.Index, lease.Router); err != nil {
			return fmt.Errorf("add route via %v: %w", lease.Router, err)
		}
	}
	if err := u.setDNS(lease.DNS); err != nil {
		return fmt.Errorf("%w: %w", errSetDNS, err)
	}
	return nil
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

// randomJitter is a random -1 s to +1 s (RFC 2131 section 4.1). It needs
// no secret, so math/rand is enough.
func randomJitter() time.Duration {
	return time.Duration(mrand.Int64N(int64(2*time.Second)+1)) - time.Second
}

func randomXID() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:]) // never fails on Linux (crypto/rand)
	return binary.BigEndian.Uint32(b[:])
}
