//go:build linux

package boot

import (
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// fakeRtnl records each netlink call. It fails addAddr with addErr, and
// setMTU with mtuErr.
type fakeRtnl struct {
	mu     sync.Mutex
	calls  []string
	addErr error
	mtuErr error
}

func (f *fakeRtnl) record(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *fakeRtnl) setMTU(index, mtu int) error {
	f.record(fmt.Sprintf("mtu %d %d", index, mtu))
	return f.mtuErr
}

func (f *fakeRtnl) addAddr(index int, p netip.Prefix) error {
	f.record(fmt.Sprintf("add %d %v", index, p))
	return f.addErr
}

func (f *fakeRtnl) delAddr(index int, p netip.Prefix) error {
	f.record(fmt.Sprintf("del %d %v", index, p))
	return nil
}

func (f *fakeRtnl) addDefaultRoute(index int, gw netip.Addr) error {
	f.record(fmt.Sprintf("route %d %v", index, gw))
	return nil
}

// A renewal that gives a new address, which then cannot be added, counts
// as a failed renewal: keep returns at once, with no address left, so that
// KeepUplink gets a new lease. Before, keep slept until half of the new
// lease, hours with no address on the uplink.
func TestKeepGetsANewLeaseWhenApplyFails(t *testing.T) {
	newAddr := netip.MustParseAddr("10.0.2.16")
	conn := &fakeConn{}
	conn.answer = server(t, func(xid uint32) []byte {
		return serverMsg(dhcpAck, xid, testMAC, newAddr, leaseOpts()...)
	})
	rt := &fakeRtnl{addErr: syscall.ENOMEM}
	u := &uplink{
		rt:     rt,
		ifi:    net.Interface{Index: 2, Name: "eth0"},
		client: newTestClient(conn),
		say:    func(string) {},
	}

	// The lease began half of its time ago, so keep renews at once.
	done := make(chan struct{})
	go func() {
		u.keep(wantLease, time.Now().Add(-wantLease.Duration/2))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("keep did not return after the renewed lease failed to apply")
	}

	want := []string{"del 2 10.0.2.15/24", "add 2 10.0.2.16/24", "del 2 10.0.2.16/24"}
	if !reflect.DeepEqual(rt.calls, want) {
		t.Errorf("netlink calls = %q, want %q", rt.calls, want)
	}
}

// A renewal of the same address whose DNS servers cannot be written, for
// example with a full tmpfs, must not remove the address: the uplink still
// works, and removing it would break the VMs' connections.
func TestKeepLeavesTheAddressWhenOnlyDNSFails(t *testing.T) {
	conn := &fakeConn{}
	conn.answer = server(t, func(xid uint32) []byte {
		return serverMsg(dhcpAck, xid, testMAC, wantLease.Addr.Addr(), leaseOpts()...)
	})
	rt := &fakeRtnl{}
	said := make(chan string, 1)
	u := &uplink{
		rt:     rt,
		ifi:    net.Interface{Index: 2, Name: "eth0"},
		client: newTestClient(conn),
		say:    func(line string) { said <- line },
		setDNS: func([]netip.Addr) error { return syscall.ENOSPC },
	}

	// keep renews at once, then sleeps until half of the new lease, so its
	// goroutine lives until the test program ends.
	go u.keep(wantLease, time.Now().Add(-wantLease.Duration/2))
	select {
	case line := <-said:
		if !strings.Contains(line, syscall.ENOSPC.Error()) {
			t.Errorf("line = %q, want the DNS error", line)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("keep did not report the DNS error")
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	want := []string{"add 2 10.0.2.15/24", "route 2 10.0.2.2"}
	if !reflect.DeepEqual(rt.calls, want) {
		t.Errorf("netlink calls = %q, want %q", rt.calls, want)
	}
}

// The kernel refuses an MTU above the driver's max_mtu. The lease still
// applies, and the same lease does not try that MTU, or print it, again.
func TestApplyKeepsTheLeaseWhenTheMTUIsRefused(t *testing.T) {
	rt := &fakeRtnl{mtuErr: syscall.EINVAL}
	var said []string
	u := &uplink{
		rt:     rt,
		ifi:    net.Interface{Index: 2, Name: "eth0"},
		say:    func(line string) { said = append(said, line) },
		setDNS: func([]netip.Addr) error { return nil },
	}
	lease := wantLease
	lease.MTU = 9000
	for range 2 {
		if err := u.apply(lease); err != nil {
			t.Fatalf("apply: %v", err)
		}
	}
	want := []string{
		"mtu 2 9000", "add 2 10.0.2.15/24", "route 2 10.0.2.2",
		"add 2 10.0.2.15/24", "route 2 10.0.2.2",
	}
	if !reflect.DeepEqual(rt.calls, want) {
		t.Errorf("netlink calls = %q, want %q", rt.calls, want)
	}
	if len(said) != 1 || !strings.Contains(said[0], "set mtu 9000") {
		t.Errorf("lines = %q, want one about mtu 9000", said)
	}
}
