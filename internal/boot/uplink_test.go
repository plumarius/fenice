//go:build linux

package boot

import (
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"syscall"
	"testing"
	"time"
)

// fakeRtnl records each netlink call, and fails addAddr with addErr.
type fakeRtnl struct {
	mu     sync.Mutex
	calls  []string
	addErr error
}

func (f *fakeRtnl) record(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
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
