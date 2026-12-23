//go:build linux

package boot

import (
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The test runs in a new network namespace of its own, on its loopback
// interface, so it changes nothing on the machine. It needs root.
func TestNetlinkConfiguresTheUplink(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root for a network namespace")
	}
	// The namespace belongs to this thread. The thread stays locked, so Go
	// ends it with the test instead of reusing it.
	runtime.LockOSThread()
	if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	rt, err := openRtnl()
	if err != nil {
		t.Fatal(err)
	}
	defer rt.close()

	addr := netip.MustParsePrefix("10.9.9.9/24")
	if err := rt.linkUp(lo.Index); err != nil {
		t.Fatalf("link up: %v", err)
	}
	if err := rt.addAddr(lo.Index, addr); err != nil {
		t.Fatalf("add address: %v", err)
	}
	if err := rt.addAddr(lo.Index, addr); err != nil {
		t.Fatalf("add the same address again, as after a renewal: %v", err)
	}
	if err := rt.addDefaultRoute(lo.Index, netip.MustParseAddr("10.9.9.1")); err != nil {
		t.Fatalf("add default route: %v", err)
	}

	lo, _ = net.InterfaceByName("lo")
	if lo.Flags&net.FlagUp == 0 {
		t.Error("lo is not up")
	}
	if !slices.Contains(addrsOf(t, lo), "10.9.9.9/24") {
		t.Errorf("addresses = %v, want 10.9.9.9/24", addrsOf(t, lo))
	}
	// /proc/net/route: the default route is destination 00000000, and the
	// gateway 10.9.9.1 in little-endian hex.
	routes, err := os.ReadFile("/proc/thread-self/net/route")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(routes), "lo\t00000000\t0109090A") {
		t.Errorf("no default route via 10.9.9.1:\n%s", routes)
	}

	if err := rt.delAddr(lo.Index, addr); err != nil {
		t.Fatalf("delete address: %v", err)
	}
	if slices.Contains(addrsOf(t, lo), "10.9.9.9/24") {
		t.Error("the address is still there after delAddr")
	}
}

// A lease with option 26 sets the uplink's MTU. The test runs in a network
// namespace of its own, on its loopback interface, and needs root.
func TestNetlinkSetsTheMTU(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root for a network namespace")
	}
	runtime.LockOSThread()
	if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	rt, err := openRtnl()
	if err != nil {
		t.Fatal(err)
	}
	defer rt.close()

	if err := rt.setMTU(lo.Index, 1460); err != nil {
		t.Fatalf("set mtu 1460: %v", err)
	}
	lo, _ = net.InterfaceByName("lo")
	if lo.MTU != 1460 {
		t.Errorf("mtu = %d, want 1460", lo.MTU)
	}
}

func addrsOf(t *testing.T, ifi *net.Interface) []string {
	t.Helper()
	addrs, err := ifi.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	var s []string
	for _, a := range addrs {
		s = append(s, a.String())
	}
	return s
}

// The wait for carrier wakes as soon as a link changes, instead of on the
// next 1 s poll (#161). It runs in a network namespace of its own, like the
// test above, and needs root.
func TestLinkEventsWakeOnALinkChange(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root for a network namespace")
	}
	runtime.LockOSThread()
	if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	rt, err := openRtnl()
	if err != nil {
		t.Fatal(err)
	}
	defer rt.close()
	ev, err := openLinkEvents()
	if err != nil {
		t.Fatal(err)
	}
	defer ev.close()

	// Nothing changes: the wait ends at its limit, and says so. A signal in
	// the middle, such as the one the Go runtime sends to itself, does not
	// end it.
	tid := syscall.Gettid()
	go func() {
		time.Sleep(50 * time.Millisecond)
		_ = syscall.Tgkill(os.Getpid(), tid, syscall.SIGURG)
	}()
	start := time.Now()
	if ev.wait(200 * time.Millisecond) {
		t.Error("wait reported a change when there was none")
	}
	if d := time.Since(start); d < 150*time.Millisecond {
		t.Errorf("wait returned after %v, before its limit", d)
	}

	// A link goes up: the wait ends at once, long before its limit. The
	// sockets belong to the namespace, so another thread can use them.
	up := make(chan error, 1)
	go func() {
		time.Sleep(100 * time.Millisecond)
		up <- rt.linkUp(lo.Index)
	}()
	start = time.Now()
	if !ev.wait(5 * time.Second) {
		t.Fatal("wait saw no change when lo went up")
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("wait took %v after the link changed", d)
	}
	// The event can come before linkUp has read its answer. rt is not safe
	// for two goroutines at once, so wait for it before rt is used again.
	if err := <-up; err != nil {
		t.Fatalf("link up: %v", err)
	}

	// waitForUplink sets every matching link up on each pass. Setting up a
	// link that is already up must not wake the wait, or PID 1 would spin
	// while it waits for a cable.
	if err := rt.linkUp(lo.Index); err != nil {
		t.Fatal(err)
	}
	if ev.wait(200 * time.Millisecond) {
		t.Error("setting up a link that was already up woke the wait")
	}
}
