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
