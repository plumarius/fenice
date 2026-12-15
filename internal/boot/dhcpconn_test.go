//go:build linux

package boot

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// The packet socket must get the server's replies in the cases where a UDP
// socket does not (docs/research/dhcp-client.md, section 1): with rp_filter
// on, and when the server sends the reply straight to the offered address.
// The client's discover must leave from 0.0.0.0, even when another
// interface has an address.
//
// The test runs in a new network namespace with a veth pair: c is the
// Host's uplink, s is the DHCP server's side. It needs root and the ip
// command.
func TestPacketDHCPGetsEveryReply(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root for a network namespace")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs the ip command")
	}
	// The namespace belongs to this thread, and so do the commands it
	// starts. The thread stays locked, so Go ends it with the test.
	runtime.LockOSThread()
	if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v\n%s", args, err, out)
		}
	}
	run("link", "add", "name", "c", "type", "veth", "peer", "name", "s")
	run("link", "set", "lo", "up")
	run("link", "set", "c", "up")
	run("link", "set", "s", "up")
	run("addr", "add", "10.9.9.1/24", "dev", "s")
	run("addr", "add", "10.8.8.8/32", "dev", "lo") // another interface with an address
	// /proc/sys/net shows the namespace of the thread that opens it.
	for _, conf := range []string{"all", "c"} {
		if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+conf+"/rp_filter", []byte("1"), 0); err != nil {
			t.Fatal(err)
		}
	}
	c, err := net.InterfaceByName("c")
	if err != nil {
		t.Fatal(err)
	}

	server := listenServer(t, "s")
	client, err := listenPacketDHCP(c.Index)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	if err := client.Send([]byte("discover")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 100)
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, from, err := server.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("the server got nothing: %v", err)
	}
	if string(buf[:n]) != "discover" || from != netip.MustParseAddrPort("0.0.0.0:68") {
		t.Errorf("the server got %q from %v, want %q from 0.0.0.0:68", buf[:n], from, "discover")
	}

	// dnsmasq sets an ARP entry for the offered address before it sends to
	// it: the client cannot answer ARP without an address.
	run("neigh", "add", "10.9.9.15", "lladdr", c.HardwareAddr.String(), "dev", "s", "nud", "permanent")
	for _, to := range []string{"255.255.255.255:68", "10.9.9.15:68"} {
		if _, err := server.WriteToUDPAddrPort([]byte("reply to "+to), netip.MustParseAddrPort(to)); err != nil {
			t.Fatal(err)
		}
		got, err := client.Receive(time.Now().Add(5 * time.Second))
		if err != nil {
			t.Fatalf("no reply sent to %s: %v", to, err)
		}
		if string(got) != "reply to "+to {
			t.Errorf("got %q, want %q", got, "reply to "+to)
		}
	}

	// At the deadline, Receive returns the error that dhcpConn promises.
	if _, err := client.Receive(time.Now().Add(50 * time.Millisecond)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("err = %v, want os.ErrDeadlineExceeded", err)
	}
}

// listenServer opens a UDP socket on port 67 of ifname, as a DHCP server
// does.
func listenServer(t *testing.T, ifname string) *net.UDPConn {
	t.Helper()
	lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		var err error
		cerr := rc.Control(func(fd uintptr) {
			err = errors.Join(
				syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1),
				syscall.BindToDevice(int(fd), ifname))
		})
		return errors.Join(cerr, err)
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:67")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	return pc.(*net.UDPConn)
}
