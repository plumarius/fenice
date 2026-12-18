package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRefusesBadUsage(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"nope"},
		{"hello", "x"},
		{"tcp"},
		{"tcp", "1.1.1.1"},
		{"tcp", "1.1.1.1", "0"},
		{"tcp", "1.1.1.1", "65536"},
		{"tcp", "fd00::1", "80"},
		{"tcp", "-t", "0", "1.1.1.1", "80"},
		{"tcp", "-t", "1.5", "1.1.1.1", "80"},
		{"tcp", "-src", "10.0.0", "1.1.1.1", "80"},
		{"tcp", "1.1.1.1", "80", "x"},
		{"ping"},
		{"ping", "::1"},
		{"ping", "-t", "-1", "1.1.1.1"},
		{"conns", "1.1.1.1", "80"},
		{"conns", "1.1.1.1", "80", "0"},
		{"conns", "-parallel", "0", "1.1.1.1", "80", "3"},
		{"conns", "-hold", "-1", "1.1.1.1", "80", "3"},
		{"conns", "-src", "::1", "1.1.1.1", "80", "3"},
		{"udpflow", "1.1.1.1", "53", "1"},
		{"udpflow", "-sport", "65536", "1.1.1.1", "53", "1"},
		{"udpflow", "-sport", "5000", "-every", "0", "1.1.1.1", "53", "1"},
		{"udpflow", "-sport", "5000", "1.1.1.1", "53", "0"},
		{"udpflow", "-sport", "5000", "-src", "x", "1.1.1.1", "53", "1"},
		{"udplisten", "0.0.0.0", "53"},
		{"udplisten", "0.0.0.0", "0", "1"},
		{"udplisten", "::", "53", "1"},
		{"serve"},
		{"serve", "x"},
		{"serve", "-tcp", "1.1.1.1"},
		{"serve", "-tcp", "0.0.0.0:0"},
		{"serve", "-udp", "[::1]:53"},
		{"raw"},
		{"raw", "nope", "1.1.1.1", "2.2.2.2", "53"},
		{"raw", "udp", "1.1.1.1", "2.2.2.2"},
		{"raw", "frags", "1.1.1.1", "2.2.2.2", "0"},
		{"raw", "syn", "1.1.1.1", "::1", "80"},
		{"raw", "gre", "1.1.1.1", "2.2.2.2", "53"},
		{"raw", "icmperr", "1.1.1.1", "2.2.2.2", "3.3.3.3", "0", "4.4.4.4", "53"},
		{"raw", "icmperr", "1.1.1.1", "2.2.2.2", "3.3.3.3", "5000", "4.4.4.4"},
		{"gre"},
		{"gre", "x"},
		{"gre", "-t", "0", "1.1.1.1"},
		{"arp", "5", "1.1.1.1"},
		{"arp", "-dev", "eth0", "60001", "1.1.1.1"},
		{"arp", "-dev", "eth0", "0", "1.1.1.1"},
		{"arp", "-dev", "../eth0", "5", "1.1.1.1"},
		{"arp", "-dev", "eth0", "5", "::1"},
		{"nflog"},
		{"nflog", "65536"},
		{"nflog", "-t", "0", "1"},
		{"agent", "x"},
		{"agent", "-listen", "0.0.0.0"},
		{"agent", "-listen", "0.0.0.0:0"},
		{"call"},
		{"call", "127.0.0.1:7000"},
		{"call", "127.0.0.1", "hello"},
		{"call", "-ports", "2-1", "127.0.0.1:7000", "hello"},
		{"call", "-ports", "40000", "127.0.0.1:7000", "hello"},
		{"call", "-from", "::1", "127.0.0.1:7000", "hello"},
		{"call", "127.0.0.1:7000", "hello", "a\nb"},
	} {
		var out, errOut bytes.Buffer
		if got := run(args, &out, &errOut); got != 2 {
			t.Errorf("%q: exit %d, want 2; stderr %q", args, got, errOut.String())
		}
		if !strings.Contains(errOut.String(), "usage:\n  netprobe hello") {
			t.Errorf("%q: no usage in %q", args, errOut.String())
		}
		if out.Len() != 0 {
			t.Errorf("%q: wrote %q to stdout", args, out.String())
		}
	}
}

func TestConnectOutcome(t *testing.T) {
	dial := func(call string, e syscall.Errno) error {
		return &net.OpError{Op: "dial", Net: "tcp4", Err: os.NewSyscallError(call, e)}
	}
	for _, c := range []struct {
		err  error
		want string
	}{
		{nil, "connected"},
		{dial("connect", syscall.ECONNREFUSED), "refused"},
		{dial("connect", syscall.EHOSTUNREACH), "unreachable"},
		{dial("connect", syscall.ENETUNREACH), "unreachable"},
		{dial("connect", syscall.ETIMEDOUT), "timeout"},
		{dial("connect", syscall.EPERM), "error EPERM"},
		{dial("connect", syscall.Errno(250)), "error errno 250"},
		{&net.OpError{Op: "dial", Net: "tcp4", Err: os.ErrDeadlineExceeded}, "timeout"},
	} {
		got, err := connectOutcome(c.err)
		if err != nil || got != c.want {
			t.Errorf("%v: %q, %v; want %q", c.err, got, err, c.want)
		}
	}
	// A failed bind or socket is a local step, not an outcome.
	for _, call := range []string{"bind", "socket"} {
		if got, err := connectOutcome(dial(call, syscall.EADDRNOTAVAIL)); err == nil {
			t.Errorf("%s failed: outcome %q, want an error", call, got)
		}
	}
}

// startAgent runs the agent on a free port of 127.0.0.1 for the test, and
// returns its address.
func startAgent(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = agentOn(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return ln.Addr().String()
}

// callAgent runs call to the agent at addr with args, and returns its
// stdout, its stderr and its exit status.
func callAgent(t *testing.T, addr string, args ...string) (string, string, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	status := run(append([]string{"call", "-t", "20", "-from", "127.0.0.1", addr}, args...), &out, &errOut)
	return out.String(), errOut.String(), status
}

// freePort returns a port of 127.0.0.1 that was free a moment ago.
func freePort(t *testing.T, network string) string {
	t.Helper()
	var a net.Addr
	switch network {
	case "tcp":
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		a = ln.Addr()
		_ = ln.Close()
	case "udp":
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		a = pc.LocalAddr()
		_ = pc.Close()
	}
	_, p, _ := net.SplitHostPort(a.String())
	return p
}

// listen accepts TCP connections on a free port of 127.0.0.1 and holds
// them until the test ends; it returns the port.
func listen(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go acceptLoop(ln, func(c net.Conn) {
		_, _ = io.Copy(io.Discard, c)
		_ = c.Close()
	})
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	return p
}

// listenAndCount is listen that also sends on the channel it returns each
// time a connection it holds ends, so a test sees the server side close.
func listenAndCount(t *testing.T) (string, <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	closed := make(chan struct{}, 64)
	go acceptLoop(ln, func(c net.Conn) {
		_, _ = io.Copy(io.Discard, c)
		_ = c.Close()
		closed <- struct{}{}
	})
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	return p, closed
}

func TestAgentHello(t *testing.T) {
	out, errOut, status := callAgent(t, startAgent(t), "hello")
	if out != "netprobe ready\n" || errOut != "" || status != 0 {
		t.Errorf("hello: %q, %q, exit %d; want netprobe ready, exit 0", out, errOut, status)
	}
}

func TestAgentRefuses(t *testing.T) {
	addr := startAgent(t)
	for cmd, want := range map[string]string{
		"agent": "netprobe: the agent does not run agent\n",
		"call":  "netprobe: the agent does not run call\n",
		"serve": "netprobe: the agent does not run serve\n",
		"nflog": "netprobe: the agent does not run nflog\n",
		"nope":  "netprobe: nope: no command \"nope\"\n",
		"sh":    "netprobe: sh: no command \"sh\"\n",
	} {
		out, _, status := callAgent(t, addr, cmd, "-c", "true")
		if !strings.HasPrefix(out, want) || status != 2 {
			t.Errorf("%s: %q, exit %d; want %q, exit 2", cmd, out, status, want)
		}
	}
	// Bad usage of a command it runs is refused the same way.
	out, _, status := callAgent(t, addr, "tcp", "127.0.0.1")
	if !strings.Contains(out, "usage:") || status != 2 {
		t.Errorf("tcp with one argument: %q, exit %d; want the usage, exit 2", out, status)
	}
}

func TestAgentTCP(t *testing.T) {
	addr := startAgent(t)
	out, _, status := callAgent(t, addr, "tcp", "127.0.0.1", freePort(t, "tcp"))
	if out != "refused\n" || status != 0 {
		t.Errorf("tcp to a closed port: %q, exit %d; want refused, exit 0", out, status)
	}
	out, _, status = callAgent(t, addr, "tcp", "-src", "127.0.0.1", "127.0.0.1", listen(t))
	if out != "connected\n" || status != 0 {
		t.Errorf("tcp to a listener: %q, exit %d; want connected, exit 0", out, status)
	}
}

func TestAgentConns(t *testing.T) {
	addr := startAgent(t)
	out, _, status := callAgent(t, addr, "conns", "127.0.0.1", listen(t), "3")
	if out != "opened 3 of 3\n" || status != 0 {
		t.Errorf("conns to a listener: %q, exit %d; want opened 3 of 3", out, status)
	}
	out, _, status = callAgent(t, addr, "conns", "-all", "-parallel", "2", "127.0.0.1", freePort(t, "tcp"), "3")
	if out != "opened 0 of 3\nrefused 3\n" || status != 0 {
		t.Errorf("conns -all to a closed port: %q, exit %d; want opened 0 of 3, refused 3", out, status)
	}
	out, _, status = callAgent(t, addr, "conns", "127.0.0.1", freePort(t, "tcp"), "3")
	if out != "opened 0 of 3\nrefused 1\n" || status != 0 {
		t.Errorf("conns to a closed port: %q, exit %d; want it to stop at the first failure", out, status)
	}
	out, _, status = callAgent(t, addr, "conns", "-hold", "1", "127.0.0.1", listen(t), "2")
	if out != "opened 2 of 2\nholding 1\n" || status != 0 {
		t.Errorf("conns -hold 1: %q, exit %d; want opened 2 of 2, holding 1", out, status)
	}
}

// A call that is killed during conns -hold closes its connection to the
// agent; the agent then stops the command and closes the connections it
// held, long before the hold ends.
func TestAgentStopsCommandWhenCallerCloses(t *testing.T) {
	addr := startAgent(t)
	p, closed := listenAndCount(t)
	c, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := io.WriteString(c, "conns -hold 30 127.0.0.1 "+p+" 3\n"); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(c)
	for _, want := range []string{"opened 3 of 3\n", "holding 30\n"} {
		if line, err := r.ReadString('\n'); line != want {
			t.Fatalf("conns: %q, %v; want %q", line, err, want)
		}
	}
	_ = c.Close()
	deadline := time.After(2 * time.Second)
	for i := range 3 {
		select {
		case <-closed:
		case <-deadline:
			t.Fatalf("%d of 3 connections closed within 2 s of the caller's close", i)
		}
	}
}

func TestAgentUDPFlow(t *testing.T) {
	addr := startAgent(t)
	p, err := strconv.ParseUint(freePort(t, "udp"), 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serving := make(chan error, 1)
	pr, pw := io.Pipe()
	go func() {
		serving <- serve(ctx, nil, []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(p))}, pw)
	}()
	// serve prints serving once the socket is bound; a datagram sent
	// before that would be refused.
	if line, err := bufio.NewReader(pr).ReadString('\n'); line != "serving\n" {
		t.Fatalf("serve: %q, %v; want serving", line, err)
	}
	out, _, status := callAgent(t, addr, "udpflow", "-src", "127.0.0.1", "-sport", freePort(t, "udp"), "-every", "50",
		"127.0.0.1", strconv.Itoa(int(p)), "1")
	m := regexp.MustCompile(`^replies (\d+) errors (\d+)\n$`).FindStringSubmatch(out)
	if m == nil || m[1] == "0" || m[2] != "0" || status != 0 {
		t.Errorf("udpflow to an echo: %q, exit %d; want replies above 0, errors 0", out, status)
	}
	cancel()
	if err := <-serving; err != nil {
		t.Errorf("serve: %v", err)
	}
}

func TestCallExitStatusFollowsStatusLine(t *testing.T) {
	addr := startAgent(t)
	_, _, status := callAgent(t, addr, "hello")
	if status != 0 {
		t.Errorf("hello: exit %d, want 0", status)
	}
	_, _, status = callAgent(t, addr, "nope")
	if status != 2 {
		t.Errorf("nope: exit %d, want 2", status)
	}
	for answer, want := range map[string]struct {
		out    string
		status int
	}{
		"one\ntwo\nnetprobe-status 7\n": {"one\ntwo\n", 7},
		"netprobe-status 0\n":           {"", 0},
		"netprobe-status 1\n":           {"", 1},
		"partial":                       {"partial\n", 1},
	} {
		fake := fakeAgent(t, answer)
		out, errOut, status := callAgent(t, fake, "hello")
		if out != want.out || status != want.status {
			t.Errorf("answer %q: %q, exit %d; want %q, exit %d", answer, out, status, want.out, want.status)
		}
		if answer == "partial" && errOut != "netprobe: no status from "+fake+"\n" {
			t.Errorf("answer %q: stderr %q, want no status", answer, errOut)
		}
	}
}

// fakeAgent answers each connection on a free port of 127.0.0.1 with
// answer, after the command line, and returns its address.
func fakeAgent(t *testing.T, answer string) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, maxLine)
			_, _ = c.Read(buf)
			_, _ = io.WriteString(c, answer)
			_ = c.Close()
		}
	}()
	return ln.Addr().String()
}
