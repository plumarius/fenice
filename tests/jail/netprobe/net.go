package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/plumarius/fenice/tests/jail/internal/pkt"
)

// dialer returns a dialer with timeout t that binds src, port 0, when src
// is valid. The net package does not set SO_REUSEADDR on a socket it
// dials, only on one it listens on.
func dialer(src netip.Addr, port uint16, t time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: t}
	if src.IsValid() || port != 0 {
		d.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(src, port))
	}
	return d
}

// tcpOnce makes one TCP connection to dst and returns what tcp prints.
func tcpOnce(ctx context.Context, src netip.Addr, dst netip.AddrPort, t time.Duration) (string, error) {
	c, err := dialer(src, 0, t).DialContext(ctx, "tcp4", dst.String())
	if err == nil {
		_ = c.Close()
	}
	return connectOutcome(err)
}

// connectOutcome returns the outcome of a TCP connect as tcp and conns
// print it, or the error when a local step failed.
//
// The net package wraps the error of each system call in an
// os.SyscallError with the call's name, and the connect's own result
// comes as one named "connect", both when connect fails at once and when
// SO_ERROR reports it later. Any other named call, such as socket or
// bind, is a local step. Its own timeout is a net.Error with Timeout
// true and no errno.
func connectOutcome(err error) (string, error) {
	if err == nil {
		return "connected", nil
	}
	var se *os.SyscallError
	if errors.As(err, &se) && se.Syscall != "connect" {
		return "", err
	}
	var e syscall.Errno
	if errors.As(err, &e) {
		switch e {
		case syscall.ECONNREFUSED:
			return "refused", nil
		case syscall.EHOSTUNREACH, syscall.ENETUNREACH:
			return "unreachable", nil
		case syscall.ETIMEDOUT:
			return "timeout", nil
		}
		return "error " + pkt.ErrnoName(e), nil
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout", nil
	}
	return "", err
}

// connsOpts is what conns is asked for. timeout and hold are seconds.
type connsOpts struct {
	src      netip.Addr
	dst      netip.AddrPort
	n        int
	timeout  int
	hold     int
	all      bool
	parallel int
}

// conns opens up to o.n connections, o.parallel at a time, prints what
// happened, keeps the open ones for o.hold seconds or until ctx ends, and
// closes them. When a dial fails and o.all is not set, or a local step
// fails, the dials the other workers have under way are cancelled, and
// their results are not counted.
func conns(ctx context.Context, o connsOpts, out io.Writer) error {
	d := dialer(o.src, 0, seconds(o.timeout))
	dctx, cancelDials := context.WithCancel(ctx)
	defer cancelDials()
	var (
		mu    sync.Mutex
		open  []net.Conn
		fails = map[string]int{}
		local error
		next  atomic.Int64
		stop  atomic.Bool
		wg    sync.WaitGroup
	)
	closeAll := func() {
		for _, c := range open {
			_ = c.Close()
		}
	}
	for range o.parallel {
		wg.Go(func() {
			for !stop.Load() && next.Add(1) <= int64(o.n) {
				c, err := d.DialContext(dctx, "tcp4", o.dst.String())
				if err != nil && dctx.Err() != nil && ctx.Err() == nil {
					return // cancelled here, after another worker's failure
				}
				res, err := connectOutcome(err)
				mu.Lock()
				switch {
				case err != nil:
					if local == nil {
						local = err
					}
					stop.Store(true)
					cancelDials()
				case res == "connected":
					open = append(open, c)
				default:
					fails[res]++
					if !o.all {
						stop.Store(true)
						cancelDials()
					}
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if local != nil {
		closeAll()
		return local
	}
	defer closeAll()
	say(out, "opened %d of %d\n", len(open), o.n)
	var errs []string
	for k := range fails {
		if strings.HasPrefix(k, "error ") {
			errs = append(errs, k)
		}
	}
	sort.Strings(errs)
	for _, k := range append([]string{"refused", "timeout", "unreachable"}, errs...) {
		if fails[k] > 0 {
			say(out, "%s %d\n", k, fails[k])
		}
	}
	if o.hold > 0 {
		say(out, "holding %d\n", o.hold)
		select {
		case <-ctx.Done():
		case <-time.After(seconds(o.hold)):
		}
	}
	return nil
}

// udpFlow sends a datagram from src to dst every interval for d, and
// returns how many came back and how many reads and writes failed with
// an errno.
//
// The socket is connected, so Linux reports an ICMP error for dst, such
// as port unreachable, as an errno on the socket: __udp4_lib_err sets sk_err for a connected
// socket (net/ipv4/udp.c lines 1022 to 1029). The next read or write
// returns it once and clears it (sock_error, include/net/sock.h line
// 2516), so each ICMP error is
// counted once, and the flow goes on.
func udpFlow(src, dst netip.AddrPort, interval, d time.Duration) (int64, int64, error) {
	c, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(src), net.UDPAddrFromAddrPort(dst))
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = c.Close() }()
	end := time.Now().Add(d)
	if err := c.SetReadDeadline(end); err != nil {
		return 0, 0, err
	}
	var replies, errs atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			_, err := c.Read(buf)
			var e syscall.Errno
			switch {
			case err == nil:
				replies.Add(1)
			case errors.As(err, &e):
				errs.Add(1)
			default:
				return // the deadline
			}
		}
	}()
	t := time.NewTicker(interval)
	defer t.Stop()
	last := time.NewTimer(time.Until(end))
	defer last.Stop()
	for time.Now().Before(end) {
		if _, err := c.Write(payload); err != nil {
			var e syscall.Errno
			if !errors.As(err, &e) {
				return 0, 0, err
			}
			errs.Add(1)
		}
		select {
		case <-t.C:
		case <-last.C:
		}
	}
	<-done
	return replies.Load(), errs.Load(), nil
}

// udpListen counts the datagrams to a for d and prints the count.
func udpListen(a netip.AddrPort, d time.Duration, out io.Writer) error {
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(a))
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	say(out, "listening\n")
	if err := c.SetReadDeadline(time.Now().Add(d)); err != nil {
		return err
	}
	n := 0
	buf := make([]byte, 65536)
	for {
		if _, _, err := c.ReadFromUDPAddrPort(buf); err != nil {
			var e syscall.Errno
			if errors.As(err, &e) {
				continue
			}
			break // the deadline
		}
		n++
	}
	say(out, "received %d\n", n)
	return nil
}

// serve accepts and holds TCP connections on tcps and echoes datagrams on
// udps until ctx ends. Each connection has its own goroutine, so many
// thousands at once work; the backlog is net.Listen's, which the kernel
// caps at net.core.somaxconn. When serve returns, it closes its sockets
// and the connections it holds.
func serve(ctx context.Context, tcps, udps []netip.AddrPort, out io.Writer) error {
	held := &connSet{m: map[net.Conn]struct{}{}}
	closers := []io.Closer{held}
	defer func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}()
	for _, a := range tcps {
		ln, err := net.Listen("tcp4", a.String())
		if err != nil {
			return err
		}
		closers = append(closers, ln)
		go acceptLoop(ln, held.hold)
	}
	for _, a := range udps {
		pc, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(a))
		if err != nil {
			return err
		}
		closers = append(closers, pc)
		go echo(pc)
	}
	say(out, "serving\n")
	<-ctx.Done()
	return nil
}

// acceptLoop accepts connections on ln until it is closed, and runs
// handle on each in a goroutine of its own. A failed accept, such as
// EMFILE, is tried again a little later.
func acceptLoop(ln net.Listener, handle func(net.Conn)) {
	for {
		c, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		go handle(c)
	}
}

// connSet is the set of connections serve holds. Once it is closed, it
// closes each connection it is given at once, so a connection accepted
// while serve returns is not left open.
type connSet struct {
	mu     sync.Mutex
	m      map[net.Conn]struct{}
	closed bool
}

// hold keeps c until the peer closes it or the set is closed.
func (s *connSet) hold(c net.Conn) {
	defer func() { _ = c.Close() }()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.m[c] = struct{}{}
	s.mu.Unlock()
	_, _ = io.Copy(io.Discard, c)
	s.mu.Lock()
	delete(s.m, c)
	s.mu.Unlock()
}

// Close closes every connection in the set.
func (s *connSet) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for c := range s.m {
		_ = c.Close()
	}
	return nil
}

// echo sends every datagram on pc back to its sender, until pc is
// closed.
func echo(pc *net.UDPConn) {
	buf := make([]byte, 65536)
	for {
		n, from, err := pc.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue
		}
		_, _ = pc.WriteToUDPAddrPort(buf[:n], from)
	}
}
