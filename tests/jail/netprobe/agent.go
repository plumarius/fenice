package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The longest command line the agent reads, with its newline, and how
// long it waits for it.
const (
	maxLine  = 4096
	lineWait = 5 * time.Second
)

// How long call waits for the agent to accept.
const connectWait = 5 * time.Second

// The line the agent ends every answer with.
var statusLine = regexp.MustCompile(`^netprobe-status (\d+)$`)

// agent listens on a and runs one command for each connection, until ctx
// ends.
func agent(ctx context.Context, a netip.AddrPort, out io.Writer) error {
	ln, err := net.Listen("tcp4", a.String())
	if err != nil {
		return err
	}
	say(out, "agent listening on %s\n", ln.Addr())
	return agentOn(ctx, ln)
}

// agentOn is agent on a listener that is already open; the tests give it
// one on a free port. It closes ln.
func agentOn(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	acceptLoop(ln, func(c net.Conn) { answer(ctx, c) })
	return nil
}

// answer reads one command line from c, runs the command with c as its
// stdout and stderr, and ends with its exit status. The command runs in
// this process, from the fixed list of dispatch; no shell sees the line.
//
// The command gets a context of its own, which ends when ctx ends or when
// the caller closes c. call sends nothing after the line, so the next
// read on c returns only on EOF or an error: then a call that is killed
// stops its command at once, such as conns -hold, and frees its sockets.
func answer(ctx context.Context, c net.Conn) {
	defer func() { _ = c.Close() }()
	_ = c.SetReadDeadline(time.Now().Add(lineWait))
	r := bufio.NewReaderSize(c, maxLine)
	line, err := r.ReadSlice('\n')
	if err != nil {
		say(c, "netprobe: no command line within %d bytes and %v: %v\nnetprobe-status 2\n", maxLine, lineWait, err)
		return
	}
	args := strings.Fields(string(line))
	_ = c.SetReadDeadline(time.Time{})
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		defer cancel()
		_, _ = io.Copy(io.Discard, r)
	}()
	status := dispatch(cctx, args, c, c, true)
	say(c, "netprobe-status %d\n", status)
}

// callOpts is what call is asked for: the agent at dst, from src (when
// valid) and a port from lo to hi, the command line, and how long to
// wait in total.
type callOpts struct {
	src    netip.Addr
	lo, hi uint16
	dst    netip.AddrPort
	line   string
	wait   time.Duration
}

// call runs a command line on the agent at o.dst, prints the agent's
// output but its status line, and returns the status as an exitStatus.
func call(o callOpts, out io.Writer) error {
	deadline := time.Now().Add(o.wait)
	c, err := dialFrom(o)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if err := c.SetDeadline(deadline); err != nil {
		return err
	}
	if _, err := io.WriteString(c, o.line+"\n"); err != nil {
		return fmt.Errorf("send to %v: %w", o.dst, err)
	}
	status := -1
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		if text := strings.TrimSuffix(line, "\n"); text != "" || err == nil {
			if m := statusLine.FindStringSubmatch(text); m != nil {
				status, _ = strconv.Atoi(m[1])
			} else {
				say(out, "%s\n", text)
			}
		}
		if err != nil {
			break
		}
	}
	if status < 0 {
		return fmt.Errorf("no status from %v", o.dst)
	}
	return exitStatus(status)
}

// dialFrom connects to o.dst from a port from o.lo to o.hi: it starts at
// a random one, and takes the next, wrapping, while the port is taken
// (EADDRINUSE from bind, or EADDRNOTAVAIL from connect when the same
// four addresses and ports are still in use).
//
// The port is bound explicitly, with SO_REUSEADDR off, which net.Dialer
// does not set. The VM namespace reserves the forward range in
// net.ipv4.ip_local_reserved_ports, so the kernel never picks one of
// these ports by itself; only an explicit bind gets one.
func dialFrom(o callOpts) (net.Conn, error) {
	size := int(o.hi) - int(o.lo) + 1
	start := rand.IntN(size)
	var err error
	for i := range size {
		p := o.lo + uint16((start+i)%size)
		var c net.Conn
		c, err = dialer(o.src, p, connectWait).Dial("tcp4", o.dst.String())
		if err == nil {
			return c, nil
		}
		if !errors.Is(err, syscall.EADDRINUSE) && !errors.Is(err, syscall.EADDRNOTAVAIL) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("no free port from %d to %d: %w", o.lo, o.hi, err)
}
