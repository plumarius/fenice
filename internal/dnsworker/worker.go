// Package dnsworker is the DNS forwarder of one VM (ADR 0013). It asks one
// public resolver, checks the reply, and logs every lookup.
//
// It never passes a packet on. Each query goes through four steps, and what
// the worker does not know is left out, because no step copies it:
//
//	guest --> parseQuery --> decide --> upstream.ask --> hasBlockedAddress --> buildReply --> guest
//
// The guest is hostile, and it may own the names it asks for, so the replies
// are hostile too. docs/research/dns-worker-design.md has the reasons.
package dnsworker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// limits keep one VM from using up the Host with DNS.
type limits struct {
	queries     int           // open at once, over UDP and TCP together
	connections int           // open TCP connections
	idle        time.Duration // for a TCP client to send its next query, or read a reply
	try, total  time.Duration // see upstream
}

// A client such as glibc waits 5 s, so total is a little less: the guest gets
// an error, not silence.
var defaultLimits = limits{
	queries:     64,
	connections: 16,
	idle:        5 * time.Second,
	try:         2 * time.Second,
	total:       4500 * time.Millisecond,
}

// Config is what a worker needs. The sockets are already bound to the VM's
// gateway: the worker has no right to open port 53 itself.
type Config struct {
	VM       int // the VM's short id (ADR 0014), for the log
	UDP      net.PacketConn
	TCP      net.Listener
	Upstream netip.AddrPort
	Log      io.Writer // one JSON object per line
}

type worker struct {
	upstream upstream
	limits   limits
	log      *trafficLog
	queries  chan struct{} // holds one element per open query
	conns    chan struct{} // holds one element per open TCP connection
}

func newWorker(vm int, addr netip.AddrPort, l limits) *worker {
	return &worker{
		upstream: upstream{addr: addr, try: l.try, total: l.total},
		limits:   l,
		log:      newTrafficLog(vm),
		queries:  make(chan struct{}, l.queries),
		conns:    make(chan struct{}, l.connections),
	}
}

// Run serves DNS until ctx ends or a socket fails. It closes the sockets. Queries that are open at the end get no answer.
func Run(ctx context.Context, c Config) error {
	return newWorker(c.VM, c.Upstream, defaultLimits).run(ctx, c)
}

func (w *worker) run(ctx context.Context, c Config) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	failed := make(chan error, 2)
	go func() { failed <- w.serveUDP(ctx, c.UDP) }()
	go func() { failed <- w.serveTCP(ctx, c.TCP) }()
	go w.log.write(ctx, c.Log)

	var err error
	select {
	case <-ctx.Done():
	case err = <-failed:
	}
	return errors.Join(err, c.UDP.Close(), c.TCP.Close())
}

func (w *worker) serveUDP(ctx context.Context, conn net.PacketConn) error {
	buf := make([]byte, maxUDP+1) // one more byte shows a query that is too long
	for {
		n, guest, err := conn.ReadFrom(buf)
		if err != nil {
			return fmt.Errorf("read a DNS query: %w", err)
		}
		if n > maxUDP || !take(w.queries) {
			w.log.queries.Add(1)
			continue
		}
		raw := append([]byte(nil), buf[:n]...)
		go func() {
			defer release(w.queries)
			if out := w.handle(ctx, raw, false); out != nil {
				// A guest that is gone is no error of the worker.
				_, _ = conn.WriteTo(out, guest)
			}
		}()
	}
}

func (w *worker) serveTCP(ctx context.Context, l net.Listener) error {
	for {
		conn, err := l.Accept()
		if err != nil {
			return fmt.Errorf("accept a DNS connection: %w", err)
		}
		if !take(w.conns) {
			w.log.connections.Add(1)
			_ = conn.Close()
			continue
		}
		go func() {
			defer release(w.conns)
			defer func() { _ = conn.Close() }()
			w.serveConn(ctx, conn)
		}()
	}
}

// serveConn answers the queries of one TCP connection, one at a time. It
// returns when the guest closes it, is too slow, or breaks a rule.
func (w *worker) serveConn(ctx context.Context, conn net.Conn) {
	for {
		_ = conn.SetDeadline(time.Now().Add(w.limits.idle))
		raw, err := readTCP(conn, maxUDP)
		if err != nil {
			return
		}
		if !take(w.queries) {
			w.log.queries.Add(1)
			return
		}
		out := w.handle(ctx, raw, true)
		release(w.queries)
		_ = conn.SetDeadline(time.Now().Add(w.limits.idle))
		if out == nil || writeTCP(conn, out) != nil {
			return
		}
	}
}

// handle turns one message from the guest into the reply. It returns nil when
// the guest gets none.
func (w *worker) handle(ctx context.Context, raw []byte, viaTCP bool) []byte {
	q, code, ok := parseQuery(raw)
	if !ok {
		return nil
	}
	v, r := malformed, reply{answer: answer{code: code}}
	if code == dnsmessage.RCodeSuccess {
		v, r = w.resolve(ctx, *q.question, viaTCP)
	}
	w.log.add(q, v)

	limit := q.udpSize
	if viaTCP {
		limit = maxTCP
	}
	out, err := buildReply(q, r, limit)
	if err != nil {
		return nil
	}
	return out
}

// resolve decides on a question, and asks upstream when the policy says so.
func (w *worker) resolve(ctx context.Context, q dnsmessage.Question, viaTCP bool) (verdict, reply) {
	switch v := decide(q.Type, q.Class); v {
	case noData:
		return v, reply{}
	case refused:
		return v, reply{answer: answer{code: dnsmessage.RCodeRefused}}
	}
	a, err := w.upstream.ask(ctx, q, viaTCP)
	if err != nil {
		return failed, reply{answer: answer{code: dnsmessage.RCodeServerFailure}}
	}
	if hasBlockedAddress(a.records) {
		return blocked, reply{blocked: true}
	}
	return forward, reply{answer: a}
}

// take puts an element in slots, and reports false when it is full.
func take(slots chan struct{}) bool {
	select {
	case slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func release(slots chan struct{}) { <-slots }
