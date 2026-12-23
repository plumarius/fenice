package dnsworker

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const udpTries = 2

// upstream is the public resolver that the worker asks.
type upstream struct {
	addr  netip.AddrPort
	try   time.Duration // for one try over UDP
	total time.Duration // for the whole question, TCP included
}

// ask sends one question and returns the checked reply. A question that came
// over TCP goes out over TCP at once: the guest most likely saw a truncated
// reply already (RFC 5625 section 4.4.1).
func (u upstream) ask(ctx context.Context, q dnsmessage.Question, viaTCP bool) (answer, error) {
	ctx, cancel := context.WithTimeout(ctx, u.total)
	defer cancel()
	if viaTCP {
		return u.overTCP(ctx, q)
	}
	var err error
	for range udpTries {
		var a answer
		a, err = u.overUDP(ctx, q)
		if err == nil {
			return a, nil
		}
		if errors.Is(err, errTruncated) {
			return u.overTCP(ctx, q)
		}
	}
	return answer{}, err
}

// overUDP makes one try. Each try has a new socket, so the kernel picks a new
// random port, and a new random ID. A forger has to guess both (RFC 5452).
// The socket is connected, so the kernel drops packets from other addresses.
func (u upstream) overUDP(ctx context.Context, q dnsmessage.Question) (answer, error) {
	ctx, cancel := context.WithTimeout(ctx, u.try)
	defer cancel()
	conn, err := u.dial(ctx, "udp4")
	if err != nil {
		return answer{}, err
	}
	defer func() { _ = conn.Close() }()

	id := newID()
	msg, err := buildQuery(id, q)
	if err != nil {
		return answer{}, err
	}
	if _, err := conn.Write(msg); err != nil {
		return answer{}, err
	}
	buf := make([]byte, maxUDP)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return answer{}, err
		}
		// Keep waiting after a packet that does not match. Giving up would
		// let one forged packet break the lookup.
		a, err := parseReply(buf[:n], id, q)
		if !errors.Is(err, errMismatch) {
			return a, err
		}
	}
}

func (u upstream) overTCP(ctx context.Context, q dnsmessage.Question) (answer, error) {
	conn, err := u.dial(ctx, "tcp4")
	if err != nil {
		return answer{}, err
	}
	defer func() { _ = conn.Close() }()

	id := newID()
	msg, err := buildQuery(id, q)
	if err != nil {
		return answer{}, err
	}
	if err := writeTCP(conn, msg); err != nil {
		return answer{}, err
	}
	raw, err := readTCP(conn, maxReply)
	if err != nil {
		return answer{}, err
	}
	return parseReply(raw, id, q)
}

// dial connects, and gives the connection the deadline of ctx.
func (u upstream) dial(ctx context.Context, network string) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, u.addr.String())
	if err != nil {
		return nil, err
	}
	t, _ := ctx.Deadline() // ask always sets one
	return conn, conn.SetDeadline(t)
}

func newID() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:]) // it never returns an error
	return binary.BigEndian.Uint16(b[:])
}

// readTCP reads one message, which has its length in front (RFC 1035 section
// 4.2.2). It refuses a length over limit before it reads or allocates more.
func readTCP(r io.Reader, limit int) ([]byte, error) {
	var head [2]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(head[:]))
	if n > limit {
		return nil, fmt.Errorf("a message of %d bytes, over the limit of %d", n, limit)
	}
	msg := make([]byte, n)
	_, err := io.ReadFull(r, msg)
	return msg, err
}

// writeTCP writes the length and the message in one call, so that they leave
// in one packet when they fit. A message is never over maxTCP: buildReply sees
// to that, and a query is small.
func writeTCP(w io.Writer, msg []byte) error {
	out := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(msg)), uint16(len(msg)))
	_, err := w.Write(append(out, msg...))
	return err
}
