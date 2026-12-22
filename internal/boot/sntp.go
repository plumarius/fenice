package boot

// An SNTP client (RFC 4330, with the checks of RFC 5905 and RFC 8633). It
// measures how far the clock is off; clock.go sets it. This file has no
// build tag, so its tests also run on the Mac. The design and its sources
// are in docs/research/clock-floor-and-sntp.md.

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"
)

// ntpEpoch is 1900-01-01 in Unix seconds.
const ntpEpoch = -2208988800

// An sntpSample is one server's answer.
type sntpSample struct {
	offset time.Duration // add this to the clock
}

// A kissError is a kiss-o'-death: the server asks the client to back off
// (RATE) or to stop asking it (DENY, RSTR). RFC 5905 section 7.4.
type kissError struct{ code string }

func (k kissError) Error() string { return "kiss-o'-death " + k.code }

// stop says whether the client must never ask this server again.
func (k kissError) stop() bool { return k.code == "DENY" || k.code == "RSTR" }

// sntpQuery asks server for the time once and waits up to timeout.
//
// The socket is connected, so the kernel drops packets from any other
// address and port, and the source port is random (RFC 9109). The
// transmit timestamp holds 64 random bits instead of our clock. The server
// copies them to the origin field, so a reply with other bits is not an
// answer to us and is skipped.
func sntpQuery(server netip.AddrPort, floor time.Time, timeout time.Duration) (sntpSample, error) {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(server))
	if err != nil {
		return sntpSample{}, err
	}
	defer func() { _ = conn.Close() }() // nothing is lost: it only read

	req := make([]byte, 48)
	req[0] = 4<<3 | 3            // version 4, mode 3 (client)
	_, _ = rand.Read(req[40:48]) // never fails on Linux (crypto/rand)
	t1 := time.Now()
	if _, err := conn.Write(req); err != nil {
		return sntpSample{}, err
	}
	if err := conn.SetReadDeadline(t1.Add(timeout)); err != nil {
		return sntpSample{}, err
	}
	buf := make([]byte, 100)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return sntpSample{}, err
		}
		t4 := time.Now()
		if n < 48 || !bytes.Equal(buf[24:32], req[40:48]) {
			continue
		}
		return parseSNTPReply(buf[:n], t1, t4, floor)
	}
}

// parseSNTPReply checks a reply in the order of the research's table, and
// computes the offset and the delay (RFC 4330 section 5). t1 and t4 are
// our send and receive times.
func parseSNTPReply(b []byte, t1, t4 time.Time, floor time.Time) (sntpSample, error) {
	li, version, mode := b[0]>>6, b[0]>>3&7, b[0]&7
	stratum := b[1]
	switch {
	case mode != 4 || version < 3 || version > 4:
		return sntpSample{}, fmt.Errorf("mode %d version %d, not an NTP server", mode, version)
	case stratum == 0:
		return sntpSample{}, kissError{code: string(bytes.TrimRight(b[12:16], "\x00"))}
	case li == 3 || stratum >= 16:
		return sntpSample{}, errors.New("the server is not synchronized")
	}
	rx, tx := binary.BigEndian.Uint64(b[32:]), binary.BigEndian.Uint64(b[40:])
	if rx == 0 || tx == 0 {
		return sntpSample{}, errors.New("a time stamp is 0")
	}
	// The root distance: how far the server may be from true time.
	rootDelay := time.Duration(binary.BigEndian.Uint32(b[4:])) * time.Second >> 16
	rootDisp := time.Duration(binary.BigEndian.Uint32(b[8:])) * time.Second >> 16
	if rootDelay/2+rootDisp > time.Second {
		return sntpSample{}, fmt.Errorf("root distance %v, over 1s", rootDelay/2+rootDisp)
	}

	t2, t3 := fromNTP(rx, floor), fromNTP(tx, floor)
	// t4 as t1's wall time plus the time that passed on the monotonic
	// clock: if the clock is stepped between the two, the result holds.
	elapsed := t4.Sub(t1)
	t1 = t1.Round(0)
	t4 = t1.Add(elapsed)
	delay := elapsed - t3.Sub(t2)
	switch {
	case t3.Before(t2) || delay < 0:
		return sntpSample{}, errors.New("the server sent before it received")
	case t3.Before(floor):
		return sntpSample{}, fmt.Errorf("the server's time %v is before the floor", t3.UTC())
	}
	// Each half is halved before the sum: t1 and t4 come from our clock,
	// which may be far past the floor, and the sum of two Subs of over 146
	// years each would overflow a Duration. Halving first loses at most 1 ns.
	return sntpSample{offset: t2.Sub(t1)/2 + t3.Sub(t4)/2}, nil
}

// fromNTP converts an NTP timestamp (seconds since 1900, and a fraction)
// to a time. The seconds wrap every 136 years, the first time in 2036; the
// era is the one that puts the time within 68 years of pivot.
func fromNTP(ts uint64, pivot time.Time) time.Time {
	sec, frac := uint32(ts>>32), uint32(ts)
	pivotNTP := uint32(pivot.Unix() - ntpEpoch) // wraps on purpose
	unix := pivot.Unix() + int64(int32(sec-pivotNTP))
	return time.Unix(unix, int64((uint64(frac)*1e9+1<<31)>>32)) // rounded to the nanosecond
}

// combineOffsets picks one offset from the samples: the only one, the mean
// of two that agree within 1 s, or the median of three. One broken server
// cannot move the clock then; an attacker on the path still can.
func combineOffsets(samples []sntpSample) (time.Duration, error) {
	offsets := make([]time.Duration, len(samples))
	for i, s := range samples {
		offsets[i] = s.offset
	}
	slices.Sort(offsets)
	switch len(offsets) {
	case 0:
		return 0, errors.New("no server answered")
	case 1:
		return offsets[0], nil
	case 2:
		if offsets[1]-offsets[0] > time.Second {
			return 0, fmt.Errorf("the servers disagree: %v and %v", offsets[0], offsets[1])
		}
		// Not (a + b) / 2: with a clock far past the floor, the sum of the
		// two offsets would overflow a Duration.
		return offsets[0] + (offsets[1]-offsets[0])/2, nil
	}
	return offsets[len(offsets)/2], nil
}
