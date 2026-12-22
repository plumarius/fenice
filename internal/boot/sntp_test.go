package boot

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

var testFloor = time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)

// The example reply of docs/research/clock-floor-and-sntp.md: 0xeecb9c78 is
// 2026-12-15 11:01:12 UTC, and the fraction 0x1c28f5c2 is 0.110 s. The NTP
// seconds wrap on 2036-02-07 06:28:16 UTC (RFC 5905 section 6); with a
// floor near that day, the client must pick the right era on both sides.
func TestFromNTP(t *testing.T) {
	wrap := time.Date(2036, 2, 7, 6, 28, 16, 0, time.UTC)
	cases := []struct {
		ts    uint64
		pivot time.Time
		want  time.Time
	}{
		{0xeecb9c78_1c28f5c2, testFloor, time.Date(2026, 12, 15, 11, 1, 12, 110000000, time.UTC)},
		{0xffffffff_00000000, wrap.Add(-time.Hour), wrap.Add(-time.Second)},
		{0x00000001_00000000, wrap.Add(-time.Hour), wrap.Add(time.Second)},
		{0xffffffff_00000000, wrap.Add(time.Hour), wrap.Add(-time.Second)},
	}
	for _, c := range cases {
		if got := fromNTP(c.ts, c.pivot); !got.Equal(c.want) {
			t.Errorf("fromNTP(%#x) = %v, want %v", c.ts, got, c.want)
		}
	}
}

// ntpServer answers each request on loopback with what reply returns, or
// with nothing when it returns nil.
func ntpServer(t *testing.T, reply func(req []byte) []byte) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 100)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if r := reply(buf[:n]); r != nil {
				_, _ = pc.WriteTo(r, from)
			}
		}
	}()
	return netip.MustParseAddrPort(pc.LocalAddr().String())
}

// ntpTime is t as an NTP timestamp: seconds since 1900, and a fraction.
func ntpTime(t time.Time) uint64 {
	sec := uint64(t.Unix() - ntpEpoch)
	frac := uint64(t.Nanosecond()) << 32 / 1e9
	return sec<<32 | frac
}

// goodReply is a reply from a stratum 2 server whose clock is ahead of ours
// by ahead. edit changes it before it is sent.
func goodReply(ahead time.Duration, edit func(b []byte)) func(req []byte) []byte {
	return func(req []byte) []byte {
		b := make([]byte, 48)
		b[0] = 0<<6 | 4<<3 | 4 // LI 0, version 4, mode 4 (server)
		b[1] = 2
		binary.BigEndian.PutUint32(b[4:], 0x021a) // root delay 8 ms
		binary.BigEndian.PutUint32(b[8:], 0x004c) // root dispersion 1 ms
		copy(b[24:32], req[40:48])                // origin = our transmit
		now := ntpTime(time.Now().Add(ahead))
		binary.BigEndian.PutUint64(b[32:], now) // receive
		binary.BigEndian.PutUint64(b[40:], now) // transmit
		if edit != nil {
			edit(b)
		}
		return b
	}
}

func TestSNTPQueryMeasuresTheOffset(t *testing.T) {
	// The reply function runs on the server goroutine. The channel hands
	// the request to the test, so the race detector sees the two ordered.
	reqs := make(chan []byte, 1)
	server := ntpServer(t, func(r []byte) []byte {
		reqs <- append([]byte(nil), r...)
		return goodReply(365*24*time.Hour, nil)(r)
	})
	s, err := sntpQuery(server, testFloor, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	req := <-reqs
	if d := s.offset - 365*24*time.Hour; d < -50*time.Millisecond || d > 50*time.Millisecond {
		t.Errorf("offset = %v, want about one year", s.offset)
	}
	// RFC 4330 section 5: a request is 48 bytes, version 4, mode 3, and
	// every field 0 but the transmit timestamp. That holds random bits, so
	// the request does not tell our clock (docs/research, section 3).
	if len(req) != 48 || req[0] != 0x23 {
		t.Fatalf("request = % x", req)
	}
	for i, b := range req[1:40] {
		if b != 0 {
			t.Fatalf("request byte %d = %#x, want 0", i+1, b)
		}
	}
}

func TestSNTPQueryRejectsBadReplies(t *testing.T) {
	cases := map[string]func(b []byte){
		"leap indicator 3":      func(b []byte) { b[0] |= 3 << 6 },
		"stratum 16":            func(b []byte) { b[1] = 16 },
		"mode 3, not a server":  func(b []byte) { b[0] = b[0]&^7 | 3 },
		"version 0":             func(b []byte) { b[0] &^= 7 << 3 },
		"no transmit time":      func(b []byte) { clear(b[40:48]) },
		"no receive time":       func(b []byte) { clear(b[32:40]) },
		"root dispersion of 2s": func(b []byte) { binary.BigEndian.PutUint32(b[8:], 2<<16) },
		"sent before received": func(b []byte) { // received 4 ms after it sent
			binary.BigEndian.PutUint64(b[32:], binary.BigEndian.Uint64(b[40:])+1<<24)
		},
		"a time before the floor": func(b []byte) {
			old := ntpTime(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC))
			binary.BigEndian.PutUint64(b[32:], old)
			binary.BigEndian.PutUint64(b[40:], old)
		},
	}
	for name, edit := range cases {
		server := ntpServer(t, goodReply(0, edit))
		if s, err := sntpQuery(server, testFloor, time.Second); err == nil {
			t.Errorf("%s: accepted, offset %v", name, s.offset)
		} else if errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("%s: a timeout, want the reply refused", name)
		}
	}
}

// RFC 5905 section 7.4: stratum 0 is a kiss-o'-death, and the reference id
// holds its code.
func TestSNTPQueryReportsAKissOfDeath(t *testing.T) {
	server := ntpServer(t, goodReply(0, func(b []byte) {
		b[1] = 0
		copy(b[12:16], "RATE")
	}))
	_, err := sntpQuery(server, testFloor, time.Second)
	var kiss kissError
	if !errors.As(err, &kiss) || kiss.code != "RATE" {
		t.Errorf("err = %v, want a kiss-o'-death RATE", err)
	}
}

// A reply whose origin is not our transmit time could come from anyone, and
// so could a kiss-o'-death in it (RFC 8633 section 5.4). The client keeps
// waiting for the real reply.
func TestSNTPQueryIgnoresAWrongOrigin(t *testing.T) {
	for name, edit := range map[string]func(b []byte){
		"a reply":         func(b []byte) { b[24]++ },
		"a kiss-o'-death": func(b []byte) { b[24]++; b[1] = 0; copy(b[12:16], "DENY") },
	} {
		server := ntpServer(t, goodReply(0, edit))
		if _, err := sntpQuery(server, testFloor, 200*time.Millisecond); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("%s: err = %v, want a timeout", name, err)
		}
	}
}

// RaiseClockToFloor never moves a clock back, so an RTC far in the future
// stays there. 150 years past the floor, each half of the offset is about
// -150 years, and their sum is below the smallest time.Duration (about -292
// years). The offset must still bring the clock to the server's time.
func TestParseSNTPReplyFarPastTheFloor(t *testing.T) {
	server := testFloor.Add(16 * 24 * time.Hour)
	b := goodReply(0, func(b []byte) {
		binary.BigEndian.PutUint64(b[32:], ntpTime(server))
		binary.BigEndian.PutUint64(b[40:], ntpTime(server))
	})(make([]byte, 48))
	t1 := testFloor.AddDate(150, 0, 0)
	t4 := t1.Add(10 * time.Millisecond)
	s, err := parseSNTPReply(b, t1, t4, testFloor)
	if err != nil {
		t.Fatal(err)
	}
	// The reply took 10 ms, so the server's time at t4 is 5 ms past server.
	if got, want := t4.Add(s.offset), server.Add(5*time.Millisecond); !got.Equal(want) {
		t.Errorf("offset %v sets the clock to %v, want %v", s.offset, got, want)
	}
}

// time.cloudflare.com has two IPv4 addresses, so two samples is the usual
// case. With a clock 150 years past the floor, the sum of the two offsets is
// below the smallest time.Duration.
func TestCombineOffsetsFarPastTheFloor(t *testing.T) {
	const year = 365 * 24 * time.Hour
	a, b := -150*year, -150*year+10*time.Millisecond
	got, err := combineOffsets([]sntpSample{{offset: a}, {offset: b}})
	if err != nil {
		t.Fatal(err)
	}
	if want := a + 5*time.Millisecond; got != want {
		t.Errorf("combineOffsets = %v, want %v", got, want)
	}
}

func TestCombineOffsets(t *testing.T) {
	s := func(offsets ...time.Duration) []sntpSample {
		var list []sntpSample
		for _, o := range offsets {
			list = append(list, sntpSample{offset: o})
		}
		return list
	}
	cases := []struct {
		name    string
		samples []sntpSample
		want    time.Duration
		ok      bool
	}{
		{"none", nil, 0, false},
		{"one", s(5 * time.Second), 5 * time.Second, true},
		{"two that agree", s(2*time.Second, 3*time.Second), 2500 * time.Millisecond, true},
		{"two that disagree", s(2*time.Second, 4*time.Second), 0, false},
		{"the median of three", s(30*time.Hour, 2*time.Second, -time.Second), 2 * time.Second, true},
	}
	for _, c := range cases {
		got, err := combineOffsets(c.samples)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("%s: got %v, %v; want %v, ok=%v", c.name, got, err, c.want, c.ok)
		}
	}
}
