package dnsworker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// resolver is a public resolver for the tests, on loopback, over UDP and TCP.
// answer returns the messages to send back; over TCP only the first is sent.
type resolver struct {
	addr     netip.AddrPort
	udp, tcp atomic.Int32 // queries seen
}

func startResolver(t *testing.T, answer func(q dnsmessage.Message, tcp bool) []dnsmessage.Message) *resolver {
	t.Helper()
	u, l := listen(t)
	r := &resolver{addr: u.LocalAddr().(*net.UDPAddr).AddrPort()}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := u.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			r.udp.Add(1)
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil {
				continue
			}
			for _, m := range answer(q, false) {
				b, _ := m.Pack()
				_, _ = u.WriteToUDPAddrPort(b, from)
			}
		}
	}()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			r.tcp.Add(1)
			raw, _ := readTCP(conn, maxTCP)
			var q dnsmessage.Message
			if q.Unpack(raw) == nil {
				for _, m := range answer(q, true)[:1] {
					b, _ := m.Pack()
					_ = writeTCP(conn, b)
				}
			}
			_ = conn.Close()
		}
	}()
	return r
}

// listen opens a UDP and a TCP socket on the same loopback port.
func listen(t testing.TB) (*net.UDPConn, net.Listener) {
	t.Helper()
	for range 200 {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: l.Addr().(*net.TCPAddr).Port})
		if err != nil {
			_ = l.Close() // the port is taken for UDP
			continue
		}
		t.Cleanup(func() { _ = u.Close(); _ = l.Close() })
		return u, l
	}
	t.Fatal("no port is free for both UDP and TCP")
	return nil, nil
}

func respond(q dnsmessage.Message, answers ...dnsmessage.Resource) []dnsmessage.Message {
	return []dnsmessage.Message{{
		Header:    dnsmessage.Header{ID: q.ID, Response: true, RecursionAvailable: true},
		Questions: q.Questions,
		Answers:   answers,
	}}
}

// guest talks to a running worker.
type guest struct {
	t    testing.TB
	addr string
	w    *worker
}

func startWorker(t *testing.T, upstream netip.AddrPort, l limits, log io.Writer) guest {
	t.Helper()
	w := newWorker(3, upstream, l)
	udp, tcp := listen(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.run(ctx, Config{VM: 3, UDP: udp, TCP: tcp, Log: log}) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("the worker stopped: %v", err)
		}
	})
	return guest{t: t, addr: tcp.Addr().String(), w: w}
}

func (g guest) dial(network string) net.Conn {
	g.t.Helper()
	conn, err := net.Dial(network, g.addr)
	if err != nil {
		g.t.Fatal(err)
	}
	g.t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	return conn
}

func (g guest) udp(q dnsmessage.Question, size int) dnsmessage.Message {
	g.t.Helper()
	conn := g.dial("udp4")
	if _, err := conn.Write(ask(g.t, q, size)); err != nil {
		g.t.Fatal(err)
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		g.t.Fatalf("no reply to %v: %v", q, err)
	}
	return unpack(g.t, buf[:n])
}

func (g guest) tcp(q dnsmessage.Question) dnsmessage.Message {
	g.t.Helper()
	conn := g.dial("tcp4")
	if err := writeTCP(conn, ask(g.t, q, 0)); err != nil {
		g.t.Fatal(err)
	}
	raw, err := readTCP(conn, maxTCP)
	if err != nil {
		g.t.Fatalf("no reply to %v: %v", q, err)
	}
	return unpack(g.t, raw)
}

var public = [4]byte{93, 184, 216, 34}

func TestForwardsAnAnswer(t *testing.T) {
	up := startResolver(t, func(q dnsmessage.Message, _ bool) []dnsmessage.Message {
		return respond(q, a("example.com.", public))
	})
	g := startWorker(t, up.addr, defaultLimits, io.Discard)
	q := question("example.com.", dnsmessage.TypeA)
	for name, m := range map[string]dnsmessage.Message{"udp": g.udp(q, 1232), "tcp": g.tcp(q)} {
		if m.ID != 7 || m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.AResource).A != public {
			t.Errorf("%s: %+v", name, m)
		}
	}
	if up.udp.Load() != 1 || up.tcp.Load() != 1 {
		t.Errorf("upstream saw %d UDP and %d TCP queries; want 1 and 1", up.udp.Load(), up.tcp.Load())
	}
}

func TestAnAddressNoVMMayReachNeverGetsToTheGuest(t *testing.T) {
	up := startResolver(t, func(q dnsmessage.Message, _ bool) []dnsmessage.Message {
		return respond(q, a("evil.example.com.", public), a("evil.example.com.", [4]byte{192, 168, 1, 10}))
	})
	g := startWorker(t, up.addr, defaultLimits, io.Discard)
	q := question("evil.example.com.", dnsmessage.TypeA)
	m := g.udp(q, 1232)
	if m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 0 {
		t.Errorf("%v %v; want no answer", m.RCode, m.Answers)
	}
	opt := m.Additionals[0].Body.(*dnsmessage.OPTResource)
	if len(opt.Options) != 1 || opt.Options[0].Code != 15 || !bytes.Equal(opt.Options[0].Data, []byte{0, 15}) {
		t.Errorf("options %v; want the reason Blocked", opt.Options)
	}
	// A client without EDNS0 must get no EDNS0 record.
	if m := g.udp(q, 0); len(m.Answers) != 0 || len(m.Additionals) != 0 {
		t.Errorf("without EDNS0: %+v", m)
	}
}

func TestQueryTypes(t *testing.T) {
	up := startResolver(t, func(q dnsmessage.Message, _ bool) []dnsmessage.Message { return respond(q) })
	g := startWorker(t, up.addr, defaultLimits, io.Discard)
	check := func(name string, q dnsmessage.Question, code dnsmessage.RCode, asks int32) {
		t.Helper()
		before := up.udp.Load()
		m := g.udp(q, 0)
		if got := up.udp.Load() - before; m.RCode != code || len(m.Answers) != 0 || got != asks {
			t.Errorf("%s: %v, %d queries upstream; want %v, %d", name, m.RCode, got, code, asks)
		}
	}
	for _, qt := range []dnsmessage.Type{1, 2, 5, 6, 12, 15, 16, 33, 257} {
		check(typeName(qt), question("example.com.", qt), dnsmessage.RCodeSuccess, 1)
	}
	for _, qt := range []dnsmessage.Type{28, 64, 65} { // AAAA, SVCB, HTTPS
		check(typeName(qt), question("example.com.", qt), dnsmessage.RCodeSuccess, 0)
	}
	for _, qt := range []dnsmessage.Type{10, 41, 48, 251, 252, 255, 65280} { // NULL, OPT, DNSKEY, IXFR, AXFR, ANY, private
		check(typeName(qt), question("example.com.", qt), dnsmessage.RCodeRefused, 0)
	}
	chaos := question("version.bind.", dnsmessage.TypeTXT)
	chaos.Class = dnsmessage.ClassCHAOS
	check("class CHAOS", chaos, dnsmessage.RCodeRefused, 0)
}

func TestALargeAnswerComesOverTCP(t *testing.T) {
	big := record("example.com.", &dnsmessage.TXTResource{TXT: strings.Split(strings.Repeat(strings.Repeat("x", 200)+" ", 9)+"x", " ")})
	up := startResolver(t, func(q dnsmessage.Message, tcp bool) []dnsmessage.Message {
		if tcp {
			return respond(q, big)
		}
		m := respond(q)
		m[0].Truncated = true
		return m
	})
	g := startWorker(t, up.addr, defaultLimits, io.Discard)
	q := question("example.com.", dnsmessage.TypeTXT)
	if m := g.udp(q, 1232); !m.Truncated || len(m.Answers) != 0 {
		t.Errorf("over UDP: %+v; want TC", m.Header)
	}
	if up.tcp.Load() != 1 {
		t.Errorf("upstream saw %d TCP queries after a truncated reply; want 1", up.tcp.Load())
	}
	if m := g.tcp(q); m.Truncated || len(m.Answers) != 1 || len(m.Answers[0].Body.(*dnsmessage.TXTResource).TXT) != 10 {
		t.Errorf("over TCP: %+v; want the whole answer", m)
	}
	if up.udp.Load() != 1 {
		t.Errorf("a query over TCP went upstream over UDP")
	}
}

func TestAForgedReplyDoesNotEndTheLookup(t *testing.T) {
	up := startResolver(t, func(q dnsmessage.Message, _ bool) []dnsmessage.Message {
		wrongID := respond(q, a("example.com.", [4]byte{6, 6, 6, 6}))[0]
		wrongID.ID++
		wrongName := respond(q, a("example.com.", [4]byte{6, 6, 6, 6}))[0]
		wrongName.Questions = []dnsmessage.Question{question("example.org.", dnsmessage.TypeA)}
		return []dnsmessage.Message{wrongID, wrongName, respond(q, a("example.com.", public))[0]}
	})
	g := startWorker(t, up.addr, defaultLimits, io.Discard)
	m := g.udp(question("example.com.", dnsmessage.TypeA), 0)
	if len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.AResource).A != public {
		t.Errorf("got %+v; want the real answer", m)
	}
}

func TestALostPacketIsSentAgain(t *testing.T) {
	var n atomic.Int32
	up := startResolver(t, func(q dnsmessage.Message, _ bool) []dnsmessage.Message {
		if n.Add(1) == 1 {
			return nil
		}
		return respond(q, a("example.com.", public))
	})
	l := defaultLimits
	l.try = 500 * time.Millisecond
	g := startWorker(t, up.addr, l, io.Discard)
	if m := g.udp(question("example.com.", dnsmessage.TypeA), 0); len(m.Answers) != 1 {
		t.Errorf("got %+v", m)
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 500 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout: %s", what)
}

func TestOpenQueriesStopAtTheCap(t *testing.T) {
	var silent atomic.Bool
	silent.Store(true)
	up := startResolver(t, func(q dnsmessage.Message, _ bool) []dnsmessage.Message {
		if silent.Load() {
			return nil
		}
		return respond(q, a("example.com.", public))
	})
	l := defaultLimits
	l.queries, l.try, l.total = 4, 1500*time.Millisecond, 1500*time.Millisecond
	g := startWorker(t, up.addr, l, io.Discard)
	q := question("example.com.", dnsmessage.TypeA)
	conn := g.dial("udp4")
	for range 20 {
		if _, err := conn.Write(ask(t, q, 0)); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, "16 dropped queries", func() bool { return g.w.log.drops().Queries == 16 })
	buf := make([]byte, 512)
	for i := range 4 { // the four that were open fail, and say so
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("reply %d: %v", i, err)
		}
		if m := unpack(t, buf[:n]); m.RCode != dnsmessage.RCodeServerFailure {
			t.Errorf("got %v; want ServerFailure", m.RCode)
		}
	}
	silent.Store(false)
	waitFor(t, "a free slot", func() bool { return len(g.w.queries) == 0 })
	if m := g.udp(q, 0); len(m.Answers) != 1 {
		t.Errorf("after upstream came back: %+v", m)
	}
}

func TestTCPConnectionsStopAtTheCapAndWhenIdle(t *testing.T) {
	up := startResolver(t, func(q dnsmessage.Message, _ bool) []dnsmessage.Message { return respond(q) })
	l := defaultLimits
	l.connections, l.idle = 2, time.Second
	g := startWorker(t, up.addr, l, io.Discard)
	first, _ := g.dial("tcp4"), g.dial("tcp4")
	waitFor(t, "2 open connections", func() bool { return len(g.w.conns) == 2 })
	third := g.dial("tcp4")
	if _, err := third.Read(make([]byte, 1)); err == nil {
		t.Error("the third connection got data; want it closed")
	}
	if n := g.w.log.drops().Connections; n != 1 {
		t.Errorf("%d dropped connections; want 1", n)
	}
	// The first one says nothing, or sends half a length: it must not stay.
	_, _ = first.Write([]byte{0})
	waitFor(t, "the idle connections to close", func() bool { return len(g.w.conns) == 0 })
}

func TestAMalformedQueryGetsAnError(t *testing.T) {
	g := startWorker(t, netip.AddrPort{}, defaultLimits, io.Discard)
	conn := g.dial("udp4")
	good := ask(t, question("example.com.", dnsmessage.TypeA), 0)
	if _, err := conn.Write(good[:15]); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if m := unpack(t, buf[:n]); m.RCode != dnsmessage.RCodeFormatError {
		t.Errorf("got %v; want FormatError", m.RCode)
	}
}

// A pipe that nobody reads holds the first write forever.
func TestALogThatNobodyReadsDoesNotStopDNS(t *testing.T) {
	up := startResolver(t, func(q dnsmessage.Message, _ bool) []dnsmessage.Message {
		return respond(q, a("example.com.", public))
	})
	r, w := io.Pipe()
	t.Cleanup(func() { _ = r.Close() }) // after the worker has stopped
	g := startWorker(t, up.addr, defaultLimits, w)
	for i := range logQueue + 50 {
		if m := g.udp(question("example.com.", dnsmessage.TypeA), 0); len(m.Answers) != 1 {
			t.Fatalf("query %d: %+v", i, m)
		}
	}
	// One line is stuck in the pipe, and the queue holds logQueue more.
	if n := g.w.log.drops().LogLines; n < 49 || n > 50 {
		t.Errorf("%d lost lines; want 49 or 50", n)
	}
}

func TestTheLogNamesTheVMAndEscapesTheName(t *testing.T) {
	r, w := io.Pipe()
	t.Cleanup(func() { _ = r.Close() })
	up := startResolver(t, func(q dnsmessage.Message, _ bool) []dnsmessage.Message { return respond(q) })
	g := startWorker(t, up.addr, defaultLimits, w)
	g.udp(question("a\x1b]8;;\n\\\xff.example.com.", dnsmessage.TypeA), 0)
	g.w.log.queries.Add(2)
	lines := bufio.NewScanner(r)
	lines.Scan()
	var got lookup
	if err := json.Unmarshal(lines.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	got.Time = time.Time{}
	want := lookup{VM: 3, Kind: "dns", Name: `a\027]8;;\010\092\255.example.com.`, Type: "A", Verdict: forward}
	if got != want {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if want := `"vm":3,"kind":"dns_drops","queries":2,"connections":0,"log_lines":0}`; !lines.Scan() || !strings.HasSuffix(lines.Text(), want) {
		t.Errorf("got %s\nwant the end %s", lines.Text(), want)
	}
}

func TestTypeName(t *testing.T) {
	for in, want := range map[dnsmessage.Type]string{1: "A", 65: "HTTPS", 257: "CAA", 65280: "TYPE65280"} {
		if got := typeName(in); got != want {
			t.Errorf("typeName(%d) = %q; want %q", uint16(in), got, want)
		}
	}
}

func TestANameThatDoesNotExistStaysThatWay(t *testing.T) {
	up := startResolver(t, func(q dnsmessage.Message, _ bool) []dnsmessage.Message {
		m := respond(q)
		m[0].RCode = dnsmessage.RCodeNameError
		m[0].Authorities = []dnsmessage.Resource{soa("admin.com.")}
		return m
	})
	g := startWorker(t, up.addr, defaultLimits, io.Discard)
	if m := g.udp(question("no.example.com.", dnsmessage.TypeA), 0); m.RCode != dnsmessage.RCodeNameError || len(m.Authorities) != 1 {
		t.Errorf("got %v with %d SOA records; want NameError with 1", m.RCode, len(m.Authorities))
	}
}
