package dnsworker

import (
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func question(name string, t dnsmessage.Type) dnsmessage.Question {
	return dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: t, Class: dnsmessage.ClassINET}
}

func pack(t testing.TB, m dnsmessage.Message) []byte {
	t.Helper()
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func unpack(t testing.TB, b []byte) dnsmessage.Message {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(b); err != nil {
		t.Fatalf("the reply cannot be read: %v\n% x", err, b)
	}
	return m
}

// ask is a guest's query, with EDNS0 when size is not 0.
func ask(t testing.TB, q dnsmessage.Question, size int) []byte {
	t.Helper()
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true}, Questions: []dnsmessage.Question{q}}
	if size > 0 {
		opt := edns0(0)
		opt.Header.Class = dnsmessage.Class(size)
		m.Additionals = []dnsmessage.Resource{opt}
	}
	return pack(t, m)
}

func record(name string, body dnsmessage.ResourceBody) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET, TTL: 60},
		Body:   body,
	}
}

func a(name string, ip [4]byte) dnsmessage.Resource {
	return record(name, &dnsmessage.AResource{A: ip})
}

func TestParseQuery(t *testing.T) {
	q := question("example.com.", dnsmessage.TypeA)
	good := ask(t, q, 0)
	edit := func(f func(b []byte)) []byte {
		b := slices.Clone(good)
		f(b)
		return b
	}
	badVersion := ask(t, q, 1232)
	badVersion[len(badVersion)-5] = 1

	cases := []struct {
		name string
		raw  []byte
		code dnsmessage.RCode
		ok   bool
	}{
		{"a query", good, dnsmessage.RCodeSuccess, true},
		{"empty", nil, 0, false},
		{"half a header", good[:11], 0, false},
		{"a reply", edit(func(b []byte) { b[2] |= 0x80 }), 0, false},
		{"opcode NOTIFY", edit(func(b []byte) { b[2] |= 4 << 3 }), dnsmessage.RCodeNotImplemented, true},
		{"no question", edit(func(b []byte) { b[5] = 0 }), dnsmessage.RCodeFormatError, true},
		{"two questions", pack(t, dnsmessage.Message{Questions: []dnsmessage.Question{q, q}}), dnsmessage.RCodeFormatError, true},
		{"cut in the name", good[:15], dnsmessage.RCodeFormatError, true},
		{"a name that points to itself", append(slices.Clone(good[:12]), 0xc0, 12, 0, 1, 0, 1), dnsmessage.RCodeFormatError, true},
		{"a name of 256 bytes", append(append(slices.Clone(good[:12]), longName...), 0, 0, 1, 0, 1), dnsmessage.RCodeFormatError, true},
		{"a missing record", edit(func(b []byte) { b[11] = 1 }), dnsmessage.RCodeFormatError, true},
		{"EDNS version 1", badVersion, rcodeBadVersion, true},
		{"two EDNS records", pack(t, dnsmessage.Message{Questions: []dnsmessage.Question{q},
			Additionals: []dnsmessage.Resource{edns0(0), edns0(0)}}), dnsmessage.RCodeFormatError, true},
	}
	for _, c := range cases {
		if _, code, ok := parseQuery(c.raw); code != c.code || ok != c.ok {
			t.Errorf("%s: code %v ok %v; want %v %v", c.name, code, ok, c.code, c.ok)
		}
	}
}

// longName is four labels of 63 bytes: 256 bytes with their lengths.
var longName = []byte(strings.Repeat("\x3f"+strings.Repeat("a", 63), 4))

func TestParseQueryKeepsTheUDPSizeInRange(t *testing.T) {
	for size, want := range map[int]int{0: 512, 100: 512, 800: 800, 1232: 1232, 65535: 1232} {
		q, _, _ := parseQuery(ask(t, question("example.com.", dnsmessage.TypeA), size))
		if q.udpSize != want || q.edns != (size > 0) {
			t.Errorf("size %d: got %d, edns %v; want %d", size, q.udpSize, q.edns, want)
		}
	}
}

func upstreamReply(q dnsmessage.Question) dnsmessage.Message {
	return dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 9, Response: true, RecursionAvailable: true},
		Questions: []dnsmessage.Question{q},
	}
}

func TestParseReplyRefusesAForgedReply(t *testing.T) {
	q := question("example.com.", dnsmessage.TypeA)
	for name, f := range map[string]func(*dnsmessage.Message){
		"another ID":    func(m *dnsmessage.Message) { m.ID = 10 },
		"a query":       func(m *dnsmessage.Message) { m.Response = false },
		"another name":  func(m *dnsmessage.Message) { m.Questions[0].Name = dnsmessage.MustNewName("example.org.") },
		"another type":  func(m *dnsmessage.Message) { m.Questions[0].Type = dnsmessage.TypeTXT },
		"another class": func(m *dnsmessage.Message) { m.Questions[0].Class = dnsmessage.ClassCHAOS },
		"no question":   func(m *dnsmessage.Message) { m.Questions = nil },
	} {
		m := upstreamReply(q)
		f(&m)
		if _, err := parseReply(pack(t, m), 9, q); !errors.Is(err, errMismatch) {
			t.Errorf("%s: %v; want errMismatch", name, err)
		}
	}
	m := upstreamReply(question("EXAMPLE.com.", dnsmessage.TypeA))
	if _, err := parseReply(pack(t, m), 9, q); err != nil {
		t.Errorf("upper case in the name: %v", err)
	}
}

func TestParseReplyKeepsOnlyWhatWasAsked(t *testing.T) {
	q := question("www.example.com.", dnsmessage.TypeA)
	m := upstreamReply(q)
	m.Answers = []dnsmessage.Resource{
		record("www.example.com.", &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("example.com.")}),
		record("example.com.", &dnsmessage.UnknownResource{Type: 39, Data: []byte{0}}),
		record("example.com.", &dnsmessage.TXTResource{TXT: []string{"no"}}),
		a("example.com.", [4]byte{93, 184, 216, 34}),
	}
	m.Additionals = []dnsmessage.Resource{a("example.com.", [4]byte{192, 168, 1, 1})}
	got, err := parseReply(pack(t, m), 9, q)
	if err != nil {
		t.Fatal(err)
	}
	var types []dnsmessage.Type
	for _, r := range got.records {
		types = append(types, r.Header.Type)
	}
	if want := []dnsmessage.Type{dnsmessage.TypeCNAME, dnsmessage.TypeA}; !slices.Equal(types, want) || got.authorities != nil {
		t.Errorf("kept %v and %v; want %v", types, got.authorities, want)
	}
}

// The guest may own the name, so it can choose a reply that needs much memory.
func TestParseReplyRefusesTooManyRecords(t *testing.T) {
	q := question("example.com.", dnsmessage.TypeA)
	m := upstreamReply(q)
	for range maxRecords {
		m.Answers = append(m.Answers, a("example.com.", [4]byte{1, 1, 1, 1}))
	}
	if _, err := parseReply(pack(t, m), 9, q); err != nil {
		t.Errorf("%d records: %v", maxRecords, err)
	}
	m.Answers = append(m.Answers, a("example.com.", [4]byte{1, 1, 1, 1}))
	if _, err := parseReply(pack(t, m), 9, q); err == nil {
		t.Errorf("%d records: accepted", maxRecords+1)
	}

	q = question("example.com.", dnsmessage.TypeTXT)
	m = upstreamReply(q)
	m.Answers = []dnsmessage.Resource{record("example.com.", &dnsmessage.TXTResource{TXT: make([]string, 16000)})}
	if _, err := parseReply(pack(t, m), 9, q); err == nil {
		t.Error("one record of 16000 empty strings: accepted")
	}
}

func soa(mbox string) dnsmessage.Resource {
	return record("com.", &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.com."), MBox: dnsmessage.MustNewName(mbox), MinTTL: 60})
}

func TestParseReplyKeepsTheSOAOfANegativeAnswer(t *testing.T) {
	q := question("no.example.com.", dnsmessage.TypeA)
	m := upstreamReply(q)
	m.RCode = dnsmessage.RCodeNameError
	m.Authorities = []dnsmessage.Resource{soa("johnxdoe.com.")}
	raw := pack(t, m)
	got, err := parseReply(raw, 9, q)
	if err != nil || got.code != dnsmessage.RCodeNameError || len(got.authorities) != 1 {
		t.Fatalf("got %+v, %v", got, err)
	}

	// john.doe@com: the label holds a dot, which dnsmessage refuses. The
	// name still does not exist, so this must not turn into an error.
	i := strings.Index(string(raw), "johnxdoe")
	raw[i+4] = '.'
	got, err = parseReply(raw, 9, q)
	if err != nil || got.code != dnsmessage.RCodeNameError || len(got.authorities) != 0 {
		t.Errorf("a dot in the administrator's label: %+v, %v", got, err)
	}
}

func FuzzParseQuery(f *testing.F) {
	q := question("example.com.", dnsmessage.TypeA)
	f.Add(ask(f, q, 0))
	f.Add(ask(f, q, 1232))
	f.Fuzz(func(t *testing.T, raw []byte) {
		got, code, ok := parseQuery(raw)
		if !ok {
			return
		}
		if code == dnsmessage.RCodeSuccess && got.question == nil {
			t.Fatal("no error and no question")
		}
		out, err := buildReply(got, reply{answer: answer{code: code}}, got.udpSize)
		if err != nil {
			t.Fatalf("no reply to a query that parsed: %v", err)
		}
		if len(out) > got.udpSize {
			t.Fatalf("%d bytes; the guest takes %d", len(out), got.udpSize)
		}
		unpack(t, out)
	})
}

// Whatever upstream sends, the guest gets a reply that can be read, and no
// address from a blocked range in any section.
func FuzzParseReply(f *testing.F) {
	q := question("www.example.com.", dnsmessage.TypeA)
	m := upstreamReply(q)
	m.Answers = []dnsmessage.Resource{
		record("www.example.com.", &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("example.com.")}),
		a("example.com.", [4]byte{192, 168, 1, 1}),
	}
	m.Additionals = []dnsmessage.Resource{a("example.com.", [4]byte{10, 0, 0, 1})}
	f.Add(pack(f, m))
	m.Answers = nil
	m.Authorities = []dnsmessage.Resource{soa("admin.com.")}
	f.Add(pack(f, m))
	guest := query{id: 7, question: &q, edns: true, udpSize: maxUDP}
	f.Fuzz(func(t *testing.T, raw []byte) {
		got, err := parseReply(raw, 9, q)
		if err != nil {
			return
		}
		r := reply{answer: got}
		if hasBlockedAddress(got.records) {
			r = reply{blocked: true}
		}
		for _, limit := range []int{maxUDP, maxTCP} {
			out, err := buildReply(guest, r, limit)
			if err != nil {
				t.Fatalf("no reply: %v", err)
			}
			if len(out) > limit {
				t.Fatalf("%d bytes, over %d", len(out), limit)
			}
			m := unpack(t, out)
			if all := slices.Concat(m.Answers, m.Authorities, m.Additionals); hasBlockedAddress(all) {
				t.Fatalf("a blocked address reaches the guest: %v", all)
			}
		}
	})
}

func TestReadTCPRefusesALongMessageBeforeReadingIt(t *testing.T) {
	head := binary.BigEndian.AppendUint16(nil, 1233)
	if _, err := readTCP(strings.NewReader(string(head)), 1232); err == nil || !strings.Contains(err.Error(), "over the limit") {
		t.Errorf("got %v", err)
	}
}
