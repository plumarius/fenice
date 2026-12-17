package boot

import (
	"bytes"
	"testing"
)

// The packet was computed by hand with Python's struct module: an IPv4
// header with TTL 64, then UDP from 0.0.0.0:68 to 255.255.255.255:67.
func TestIPv4UDPBuildsThePacket(t *testing.T) {
	want := []byte{
		0x45, 0x00, 0x00, 0x1f, 0x00, 0x00, 0x00, 0x00, 0x40, 0x11, 0x7a, 0xcf, // IP: header checksum 7acf
		0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, // source, destination
		0x00, 0x44, 0x00, 0x43, 0x00, 0x0b, 0x75, 0xe8, // UDP: ports, length 11, checksum 75e8
		'h', 'i', '!',
	}
	if got := ipv4UDP(dhcpClientPort, dhcpServerPort, []byte("hi!")); !bytes.Equal(got, want) {
		t.Errorf("packet\n got % x\nwant % x", got, want)
	}
}

func TestParseIPv4UDPReadsWhatIPv4UDPBuilds(t *testing.T) {
	payload, ok := parseIPv4UDP(ipv4UDP(dhcpClientPort, dhcpServerPort, []byte("hi!")))
	if !ok || string(payload) != "hi!" {
		t.Errorf("got %q ok=%v", payload, ok)
	}
}

// A packet socket gets whatever the network sends, so the parser must say
// no to lengths that do not fit, and never panic.
func TestParseIPv4UDPRejectsBadLengths(t *testing.T) {
	good := ipv4UDP(dhcpClientPort, dhcpServerPort, []byte("hi!"))
	edit := func(f func(b []byte)) []byte {
		b := bytes.Clone(good)
		f(b)
		return b
	}
	cases := map[string][]byte{
		"empty":                nil,
		"short header":         good[:19],
		"header past total":    edit(func(b []byte) { b[0] = 0x4f }),
		"total past the end":   good[:len(good)-1],
		"UDP length too big":   edit(func(b []byte) { b[25] = 12 }),
		"UDP length too small": edit(func(b []byte) { b[25] = 7 }),
		// With a short header, the parser would read the UDP length from
		// the IP ID (IHL 0) or the source port (IHL 4): set those to a
		// length that fits, so that only the header length is wrong.
		"IHL 0":     edit(func(b []byte) { b[0], b[5] = 0x40, 8 }),
		"IHL 4":     edit(func(b []byte) { b[0], b[20], b[21] = 0x44, 0, 8 }),
		"version 6": edit(func(b []byte) { b[0] = 0x65 }),
	}
	for name, b := range cases {
		if p, ok := parseIPv4UDP(b); ok {
			t.Errorf("%s: accepted, payload %q", name, p)
		}
	}
}

// IP options make the header longer than 20 bytes: here 4 bytes of them,
// NOP NOP NOP and End of Options, so IHL is 6. The header checksum is not
// fixed, because the parser checks none.
func TestParseIPv4UDPSkipsIPOptions(t *testing.T) {
	good := ipv4UDP(dhcpClientPort, dhcpServerPort, []byte("hi!"))
	b := append(bytes.Clone(good[:20]), 0x01, 0x01, 0x01, 0x00)
	b = append(b, good[20:]...)
	b[0] = 0x46
	b[3] += 4
	payload, ok := parseIPv4UDP(b)
	if !ok || string(payload) != "hi!" {
		t.Errorf("got %q ok=%v", payload, ok)
	}
}

func FuzzParseIPv4UDP(f *testing.F) {
	good := ipv4UDP(dhcpClientPort, dhcpServerPort, []byte("hi!"))
	f.Add(good)
	// IHL 0, and an IP ID that reads as a UDP length of 22: the old parser
	// returned 14 bytes of the IP header as the payload.
	ihl0 := bytes.Clone(good)
	ihl0[0], ihl0[4], ihl0[5] = 0x40, 0x00, 0x16
	f.Add(ihl0)
	f.Fuzz(func(t *testing.T, b []byte) {
		// A payload always comes after 20 bytes of IP header and 8 of UDP.
		if p, ok := parseIPv4UDP(b); ok && len(p) > len(b)-28 {
			t.Errorf("payload of %d bytes from a packet of %d", len(p), len(b))
		}
	})
}
