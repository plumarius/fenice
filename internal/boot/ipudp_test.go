package boot

import (
	"bytes"
	"net/netip"
	"testing"
)

var (
	clientPort = netip.MustParseAddrPort("0.0.0.0:68")
	serverPort = netip.MustParseAddrPort("255.255.255.255:67")
)

// The example of RFC 1071 section 3: the sum is ddf2, so the checksum is
// its complement, 220d.
func TestChecksumRFC1071(t *testing.T) {
	if got := checksum([]byte{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7}, 0); got != 0x220d {
		t.Errorf("checksum = %#04x, want 0x220d", got)
	}
}

// The packet was computed by hand with Python's struct module: an IPv4
// header with TTL 64, then UDP from 0.0.0.0:68 to 255.255.255.255:67.
func TestIPv4UDPBuildsThePacket(t *testing.T) {
	want := []byte{
		0x45, 0x00, 0x00, 0x1f, 0x00, 0x00, 0x00, 0x00, 0x40, 0x11, 0x7a, 0xcf, // IP: header checksum 7acf
		0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, // source, destination
		0x00, 0x44, 0x00, 0x43, 0x00, 0x0b, 0x75, 0xe8, // UDP: ports, length 11, checksum 75e8
		'h', 'i', '!',
	}
	if got := ipv4UDP(clientPort, serverPort, []byte("hi!")); !bytes.Equal(got, want) {
		t.Errorf("packet\n got % x\nwant % x", got, want)
	}
}

func TestParseIPv4UDPReadsWhatIPv4UDPBuilds(t *testing.T) {
	from, to, payload, ok := parseIPv4UDP(ipv4UDP(clientPort, serverPort, []byte("hi!")))
	if !ok || from != clientPort || to != serverPort || string(payload) != "hi!" {
		t.Errorf("got %v -> %v %q ok=%v", from, to, payload, ok)
	}
}

// A packet socket gets whatever the network sends, so the parser must say
// no to a bad packet, and never panic.
func TestParseIPv4UDPRejectsBadPackets(t *testing.T) {
	good := ipv4UDP(clientPort, serverPort, []byte("hi!"))
	edit := func(f func(b []byte)) []byte {
		b := bytes.Clone(good)
		f(b)
		return b
	}
	cases := map[string][]byte{
		"empty":                nil,
		"short header":         good[:19],
		"IPv6":                 edit(func(b []byte) { b[0] = 0x65 }),
		"header length 16":     edit(func(b []byte) { b[0] = 0x44 }),
		"bad header checksum":  edit(func(b []byte) { b[8] = 63 }),
		"TCP":                  edit(func(b []byte) { b[9] = 6; b[11] += 11 }),
		"a fragment":           edit(func(b []byte) { b[7] = 1; b[11]-- }),
		"total past the end":   good[:len(good)-1],
		"UDP length too big":   edit(func(b []byte) { b[25] = 12 }),
		"UDP length too small": edit(func(b []byte) { b[25] = 7 }),
	}
	for name, b := range cases {
		if _, _, p, ok := parseIPv4UDP(b); ok {
			t.Errorf("%s: accepted, payload %q", name, p)
		}
	}
}

func FuzzParseIPv4UDP(f *testing.F) {
	f.Add(ipv4UDP(clientPort, serverPort, []byte("hi!")))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _, p, ok := parseIPv4UDP(b)
		if ok && len(p) > len(b)-28 {
			t.Errorf("payload of %d bytes from a packet of %d", len(p), len(b))
		}
	})
}
