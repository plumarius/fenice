package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strings"
	"syscall"
	"testing"

	"github.com/plumarius/fenice/tests/jail/internal/pkt"
)

var (
	guest  = netip.MustParseAddr("10.122.3.2")
	public = netip.MustParseAddr("1.1.1.1")
	srcMAC = guestMAC([4]byte{10, 122, 3, 1})
	dstMAC = [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}
)

func TestParseRefusesBadUsage(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"tap0"},
		{"tap0", "nope"},
		{"tap0", "attach", "extra"},
		{"tap0", "udp", "10.122.3.2", "1.1.1.1"},
		{"tap0", "udp", "10.122.3.2", "1.1.1.1", "0"},
		{"tap0", "udp", "10.122.3.2", "1.1.1.1", "65536"},
		{"tap0", "csum", "10.122.3.2", "fd00::1", "443"},
		{"tap0", "big", "10.122.3", "1.1.1.1"},
		{"tap0", "frag", "::ffff:10.122.3.2", "1.1.1.1"},
		{"-uid", "100003", "tap0", "attach"},
		{"-gid", "100003", "tap0", "attach"},
		{"-uid", "x", "-gid", "1", "tap0", "attach"},
		{"tap 0", "attach"},
		{"a-name-of-16-byte", "attach"},
		{"../tap0", "attach"},
	} {
		var out, errOut bytes.Buffer
		if got := run(args, &out, &errOut); got != 2 {
			t.Errorf("%q: exit %d, want 2; stderr %q", args, got, errOut.String())
		}
		if !strings.Contains(errOut.String(), "usage: tapframe") {
			t.Errorf("%q: no usage in %q", args, errOut.String())
		}
	}
}

func TestParseTakesEachFrame(t *testing.T) {
	for _, c := range []struct {
		args []string
		want request
	}{
		{[]string{"tap0", "attach"}, request{uid: -1, gid: -1, dev: "tap0", kind: "attach"}},
		{[]string{"-uid", "100004", "-gid", "100004", "tap0", "attach"},
			request{uid: 100004, gid: 100004, dev: "tap0", kind: "attach"}},
		{[]string{"tap0", "csum", "10.122.3.2", "1.1.1.1", "443"},
			request{uid: -1, gid: -1, dev: "tap0", kind: "csum", src: guest, dst: public, dport: 443}},
		{[]string{"tap0", "ipopt", "10.122.3.2", "1.1.1.1"},
			request{uid: -1, gid: -1, dev: "tap0", kind: "ipopt", src: guest, dst: public}},
	} {
		got, err := parse(c.args)
		if err != nil || got != c.want {
			t.Errorf("%q: %+v, %v; want %+v", c.args, got, err, c.want)
		}
	}
}

func TestGuestMAC(t *testing.T) {
	for gw, want := range map[[4]byte]string{
		{10, 122, 3, 1}:  "0600 0a7a 0302",
		{10, 122, 42, 1}: "0600 0a7a 2a02",
	} {
		m := guestMAC(gw)
		if got := hex.EncodeToString(m[:2]) + " " + hex.EncodeToString(m[2:4]) + " " + hex.EncodeToString(m[4:]); got != want {
			t.Errorf("guestMAC(%v) = %s, want %s", gw, got, want)
		}
	}
}

// frameOf builds FRAME from VM 3's guest to dst.
func frameOf(t *testing.T, kind string, dport uint16) []byte {
	t.Helper()
	f, err := build(request{kind: kind, src: guest, dst: public, dport: dport}, srcMAC, dstMAC)
	if err != nil {
		t.Fatal(err)
	}
	return f.data
}

// The udp frame, byte by byte: the IPv4 checksum and the UDP checksum
// here come from a separate calculation, not from this code.
func TestUDPFrameBytes(t *testing.T) {
	want := strings.Join([]string{
		"000000000000000000000000",             // virtio_net_hdr_v1: no flags, no GSO
		"02aabbccddee", "06000a7a0302", "0800", // Ethernet: to the tap, from the guest, IPv4
		"4500002c", "12340000", "4011", "5910", // IPv4: 44 bytes, id 0x1234, DF clear, TTL 64, UDP, checksum
		"0a7a0302", "01010101", // 10.122.3.2 -> 1.1.1.1
		"823501bb", "0018", "854d", // UDP: 33333 -> 443, 24 bytes, checksum
		hex.EncodeToString(payload),
	}, "")
	if got := hex.EncodeToString(frameOf(t, "udp", 443)); got != want {
		t.Errorf("udp frame:\n got %s\nwant %s", got, want)
	}
}

// ipOf returns the IPv4 packet of a frame and checks its header checksum.
func ipOf(t *testing.T, f []byte) []byte {
	t.Helper()
	ip := f[vnetHdrLen+ethLen:]
	hl := int(ip[0]&0x0f) * 4
	if pkt.Fold(pkt.Sum(ip[:hl], 0)) != 0xffff {
		t.Errorf("the IPv4 header checksum is wrong: %x", ip[:hl])
	}
	if n := int(binary.BigEndian.Uint16(ip[2:])); n != len(ip) {
		t.Errorf("IPv4 total length %d, but the packet has %d bytes", n, len(ip))
	}
	return ip
}

// udpSumOK reports whether the UDP segment's checksum is right.
func udpSumOK(ip []byte) bool {
	hl := int(ip[0]&0x0f) * 4
	var s, d [4]byte
	copy(s[:], ip[12:16])
	copy(d[:], ip[16:20])
	u := ip[hl:]
	return pkt.Fold(pkt.Sum(u, uint32(pkt.PseudoSum(s, d, pkt.ProtoUDP, len(u))))) == 0xffff
}

func TestEveryFrameHasRightIPv4AndUDPChecksums(t *testing.T) {
	for _, kind := range []string{"udp", "big", "ipopt"} {
		if ip := ipOf(t, frameOf(t, kind, 443)); !udpSumOK(ip) {
			t.Errorf("%s: the UDP checksum is wrong", kind)
		}
	}
	for _, kind := range []string{"csum", "ufo", "frag"} {
		ipOf(t, frameOf(t, kind, 443))
	}
}

// kernelWrites is what skb_checksum_help (net/core/dev.c lines 3595 to
// 3616) does with a CHECKSUM_PARTIAL frame: the folded ones' complement
// sum from csum_start to the end, complemented, written at csum_start +
// csum_offset, with 0 written as 0xffff.
func kernelWrites(f []byte) []byte {
	h := f[:vnetHdrLen]
	start := int(binary.LittleEndian.Uint16(h[6:]))
	off := int(binary.LittleEndian.Uint16(h[8:]))
	p := bytes.Clone(f[vnetHdrLen:])
	w := ^pkt.Fold(pkt.Sum(p[start:], 0))
	if w == 0 {
		w = 0xffff
	}
	binary.BigEndian.PutUint16(p[start+off:], w)
	return p
}

func TestCsumFramePutsDPORTOnTheWire(t *testing.T) {
	for _, dport := range []uint16{443, 53, 1, 65535, 33333} {
		f := frameOf(t, "csum", dport)
		h := f[:vnetHdrLen]
		if h[0] != needsCsum || h[1] != gsoNone ||
			binary.LittleEndian.Uint16(h[6:]) != udpOffs || binary.LittleEndian.Uint16(h[8:]) != 2 {
			t.Fatalf("dport %d: virtio_net_hdr %x; want NEEDS_CSUM, csum_start %d, csum_offset 2", dport, h, udpOffs)
		}
		inFrame := binary.BigEndian.Uint16(f[vnetHdrLen+udpOffs+2:])
		if inFrame == dport {
			t.Errorf("dport %d: the frame already carries it", dport)
		}
		wire := kernelWrites(f)
		if got := binary.BigEndian.Uint16(wire[udpOffs+2:]); got != dport {
			t.Errorf("dport %d: the kernel would write %d over the port (%d in the frame)", dport, got, inFrame)
		}
		if c := binary.BigEndian.Uint16(wire[udpOffs+6:]); c != 0 {
			t.Errorf("dport %d: UDP checksum %#x, want 0 (none)", dport, c)
		}
	}
}

func TestBigFrame(t *testing.T) {
	f := frameOf(t, "big", 0)
	if h := f[:vnetHdrLen]; !bytes.Equal(h, make([]byte, vnetHdrLen)) {
		t.Errorf("virtio_net_hdr %x; want no offload", h)
	}
	ip := ipOf(t, f)
	if len(ip) != 3000 || binary.BigEndian.Uint16(ip[6:]) != 0 {
		t.Errorf("%d bytes, flags and offset %#x; want 3000 and DF clear", len(ip), binary.BigEndian.Uint16(ip[6:]))
	}
}

func TestUFOFrame(t *testing.T) {
	f := frameOf(t, "ufo", 0)
	h := f[:vnetHdrLen]
	if h[0] != needsCsum || h[1] != gsoUDP || binary.LittleEndian.Uint16(h[2:]) != 42 ||
		binary.LittleEndian.Uint16(h[4:]) != 1000 || binary.LittleEndian.Uint16(h[6:]) != udpOffs ||
		binary.LittleEndian.Uint16(h[8:]) != 6 {
		t.Errorf("virtio_net_hdr %x; want NEEDS_CSUM, GSO_UDP, hdr_len 42, gso_size 1000, csum at %d+6", h, udpOffs)
	}
	ip := ipOf(t, f)
	if len(ip) != 3000 || binary.BigEndian.Uint16(ip[6:]) != 0 {
		t.Errorf("%d bytes, flags and offset %#x; want 3000 and DF clear", len(ip), binary.BigEndian.Uint16(ip[6:]))
	}
	// Once the kernel writes the checksum, it is the right one.
	if !udpSumOK(kernelWrites(f)[ethLen:]) {
		t.Error("the UDP checksum the kernel writes would be wrong")
	}
}

func TestFragFrame(t *testing.T) {
	ip := ipOf(t, frameOf(t, "frag", 0))
	if v := binary.BigEndian.Uint16(ip[6:]); v != flagMF {
		t.Errorf("flags and offset %#x; want more fragments and offset 0", v)
	}
	if (len(ip)-pkt.IPLen)%8 != 0 {
		t.Errorf("a payload of %d bytes; a first fragment holds a multiple of 8", len(ip)-pkt.IPLen)
	}
	if n := int(binary.BigEndian.Uint16(ip[pkt.IPLen+4:])); n <= len(ip)-pkt.IPLen {
		t.Errorf("the UDP length %d fits in this fragment; it should say more is coming", n)
	}
}

func TestIPOptFrame(t *testing.T) {
	ip := ipOf(t, frameOf(t, "ipopt", 0))
	hl := int(ip[0] & 0x0f)
	if hl < 6 || ip[pkt.IPLen] != 7 {
		t.Errorf("header length %d words, first option %d; want 6 or more and record route (7)", hl, ip[pkt.IPLen])
	}
	if !udpSumOK(ip) {
		t.Error("the UDP checksum is wrong")
	}
}

func TestDescribeNamesTheErrno(t *testing.T) {
	if got := describe(syscall.EPERM); !strings.Contains(got, "(EPERM)") {
		t.Errorf("describe(EPERM) = %q", got)
	}
}
