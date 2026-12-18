package pkt

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
	"syscall"
	"testing"
)

var (
	guest  = [4]byte{10, 122, 3, 2}
	public = [4]byte{1, 1, 1, 1}
)

// The example of RFC 1071 section 3: the words 0001 f203 f4f5 f6f7 add
// up to 2ddf0, which folds to ddf2.
func TestSumAndFold(t *testing.T) {
	b, _ := hex.DecodeString("0001f203f4f5f6f7")
	if s := Sum(b, 0); s != 0x2ddf0 {
		t.Errorf("Sum = %#x, want 0x2ddf0", s)
	}
	if f := Fold(Sum(b, 0)); f != 0xddf2 {
		t.Errorf("Fold = %#x, want 0xddf2", f)
	}
	if s := Sum([]byte{0x01, 0x02, 0x03}, 5); s != 5+0x0102+0x0300 {
		t.Errorf("an odd last byte: Sum = %#x, want it as the high byte of a word", s)
	}
	if f := Fold(0xffffffff); f != 0xffff {
		t.Errorf("Fold(0xffffffff) = %#x, want 0xffff", f)
	}
}

// The words are added by hand: 0a7a 0302 0101 0101, then 0 and the
// protocol, then the length 24 (0x18).
func TestPseudoSum(t *testing.T) {
	if s := PseudoSum(guest, public, ProtoUDP, 24); s != 0x0fa7 {
		t.Errorf("UDP: %#x, want 0x0fa7", s)
	}
	if s := PseudoSum(guest, public, 6, 24); s != 0x0f9c {
		t.Errorf("TCP: %#x, want 0x0f9c", s)
	}
}

// The IPv4 and UDP checksums here come from a separate calculation, not
// from this code.
func TestIPv4AndUDPBytes(t *testing.T) {
	data := []byte("fenice tapframe\n")
	want := strings.Join([]string{
		"4500002c", "12340000", "4011", "5910", // 44 bytes, id 0x1234, DF clear, TTL 64, UDP, checksum
		"0a7a0302", "01010101", // 10.122.3.2 -> 1.1.1.1
		"823501bb", "0018", "854d", // UDP: 33333 -> 443, 24 bytes, checksum
		hex.EncodeToString(data),
	}, "")
	got := hex.EncodeToString(IPv4(guest, public, ProtoUDP, 0x1234, 0, nil, UDP(guest, public, 33333, 443, data, true)))
	if got != want {
		t.Errorf("packet:\n got %s\nwant %s", got, want)
	}
}

func TestIPv4OptionsAndFlags(t *testing.T) {
	opt := []byte{7, 7, 4, 0}
	p := IPv4(guest, public, 47, 1, 0x2000, opt, []byte{1, 2, 3})
	if p[0] != 0x46 || len(p) != IPLen+4+3 || binary.BigEndian.Uint16(p[2:]) != uint16(len(p)) {
		t.Errorf("version and IHL %#x, %d bytes, total length %d; want 0x46 and 27", p[0], len(p), binary.BigEndian.Uint16(p[2:]))
	}
	if binary.BigEndian.Uint16(p[6:]) != 0x2000 || p[8] != TTL || p[9] != 47 {
		t.Errorf("flags %#x, TTL %d, protocol %d; want 0x2000, %d, 47", binary.BigEndian.Uint16(p[6:]), p[8], p[9], TTL)
	}
	if Fold(Sum(p[:IPLen+4], 0)) != 0xffff {
		t.Errorf("the header checksum is wrong: %x", p[:IPLen+4])
	}
}

func TestUDPWithoutChecksum(t *testing.T) {
	u := UDP(guest, public, 33333, 443, Pattern(10), false)
	if c := binary.BigEndian.Uint16(u[6:]); c != 0 || len(u) != UDPLen+10 {
		t.Errorf("checksum %#x, %d bytes; want 0 and 18", c, len(u))
	}
}

// A sum that comes out as 0 is sent as 0xffff (RFC 768). The last two
// payload bytes change until the sum is 0.
func TestUDPChecksumZeroIsAllOnes(t *testing.T) {
	data := make([]byte, 4)
	for w := range 0x10000 {
		binary.BigEndian.PutUint16(data[2:], uint16(w))
		u := UDP(guest, public, 33333, 443, data, false)
		if Fold(Sum(u, uint32(PseudoSum(guest, public, ProtoUDP, len(u))))) != 0xffff {
			continue
		}
		u = UDP(guest, public, 33333, 443, data, true)
		if c := binary.BigEndian.Uint16(u[6:]); c != 0xffff {
			t.Errorf("checksum %#x, want 0xffff", c)
		}
		return
	}
	t.Fatal("no payload gives a sum of 0")
}

func TestPattern(t *testing.T) {
	if got := string(Pattern(28)); got != "abcdefghijklmnopqrstuvwxyzab" {
		t.Errorf("Pattern(28) = %q", got)
	}
}

func TestErrnoName(t *testing.T) {
	for e, want := range map[syscall.Errno]string{
		syscall.EPERM:        "EPERM",
		syscall.EIO:          "EIO",
		syscall.ECONNREFUSED: "ECONNREFUSED",
		syscall.Errno(250):   "errno 250",
	} {
		if got := ErrnoName(e); got != want {
			t.Errorf("ErrnoName(%d) = %q, want %q", int(e), got, want)
		}
	}
}
