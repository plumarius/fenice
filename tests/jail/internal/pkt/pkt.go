// Package pkt builds the IPv4 and UDP headers that netprobe and tapframe
// write by hand, and names the errnos that they and posture print. It is test code: nothing
// of tests/jail is in a Host image.
package pkt

import (
	"encoding/binary"
	"strconv"
	"syscall"
)

// TTL is the time to live of every IPv4 header that IPv4 builds.
const TTL = 64

// Header lengths without options.
const (
	IPLen  = 20
	UDPLen = 8
)

// ProtoUDP is the IP protocol number of UDP.
const ProtoUDP = 17

// IPv4 returns an IPv4 header with protocol proto, identification id,
// frag (the flags and fragment offset field), options and a right
// checksum, followed by l4. DF is clear unless frag has it. options must
// be a multiple of 4 bytes.
func IPv4(src, dst [4]byte, proto byte, id, frag uint16, options, l4 []byte) []byte {
	hl := IPLen + len(options)
	b := make([]byte, hl, hl+len(l4))
	b[0] = 0x40 | byte(hl/4)
	binary.BigEndian.PutUint16(b[2:], uint16(hl+len(l4)))
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], frag)
	b[8] = TTL
	b[9] = proto
	copy(b[12:], src[:])
	copy(b[16:], dst[:])
	copy(b[IPLen:], options)
	binary.BigEndian.PutUint16(b[10:], ^Fold(Sum(b, 0)))
	return append(b, l4...)
}

// UDP returns a UDP datagram from src to dst. With withSum its checksum
// is right; without, it is 0, which means "no checksum" in IPv4.
func UDP(src, dst [4]byte, sport, dport uint16, data []byte, withSum bool) []byte {
	b := make([]byte, UDPLen, UDPLen+len(data))
	binary.BigEndian.PutUint16(b[0:], sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	binary.BigEndian.PutUint16(b[4:], uint16(UDPLen+len(data)))
	b = append(b, data...)
	if withSum {
		c := ^Fold(Sum(b, uint32(PseudoSum(src, dst, ProtoUDP, len(b)))))
		if c == 0 {
			c = 0xffff // 0 means no checksum, so RFC 768 sends all ones
		}
		binary.BigEndian.PutUint16(b[6:], c)
	}
	return b
}

// Pattern returns n bytes of a repeating pattern, as a payload.
func Pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('a' + i%26)
	}
	return b
}

// PseudoSum is the ones' complement sum of the IPv4 pseudo header of a
// UDP or TCP segment of n bytes (RFC 768, RFC 793) with protocol proto,
// folded to 16 bits.
func PseudoSum(src, dst [4]byte, proto byte, n int) uint16 {
	p := make([]byte, 0, 12)
	p = append(p, src[:]...)
	p = append(p, dst[:]...)
	p = append(p, 0, proto)
	p = binary.BigEndian.AppendUint16(p, uint16(n))
	return Fold(Sum(p, 0))
}

// Sum adds the 16-bit big-endian words of b to acc (RFC 1071), with an
// odd last byte as the high byte of a word. The result is not folded.
func Sum(b []byte, acc uint32) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		acc += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		acc += uint32(b[len(b)-1]) << 8
	}
	return acc
}

// Fold adds the carries of acc back in until it fits in 16 bits.
func Fold(acc uint32) uint16 {
	for acc > 0xffff {
		acc = acc>>16 + acc&0xffff
	}
	return uint16(acc)
}

// errnoNames names the errnos a probe may meet, so the output says
// "error EPERM" rather than a message whose wording changes.
var errnoNames = map[syscall.Errno]string{
	syscall.EPERM:           "EPERM",
	syscall.ENOENT:          "ENOENT",
	syscall.ESRCH:           "ESRCH",
	syscall.EINTR:           "EINTR",
	syscall.EIO:             "EIO",
	syscall.EBADF:           "EBADF",
	syscall.EACCES:          "EACCES",
	syscall.EFAULT:          "EFAULT",
	syscall.EAGAIN:          "EAGAIN",
	syscall.ENOMEM:          "ENOMEM",
	syscall.EBUSY:           "EBUSY",
	syscall.EEXIST:          "EEXIST",
	syscall.ENODEV:          "ENODEV",
	syscall.EINVAL:          "EINVAL",
	syscall.ENFILE:          "ENFILE",
	syscall.EMFILE:          "EMFILE",
	syscall.EPIPE:           "EPIPE",
	syscall.ENOSYS:          "ENOSYS",
	syscall.EMSGSIZE:        "EMSGSIZE",
	syscall.ENOPROTOOPT:     "ENOPROTOOPT",
	syscall.EPROTONOSUPPORT: "EPROTONOSUPPORT",
	syscall.EOPNOTSUPP:      "EOPNOTSUPP",
	syscall.EAFNOSUPPORT:    "EAFNOSUPPORT",
	syscall.EADDRINUSE:      "EADDRINUSE",
	syscall.EADDRNOTAVAIL:   "EADDRNOTAVAIL",
	syscall.ENETDOWN:        "ENETDOWN",
	syscall.ENETUNREACH:     "ENETUNREACH",
	syscall.ENETRESET:       "ENETRESET",
	syscall.ECONNABORTED:    "ECONNABORTED",
	syscall.ECONNRESET:      "ECONNRESET",
	syscall.ENOBUFS:         "ENOBUFS",
	syscall.EISCONN:         "EISCONN",
	syscall.ENOTCONN:        "ENOTCONN",
	syscall.ETIMEDOUT:       "ETIMEDOUT",
	syscall.ECONNREFUSED:    "ECONNREFUSED",
	syscall.EHOSTDOWN:       "EHOSTDOWN",
	syscall.EHOSTUNREACH:    "EHOSTUNREACH",
}

// ErrnoName returns the name of e, or "errno N" for one not in the table.
func ErrnoName(e syscall.Errno) string {
	if name, ok := errnoNames[e]; ok {
		return name
	}
	return "errno " + strconv.Itoa(int(e))
}
