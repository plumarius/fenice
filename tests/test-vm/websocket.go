package main

import (
	"bufio"
	"encoding/binary"
	"io"
)

// The parts of RFC 6455 that the serial console needs. The Go standard
// library has no WebSocket client. The console is a byte stream, so a
// message split over several frames needs no joining: the payloads are
// read in order.

const (
	opText   = 0x1
	opBinary = 0x2
	opClose  = 0x8
)

// writeFrame writes p as one binary frame. A client masks every frame it
// sends (section 5.3).
func writeFrame(w io.Writer, p []byte, mask [4]byte) error {
	h := []byte{0x80 | opBinary}
	switch n := len(p); {
	case n <= 125:
		h = append(h, 0x80|byte(n))
	case n <= 0xffff:
		h = append(h, 0x80|126)
		h = binary.BigEndian.AppendUint16(h, uint16(n))
	default:
		h = append(h, 0x80|127)
		h = binary.BigEndian.AppendUint64(h, uint64(n))
	}
	h = append(h, mask[:]...)
	for i, c := range p {
		h = append(h, c^mask[i%4])
	}
	_, err := w.Write(h)
	return err
}

// readFrame reads one frame from the server, which never masks (section
// 5.1), and returns its opcode and payload.
func readFrame(r *bufio.Reader) (op byte, payload []byte, err error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, nil, err
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	payload = make([]byte, n)
	_, err = io.ReadFull(r, payload)
	return h[0] & 0xf, payload, err
}
