package main

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
)

// The frames come from RFC 6455, section 5.7. The masking key there is
// 37 fa 21 3d; the client picks it at random, so the test passes it in.
// The RFC's example is a text frame (0x81); the client sends binary frames
// (0x82), which is what Proxmox's console asks for.
func TestWriteFrameMasksAsInRFC6455(t *testing.T) {
	var b bytes.Buffer
	if err := writeFrame(&b, []byte("Hello"), [4]byte{0x37, 0xfa, 0x21, 0x3d}); err != nil {
		t.Fatal(err)
	}
	want := []byte{0x82, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58}
	if !bytes.Equal(b.Bytes(), want) {
		t.Errorf("got % x, want % x", b.Bytes(), want)
	}
}

func TestWriteFrameUsesTheTwoByteLengthAbove125(t *testing.T) {
	var b bytes.Buffer
	if err := writeFrame(&b, make([]byte, 256), [4]byte{}); err != nil {
		t.Fatal(err)
	}
	// RFC 6455, section 5.7: "256 bytes binary message in a single
	// unmasked frame" starts 0x82 0x7E 0x0100. Masked, the second byte
	// also has the mask bit, and the key follows the length.
	want := []byte{0x82, 0xfe, 0x01, 0x00, 0, 0, 0, 0}
	if got := b.Bytes()[:8]; !bytes.Equal(got, want) || b.Len() != 8+256 {
		t.Errorf("got % x and %d bytes, want % x and %d bytes", got, b.Len(), want, 8+256)
	}
}

func TestReadFrame(t *testing.T) {
	for _, tc := range []struct {
		name    string
		frame   []byte
		payload string
		op      byte
	}{
		{"unmasked text", []byte{0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f}, "Hello", opText},
		{"256 bytes binary", append([]byte{0x82, 0x7e, 0x01, 0x00}, bytes.Repeat([]byte("a"), 256)...), strings.Repeat("a", 256), opBinary},
		{"64 KiB binary", append([]byte{0x82, 0x7f, 0, 0, 0, 0, 0, 1, 0, 0}, bytes.Repeat([]byte("a"), 65536)...), strings.Repeat("a", 65536), opBinary},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op, payload, err := readFrame(bufio.NewReader(bytes.NewReader(tc.frame)))
			if err != nil || op != tc.op || string(payload) != tc.payload {
				t.Errorf("got op %x, %d bytes, %v; want op %x, %d bytes", op, len(payload), err, tc.op, len(tc.payload))
			}
		})
	}
}
