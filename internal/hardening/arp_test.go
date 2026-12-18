package hardening

import (
	"bytes"
	"slices"
	"testing"
)

func TestARPFrame(t *testing.T) {
	dst := [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	sender := [6]byte{0x02, 0xfe, 1, 0, 0, 1}
	head := join(
		// Ethernet: the destination, the source (the sender), ETH_P_ARP.
		dst[:], sender[:], []byte{0x08, 0x06},
		// ARPHRD_ETHER, ETH_P_IP, address lengths 6 and 4.
		[]byte{0, 1, 0x08, 0x00, 6, 4},
	)
	tests := []struct {
		name string
		got  []byte
		want []byte
	}{
		{"request", arpFrame(arpOpRequest, dst, sender, [4]byte{10, 100, 0, 1}, [4]byte{10, 99, 0, 1}), join(
			head,
			// ARPOP_REQUEST, the sender's MAC and 10.100.0.1, a target MAC
			// of zeros and 10.99.0.1.
			[]byte{0, 1},
			sender[:], []byte{10, 100, 0, 1},
			make([]byte, 6), []byte{10, 99, 0, 1},
		)},
		{"reply", arpFrame(arpOpReply, dst, sender, [4]byte{10, 99, 1, 1}, [4]byte{10, 99, 0, 1}), join(
			head,
			// ARPOP_REPLY: the target MAC is the destination's.
			[]byte{0, 2},
			sender[:], []byte{10, 99, 1, 1},
			dst[:], []byte{10, 99, 0, 1},
		)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if len(tt.got) != 42 || !bytes.Equal(tt.got, tt.want) {
				t.Errorf("got  % x\nwant % x", tt.got, tt.want)
			}
		})
	}
}

func TestARPSender(t *testing.T) {
	tests := []struct {
		base  [4]byte
		batch byte
		i     int
		mac   [6]byte
		ip    [4]byte
	}{
		{[4]byte{10, 100, 0, 0}, 1, 0, [6]byte{0x02, 0xfe, 1, 0, 0, 1}, [4]byte{10, 100, 0, 1}},
		{[4]byte{10, 100, 0, 0}, 1, 299, [6]byte{0x02, 0xfe, 1, 0, 1, 0x2c}, [4]byte{10, 100, 1, 44}},
		{[4]byte{10, 99, 1, 0}, 2, 255, [6]byte{0x02, 0xfe, 2, 0, 1, 0}, [4]byte{10, 99, 2, 0}},
	}
	for _, tt := range tests {
		mac, ip := arpSender(tt.base, tt.batch, tt.i)
		if mac != tt.mac || ip != tt.ip {
			t.Errorf("arpSender(%v, %d, %d) = % x, %v; want % x, %v", tt.base, tt.batch, tt.i, mac, ip, tt.mac, tt.ip)
		}
	}
}

func TestNeighbours(t *testing.T) {
	data := []byte(`IP address       HW type     Flags       HW address            Mask     Device
10.99.0.2        0x1         0x2         02:fe:00:00:00:01     *        fp0
192.0.2.1        0x1         0x2         02:00:00:00:00:09     *        eth0
10.100.0.1       0x1         0x0         00:00:00:00:00:00     *        fp0
10.99.0.3        0x1         0x2         02:fe:00:00:00:02     *        fp01
`)
	want := []string{"10.99.0.2", "10.100.0.1"}
	if got := neighbours(data, "fp0"); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := neighbours([]byte("IP address       HW type     Flags       HW address            Mask     Device\n"), "fp0"); got != nil {
		t.Errorf("heading only: got %q", got)
	}
}
