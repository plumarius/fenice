package main

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

// tap is an open file of a TAP device, attached as Firecracker attaches.
type tap struct {
	fd  int
	dev string
}

// attach opens /dev/net/tun and attaches it to the existing TAP device
// dev, as uid and gid when they are not -1.
//
// /dev/net/tun is opened first, as root. On the Host it is root's, mode
// 0600: devtmpfs gives a node 0600 when its driver names no mode
// (drivers/base/devtmpfs.c line 196), and tun names none
// (drivers/net/tun.c lines 3579 to 3584). Firecracker opens its own copy
// in the jail, which the jailer gives to the VM's uid. The check that
// keeps another VM off the tap does not look at the open: TUNSETIFF calls
// tun_permitted (tun.c lines 525 to 538 and 2814 to 2815), which reads
// the credentials of the caller at that moment. So the ids are dropped
// between the open and TUNSETIFF.
func attach(dev string, uid, gid int) (*tap, error) {
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	t := &tap{fd: fd, dev: dev}
	if uid >= 0 {
		if err := drop(uid, gid); err != nil {
			t.close()
			return nil, err
		}
	}
	// The flags Firecracker v1.18.0 sets
	// (src/vmm/src/devices/virtio/net/tap.rs line 140).
	var ifr [40]byte // struct ifreq: the name, then the flags
	copy(ifr[:15], dev)
	*(*uint16)(unsafe.Pointer(&ifr[16])) = syscall.IFF_TAP | syscall.IFF_NO_PI | syscall.IFF_VNET_HDR
	if err := ioctl(fd, syscall.TUNSETIFF, unsafe.Pointer(&ifr)); err != nil {
		t.close()
		return nil, fmt.Errorf("TUNSETIFF %s: %w", dev, err)
	}
	// Firecracker sets the header size to that of struct
	// virtio_net_hdr_v1 (tap.rs line 174, device.rs line 366); the
	// kernel's default is the 10-byte struct virtio_net_hdr.
	size := int32(vnetHdrLen)
	if err := ioctl(fd, syscall.TUNSETVNETHDRSZ, unsafe.Pointer(&size)); err != nil {
		t.close()
		return nil, fmt.Errorf("TUNSETVNETHDRSZ %d: %w", size, err)
	}
	return t, nil
}

// drop sets every uid and gid of the process to uid and gid, with no
// supplementary groups, as the jailer does for Firecracker. Go's syscall
// package makes each call on every thread of the process on Linux.
func drop(uid, gid int) error {
	if err := syscall.Setgroups(nil); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setresgid(gid, gid, gid); err != nil {
		return fmt.Errorf("setresgid %d: %w", gid, err)
	}
	if err := syscall.Setresuid(uid, uid, uid); err != nil {
		return fmt.Errorf("setresuid %d: %w", uid, err)
	}
	return nil
}

// addrs returns the MAC address and the IPv4 address of the device.
func (t *tap) addrs() ([6]byte, [4]byte, error) {
	var mac [6]byte
	var ip [4]byte
	s, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return mac, ip, fmt.Errorf("socket: %w", err)
	}
	defer func() { _ = syscall.Close(s) }()
	var ifr [40]byte
	copy(ifr[:15], t.dev)
	if err := ioctl(s, syscall.SIOCGIFHWADDR, unsafe.Pointer(&ifr)); err != nil {
		return mac, ip, fmt.Errorf("SIOCGIFHWADDR %s: %w", t.dev, err)
	}
	// struct sockaddr after the name: the family, then the address.
	copy(mac[:], ifr[18:24])
	ifr = [40]byte{}
	copy(ifr[:15], t.dev)
	if err := ioctl(s, syscall.SIOCGIFADDR, unsafe.Pointer(&ifr)); err != nil {
		return mac, ip, fmt.Errorf("SIOCGIFADDR %s: %w", t.dev, err)
	}
	// struct sockaddr_in: the family, the port, then the address.
	copy(ip[:], ifr[20:24])
	return mac, ip, nil
}

// write sends b, the virtio-net header and the frame, in one write, as
// Firecracker does for each frame of the guest.
func (t *tap) write(b []byte) error {
	n, err := syscall.Write(t.fd, b)
	if err != nil {
		return fmt.Errorf("write to %s: %w", t.dev, err)
	}
	if n != len(b) {
		return errors.New("short write to " + t.dev)
	}
	return nil
}

func (t *tap) close() {
	_ = syscall.Close(t.fd)
}

func ioctl(fd int, req uintptr, arg unsafe.Pointer) error {
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(arg))
	if e != 0 {
		return e
	}
	return nil
}
