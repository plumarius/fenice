package hardening

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

// tryIPv6NewNetns makes a new network namespace, sets its lo up, and binds
// a socket to ::1. A new namespace does not inherit the Host's sysctls: its
// devices take ipv6.disable_ipv6 from the kernel command line. With IPv6
// on, setting lo up adds ::1 at once and the bind works; with it off, lo
// gets no IPv6 address and the bind gives EADDRNOTAVAIL. The control is
// 127.0.0.1, which lo gets when it goes up. The namespace goes away when
// the child exits.
func tryIPv6NewNetns() error {
	// The namespace belongs to this thread only; the child exits after the
	// try, so the thread stays locked.
	runtime.LockOSThread()
	if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
		return fmt.Errorf("control: %w", err)
	}
	fd4, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	var ifr [40]byte // struct ifreq: the name, then the flags
	copy(ifr[:], "lo")
	if err := ioctl(fd4, syscall.SIOCGIFFLAGS, &ifr); err != nil {
		return fmt.Errorf("control: lo flags: %w", err)
	}
	*(*uint16)(unsafe.Pointer(&ifr[16])) |= syscall.IFF_UP
	if err := ioctl(fd4, syscall.SIOCSIFFLAGS, &ifr); err != nil {
		return fmt.Errorf("control: lo up: %w", err)
	}
	if err := syscall.Bind(fd4, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		return fmt.Errorf("control: bind 127.0.0.1: %w", err)
	}
	fd6, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	return wantErrno(syscall.Bind(fd6, &syscall.SockaddrInet6{Addr: [16]byte{15: 1}}), syscall.EADDRNOTAVAIL)
}

func ioctl(fd int, req uintptr, arg *[40]byte) error {
	_, _, e := syscall.RawSyscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(unsafe.Pointer(arg)))
	return errnoOf(e)
}
