package hardening

import (
	"fmt"
	"os"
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

// tapName is the name of the TAP device of newTap. Nothing else on the
// Host uses it, and it does not match the uplink pattern of a Board (eth*).
const tapName = "fenice-proof"

// TUNSETIFF, _IOW('T', 202, int), and its flags, from
// include/uapi/linux/if_tun.h.
const (
	tunSetIFF = 0x400454ca
	iffTap    = 0x0002
	iffNoPI   = 0x1000
)

// newTap makes the TAP device tapName, as Firecracker's network devices
// are made, and gives its file. The device is made in the Host's own
// network namespace: a new namespace does not inherit the Host's sysctls
// (see tryIPv6NewNetns), so there a try would not read the Host's
// defaults. The device is not persistent (no TUNSETPERSIST), so the kernel
// removes it when the file closes, and it is never up.
func newTap() (int, error) {
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var ifr [40]byte // struct ifreq: the name, then the flags
	copy(ifr[:], tapName)
	*(*uint16)(unsafe.Pointer(&ifr[16])) = iffTap | iffNoPI
	if err := ioctl(fd, tunSetIFF, &ifr); err != nil {
		_ = syscall.Close(fd)
		return -1, fmt.Errorf("TUNSETIFF: %w", err)
	}
	return fd, nil
}

// tryTapConf makes a TAP device and wants its sysctl file, such as
// ipv6/conf/<tap>/disable_ipv6, to read want. A new device takes the
// value of the default sysctl of its family.
func tryTapConf(family, name, want string) func() error {
	return func() error {
		fd, err := newTap()
		if err != nil {
			return fmt.Errorf("control: %w", err)
		}
		defer func() { _ = syscall.Close(fd) }()
		data, err := os.ReadFile("/proc/sys/net/" + family + "/conf/" + tapName + "/" + name)
		if err != nil {
			return fmt.Errorf("control: %w", err)
		}
		return judgeParam(data, want)
	}
}

// tryTapIPv6 wants a new TAP device to have disable_ipv6 1. A new device
// takes the value of net.ipv6.conf.default.disable_ipv6.
// ipv6.disable_ipv6=1 on the command line sets the same default at boot,
// so only a Host without both fails this proof, as with the "all" sysctl.
// So it covers the command line parameter; the sysctl alone has a NoProof
// entry.
var tryTapIPv6 = tryTapConf("ipv6", "disable_ipv6", "1")

// tryTapSendRedirects wants a new TAP device to have send_redirects 0. A
// new device takes net.ipv4.conf.default.send_redirects, which is 1 in the
// kernel. The kernel sends a redirect when all or the device says 1
// (IN_DEV_TX_REDIRECTS is IN_DEV_ORCONF), so the "all" sysctl alone does
// not stop it on a device made after boot, such as a VM's veth.
var tryTapSendRedirects = tryTapConf("ipv4", "send_redirects", "0")
