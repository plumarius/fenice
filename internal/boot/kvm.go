//go:build linux

package boot

import (
	"fmt"
	"syscall"
)

// kvmCreateVM is _IO(KVMIO, 0x01) from include/uapi/linux/kvm.h: KVMIO is
// 0xAE, and _IO(t, nr) is t<<8 | nr.
const kvmCreateVM = 0xAE01

// CheckKVM reports whether KVM can make a VM: it opens /dev/kvm and creates
// a VM, then closes both, which frees the VM. Firecracker also checks the
// API version; the kernel is pinned, and its kvm.h fixes that at 12. KVM is
// built into the kernel, so a CPU without VMX, or a hypervisor without
// nested KVM, has no /dev/kvm at all.
func CheckKVM() error {
	kvm, err := syscall.Open("/dev/kvm", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open /dev/kvm: %w", err)
	}
	defer func() { _ = syscall.Close(kvm) }()
	vm, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(kvm), kvmCreateVM, 0)
	if errno != 0 {
		return fmt.Errorf("KVM_CREATE_VM: %w", errno)
	}
	return syscall.Close(int(vm))
}
