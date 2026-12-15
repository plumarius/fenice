//go:build linux

package boot

import (
	"fmt"
	"syscall"
)

// ioctl numbers from include/uapi/linux/kvm.h: _IO(KVMIO, nr) is
// 0xAE<<8 | nr.
const (
	kvmGetAPIVersion = 0xAE00
	kvmCreateVM      = 0xAE01
	kvmAPIVersion    = 12
)

// CheckKVM reports whether KVM can make a VM: it opens /dev/kvm, checks
// the API version, and creates a VM, as Firecracker does before it starts
// one. Closing the file descriptors frees the VM. KVM is built into the
// kernel, so a CPU without VMX, or a hypervisor without nested KVM, has no
// /dev/kvm at all.
func CheckKVM() error {
	kvm, err := syscall.Open("/dev/kvm", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open /dev/kvm: %w", err)
	}
	defer func() { _ = syscall.Close(kvm) }()
	v, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(kvm), kvmGetAPIVersion, 0)
	if errno != 0 {
		return fmt.Errorf("KVM_GET_API_VERSION: %w", errno)
	}
	if v != kvmAPIVersion {
		return fmt.Errorf("KVM API version %d, want %d", v, kvmAPIVersion)
	}
	vm, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(kvm), kvmCreateVM, 0)
	if errno != 0 {
		return fmt.Errorf("KVM_CREATE_VM: %w", errno)
	}
	return syscall.Close(int(vm))
}
