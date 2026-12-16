package hardening

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

// KVM ioctl numbers from include/uapi/linux/kvm.h (KVMIO is 0xAE). The
// sizes in the _IOW and _IOWR numbers are those of struct
// kvm_xen_hvm_config (56 bytes) and the head of struct kvm_cpuid2 (8).
const (
	kvmCreateVM            = 0xAE01     // _IO(KVMIO, 0x01)
	kvmGetSupportedCPUID   = 0xC008AE05 // _IOWR(KVMIO, 0x05, struct kvm_cpuid2)
	kvmCreateVCPU          = 0xAE41     // _IO(KVMIO, 0x41)
	kvmXenHVMConfig        = 0x4038AE7A // _IOW(KVMIO, 0x7a, struct kvm_xen_hvm_config)
	kvmSMI                 = 0xAEB7     // _IO(KVMIO, 0xb7)
	kvmGetSupportedHVCPUID = 0xC008AEC1 // _IOWR(KVMIO, 0xc1, struct kvm_cpuid2)
	kvmMaxCPUIDEntries     = 256        // KVM_MAX_CPUID_ENTRIES
)

// openKVM opens /dev/kvm. With no /dev/kvm (QEMU on the Mac, the CI
// runner) nothing can reach KVM, so the KVM proofs hold there, and the
// health line says kvm=no; ok is false then.
func openKVM() (fd int, ok bool, err error) {
	fd, err = syscall.Open("/dev/kvm", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if errors.Is(err, syscall.ENOENT) {
		return -1, false, nil
	}
	if err != nil {
		return -1, false, fmt.Errorf("control: open /dev/kvm: %w", err)
	}
	return fd, true, nil
}

// newVM opens /dev/kvm and makes a VM; ok is false with no /dev/kvm. The
// child exits after the try, which closes the files.
func newVM() (vm int, ok bool, err error) {
	kvm, ok, err := openKVM()
	if !ok {
		return -1, false, err
	}
	r, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(kvm), kvmCreateVM, 0)
	if e != 0 {
		return -1, false, fmt.Errorf("control: KVM_CREATE_VM: %w", e)
	}
	return int(r), true, nil
}

func kvmIoctl(fd int, req uintptr, arg unsafe.Pointer) error {
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(arg))
	return errnoOf(e)
}

// trySMI asks KVM to send an SMI to a new vCPU. A guest in System
// Management Mode runs KVM's SMM emulation, a large and rarely used part of
// KVM. With KVM_SMM off, kvm_inject_smi is a stub that gives ENOTTY; with
// it on, KVM takes the SMI and answers 0.
func trySMI() error {
	vm, ok, err := newVM()
	if !ok {
		return err
	}
	r, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(vm), kvmCreateVCPU, 0)
	if e != 0 {
		return fmt.Errorf("control: KVM_CREATE_VCPU: %w", e)
	}
	return wantErrno(kvmIoctl(int(r), kvmSMI, nil), syscall.ENOTTY)
}

// tryXenConfig turns on Xen emulation for a new VM with an empty config:
// flags 0 and no hypercall MSR. With KVM_XEN off, the VM has no such ioctl
// and answers ENOTTY; with it on, KVM takes the config and answers 0.
func tryXenConfig() error {
	vm, ok, err := newVM()
	if !ok {
		return err
	}
	var config [56]byte // struct kvm_xen_hvm_config, all zero
	return wantErrno(kvmIoctl(vm, kvmXenHVMConfig, unsafe.Pointer(&config)), syscall.ENOTTY)
}

// tryHypervCPUID asks /dev/kvm for the CPUID leaves of its Hyper-V
// emulation, with room for none. With KVM_HYPERV off, /dev/kvm has no such
// ioctl and answers EINVAL; with it on, KVM answers E2BIG, because the
// leaves do not fit.
func tryHypervCPUID() error {
	kvm, ok, err := openKVM()
	if !ok {
		return err
	}
	var head [8]byte // struct kvm_cpuid2: nent 0, padding
	return wantErrno(kvmIoctl(kvm, kvmGetSupportedHVCPUID, unsafe.Pointer(&head)), syscall.EINVAL)
}

// tryNestedCPUID asks /dev/kvm which CPUID bits a guest can have, for
// judgeNoNested. With kvm_intel.nested=0, KVM never offers VMX to a guest,
// and it keeps VMX out of the guest's CPUID also when a VMM sets it, so no
// guest can run VMs of its own. The Host has no kvm_amd; on an AMD CPU, as
// some CI runners have, the bit is SVM.
func tryNestedCPUID() error {
	kvm, ok, err := openKVM()
	if !ok {
		return err
	}
	buf := make([]byte, 8+kvmMaxCPUIDEntries*kvmCPUIDEntrySize)
	*(*uint32)(unsafe.Pointer(&buf[0])) = kvmMaxCPUIDEntries
	if err := kvmIoctl(kvm, kvmGetSupportedCPUID, unsafe.Pointer(&buf[0])); err != nil {
		return fmt.Errorf("control: KVM_GET_SUPPORTED_CPUID: %w", err)
	}
	n := *(*uint32)(unsafe.Pointer(&buf[0]))
	return judgeNoNested(buf[8 : 8+n*kvmCPUIDEntrySize])
}
