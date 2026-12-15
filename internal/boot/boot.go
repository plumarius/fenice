//go:build linux

// Package boot holds the steps that fenice-init, the Host's PID 1, runs at
// boot. Later issues add the uplink and the clock.
//
// Buildroot builds fenice-init with no internet and no vendor folder, so this
// package and the program import only the standard library and the module's
// own leaf packages.
//
// Most files are Linux-only (//go:build linux). The pure ones, rootsize.go
// and mountinfo.go, have no tag, so their tests also run on the Mac.
//
// "rootfs" here is the kernel's first root file system, which holds the
// unpacked initramfs. It is not the Base image of a VM (GLOSSARY.md).
package boot

import (
	"fmt"
	"os"
	"syscall"
)

// A Mount is one file system that the Host mounts at boot.
type Mount struct {
	Source, Target, FSType string
	Flags                  uintptr
	Data                   string
}

// BaseMounts are the kernel file systems every later step needs, mounted in
// stage 2, on the new root. The kernel does not mount devtmpfs by itself when
// it starts from an initramfs.
var BaseMounts = []Mount{
	{"devtmpfs", "/dev", "devtmpfs", syscall.MS_NOSUID | syscall.MS_NOEXEC, "mode=0755"},
	{"proc", "/proc", "proc", syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC, ""},
	{"sysfs", "/sys", "sysfs", syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC, ""},
	// The jailer finds cgroup2 through /proc/mounts. nsdelegate and
	// memory_recursiveprot are system-wide and match systemd's choice.
	{"cgroup2", "/sys/fs/cgroup", "cgroup2", syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC, "nsdelegate,memory_recursiveprot"},
}

// MountAll creates each mount point and mounts the file systems in order. It
// stops at the first error.
func MountAll(mounts []Mount) error {
	for _, m := range mounts {
		if err := os.MkdirAll(m.Target, 0o755); err != nil {
			return fmt.Errorf("create %s: %w", m.Target, err)
		}
		if err := syscall.Mount(m.Source, m.Target, m.FSType, m.Flags, m.Data); err != nil {
			return fmt.Errorf("mount %s on %s: %w", m.FSType, m.Target, err)
		}
	}
	return nil
}

// ReopenConsole points fd 0, 1 and 2 at /dev/console on the new devtmpfs.
// The kernel opened them on the old root's console node, which keeps that
// file alive. os.Stdout stays valid: it is fd 1.
func ReopenConsole() error {
	// syscall.Open does not add O_CLOEXEC by itself; without it the fd
	// would leak into every child.
	fd, err := syscall.Open("/dev/console", syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	if fd <= 2 {
		return fmt.Errorf("/dev/console opened as fd %d: fd 0 to 2 were closed", fd)
	}
	defer func() { _ = syscall.Close(fd) }() // fd 0 to 2 hold the console now
	for n := range 3 {
		// Flags 0: fd 0 to 2 stay open across execve, for the children.
		if err := syscall.Dup3(fd, n, 0); err != nil {
			return err
		}
	}
	return nil
}

// MountState reads the mount table. It returns the report on the root and
// cgroup2, for example "root=tmpfs cgroup2=ok", and the mountinfo line of
// the root, so the console shows its options.
func MountState() (report, rootLine string, err error) {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return "", "", err
	}
	entries, err := ParseMountInfo(string(b))
	if err != nil {
		return "", "", err
	}
	if root, ok := lastRoot(entries); ok {
		rootLine = root.Line
	}
	return MountReport(entries), rootLine, nil
}
