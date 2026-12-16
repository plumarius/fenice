package hardening

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// The tries of the files and file systems that are gone. A missing file
// alone can pass for the wrong reason, such as /sys not mounted or a typing
// mistake in the path, so each try first checks a control that must exist.
// The stock kernel test catches a typing mistake in the path itself. A
// failed control starts with "control: ", and that test tells it apart.

// tryGone wants path to be missing, and control to be there.
func tryGone(path, control string) func() error {
	return func() error {
		if _, err := os.Stat(control); err != nil {
			return fmt.Errorf("control: %w", err)
		}
		_, err := os.Stat(path)
		return wantErrno(err, syscall.ENOENT)
	}
}

// inTempDir runs f in a new folder under /tmp, then removes the folder. f
// removes what it made. os.Remove, not os.RemoveAll: if a mount on the
// folder is still there, the remove fails instead of walking into it.
func inTempDir(f func(dir string) error) error {
	dir, err := os.MkdirTemp("", "fenice-proof-")
	if err != nil {
		return err
	}
	return errors.Join(f(dir), os.Remove(dir))
}

// tryCharDevice makes a node for the character device major:minor in a new
// folder and opens it. With the driver gone, open gives ENXIO. This proves
// that the driver is gone, not only its node in /dev. A kernel with the
// driver opens the node for root, or answers EPERM under lockdown. A user
// that is not root gets EPERM from mknod.
func tryCharDevice(major, minor int) func() error {
	return func() error {
		return inTempDir(func(dir string) error {
			node := filepath.Join(dir, "dev")
			// The old encoding of a device number, right for major < 4096
			// and minor < 256.
			if err := syscall.Mknod(node, syscall.S_IFCHR|0o600, major<<8|minor); err != nil {
				return fmt.Errorf("mknod: %w", err)
			}
			fd, err := syscall.Open(node, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
			if err == nil {
				return errors.Join(errors.New("got success"), syscall.Close(fd), os.Remove(node))
			}
			return errors.Join(wantErrno(err, syscall.ENXIO), os.Remove(node))
		})
	}
}

// tryDebugfs mounts debugfs on a new folder. With DEBUG_FS off the kernel
// does not know the file system type and answers ENODEV. If the mount works,
// the try unmounts it again.
func tryDebugfs() error {
	return inTempDir(func(dir string) error {
		err := syscall.Mount("none", dir, "debugfs", 0, "")
		if err == nil {
			return errors.Join(errors.New("got success"), syscall.Unmount(dir, 0))
		}
		return wantErrno(err, syscall.ENODEV)
	})
}

// tryCgroups reads /proc/cgroups for judgeCgroups.
func tryCgroups(unwanted []string) func() error {
	return func() error {
		data, err := os.ReadFile("/proc/cgroups")
		if err != nil {
			return err
		}
		return judgeCgroups(data, unwanted)
	}
}

// tryFilesystems reads /proc/filesystems for judgeFilesystems. It does not
// mount the file system: see lockdown_linux_amd64.go for tracefs.
func tryFilesystems(fs string) func() error {
	return func() error {
		data, err := os.ReadFile("/proc/filesystems")
		if err != nil {
			return err
		}
		return judgeFilesystems(data, fs)
	}
}
