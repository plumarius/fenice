package hardening

import (
	"bufio"
	"bytes"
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

// inTempDir runs f in a new folder under /tmp, then removes the folder.
func inTempDir(f func(dir string) error) error {
	dir, err := os.MkdirTemp("", "fenice-proof-")
	if err != nil {
		return err
	}
	return errors.Join(f(dir), os.RemoveAll(dir))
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
				return errors.Join(wantErrno(nil, syscall.ENXIO), syscall.Close(fd))
			}
			return wantErrno(err, syscall.ENXIO)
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
			return errors.Join(wantErrno(nil, syscall.ENODEV), syscall.Unmount(dir, 0))
		}
		return wantErrno(err, syscall.ENODEV)
	})
}

// v1OnlyControllers are the cgroup controllers that exist only for cgroup
// v1. NET_CLS_CGROUP turns on net_cls.
var v1OnlyControllers = []string{"debug", "devices", "freezer", "net_cls", "net_prio"}

// tryCgroups reads /proc/cgroups. In Linux 6.18 it lists each controller
// that has cgroup v1 files, so a v1-only controller that is built in shows
// up there. pids is the control: it has v1 files and the jailer needs it.
// memory is no control: with MEMCG_V1 off it has no v1 files.
func tryCgroups() error {
	data, err := os.ReadFile("/proc/cgroups")
	if err != nil {
		return err
	}
	listed := map[string]bool{}
	lines := bufio.NewScanner(bytes.NewReader(data))
	for lines.Scan() {
		name, _, _ := bytes.Cut(lines.Bytes(), []byte("\t"))
		listed[string(name)] = true
	}
	if !listed["pids"] {
		return errors.New("control: pids is not in /proc/cgroups")
	}
	var found []string
	for _, c := range v1OnlyControllers {
		if listed[c] {
			found = append(found, c)
		}
	}
	if len(found) > 0 {
		return fmt.Errorf("got %v", found)
	}
	return nil
}
