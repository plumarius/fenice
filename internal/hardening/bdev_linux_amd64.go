package hardening

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Ioctls of the loop driver, from include/uapi/linux/loop.h.
const (
	loopSetFD      = 0x4C00
	loopClrFD      = 0x4C01
	loopCtlGetFree = 0x4C82
)

// tryWriteMounted mounts a small FAT image through a loop device, read-only,
// then opens the loop device for writing. With BLK_DEV_WRITE_MOUNTED, the
// kernel's default, root may open it and write under the mounted file
// system, which can crash the kernel; without it the open gives EBUSY
// (bdev_may_open in block/bdev.c). The control is a read-only open.
func tryWriteMounted() error {
	return inTempDir(func(dir string) error {
		img := filepath.Join(dir, "fat.img")
		if err := os.WriteFile(img, fatImage(), 0o600); err != nil {
			return fmt.Errorf("control: %w", err)
		}
		defer func() { _ = os.Remove(img) }()
		dev, err := attachLoop(img)
		if err != nil {
			return fmt.Errorf("control: %w", err)
		}
		defer func() { _ = detachLoop(dev) }()
		mnt := filepath.Join(dir, "mnt")
		if err := os.Mkdir(mnt, 0o700); err != nil {
			return fmt.Errorf("control: %w", err)
		}
		defer func() { _ = os.Remove(mnt) }()
		if err := syscall.Mount(dev, mnt, "msdos", syscall.MS_RDONLY, ""); err != nil {
			return fmt.Errorf("control: mount %s: %w", dev, err)
		}
		defer func() { _ = syscall.Unmount(mnt, 0) }()
		ro, err := os.Open(dev)
		if err != nil {
			return fmt.Errorf("control: read-only open of the mounted %s: %w", dev, err)
		}
		_ = ro.Close()
		w, err := os.OpenFile(dev, os.O_WRONLY, 0)
		if err == nil {
			_ = w.Close()
		}
		var pathErr *os.PathError
		if errors.As(err, &pathErr) {
			err = pathErr.Err
		}
		return wantErrno(err, syscall.EBUSY)
	})
}

// attachLoop puts img on a free loop device and returns its path. The loop
// device's own file is closed again, so that it holds no write access when
// the mount asks for none to be open.
func attachLoop(img string) (string, error) {
	ctl, err := os.Open("/dev/loop-control")
	if err != nil {
		return "", err
	}
	n, _, e := syscall.Syscall(syscall.SYS_IOCTL, ctl.Fd(), loopCtlGetFree, 0)
	_ = ctl.Close()
	if e != 0 {
		return "", fmt.Errorf("LOOP_CTL_GET_FREE: %w", e)
	}
	dev := fmt.Sprintf("/dev/loop%d", n)
	f, err := os.OpenFile(img, os.O_RDWR, 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	l, err := os.OpenFile(dev, os.O_RDWR, 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = l.Close() }()
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, l.Fd(), loopSetFD, f.Fd()); e != 0 {
		return "", fmt.Errorf("LOOP_SET_FD: %w", e)
	}
	return dev, nil
}

func detachLoop(dev string) error {
	l, err := os.Open(dev)
	if err != nil {
		return err
	}
	defer func() { _ = l.Close() }()
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, l.Fd(), loopClrFD, 0)
	return errnoOf(e)
}

// fatImage is a FAT12 file system of 64 sectors of 512 bytes: a boot
// sector, one FAT of one sector, a root folder of 16 entries, and 61 empty
// clusters. fat_read_bpb in fs/fat/inode.c lists the fields it checks.
func fatImage() []byte {
	img := make([]byte, 64*512)
	b := img[:512]
	copy(b, []byte{0xEB, 0x3C, 0x90})
	copy(b[3:], "fenice  ")
	binary.LittleEndian.PutUint16(b[11:], 512) // bytes per sector
	b[13] = 1                                  // sectors per cluster
	binary.LittleEndian.PutUint16(b[14:], 1)   // reserved sectors
	b[16] = 1                                  // number of FATs
	binary.LittleEndian.PutUint16(b[17:], 16)  // root folder entries
	binary.LittleEndian.PutUint16(b[19:], 64)  // sectors
	b[21] = 0xF8                               // media: fixed disk
	binary.LittleEndian.PutUint16(b[22:], 1)   // sectors per FAT
	b[510], b[511] = 0x55, 0xAA
	// The FAT starts with the media byte, then an end of chain.
	copy(img[512:], []byte{0xF8, 0xFF, 0xFF})
	return img
}
