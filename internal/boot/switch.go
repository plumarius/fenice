//go:build linux

package boot

import (
	"fmt"
	"os"
	"syscall"
)

// tmpfsMagic is statfs(2)'s type of a tmpfs; syscall does not export it.
// rootfs is a tmpfs, because os/kernel/rules.txt requires CONFIG_TMPFS.
const tmpfsMagic = 0x01021994

// newRoot is where stage 1 builds the new root.
const newRoot = "/newroot"

// SwitchRoot moves the running system from rootfs to a new tmpfs, so that
// the root has a parent mount. The jailer's pivot_root fails on rootfs
// (decision 3). It is stage 1 of fenice-init and runs before anything is
// mounted, so no other mount has to move. The steps and their sources are in
// docs/research/switch-root-step-by-step.md.
//
// When it returns an error before the move, the system is still on rootfs as
// it was. After the move, the root is the tmpfs. Either way the caller goes
// on booting; it never exits. say prints a line on the console.
func SwitchRoot(say func(string)) error {
	var rootFS syscall.Statfs_t
	if err := syscall.Statfs("/", &rootFS); err != nil {
		return err
	}
	// The delete below must never run on a disk.
	if rootFS.Type != tmpfsMagic {
		return fmt.Errorf("/ is not a tmpfs (type %#x)", rootFS.Type)
	}
	used, err := MeasureTree("/")
	if err != nil {
		return err
	}
	var si syscall.Sysinfo_t
	if err := syscall.Sysinfo(&si); err != nil {
		return err
	}
	size, err := RootSize(used.Bytes, uint64(si.Totalram)*uint64(si.Unit))
	if err != nil {
		return err
	}
	inodes := RootInodes(used.Entries)
	say(fmt.Sprintf("rootfs used=%dk entries=%d -> tmpfs size=%dk nr_inodes=%d",
		used.Bytes>>10, used.Entries, size>>10, inodes))

	// Not noexec: /init runs from it. Not nodev: the jailer makes /dev/kvm
	// with mknod in its jail on this root.
	if err := os.Mkdir(newRoot, 0o755); err != nil {
		return err
	}
	data := fmt.Sprintf("mode=0755,size=%d,nr_inodes=%d,noswap", size, inodes)
	if err := syscall.Mount("tmpfs", newRoot, "tmpfs", syscall.MS_NOSUID, data); err != nil {
		_ = os.Remove(newRoot)
		return fmt.Errorf("mount tmpfs on %s: %w", newRoot, err)
	}
	// Until the move, any failure takes the new tmpfs away again, and the
	// system stays on rootfs as it was.
	moved := false
	defer func() {
		if !moved {
			_ = syscall.Chdir("/")
			_ = syscall.Unmount(newRoot, syscall.MNT_DETACH) // frees the half copy
			_ = os.Remove(newRoot)
		}
	}()

	stats, err := CopyTree("/", newRoot)
	if err != nil {
		return err
	}
	say(fmt.Sprintf("copied=%d skipped=%d", stats.Copied, stats.Skipped))

	// Keep a handle on the old root: after the move it is covered, and the
	// handle is the only way to empty it.
	oldRootInfo, err := os.Lstat("/")
	if err != nil {
		return err
	}
	oldRoot, err := os.OpenRoot("/")
	if err != nil {
		return err
	}
	defer func() { _ = oldRoot.Close() }() // before execve; it is close-on-exec anyway
	if err := syscall.Chdir(newRoot); err != nil {
		return err
	}
	if err := syscall.Mount(newRoot, "/", "", syscall.MS_MOVE, ""); err != nil {
		return fmt.Errorf("move %s to /: %w", newRoot, err)
	}
	// From here on the tmpfs is mounted on /; there is no way back.
	moved = true
	if err := syscall.Chroot("."); err != nil {
		return fmt.Errorf("after the move: chroot: %w", err)
	}
	if err := syscall.Chdir("/"); err != nil {
		return fmt.Errorf("after the move: chdir: %w", err)
	}
	// The copy made the empty mount point too; it has no use on the new root.
	_ = os.Remove(newRoot)
	if failed := emptyTree(oldRoot, statOf(oldRootInfo).Dev); failed > 0 {
		say(fmt.Sprintf("error: %d names of the old root could not be removed", failed))
	}
	return nil
}
