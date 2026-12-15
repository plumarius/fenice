//go:build linux

package boot

import (
	"os"
)

// emptyTree removes everything below dir that is on device dev, and returns
// how many names it could not remove. It frees the RAM of the old root after
// the switch.
//
// It works through the os.Root handle, so it never follows a symlink out of
// the tree, and it does not enter a folder on another device, so another
// mount and its files stay. It goes on after a failure: what it cannot
// remove only costs RAM. The caller must check that dir is on a RAM file
// system: on a disk, this deletes real files. It does not use os.RemoveAll,
// which does not stop at mounts.
func emptyTree(dir *os.Root, dev uint64) (failed int) {
	f, err := dir.Open(".")
	if err != nil {
		return 1
	}
	names, err := f.Readdirnames(-1)
	_ = f.Close()
	if err != nil {
		failed++
	}
	for _, name := range names {
		fi, err := dir.Lstat(name)
		if err != nil {
			failed++
			continue
		}
		if fi.IsDir() {
			if statOf(fi).Dev != dev {
				continue // another mount: leave it
			}
			sub, err := dir.OpenRoot(name)
			if err != nil {
				failed++
				continue
			}
			failed += emptyTree(sub, dev)
			_ = sub.Close()
		}
		if err := dir.Remove(name); err != nil {
			failed++
		}
	}
	return failed
}
