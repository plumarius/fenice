package boot

import (
	"errors"
	"fmt"
)

// rootHeadroom is the room on the new root for files written at run time,
// mainly the jailer's copy of Firecracker for each VM, until the jail folder
// gets its own mount. It is a first guess; the boot prints the numbers.
const rootHeadroom = 64 << 20

// RootSize returns size= for the tmpfs that becomes the root: the bytes the
// image uses now plus rootHeadroom, rounded up to whole MiB. A tmpfs with no
// size= may grow to half of the RAM, and the OOM killer cannot free that
// memory, so the size is refused when it is more than a quarter of ram.
func RootSize(used, ram uint64) (uint64, error) {
	const mib = 1 << 20
	if ram == 0 {
		return 0, errors.New("the kernel reported no RAM")
	}
	size := (used + rootHeadroom + mib - 1) &^ (mib - 1)
	if size > ram/4 {
		return 0, fmt.Errorf("the root needs %d MiB, more than a quarter of the %d MiB of RAM", size/mib, ram/mib)
	}
	return size, nil
}

// RootInodes returns nr_inodes= for the new root: twice the entries the image
// has now plus a fixed budget, so the files written at run time fit.
func RootInodes(entries uint64) uint64 {
	return 2*entries + 8192
}
