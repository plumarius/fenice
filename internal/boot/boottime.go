//go:build linux

package boot

import (
	"syscall"
	"time"
	"unsafe"
)

// clockBoottime is CLOCK_BOOTTIME from <linux/time.h>. The syscall package
// does not name it.
const clockBoottime = 7

// Uptime gives the time since the kernel started, the first number of
// /proc/uptime. It reads the clock with a syscall, so it also works in
// stage 1, before /proc is mounted. A failed read gives 0.
func Uptime() time.Duration {
	var ts syscall.Timespec
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, clockBoottime, uintptr(unsafe.Pointer(&ts)), 0)
	if errno != 0 {
		return 0
	}
	return time.Duration(ts.Nano())
}
