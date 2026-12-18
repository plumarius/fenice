//go:build linux

package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

const clockMonotonic = 1

// monoNow returns the kernel's CLOCK_MONOTONIC time in nanoseconds. Every
// process on the Host reads the same clock, so timestamps from separate runs
// of fcapi and sshprobe can be subtracted directly.
func monoNow() int64 {
	var ts syscall.Timespec
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, clockMonotonic, uintptr(unsafe.Pointer(&ts)), 0)
	if errno != 0 {
		panic(fmt.Sprintf("clock_gettime(CLOCK_MONOTONIC): %v", errno))
	}
	return ts.Sec*1e9 + ts.Nsec
}
