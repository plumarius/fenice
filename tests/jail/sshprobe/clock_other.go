//go:build !linux

package main

import "time"

// monoNow returns a nanosecond timestamp for unit tests on non-Linux hosts.
func monoNow() int64 {
	return time.Now().UnixNano()
}
