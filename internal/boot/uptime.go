package boot

// Boot timing for the console lines (#156). This file has no build tag, so
// its tests also run on the Mac. The research behind it is
// docs/research/speed-and-efficiency.md, section 0.

import (
	"fmt"
	"time"
)

// WithUptime adds the time since the kernel started to a console line, in
// seconds with two decimals:
//
//	fenice: HEALTHY root=tmpfs ... up=2.41s
//
// tests/boot/budget.sh reads it from the health line.
func WithUptime(line string, up time.Duration) string {
	return fmt.Sprintf("%s up=%.2fs", line, up.Seconds())
}
