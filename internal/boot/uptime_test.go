package boot

import (
	"testing"
	"time"
)

// Each console line ends with the time since the kernel started, so a boot
// log shows where the time goes, and make test can hold the health line to
// a budget (tests/boot/budget.sh).
func TestWithUptimeAddsTheUptimeInSeconds(t *testing.T) {
	for _, tc := range []struct {
		line string
		up   time.Duration
		want string
	}{
		{"fenice: HEALTHY root=tmpfs", 2410 * time.Millisecond, "fenice: HEALTHY root=tmpfs up=2.41s"},
		{"fenice-init: uplink: waiting for carrier", 0, "fenice-init: uplink: waiting for carrier up=0.00s"},
		{"fenice-init: sntp: ok", 61*time.Second + 504*time.Millisecond, "fenice-init: sntp: ok up=61.50s"},
	} {
		if got := WithUptime(tc.line, tc.up); got != tc.want {
			t.Errorf("WithUptime(%q, %v) = %q, want %q", tc.line, tc.up, got, tc.want)
		}
	}
}
