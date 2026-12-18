package boot

// The Host's active clocksource for the health line (#362). KVM's PTP clock
// (KVM_HC_CLOCK_PAIRING) exposes /dev/ptp0 to guests only when the Host uses
// tsc. This file has no build tag, so its tests also run on the Mac.

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// CurrentClocksourcePath is where the kernel reports the active clocksource.
const CurrentClocksourcePath = "/sys/devices/system/clocksource/clocksource0/current_clocksource"

// CheckClocksource reads the active clocksource from path. On bare metal
// (underHypervisor is false), any value other than "tsc" returns an error
// naming the clocksource. Under a hypervisor, the value is only reported.
// A missing, unreadable, or empty file always returns an error.
func CheckClocksource(path string, underHypervisor bool) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	cs := strings.TrimSpace(string(b))
	if cs == "" {
		return "", errors.New("empty clocksource")
	}
	if !underHypervisor && cs != "tsc" {
		return cs, fmt.Errorf("got %s, want tsc", cs)
	}
	return cs, nil
}

// WaitClocksource checks the active clocksource at path, waiting up to timeout
// for Linux's temporary "tsc-early" calibration clocksource to settle to "tsc"
// or a fallback. Any other value or read error returns at once.
func WaitClocksource(path string, underHypervisor bool, timeout, interval time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	for {
		cs, err := CheckClocksource(path, underHypervisor)
		if cs != "tsc-early" || !time.Now().Before(deadline) {
			return cs, err
		}
		time.Sleep(interval)
	}
}
