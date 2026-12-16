package hardening

import (
	"fmt"
	"os"
)

// The tries of the memory hardening (#29). Most of it acts only when a
// kernel bug corrupts memory, so it has no proof; these read the state that
// the kernel shows.

// tryParam reads a parameter of a built-in part of the kernel, for
// judgeParam. Some of these files only root may read.
func tryParam(path, want string) func() error {
	return func() error {
		// No file means the option is off: a failure, not a control.
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return judgeParam(data, want)
	}
}

// trySlabinfo reads /proc/slabinfo, for judgeSlabinfo. Only root may read it.
func trySlabinfo(prefix string) func() error {
	return func() error {
		data, err := os.ReadFile("/proc/slabinfo")
		if err != nil {
			return fmt.Errorf("control: %w", err)
		}
		return judgeSlabinfo(data, prefix)
	}
}
