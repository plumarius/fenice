// Package version holds the version of the fenice programs.
package version

import (
	"fmt"
	"runtime/debug"
)

// Version and Commit are set at build time by the Makefile with -ldflags -X.
var (
	Version = "0.0.0-dev"
	Commit  = ""
)

// String returns the version line a program prints, such as
// "fenice 0.4.0 (1419053)". Without a Commit from the Makefile it uses the
// commit that "go build" records, or "unknown" when there is none.
func String(program string) string {
	return fmt.Sprintf("%s %s (%s)", program, Version, commit())
}

func commit() string {
	if Commit != "" {
		return Commit
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 7 {
				return s.Value[:7]
			}
		}
	}
	return "unknown"
}
