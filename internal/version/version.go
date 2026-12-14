// Package version holds the version of the fenice programs.
package version

import "fmt"

// Version and Commit are set at build time by the Makefile with -ldflags -X.
var (
	Version = "0.0.0-dev"
	Commit  = ""
)

// String returns the version line a program prints, such as
// "fenice 0.4.0 (1419053)".
func String(program string) string {
	if Commit == "" {
		return program + " " + Version
	}
	return fmt.Sprintf("%s %s (%s)", program, Version, Commit)
}
