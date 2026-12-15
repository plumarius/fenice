// Package version holds the version of the fenice programs.
package version

import (
	"fmt"
	"runtime/debug"
	"strconv"
	"time"
)

// Version and Commit are set at build time by the Makefile with -ldflags -X.
var (
	Version = "0.0.0-dev"
	Commit  = ""
)

// CommitTime is the commit time of the build in Unix seconds, from
// "git log -1 --format=%ct". The Makefile sets it, for fenice-init only.
var CommitTime = ""

// Floor is the Host's clock floor: the clock is never earlier than the
// commit the image was built from (decision 25 in PLAN.md). make os refuses
// to build without CommitTime; a build without it, such as go build, has
// 1970 as its floor.
func Floor() time.Time {
	sec, _ := strconv.ParseInt(CommitTime, 10, 64)
	return time.Unix(sec, 0)
}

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
