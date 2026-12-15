package boot

import (
	"fmt"
	"slices"
	"strings"
)

// A MountEntry is one line of /proc/self/mountinfo, with the fields the boot
// checks.
type MountEntry struct {
	Point  string // where it is mounted, as the kernel writes it
	FSType string
	Line   string // the whole line, for the console
}

// ParseMountInfo reads the text of /proc/self/mountinfo. The format is in
// proc_pid_mountinfo(5): six fields, any number of optional fields, a "-",
// then the type, the source and the file system options.
func ParseMountInfo(text string) ([]MountEntry, error) {
	var entries []MountEntry
	for line := range strings.Lines(text) {
		f := strings.Fields(line)
		sep := slices.Index(f, "-")
		if sep < 6 || len(f) < sep+4 {
			return nil, fmt.Errorf("mountinfo: cannot read line %q", strings.TrimSpace(line))
		}
		entries = append(entries, MountEntry{
			Point:  f[4],
			FSType: f[sep+1],
			Line:   strings.TrimSpace(line),
		})
	}
	return entries, nil
}

// MountReport gives the part of the boot line about the root and cgroup2,
// for example "root=tmpfs cgroup2=ok". The last mount on "/" is the one in
// use, because a later mount covers an earlier one. cgroup2 is "ok" when it
// is mounted: a mount with options the kernel refuses fails as a whole.
func MountReport(entries []MountEntry) string {
	root, cgroup := "unknown", "missing"
	if e, ok := lastRoot(entries); ok {
		root = e.FSType
	}
	for _, e := range entries {
		if e.Point == "/sys/fs/cgroup" && e.FSType == "cgroup2" {
			cgroup = "ok"
		}
	}
	return "root=" + root + " cgroup2=" + cgroup
}

// lastRoot returns the mount on "/" that is in use: a later mount covers an
// earlier one.
func lastRoot(entries []MountEntry) (MountEntry, bool) {
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].Point == "/" {
			return entries[i], true
		}
	}
	return MountEntry{}, false
}
