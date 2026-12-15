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

// RootAndCgroup2 gives the file system type of the root, such as "tmpfs", and
// whether cgroup2 is mounted. The last mount on "/" is the one in use,
// because a later mount covers an earlier one. A cgroup2 mount with options
// the kernel refuses fails as a whole, so mounted means right.
func RootAndCgroup2(entries []MountEntry) (root string, cgroup2 bool) {
	root = "unknown"
	if e, ok := lastRoot(entries); ok {
		root = e.FSType
	}
	for _, e := range entries {
		if e.Point == "/sys/fs/cgroup" && e.FSType == "cgroup2" {
			cgroup2 = true
		}
	}
	return root, cgroup2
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
