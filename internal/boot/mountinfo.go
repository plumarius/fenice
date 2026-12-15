package boot

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// A MountEntry is one line of /proc/self/mountinfo, with the fields the boot
// checks.
type MountEntry struct {
	Point        string // where it is mounted, unescaped
	FSType       string
	SuperOptions string // file system options, such as nsdelegate
	Line         string // the whole line, for the console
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
			Point:        unescapeOctal(f[4]),
			FSType:       f[sep+1],
			SuperOptions: f[sep+3],
			Line:         strings.TrimSpace(line),
		})
	}
	return entries, nil
}

// unescapeOctal turns the kernel's \040 style escapes (space, tab, newline,
// backslash) back into bytes.
func unescapeOctal(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// MountReport gives the part of the boot line about the root and cgroup2,
// for example "root=tmpfs cgroup2=ok". The last mount on "/" is the one in
// use, because a later mount covers an earlier one. cgroup2 is "ok" only with
// the options the jailer setup relies on.
func MountReport(entries []MountEntry) string {
	root, cgroup := "unknown", "missing"
	if e, ok := lastRoot(entries); ok {
		root = e.FSType
	}
	for _, e := range entries {
		if e.Point == "/sys/fs/cgroup" && e.FSType == "cgroup2" {
			opts := strings.Split(e.SuperOptions, ",")
			if slices.Contains(opts, "nsdelegate") && slices.Contains(opts, "memory_recursiveprot") {
				cgroup = "ok"
			} else {
				cgroup = "missing-options"
			}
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
