package boot

// The CPU microcode revision for the health line. No build tag: the test
// runs on the Mac with sample text.

import (
	"bufio"
	"slices"
	"strings"
)

// UcodeRevision returns the CPU microcode revision from the text of
// /proc/cpuinfo, such as "0x12b", or "none". In a VM the hypervisor
// chooses the value, and it says nothing about the image's microcode;
// QEMU's default CPU shows 0x1000065. The kernel leaves the line out when
// the revision is 0.
func UcodeRevision(cpuinfo string) string {
	revision, vm := "none", false
	s := bufio.NewScanner(strings.NewReader(cpuinfo))
	for s.Scan() && s.Text() != "" { // an empty line ends the first CPU
		key, value, _ := strings.Cut(s.Text(), ":")
		switch strings.TrimSpace(key) {
		case "microcode":
			revision = strings.TrimSpace(value)
		case "flags":
			vm = slices.Contains(strings.Fields(value), "hypervisor")
		}
	}
	if vm {
		return "none"
	}
	return revision
}
