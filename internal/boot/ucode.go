package boot

// The CPU microcode revision and the hypervisor flag for the health line.
// No build tag: the tests run on the Mac with sample text.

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
	if UnderHypervisor(cpuinfo) {
		return "none"
	}
	if revision := firstCPU(cpuinfo, "microcode"); revision != "" {
		return revision
	}
	return "none"
}

// UnderHypervisor reports whether the first CPU in the text of
// /proc/cpuinfo has the "hypervisor" flag. The kernel sets it from CPUID
// leaf 1, ECX bit 31, which a hypervisor sets for its guests. Then the
// side-channel controls depend on the outer hypervisor too, and the
// vulnerability files can say "Unknown: Dependent on hypervisor status"
// (docs/research/nested-virtualization.md).
func UnderHypervisor(cpuinfo string) bool {
	return slices.Contains(strings.Fields(firstCPU(cpuinfo, "flags")), "hypervisor")
}

// firstCPU returns the value of key in the first CPU's block of the text
// of /proc/cpuinfo, trimmed, or "" when the block has no such line.
func firstCPU(cpuinfo, key string) string {
	s := bufio.NewScanner(strings.NewReader(cpuinfo))
	for s.Scan() && s.Text() != "" { // an empty line ends the first CPU
		k, value, _ := strings.Cut(s.Text(), ":")
		if strings.TrimSpace(k) == key {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
