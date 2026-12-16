package boot

import (
	"strings"
	"testing"
)

func TestUcodeRevision(t *testing.T) {
	block := func(flags, microcode string) string {
		s := "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Core(TM)\n"
		if microcode != "" {
			s += "microcode\t: " + microcode + "\n"
		}
		return s + "flags\t\t: fpu vme " + flags + "\n\n"
	}
	cases := map[string]struct{ cpuinfo, want string }{
		"real hardware": {block("sse2", "0x12b") + strings.Replace(block("sse2", "0x12b"), ": 0", ": 1", 1), "0x12b"},
		// QEMU's default CPU shows 0x1000065 (docs/research/health-line.md).
		"a VM":         {block("sse2 hypervisor", "0x1000065"), "none"},
		"no microcode": {block("sse2", ""), "none"},
	}
	for name, c := range cases {
		if got := UcodeRevision(c.cpuinfo); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestUnderHypervisor(t *testing.T) {
	block := func(flags string) string {
		return "processor\t: 0\nvendor_id\t: GenuineIntel\nflags\t\t: fpu vme " + flags + "\n\n"
	}
	cases := map[string]struct {
		cpuinfo string
		want    bool
	}{
		"real hardware": {block("sse2 vmx"), false},
		// QEMU, and the Proxmox test VM with --cpu host.
		"a VM": {block("sse2 hypervisor"), true},
		// Only a whole word counts.
		"a longer flag": {block("sse2 hypervisor_x"), false},
		// Only the first CPU is read.
		"second CPU only": {block("sse2") + strings.Replace(block("hypervisor"), ": 0", ": 1", 1), false},
		"no flags line":   {"processor\t: 0\n\n", false},
		"empty":           {"", false},
	}
	for name, c := range cases {
		if got := UnderHypervisor(c.cpuinfo); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
