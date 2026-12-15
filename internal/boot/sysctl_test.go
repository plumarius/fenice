package boot

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The table holds each name and value of issue #54, as corrected after #45,
// so a removed or changed line fails here.
func TestSysctlTable(t *testing.T) {
	want := map[string]string{
		"kernel.kptr_restrict":                   "2",
		"kernel.dmesg_restrict":                  "1",
		"kernel.perf_event_paranoid":             "3",
		"kernel.sysrq":                           "0",
		"kernel.panic":                           "10",
		"kernel.panic_on_oops":                   "1",
		"kernel.ctrl-alt-del":                    "0",
		"kernel.randomize_va_space":              "2",
		"kernel.yama.ptrace_scope":               "2",
		"dev.tty.ldisc_autoload":                 "0",
		"dev.tty.legacy_tiocsti":                 "0",
		"vm.mmap_min_addr":                       "65536",
		"vm.mmap_rnd_bits":                       "32",
		"user.max_user_namespaces":               "0",
		"fs.protected_symlinks":                  "1",
		"fs.protected_hardlinks":                 "1",
		"fs.protected_fifos":                     "2",
		"fs.protected_regular":                   "2",
		"fs.suid_dumpable":                       "0",
		"net.ipv4.conf.all.accept_redirects":     "0",
		"net.ipv4.conf.default.accept_redirects": "0",
		"net.ipv6.conf.all.disable_ipv6":         "1",
		"net.ipv6.conf.default.disable_ipv6":     "1",
	}
	got := map[string]string{}
	for _, s := range Sysctls {
		if _, dup := got[s.Name]; dup {
			t.Errorf("%s is in the table twice", s.Name)
		}
		got[s.Name] = s.Value
	}
	if !maps.Equal(got, want) {
		for name, v := range want {
			if got[name] != v {
				t.Errorf("%s = %q, want %q", name, got[name], v)
			}
		}
		for name := range got {
			if _, ok := want[name]; !ok {
				t.Errorf("%s is in the table, but not in the test", name)
			}
		}
	}
}

// Writing all sets default too, so all comes first and default is then a
// check (docs/research/hardening-sysctls.md, section 4).
func TestSysctlTableWritesAllBeforeDefault(t *testing.T) {
	names := make([]string, len(Sysctls))
	for i, s := range Sysctls {
		names[i] = s.Name
	}
	for _, prefix := range []string{"net.ipv4.conf.", "net.ipv6.conf."} {
		for _, key := range []string{"accept_redirects", "disable_ipv6"} {
			all := slices.Index(names, prefix+"all."+key)
			dflt := slices.Index(names, prefix+"default."+key)
			if all >= 0 && dflt >= 0 && all > dflt {
				t.Errorf("%sdefault.%s comes before all", prefix, key)
			}
		}
	}
}

func TestSysctlPath(t *testing.T) {
	cases := map[string]string{
		"kernel.ctrl-alt-del":            "/proc/sys/kernel/ctrl-alt-del",
		"kernel.yama.ptrace_scope":       "/proc/sys/kernel/yama/ptrace_scope",
		"net.ipv6.conf.all.disable_ipv6": "/proc/sys/net/ipv6/conf/all/disable_ipv6",
	}
	for name, want := range cases {
		got, err := SysctlPath("/proc/sys", name)
		if err != nil || got != want {
			t.Errorf("SysctlPath(%q) = %q, %v; want %q", name, got, err, want)
		}
	}
	for _, bad := range []string{"", "kernel/sysrq", "kernel..sysrq", ".kernel", "kernel.", "kernel.."} {
		if got, err := SysctlPath("/proc/sys", bad); err == nil {
			t.Errorf("SysctlPath(%q) = %q, want an error", bad, got)
		}
	}
}

// Every line is written, also after a failed one, and each is read back. A
// missing file is a failure, not a skip.
func TestWriteSysctls(t *testing.T) {
	root := t.TempDir()
	mkfile := func(rel, content string) {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mkfile("kernel/kptr_restrict", "0\n")
	mkfile("vm/mmap_rnd_bits", "28\n") // longer than the new value
	// A file that takes the write but reads back something else.
	if err := os.Symlink(os.DevNull, filepath.Join(root, "kernel", "sysrq")); err != nil {
		t.Fatal(err)
	}
	table := []Sysctl{
		{"kernel.yama.ptrace_scope", "2"}, // missing, and first
		{"kernel.kptr_restrict", "2"},
		{"kernel.sysrq", "0"},
		{"vm.mmap_rnd_bits", "3"},
	}
	errs := WriteSysctls(root, table)

	for rel, want := range map[string]string{"kernel/kptr_restrict": "2", "vm/mmap_rnd_bits": "3"} {
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil || strings.TrimSpace(string(b)) != want {
			t.Errorf("%s = %q, %v; want %q", rel, b, err, want)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "kernel", "yama")); !os.IsNotExist(err) {
		t.Errorf("WriteSysctls created a missing sysctl: %v", err)
	}
	var failed []string
	for _, err := range errs {
		failed = append(failed, err.Name)
		if !strings.HasPrefix(err.Error(), err.Name+": ") {
			t.Errorf("error %q does not start with the name", err.Error())
		}
	}
	if want := []string{"kernel.yama.ptrace_scope", "kernel.sysrq"}; !slices.Equal(failed, want) {
		t.Errorf("failed = %q, want %q", failed, want)
	}
	if len(errs) == 2 && !strings.Contains(errs[1].Error(), `reads "", want "0"`) {
		t.Errorf("read-back error = %q", errs[1].Error())
	}
}

func TestIPv6Addresses(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]struct {
		content *string
		want    int
	}{
		"missing": {nil, 0}, // ipv6.disable=1
		"empty":   {ptr(""), 0},
		"two": {ptr("fe80000000000000505400fffe123456 02 40 20 80     eth0\n" +
			"00000000000000000000000000000001 01 80 10 80       lo\n"), 2},
	}
	for name, c := range cases {
		path := filepath.Join(dir, name)
		if c.content != nil {
			if err := os.WriteFile(path, []byte(*c.content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		got, err := IPv6Addresses(path)
		if err != nil || got != c.want {
			t.Errorf("%s: IPv6Addresses = %d, %v; want %d", name, got, err, c.want)
		}
	}
	if _, err := IPv6Addresses(dir); err == nil {
		t.Error("IPv6Addresses of a directory: no error")
	}
}

func ptr(s string) *string { return &s }
