package main

import (
	"bytes"
	"strings"
	"syscall"
	"testing"
)

func TestRunRefusesBadUsage(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"nope"},
		{"root"},
		{"root", "1"},
		{"root", "x", "/run"},
		{"root", "0", "/run"},
		{"root", "-1", "/run"},
		{"fds", "1", "/run", "extra"},
		{"cookie"},
		{"cookie", "1", "2"},
		{"cookie", "pid"},
		{"seccomp", "/stage/seccomp"},
		{"seccomp", "-uid", "100050", "/stage/seccomp"},
		{"seccomp", "-uid", "0", "-gid", "100050", "/stage/seccomp"},
		{"seccomp", "-uid", "100050", "-gid", "0", "/stage/seccomp"},
		{"seccomp", "-uid", "4294967295", "-gid", "100050", "/stage/seccomp"},
		{"seccomp", "-uid", "100050", "-gid", "4294967295", "/stage/seccomp"},
		{"try", "-uid", "4294967295", "-gid", "4294967295", "none", "getpid"},
		{"seccomp", "-uid", "100050", "-gid", "100050"},
		{"seccomp", "-uid", "x", "-gid", "100050", "/stage/seccomp"},
		{"try", "-uid", "100050", "-gid", "100050", "none"},
		{"try", "-uid", "100050", "-gid", "100050", "none", "nope"},
		{"try", "none", "getpid"},
	} {
		var out, errOut bytes.Buffer
		if got := run(args, &out, &errOut); got != 2 {
			t.Errorf("%q: exit %d, want 2; stderr %q", args, got, errOut.String())
		}
		if !strings.Contains(errOut.String(), "usage: posture") {
			t.Errorf("%q: no usage in %q", args, errOut.String())
		}
	}
}

func TestClassifyFDAllows(t *testing.T) {
	for _, c := range []struct {
		num    int
		link   string
		isSock bool
		inJail bool
		want   string
	}{
		{0, "/dev/null", false, false, "fd 0, 1 or 2"},
		{1, "/run/fenice-test/logs/vm-1.123.console", false, false, "fd 0, 1 or 2"},
		{2, "pipe:[1234]", false, false, "fd 0, 1 or 2"},
		{3, "/dev/kvm", false, true, "a file in the jail"},
		{9, "/rootfs.ext4", false, true, "a file in the jail"},
		{10, "anon_inode:kvm-vm", false, false, "an allowed anonymous inode"},
		{11, "anon_inode:kvm-vcpu:0", false, false, "an allowed anonymous inode"},
		{12, "anon_inode:kvm-vcpu:15", false, false, "an allowed anonymous inode"},
		{13, "anon_inode:[eventfd]", false, false, "an allowed anonymous inode"},
		{14, "anon_inode:[timerfd]", false, false, "an allowed anonymous inode"},
		{15, "anon_inode:[eventpoll]", false, false, "an allowed anonymous inode"},
		{16, "socket:[56789]", true, false, "a socket"},
	} {
		got, ok := classifyFD(c.num, c.link, c.isSock, c.inJail)
		if !ok || got != c.want {
			t.Errorf("fd %d %q: got %q, %v; want %q", c.num, c.link, got, ok, c.want)
		}
	}
}

func TestClassifyFDRefuses(t *testing.T) {
	for _, link := range []string{
		"/etc/passwd",
		"anon_inode:[io_uring]",
		"anon_inode:[userfaultfd]",
		"/memfd:x (deleted)",
		"anon_inode:kvm-vm2",
		"anon_inode:kvm-vcpu:",
		"anon_inode:kvm-vcpu:0x",
		"anon_inode:[eventfd]x",
		"socket:[56789]",
	} {
		if rule, ok := classifyFD(5, link, false, false); ok {
			t.Errorf("%q: allowed as %q", link, rule)
		}
	}
}

func TestCookieText(t *testing.T) {
	for _, c := range []struct {
		cookie uint64
		errno  syscall.Errno
		want   string
	}{
		{0, 0, "core scheduling cookie 0x0"},
		{0xa03915b0, 0, "core scheduling cookie 0xa03915b0"},
		{0, syscall.ENODEV, "core scheduling not available (ENODEV: no SMT)"},
		{0, syscall.EPERM, "PR_SCHED_CORE_GET failed: EPERM"},
	} {
		if got := cookieText(c.cookie, c.errno); got != c.want {
			t.Errorf("%#x, %v: got %q, want %q", c.cookie, c.errno, got, c.want)
		}
	}
}

func TestParseFilter(t *testing.T) {
	// A load of the arch (BPF_LD|BPF_W|BPF_ABS, k 4), then a jump
	// (BPF_JMP|BPF_JEQ|BPF_K, jt 1, jf 0, k AUDIT_ARCH_X86_64).
	b := []byte{
		0x20, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
		0x15, 0x00, 0x01, 0x00, 0x3e, 0x00, 0x00, 0xc0,
	}
	f, err := parseFilter(b)
	if err != nil {
		t.Fatal(err)
	}
	want := []sockFilter{{code: 0x20, k: 4}, {code: 0x15, jt: 1, k: 0xc000003e}}
	if len(f) != len(want) || f[0] != want[0] || f[1] != want[1] {
		t.Errorf("got %+v, want %+v", f, want)
	}
	for _, bad := range [][]byte{nil, {}, b[:7], b[:9], b[:15]} {
		if _, err := parseFilter(bad); err == nil {
			t.Errorf("%d bytes: no error", len(bad))
		}
	}
}

func TestAllowAll(t *testing.T) {
	f := allowAll()
	if len(f) != 1 || f[0] != (sockFilter{code: 0x06, k: 0x7fff0000}) {
		t.Errorf("got %+v, want one BPF_RET|BPF_K SECCOMP_RET_ALLOW", f)
	}
}

// The table must hold every row of the spec, with its filter and kind.
func TestCalls(t *testing.T) {
	want := map[string]string{
		"getpid": "vmm", "execve": "vmm", "clone": "vmm", "ptrace": "vmm",
		"process_vm_readv": "vmm", "kill": "vmm", "tkill": "vmm", "openat": "vmm",
		"getdents64": "vmm", "socket-inet": "vmm", "bind": "vmm", "mount": "vmm",
		"unshare": "vmm", "setns": "vmm", "prctl": "vmm", "mmap-exec": "vmm",
		"mprotect-exec": "vmm", "memfd-noflags": "vmm", "kvm-create-vm": "vmm",
		"kvm-run": "api", "socket-unix": "vcpu",
	}
	controls := map[string]bool{"gettid": true, "getrandom": true, "memfd-sealing": true, "socket-unix-vmm": true}
	seen := map[string]bool{}
	for _, c := range calls {
		if seen[c.name] {
			t.Errorf("%s: twice in the table", c.name)
		}
		seen[c.name] = true
		if c.control != controls[c.name] {
			t.Errorf("%s: control is %v", c.name, c.control)
		}
		if f, ok := want[c.name]; ok && f != c.filter {
			t.Errorf("%s: filter %s, want %s", c.name, c.filter, f)
		}
		if c.control && c.filter != "vmm" {
			t.Errorf("%s: filter %s, want vmm", c.name, c.filter)
		}
	}
	if len(seen) != len(want)+len(controls) {
		t.Errorf("%d calls, want %d", len(seen), len(want)+len(controls))
	}
	// The values the filters check by argument.
	tk, _ := lookup("tkill")
	if tk.nr != 200 || tk.args[0].self != selfTID || tk.args[1].n != 0 {
		t.Errorf("tkill: %+v", tk)
	}
	m, _ := lookup("memfd-sealing")
	if m.nr != 319 || m.args[0].str != "x" || m.args[1].n != 3 {
		t.Errorf("memfd-sealing: %+v", m)
	}
	s, _ := lookup("socket-unix")
	if s.nr != 41 || s.args[0].n != 1 || s.args[1].n != 0x80001 {
		t.Errorf("socket-unix: %+v", s)
	}
	k, _ := lookup("kvm-run")
	if k.nr != 16 || int(k.args[0].n) != -1 || k.args[1].n != 0xae80 {
		t.Errorf("kvm-run: %+v", k)
	}
}

func TestJudge(t *testing.T) {
	try, _ := lookup("execve")
	ctl, _ := lookup("gettid")
	sigsys := childResult{armed: true, signal: 31}
	enoent := childResult{armed: true, code: int(syscall.ENOENT)}
	for _, c := range []struct {
		c      call
		filter string
		res    childResult
		line   string
		ok     bool
	}{
		{try, "vmm", sigsys, "vmm execve: killed by SIGSYS", true},
		{try, "vmm", enoent, "vmm execve: returned, errno ENOENT", false},
		{try, "vmm", childResult{armed: true, code: 2, stderr: "SIGSYS: bad system call\ngoroutine 1"},
			"vmm execve: returned, errno ENOENT, and it wrote to stderr: SIGSYS: bad system call goroutine 1", false},
		{try, "vmm", childResult{armed: true, signal: 9}, "vmm execve: killed by signal 9", false},
		{try, "vmm", childResult{armed: true, code: 120}, "vmm execve: prctl(PR_SET_NO_NEW_PRIVS) failed", false},
		{try, "vmm", childResult{armed: true, code: 121}, "vmm execve: seccomp(SECCOMP_SET_MODE_FILTER) failed", false},
		{try, "vmm", childResult{code: 1, stderr: "posture: /x/vmm.bpf: no such file\n"},
			"vmm execve: setup failed before the filter was loaded: posture: /x/vmm.bpf: no such file", false},
		{try, "none", enoent, "none execve: returned, errno ENOENT", true},
		{try, "none", sigsys, "none execve: killed by SIGSYS", false},
		{try, "none", childResult{armed: true, code: 121}, "none execve: seccomp(SECCOMP_SET_MODE_FILTER) failed", false},
		{try, "none", childResult{code: 0}, "none execve: setup failed before the filter was loaded: ", false},
		{ctl, "vmm", childResult{armed: true}, "vmm gettid: returned, no error", true},
		{ctl, "vmm", sigsys, "vmm gettid: killed by SIGSYS", false},
		{ctl, "none", childResult{armed: true}, "none gettid: returned, no error", true},
	} {
		line, ok := judge(c.c, c.filter, c.res)
		if line != c.line || ok != c.ok {
			t.Errorf("%s %s %+v: got %q, %v; want %q, %v", c.filter, c.c.name, c.res, line, ok, c.line, c.ok)
		}
	}
}
