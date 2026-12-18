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
		{"root", "1"},
		{"cookie", "pid"},
		{"seccomp", "-uid", "0", "-gid", "100050", "/stage/seccomp"},
		{"seccomp", "-uid", "100050", "-gid", "100050"},
		{"try", "-uid", "100050", "-gid", "100050", "none", "nope"},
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
		{3, "/dev/kvm", false, true, "a file in the jail"},
		{10, "anon_inode:kvm-vm", false, false, "an allowed anonymous inode"},
		{11, "anon_inode:kvm-vcpu:0", false, false, "an allowed anonymous inode"},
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

func TestParseFilter(t *testing.T) {
	// A load of the arch (BPF_LD|BPF_W|BPF_ABS, k 4), then a jump
	// (BPF_JMP|BPF_JEQ|BPF_K, jt 1, jf 0, k AUDIT_ARCH_X86_64).
	b := []byte{
		0x20, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
		0x15, 0x00, 0x01, 0x00, 0x3e, 0x00, 0x00, 0xc0,
	}
	f := parseFilter(b)
	want := []sockFilter{{code: 0x20, k: 4}, {code: 0x15, jt: 1, k: 0xc000003e}}
	if len(f) != len(want) || f[0] != want[0] || f[1] != want[1] {
		t.Errorf("got %+v, want %+v", f, want)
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
		{try, "vmm", childResult{code: 1, stderr: "posture: /x/vmm.bpf: no such file\n"},
			"vmm execve: setup failed before the filter was loaded: posture: /x/vmm.bpf: no such file", false},
		{try, "none", enoent, "none execve: returned, errno ENOENT", true},
		{try, "none", sigsys, "none execve: killed by SIGSYS", false},
		{ctl, "vmm", childResult{armed: true}, "vmm gettid: returned, no error", true},
		{ctl, "vmm", sigsys, "vmm gettid: killed by SIGSYS", false},
	} {
		line, ok := judge(c.c, c.filter, c.res)
		if line != c.line || ok != c.ok {
			t.Errorf("%s %s %+v: got %q, %v; want %q, %v", c.filter, c.c.name, c.res, line, ok, c.line, c.ok)
		}
	}
}
