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

// File types that only the tests use.
const (
	sIFCHR = 0o020000
	sIFDIR = 0o040000
)

const fdStd = "fd 0, 1 or 2: /dev/null, a file, a pipe or a socket"

func TestClassifyFDAllows(t *testing.T) {
	for _, c := range []struct {
		num    int
		link   string
		mode   uint32
		inJail bool
		want   string
	}{
		{0, "/dev/null", sIFCHR, false, fdStd},
		{1, "/mnt/stage/logs/vm-1.649.console", sIFREG, false, fdStd},
		{2, "pipe:[1234]", sIFIFO, false, fdStd},
		{2, "socket:[1235]", sIFSOCK, false, fdStd},
		{3, "/dev/kvm", sIFCHR, true, "a file in the jail"},
		{10, "anon_inode:kvm-vm", 0, false, "an allowed anonymous inode"},
		{11, "anon_inode:kvm-vcpu:0", 0, false, "an allowed anonymous inode"},
		{13, "anon_inode:[eventfd]", 0, false, "an allowed anonymous inode"},
		{14, "anon_inode:[timerfd]", 0, false, "an allowed anonymous inode"},
		{15, "anon_inode:[eventpoll]", 0, false, "an allowed anonymous inode"},
		{16, "socket:[56789]", sIFSOCK, false, "a socket"},
	} {
		got, ok := classifyFD(c.num, c.link, c.mode, false, c.inJail)
		if !ok || got != c.want {
			t.Errorf("fd %d %q: got %q, %v; want %q", c.num, c.link, got, ok, c.want)
		}
	}
}

func TestClassifyFDRefuses(t *testing.T) {
	for _, c := range []struct {
		num   int
		link  string
		mode  uint32
		oPath bool
	}{
		{5, "/etc/passwd", sIFREG, false},
		{5, "anon_inode:[io_uring]", 0, false},
		{5, "anon_inode:[userfaultfd]", 0, false},
		{5, "/memfd:x (deleted)", sIFREG, false},
		{5, "anon_inode:kvm-vm2", 0, false},
		{5, "anon_inode:kvm-vcpu:", 0, false},
		{5, "anon_inode:kvm-vcpu:0x", 0, false},
		{5, "anon_inode:[eventfd]x", 0, false},
		{5, "socket:[56789]", 0, false},
		// Fds 0 to 2 that would lead out of the jail.
		{1, "/", sIFDIR, false},
		{2, "/dev/pts/0", sIFCHR, false},
		{1, "/etc/shadow", sIFREG, true},
		{0, "/dev/null", sIFCHR, true},
	} {
		if rule, ok := classifyFD(c.num, c.link, c.mode, c.oPath, false); ok {
			t.Errorf("fd %d %q: allowed as %q", c.num, c.link, rule)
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
