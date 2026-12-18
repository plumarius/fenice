// Command posture checks, from the Host, the posture of a Firecracker that
// runs under the jailer (#237), and the effect of Firecracker's default
// seccomp filters. tests/jail/host-test.sh runs it on the debug build, as
// root. make jail-tools builds it for linux/amd64 with no cgo. It is test
// code: nothing of tests/jail is in a Host image.
//
// Usage:
//
//	posture root PID DIR
//	posture fds PID DIR
//	posture cookie PID
//	posture seccomp -uid U -gid G DIR
//	posture try -uid U -gid G FILTER NAME
//
// root: stat (following links) of /proc/PID/root/ and of DIR must give the
// same device and inode. DIR is the jail's root as the Host sees it, such
// as /run/fenice/jail/firecracker/vm-1/root.
//
// fds: every open fd of PID must be one of 0, 1 and 2, a file in the jail
// (by device and inode, against every entry under /proc/PID/root/, which
// is Firecracker's own view, with its bind mounts), one of the anonymous
// inodes kvm-vm, kvm-vcpu:N, [eventfd], [timerfd] and [eventpoll], or a
// socket. It first checks that /proc/PID/root/ is DIR, as root does:
// with the Host's / as its root, every file would be "in the jail".
//
// cookie: prints the core scheduling cookie (PR_SCHED_CORE_GET) of every
// thread of PID, as INFO lines only. Nothing in milestone 2 sets one; #78
// does and proves it.
//
// seccomp: DIR holds vmm.bpf, api.bpf and vcpu.bpf, made by seccompiler-bin
// --split-output from the JSON of the Firecracker release (tests/jail/stage).
// It runs each try of the table in seccomp.go in its own child, twice: once
// under its filter, where a try must die by SIGSYS and a control must
// return, and once under the filter "none", which allows everything, where
// each must return. The child drops to uid U and gid G, with no
// supplementary groups and so with no capabilities, before it loads the
// filter, so a call that the filter lets through cannot hurt the Host.
// U and G must not be 0.
//
// try is that child, and not for direct use: FILTER is a filter file or
// "none", NAME a name of the table. It prints "armed" just before it loads
// the filter, then makes the call and ends with exit_group(errno), 0 when
// the call returned no error.
//
// Every subcommand but try prints lines in the format of tests/jail/lib.sh,
// "PASS: ...", "FAIL: ..." and "INFO: ...". Exit status: 0 when no FAIL line
// was printed, 1 when one was, and 2 on bad usage.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
)

const usage = `usage: posture root PID DIR | fds PID DIR | cookie PID | seccomp -uid U -gid G DIR | try -uid U -gid G FILTER NAME
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is main with its arguments and output passed in, for the tests.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		say(stderr, "posture: no subcommand\n%s", usage)
		return 2
	}
	r := &report{w: stdout}
	cmd, rest := args[0], args[1:]
	var err error
	switch cmd {
	case "root", "fds":
		var pid int
		if len(rest) != 2 {
			err = fmt.Errorf("%s takes PID and DIR", cmd)
		} else if pid, err = parsePID(rest[0]); err == nil {
			if cmd == "root" {
				checkRoot(r, pid, rest[1])
			} else {
				checkFDs(r, pid, rest[1])
			}
		}
	case "cookie":
		var pid int
		if len(rest) != 1 {
			err = errors.New("cookie takes PID")
		} else if pid, err = parsePID(rest[0]); err == nil {
			printCookies(r, pid)
		}
	case "seccomp":
		var uid, gid int
		if uid, gid, rest, err = parseIDs(cmd, rest); err == nil {
			if len(rest) != 1 {
				err = errors.New("seccomp takes DIR")
			} else {
				checkSeccomp(r, uid, gid, rest[0])
			}
		}
	case "try":
		var uid, gid int
		if uid, gid, rest, err = parseIDs(cmd, rest); err == nil {
			if len(rest) != 2 {
				err = errors.New("try takes FILTER and NAME")
			} else if c, ok := lookup(rest[1]); !ok {
				err = fmt.Errorf("no call %q", rest[1])
			} else {
				return try(uid, gid, rest[0], c, stdout, stderr)
			}
		}
	default:
		err = fmt.Errorf("no subcommand %q", cmd)
	}
	if err != nil {
		say(stderr, "posture: %v\n%s", err, usage)
		return 2
	}
	if r.failed {
		return 1
	}
	return 0
}

func parsePID(s string) (int, error) {
	pid, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a pid", s)
	}
	return pid, nil
}

// parseIDs reads -uid and -gid, both required and not 0, and returns them
// and the other arguments.
func parseIDs(cmd string, args []string) (uid, gid int, rest []string, err error) {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	u := fs.Int("uid", 0, "the uid of the children")
	g := fs.Int("gid", 0, "the gid of the children")
	if err := fs.Parse(args); err != nil {
		return 0, 0, nil, err
	}
	// 0 would keep the child root. creds.Drop reads the ids back, so a
	// value the kernel takes as "no change" fails there.
	if *u == 0 || *g == 0 {
		return 0, 0, nil, errors.New("give -uid and -gid, neither of them 0")
	}
	return *u, *g, fs.Args(), nil
}

// report prints the PASS, FAIL and INFO lines of tests/jail/lib.sh and
// remembers whether a FAIL line was printed.
type report struct {
	w      io.Writer
	failed bool
}

func (r *report) pass(format string, a ...any) { say(r.w, "PASS: "+format+"\n", a...) }

func (r *report) fail(format string, a ...any) {
	r.failed = true
	say(r.w, "FAIL: "+format+"\n", a...)
}

func (r *report) info(format string, a ...any) { say(r.w, "INFO: "+format+"\n", a...) }

// devIno is a file's device and inode, which name it on the Host. Two
// tmpfs instances can number their inodes alike, so the device counts too.
type devIno struct {
	dev, ino uint64
}

func (d devIno) String() string { return fmt.Sprintf("%d:%d", d.dev, d.ino) }

// The anonymous inodes a jailed Firecracker holds: the VM, one per vCPU,
// and the event, timer and epoll fds of its event loop. The vCPU's name
// ends in its index (virt/kvm/kvm_main.c, create_vcpu_fd).
// The file types of stat's st_mode (S_IFMT bits), the same on Linux and
// macOS, so the rule's tests run on the Mac too.
const (
	sIFMT   = 0o170000
	sIFSOCK = 0o140000
	sIFREG  = 0o100000
	sIFIFO  = 0o010000
)

var allowedAnon = regexp.MustCompile(`^anon_inode:(kvm-vm|kvm-vcpu:[0-9]+|\[eventfd\]|\[timerfd\]|\[eventpoll\])$`)

// classifyFD returns the rule an open fd of Firecracker matches, and false
// when it matches none. link is the text of /proc/PID/fd/NUM, mode the
// file type bits of stat of it (S_IFMT), oPath whether it was opened with
// O_PATH, and inJail whether its device and inode are those of a file in
// the jail. Fds 0 to 2 come from whoever started the jailer, outside the
// jail: they may be /dev/null, a regular file, a pipe or a socket, never a
// folder, a terminal or an O_PATH fd, which would each give Firecracker a
// way out of its root.
func classifyFD(num int, link string, mode uint32, oPath bool, inJail bool) (string, bool) {
	isSock := mode == sIFSOCK
	switch {
	case num >= 0 && num <= 2:
		if !oPath && (link == "/dev/null" || mode == sIFREG || mode == sIFIFO || isSock) {
			return "fd 0, 1 or 2: /dev/null, a file, a pipe or a socket", true
		}
		return "", false
	case inJail:
		return "a file in the jail", true
	case allowedAnon.MatchString(link):
		return "an allowed anonymous inode", true
	case isSock:
		return "a socket", true
	}
	return "", false
}

// say prints to the terminal; there is nothing to do when that fails.
func say(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}
