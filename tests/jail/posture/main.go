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
// the call returned no error. Exit status 120 means that
// prctl(PR_SET_NO_NEW_PRIVS) failed and 121 that seccomp() failed; no call
// of the table ends with errno 120 or 121.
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
	"math"
	"os"
	"regexp"
	"strconv"
	"syscall"

	"github.com/plumarius/fenice/tests/jail/internal/pkt"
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
		var ids []int
		if ids, rest, err = parseIDs(cmd, rest); err == nil {
			if len(rest) != 1 {
				err = errors.New("seccomp takes DIR")
			} else {
				checkSeccomp(r, ids[0], ids[1], rest[0])
			}
		}
	case "try":
		var ids []int
		if ids, rest, err = parseIDs(cmd, rest); err == nil {
			if len(rest) != 2 {
				err = errors.New("try takes FILTER and NAME")
			} else if c, ok := lookup(rest[1]); !ok {
				err = fmt.Errorf("no call %q", rest[1])
			} else {
				return try(ids[0], ids[1], rest[0], c, stdout, stderr)
			}
		}
	default:
		err = fmt.Errorf("no subcommand %q", cmd)
	}
	if err != nil {
		say(stderr, "posture: %v\n%s", err, usage)
		return 2
	}
	return r.status()
}

func parsePID(s string) (int, error) {
	pid, err := strconv.Atoi(s)
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("%q is not a pid", s)
	}
	return pid, nil
}

// parseIDs reads -uid and -gid, both required and not 0, and returns them
// and the other arguments.
func parseIDs(cmd string, args []string) ([]int, []string, error) {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	uid := fs.Int("uid", 0, "the uid of the children")
	gid := fs.Int("gid", 0, "the gid of the children")
	if err := fs.Parse(args); err != nil {
		return nil, nil, err
	}
	// 0 is root, and the kernel reads 4294967295, (uid_t)-1, as "leave
	// this id as it is", so either would keep the child root.
	if *uid <= 0 || *gid <= 0 || *uid >= math.MaxUint32 || *gid >= math.MaxUint32 {
		return nil, nil, errors.New("give -uid and -gid, each from 1 to 4294967294")
	}
	return []int{*uid, *gid}, fs.Args(), nil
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

func (r *report) status() int {
	if r.failed {
		return 1
	}
	return 0
}

// devIno is a file's device and inode, which name it on the Host. Two
// tmpfs instances can number their inodes alike, so the device counts too.
type devIno struct {
	dev, ino uint64
}

func (d devIno) String() string { return fmt.Sprintf("%d:%d", d.dev, d.ino) }

// The anonymous inodes a jailed Firecracker holds: the VM, one per vCPU,
// and the event, timer and epoll fds of its event loop. The vCPU's name
// ends in its index (virt/kvm/kvm_main.c, create_vcpu_fd).
var allowedAnon = regexp.MustCompile(`^anon_inode:(kvm-vm|kvm-vcpu:[0-9]+|\[eventfd\]|\[timerfd\]|\[eventpoll\])$`)

// classifyFD returns the rule an open fd of Firecracker matches, and false
// when it matches none. link is the text of /proc/PID/fd/NUM, isSock
// whether stat of it gives a socket, and inJail whether its device and
// inode are those of a file in the jail.
func classifyFD(num int, link string, isSock bool, inJail bool) (string, bool) {
	switch {
	case num >= 0 && num <= 2:
		return "fd 0, 1 or 2", true
	case inJail:
		return "a file in the jail", true
	case allowedAnon.MatchString(link):
		return "an allowed anonymous inode", true
	case isSock:
		return "a socket", true
	}
	return "", false
}

// cookieText is the INFO text of one thread's PR_SCHED_CORE_GET: the
// cookie, or the errno. ENODEV is the kernel's answer when the Host has no
// SMT, or has it turned off (lab-verification.md section 7).
func cookieText(cookie uint64, e syscall.Errno) string {
	switch e {
	case 0:
		return fmt.Sprintf("core scheduling cookie %#x", cookie)
	case syscall.ENODEV:
		return "core scheduling not available (ENODEV: no SMT)"
	}
	return "PR_SCHED_CORE_GET failed: " + pkt.ErrnoName(e)
}

// say prints to the terminal; there is nothing to do when that fails.
func say(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}
