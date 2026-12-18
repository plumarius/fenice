package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/plumarius/fenice/tests/jail/internal/pkt"
)

// statDevIno is stat, following links, as device and inode.
func statDevIno(path string) (devIno, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return devIno{}, fmt.Errorf("stat %s: %w", path, err)
	}
	return devIno{dev: st.Dev, ino: st.Ino}, nil
}

// rootIs reports whether /proc/PID/root/ is dir, by device and inode, and
// prints the line that says so. A readlink compare would only compare
// names.
func rootIs(r *report, pid int, dir string) bool {
	root := fmt.Sprintf("/proc/%d/root/", pid)
	a, err := statDevIno(root)
	if err != nil {
		r.fail("pid %d: %v", pid, err)
		return false
	}
	b, err := statDevIno(dir)
	if err != nil {
		r.fail("pid %d: %v", pid, err)
		return false
	}
	if a != b {
		r.fail("pid %d: %s is dev:ino %s, but %s is %s", pid, root, a, dir, b)
		return false
	}
	r.pass("pid %d: %s is %s, dev:ino %s on both", pid, root, dir, a)
	return true
}

func checkRoot(r *report, pid int, dir string) { rootIs(r, pid, dir) }

func checkFDs(r *report, pid int, dir string) {
	// The guard of the walk below: with any other root, every fd under
	// that root would count as in the jail. The root check of its own
	// prints the PASS line, so this one stays quiet when the root is right.
	if !rootIs(&report{w: io.Discard}, pid, dir) {
		r.fail("pid %d: the fds are not checked: the root is not the jail (see posture root)", pid)
		return
	}
	// Every entry of Firecracker's own view of the jail, with lstat: a
	// symlink in the jail counts as itself, never as what it names.
	root := fmt.Sprintf("/proc/%d/root/", pid)
	jail := map[devIno]bool{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("no stat of %s", p)
		}
		jail[devIno{dev: st.Dev, ino: st.Ino}] = true
		return nil
	})
	if err != nil {
		r.fail("pid %d: reading the jail: %v", pid, err)
		return
	}
	r.info("pid %d: %d files in the jail, as Firecracker sees it", pid, len(jail))

	fdDir := fmt.Sprintf("/proc/%d/fd", pid)
	ents, err := os.ReadDir(fdDir)
	if err != nil {
		r.fail("pid %d: %v", pid, err)
		return
	}
	var bad []string
	n := 0
	for _, e := range ents {
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		p := filepath.Join(fdDir, e.Name())
		link, err := os.Readlink(p)
		var st syscall.Stat_t
		if err == nil {
			err = syscall.Stat(p, &st)
		}
		if errors.Is(err, fs.ErrNotExist) {
			r.info("pid %d: fd %d closed while it was read: skipped", pid, fd)
			continue
		}
		if err != nil {
			r.info("pid %d: fd %d: %v", pid, fd, err)
			bad = append(bad, fmt.Sprintf("%d (%v)", fd, err))
			continue
		}
		n++
		isSock := st.Mode&syscall.S_IFMT == syscall.S_IFSOCK
		rule, ok := classifyFD(fd, link, isSock, jail[devIno{dev: st.Dev, ino: st.Ino}])
		if !ok {
			rule = "no rule"
			bad = append(bad, fmt.Sprintf("%d (%s)", fd, link))
		}
		r.info("pid %d: fd %d %s: %s", pid, fd, link, rule)
	}
	if len(bad) > 0 {
		r.fail("pid %d: fds that match no rule: %s", pid, strings.Join(bad, ", "))
		return
	}
	r.pass("pid %d: each of its %d fds is 0 to 2, a file in the jail, an allowed anonymous inode or a socket", pid, n)
}

// The arguments of PR_SCHED_CORE_GET (include/uapi/linux/prctl.h,
// include/linux/pid.h).
const (
	prSchedCore    = 62
	prSchedCoreGet = 0
	pidtypePID     = 0
)

func printCookies(r *report, pid int) {
	task := fmt.Sprintf("/proc/%d/task", pid)
	ents, err := os.ReadDir(task)
	if err != nil {
		r.info("pid %d: no threads to read: %v", pid, err)
		return
	}
	for _, e := range ents {
		tid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		comm, _ := os.ReadFile(filepath.Join(task, e.Name(), "comm"))
		var cookie uint64
		_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSchedCore, prSchedCoreGet, uintptr(tid),
			pidtypePID, uintptr(unsafe.Pointer(&cookie)), 0)
		r.info("pid %d: thread %d (%s): %s", pid, tid, strings.TrimSpace(string(comm)), cookieText(cookie, errno))
	}
}

func checkSeccomp(r *report, uid, gid int, dir string) {
	if runtime.GOARCH != "amd64" {
		r.fail("the table holds x86_64 system call numbers: run posture on amd64")
		return
	}
	for _, c := range calls {
		for _, f := range []string{c.filter, "none"} {
			file := "none"
			if f != "none" {
				file = filepath.Join(dir, f+".bpf")
			}
			line, ok := judge(c, f, runChild(uid, gid, file, c.name))
			if ok {
				r.pass("%s", line)
			} else {
				r.fail("%s", line)
			}
		}
	}
}

// runChild runs "posture try" for one call and filter, and says how it
// ended. The child starts as root, because the tools tmpfs and the binary
// are root's and mode 0700 (tests/jail/lib.sh), and drops its ids itself.
// GODEBUG=asyncpreemptoff=1: no preemption signal may reach the child's
// thread once its filter is loaded, since the Go runtime's handler would
// run under the filter.
func runChild(uid, gid int, file, name string) childResult {
	cmd := exec.Command("/proc/self/exe", "try", "-uid", strconv.Itoa(uid), "-gid", strconv.Itoa(gid), file, name)
	cmd.Args[0] = "posture"
	cmd.Env = []string{"GODEBUG=asyncpreemptoff=1"}
	cmd.Dir = "/"
	var out, errOut bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errOut
	err := cmd.Run()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		return childResult{stderr: err.Error()}
	}
	res := childResult{stderr: errOut.String()}
	for _, l := range strings.Split(out.String(), "\n") {
		if l == "armed" {
			res.armed = true
		}
	}
	ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	switch {
	case !ok:
		res.armed = false
		res.stderr = "no wait status"
	case ws.Signaled():
		res.signal = int(ws.Signal())
	default:
		res.code = ws.ExitStatus()
	}
	return res
}

// The child's filter, in global variables: the kernel reads them when the
// filter is loaded, and the strings of the call must stay where they are
// until the call. Package variables are never moved or freed.
var (
	filter []sockFilter
	prog   sockFprog
	keep   [][]byte
)

// sockFprog is struct sock_fprog on amd64.
type sockFprog struct {
	len    uint16
	_      [6]byte
	filter *sockFilter
}

// kernelSigaction is the kernel's struct sigaction on amd64, for
// rt_sigaction. All zero is SIG_DFL with no flags and an empty mask.
type kernelSigaction struct {
	handler  uintptr
	flags    uint64
	restorer uintptr
	mask     uint64
}

const (
	prSetNoNewPrivs      = 38
	seccompSetModeFilter = 1
)

// try is the child of seccomp. It returns only when a step before the
// filter failed; otherwise armed ends the process.
func try(uid, gid int, file string, c call, stdout, stderr io.Writer) int {
	// The filter is loaded on this thread only, so every step from here
	// to the end must run on it.
	runtime.LockOSThread()
	if runtime.GOARCH != "amd64" {
		say(stderr, "posture: the table holds x86_64 system call numbers\n")
		return 1
	}
	if file == "none" {
		filter = allowAll()
	} else {
		b, err := os.ReadFile(file)
		if err == nil {
			filter, err = parseFilter(b)
		}
		if err != nil {
			say(stderr, "posture: %s: %v\n", file, err)
			return 1
		}
	}
	if len(filter) > 0xffff {
		say(stderr, "posture: %s: %d instructions are too many\n", file, len(filter))
		return 1
	}
	prog = sockFprog{len: uint16(len(filter)), filter: &filter[0]}

	// Every uid and gid to U and G, with no supplementary groups. Going
	// from uid 0 to another uid clears the permitted, effective and
	// ambient capabilities (capabilities(7)). Go makes each call on every
	// thread of the process.
	if err := syscall.Setgroups(nil); err != nil {
		say(stderr, "posture: setgroups: %v\n", err)
		return 1
	}
	if err := syscall.Setresgid(gid, gid, gid); err != nil {
		say(stderr, "posture: setresgid %d: %v\n", gid, err)
		return 1
	}
	if err := syscall.Setresuid(uid, uid, uid); err != nil {
		say(stderr, "posture: setresuid %d: %v\n", uid, err)
		return 1
	}
	// The drop must have happened, whatever the calls above returned.
	if syscall.Getuid() != uid || syscall.Geteuid() != uid || syscall.Getgid() != gid || syscall.Getegid() != gid {
		say(stderr, "posture: still uid %d, gid %d after the drop to %d, %d\n",
			syscall.Geteuid(), syscall.Getegid(), uid, gid)
		return 1
	}

	var a [6]uintptr
	for i, x := range c.args {
		switch {
		case x.str != "":
			b := append([]byte(x.str), 0)
			keep = append(keep, b)
			a[i] = uintptr(unsafe.Pointer(&b[0]))
		case x.self == selfPID:
			a[i] = uintptr(syscall.Getpid())
		case x.self == selfTID:
			a[i] = uintptr(syscall.Gettid())
		default:
			a[i] = x.n
		}
	}

	// The Go runtime has its own SIGSYS handler, which would turn the
	// signal into exit status 2. With SIG_DFL the kernel kills the child
	// by SIGSYS, which the parent sees.
	var dfl kernelSigaction
	if _, _, e := syscall.RawSyscall6(syscall.SYS_RT_SIGACTION, sigSYS, uintptr(unsafe.Pointer(&dfl)), 0, 8, 0, 0); e != 0 {
		say(stderr, "posture: rt_sigaction(SIGSYS, SIG_DFL): %s\n", pkt.ErrnoName(e))
		return 1
	}
	if _, err := io.WriteString(stdout, "armed\n"); err != nil {
		return 1
	}
	armed(c.nr, a)
	return 1
}

// armed loads the filter on this thread and makes the call, with raw
// system calls only: no Go runtime code may run under the filter. It ends
// the process with exit_group(errno), 0 when the call returned no error.
// No TSYNC: the filter is this thread's only, so the runtime's other
// threads keep working. nosplit, and so is syscall.RawSyscall6: no stack
// check, which could call into the runtime, runs after the filter.
//
//go:nosplit
func armed(nr uintptr, a [6]uintptr) {
	if _, _, e := syscall.RawSyscall6(sysPrctl, prSetNoNewPrivs, 1, 0, 0, 0, 0); e != 0 {
		_, _, _ = syscall.RawSyscall(syscall.SYS_EXIT_GROUP, exitNoNewPrivs, 0, 0)
	}
	if _, _, e := syscall.RawSyscall(sysSeccomp, seccompSetModeFilter, 0, uintptr(unsafe.Pointer(&prog))); e != 0 {
		_, _, _ = syscall.RawSyscall(syscall.SYS_EXIT_GROUP, exitSeccomp, 0, 0)
	}
	_, _, e := syscall.RawSyscall6(nr, a[0], a[1], a[2], a[3], a[4], a[5])
	_, _, _ = syscall.RawSyscall(syscall.SYS_EXIT_GROUP, uintptr(e), 0, 0)
}
