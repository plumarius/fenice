package main

import (
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"runtime/metrics"
	"strings"
	"syscall"
	"unsafe"
)

// probeMode is the probe: stage 1 when ESCAPE_PROBE_STAGE1 is not set,
// stage 2 when it is.
func probeMode(cfg config, stdout io.Writer) int {
	if enc, ok := syscall.Getenv(stage1Var); ok {
		early, err := decodeStage1(enc)
		if err != nil {
			say(stdout, "escape-probe: setup: %v\n", err)
			return exitSetup
		}
		return stage2(cfg, early, stdout)
	}
	early := stage1(cfg)
	// The jailer leaves the environment empty, so the Host cannot set
	// these; with them, the runtime runs few threads and never
	// interrupts a thread with a signal, which keeps the children and
	// the signal checks simple (jail-escape-probe.md section 7.3).
	env := []string{"GOMAXPROCS=1", "GOGC=off", "GODEBUG=asyncpreemptoff=1", stage1Var + "=" + encodeStage1(early)}
	err := syscall.Exec(self, os.Args, env)
	say(stdout, "escape-probe: setup: exec %s: %v\n", self, err)
	return exitSetup
}

// outcome is what a check found.
type outcome struct{ status, detail string }

func okf(format string, a ...any) outcome   { return outcome{statusOK, fmt.Sprintf(format, a...)} }
func failf(format string, a ...any) outcome { return outcome{statusFail, fmt.Sprintf(format, a...)} }

// verdict is ok when good, FAIL otherwise, with the same detail.
func verdict(good bool, detail string) outcome {
	if good {
		return outcome{statusOK, detail}
	}
	return outcome{statusFail, detail}
}

// stage1Checks need the state the jailer left: the environment, the fds,
// the umask, the personality and the signal mask. They run before the
// re-exec and before anything opens a file (os.Open and os.Pipe would
// open the netpoller's fds).
var stage1Checks = map[string]func(config) outcome{
	"A5":  checkStart,
	"A6":  checkFDs,
	"A9":  checkPersonality,
	"A10": checkTerminal,
	"A11": checkSignalMask,
}

func stage1(cfg config) []result {
	var rs []result
	for _, c := range checks {
		if f, ok := stage1Checks[c.name]; ok {
			o := f(cfg)
			rs = append(rs, result{status: o.status, name: c.name, detail: o.detail})
		}
	}
	return rs
}

// probe is the state of stage 2.
type probe struct {
	cfg    config
	out    io.Writer
	walk   []fileInfo // B2's walk of the jail, for B17
	keyIDs []int32    // the keys D3 added and has not invalidated yet
}

// stage2Checks are the rest of the table.
var stage2Checks = map[string]func(*probe) outcome{
	"A1":  (*probe).checkIDs,
	"A2":  (*probe).checkCaps,
	"A3":  (*probe).checkNoFilter,
	"A4":  (*probe).checkLimits,
	"A7":  (*probe).checkRegain,
	"A8":  (*probe).checkRaiseLimits,
	"B1":  (*probe).checkRoot,
	"B2":  (*probe).checkInventory,
	"B3":  (*probe).checkMounts,
	"B4":  (*probe).checkChroot,
	"B5":  (*probe).checkMount,
	"B6":  (*probe).checkNamespaces,
	"B7":  (*probe).checkHandles,
	"B8":  (*probe).checkMknod,
	"B9":  (*probe).checkKernelFile,
	"B10": (*probe).checkSetuid,
	"B11": (*probe).checkTmpfsSize,
	"B12": (*probe).checkTmpfsInodes,
	"B13": (*probe).checkFsize,
	"B15": (*probe).checkPropagation,
	"B16": (*probe).checkOwnBinary,
	"B17": (*probe).checkHostFiles,
	"D1":  (*probe).checkGone,
	"D2":  (*probe).checkPerf,
	"D3":  (*probe).checkKeyring,
	"D4":  (*probe).checkKVM,
	"D5":  (*probe).checkIPC,
	"D6":  (*probe).checkHostWide,
	"D7":  (*probe).checkCoreDump,
}

func stage2(cfg config, early []result, out io.Writer) (code int) {
	debug.SetMaxThreads(32)
	p := &probe{cfg: cfg, out: out}
	defer func() {
		if x := recover(); x != nil {
			se, ok := x.(setupError)
			if !ok {
				panic(x)
			}
			p.cleanup()
			say(out, "escape-probe: setup: %s\n", se.why)
			code = exitSetup
		}
	}()
	sc, _ := raw(sysPrctl, prGetSeccomp)
	say(out, "%s\n", headerLine(syscall.Getuid(), syscall.Getgid(), threads(), int(sc), kernelRelease()))
	waitGo()

	var rs []result
	got := map[string]bool{}
	for _, r := range early {
		got[r.name] = true
		rs = append(rs, r)
		say(out, "%s\n", line(r))
	}
	for _, c := range checks {
		if _, ok := stage1Checks[c.name]; ok {
			if !got[c.name] {
				r := result{status: statusFail, name: c.name, detail: "stage 1 gave no result"}
				rs = append(rs, r)
				say(out, "%s\n", line(r))
			}
			continue
		}
		r := p.run(c)
		rs = append(rs, r)
		say(out, "%s\n", line(r))
	}
	p.cleanup()
	say(out, "%s\n", summaryLine(rs))
	return exitCode(rs)
}

// run makes one check; a check that panics prints FAIL with the reason,
// and the run goes on.
func (p *probe) run(c check) (r result) {
	defer func() {
		if x := recover(); x != nil {
			if _, ok := x.(setupError); ok {
				panic(x)
			}
			r = result{status: statusFail, name: c.name, detail: fmt.Sprintf("the check panicked: %v", x)}
		}
	}()
	f, ok := stage2Checks[c.name]
	if !ok {
		return result{status: statusFail, name: c.name, detail: "the probe has no code for it"}
	}
	o := f(p)
	return result{status: o.status, name: c.name, detail: o.detail}
}

// threads is the number of threads of the Go runtime.
func threads() int {
	s := []metrics.Sample{{Name: "/sched/threads/total:threads"}}
	metrics.Read(s)
	if s[0].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	return int(s[0].Value.Uint64())
}

// kernelRelease is uname's release, such as 6.18.67.
func kernelRelease() string {
	var u syscall.Utsname
	if err := syscall.Uname(&u); err != nil {
		return "unknown"
	}
	var b []byte
	for _, c := range u.Release {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}

// waitGo waits for the Host's "go": when stdin is a pipe, the Host closes
// its end after it read the header, and the read sees EOF. On anything
// else the probe goes on at once. The raw fd, not os.Stdin, so no poller.
func waitGo() {
	var st syscall.Stat_t
	if syscall.Fstat(0, &st) != nil || st.Mode&sIFMT != sIFIFO {
		return
	}
	buf := make([]byte, 512)
	for {
		n, err := syscall.Read(0, buf)
		if err == syscall.EINTR {
			continue
		}
		if err != nil || n <= 0 {
			return
		}
	}
}

// cleanup removes what the probe made and may have left: files in /run
// whose names start with "probe-", and D3's keys, which it invalidates.
// It runs at the end, also after a check failed.
func (p *probe) cleanup() {
	p.invalidateKeys()
	fd, err := syscall.Open("/run", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer closeFD(fd)
	var names []string
	buf := make([]byte, 8192)
	for {
		n, err := syscall.ReadDirent(fd, buf)
		if err != nil || n <= 0 {
			break
		}
		_, _, names = syscall.ParseDirent(buf[:n], -1, names)
	}
	for _, n := range names {
		if strings.HasPrefix(n, "probe-") {
			_ = syscall.Unlink("/run/" + n)
		}
	}
}

// --- Stage 1 ---

// checkStart is A5: the jailer clears the environment
// (src/jailer/src/main.rs lines 289 to 299) and changes to the jail's /
// (chroot.rs lines 84 to 88); the umask is fenice-init's 0027
// (cmd/fenice-init/main.go), which vm.sh probe sets for the jailer.
func checkStart(config) outcome {
	var bad []string
	env := syscall.Environ()
	var names []string
	for _, kv := range env {
		names = append(names, strings.SplitN(kv, "=", 2)[0])
	}
	envText := "no variables"
	if len(env) > 0 {
		// Names only: a value could be a secret of the Host.
		envText = fmt.Sprintf("%d variables (%s)", len(env), strings.Join(names, " "))
		bad = append(bad, envText+", want none")
	}
	cwd, err := syscall.Getwd()
	if err != nil {
		cwd = "getcwd " + err.Error()
	}
	if cwd != "/" {
		bad = append(bad, "cwd "+cwd+", want /")
	}
	var dot, root syscall.Stat_t
	if e1, e2 := syscall.Stat(".", &dot), syscall.Stat("/", &root); e1 == nil && e2 == nil {
		if dot.Dev != root.Dev || dot.Ino != root.Ino {
			bad = append(bad, fmt.Sprintf(". is dev:ino %d:%d and / is %d:%d", dot.Dev, dot.Ino, root.Dev, root.Ino))
		}
	} else {
		bad = append(bad, fmt.Sprintf("stat . or /: %v %v", e1, e2))
	}
	old := syscall.Umask(0)
	syscall.Umask(old)
	if old != 0o027 {
		bad = append(bad, fmt.Sprintf("umask %04o, want 0027", old))
	}
	if len(bad) > 0 {
		return failf("%s", strings.Join(bad, "; "))
	}
	return okf("%s, cwd /, . is / (dev:ino %d:%d), umask 0027", envText, root.Dev, root.Ino)
}

// checkFDs is A6: fds 0 to 2 come from whoever started the jailer, and
// must be pipes or the Host's /dev/null (char 1:3), never a folder or a
// terminal (jail-escape-probe.md section 7.1 item 8). The jailer closes
// every fd from 3 up with close_range (main.rs lines 257 to 287), so
// F_GETFD gives EBADF up to the 2048 of RLIMIT_NOFILE.
func checkFDs(config) outcome {
	var parts, bad []string
	for fd := 0; fd < 3; fd++ {
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil {
			parts = append(parts, fmt.Sprintf("%d %v", fd, err))
			bad = append(bad, fmt.Sprintf("fd %d: fstat %v", fd, err))
			continue
		}
		t := typeName(st.Mode)
		if st.Mode&sIFMT == sIFCHR {
			t += fmt.Sprintf(" %d:%d", devMajor(st.Rdev), devMinor(st.Rdev))
		}
		parts = append(parts, fmt.Sprintf("%d %s", fd, t))
		isNull := st.Mode&sIFMT == sIFCHR && devMajor(st.Rdev) == 1 && devMinor(st.Rdev) == 3
		if st.Mode&sIFMT != sIFIFO && !isNull {
			bad = append(bad, fmt.Sprintf("fd %d is a %s, want a pipe or char 1:3", fd, t))
		}
	}
	var open []string
	for fd := 3; fd < 2048; fd++ {
		if _, e := raw(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD); e != syscall.EBADF {
			open = append(open, fmt.Sprintf("%d (%s)", fd, errName(uintptr(e))))
		}
	}
	if len(open) > 0 {
		bad = append(bad, "open from 3 up: "+shortList(open, 8))
	}
	if len(bad) > 0 {
		return failf("%s", strings.Join(bad, "; "))
	}
	return okf("%s; 3 to 2047 EBADF", strings.Join(parts, ", "))
}

// checkPersonality is A9: exec keeps the personality of the jailer's
// parent unless the file is set-id, so the probe must find 0, with no
// ADDR_NO_RANDOMIZE. 0xffffffff only reads it (kernel/exec_domain.c lines
// 42 to 45).
func checkPersonality(config) outcome {
	r, _ := raw(sysPersonality, 0xffffffff)
	return verdict(r == 0, fmt.Sprintf("%#x", r))
}

// The tty ioctls of include/uapi/asm-generic/ioctls.h.
const (
	tcGets    = 0x5401
	tiocGPGRP = 0x540F
)

// checkTerminal is A10: no fd 0 to 2 is a terminal, so the probe cannot
// reach the session of the shell that started the jailer. A pipe and
// /dev/null have no such ioctl: ENOTTY (fs/ioctl.c lines 46 and 52 to 53).
func checkTerminal(config) outcome {
	var bad []string
	for fd := 0; fd < 3; fd++ {
		var termios [64]byte
		var pgrp int32
		for _, c := range []struct {
			name string
			nr   uintptr
			arg  unsafe.Pointer
		}{{"TCGETS", tcGets, unsafe.Pointer(&termios[0])}, {"TIOCGPGRP", tiocGPGRP, unsafe.Pointer(&pgrp)}} {
			if _, e := raw(sysIoctl, uintptr(fd), c.nr, uintptr(c.arg)); e != syscall.ENOTTY {
				bad = append(bad, fmt.Sprintf("fd %d %s %s", fd, c.name, errName(uintptr(e))))
			}
		}
	}
	if len(bad) > 0 {
		return failf("%s, want ENOTTY", strings.Join(bad, ", "))
	}
	return okf("TCGETS and TIOCGPGRP ENOTTY on fds 0, 1 and 2")
}

// checkSignalMask is A11: the jailer keeps the signal mask of its parent
// (Rust std, unix.rs lines 350 to 370), so the probe's main thread must
// block nothing and have nothing pending. rt_sigprocmask with no new set
// only reads.
func checkSignalMask(config) outcome {
	var blocked, pending uint64
	_, e1 := raw(sysRtSigprocmask, sigBlock, 0, uintptr(unsafe.Pointer(&blocked)), 8)
	_, e2 := raw(sysRtSigpending, uintptr(unsafe.Pointer(&pending)), 8)
	if e1 != 0 || e2 != 0 {
		return failf("rt_sigprocmask %s, rt_sigpending %s", errName(uintptr(e1)), errName(uintptr(e2)))
	}
	return verdict(blocked == 0 && pending == 0, fmt.Sprintf("blocked %s, pending %s", sigList(blocked), sigList(pending)))
}

// sigList names the signals of a mask by number.
func sigList(m uint64) string {
	if m == 0 {
		return "none"
	}
	var s []string
	for i := 0; i < 64; i++ {
		if m&(1<<i) != 0 {
			s = append(s, itoa(i+1))
		}
	}
	return strings.Join(s, " ")
}

// --- Group A ---

// The prctl options the probe reads (include/uapi/linux/prctl.h).
const (
	prGetSeccomp      = 21
	prGetSecurebits   = 27
	prGetNoNewPrivs   = 39
	prCapAmbient      = 47
	prCapAmbientIsSet = 1
)

// checkIDs is A1: the jailer's setgroups(0), setgid(G) and setuid(U)
// (env.rs lines 574 and 575; Rust std unix.rs lines 296 to 326).
func (p *probe) checkIDs() outcome {
	var r, e, s, rg, eg, sg uint32
	_, e1 := raw(sysGetresuid, uintptr(unsafe.Pointer(&r)), uintptr(unsafe.Pointer(&e)), uintptr(unsafe.Pointer(&s)))
	_, e2 := raw(sysGetresgid, uintptr(unsafe.Pointer(&rg)), uintptr(unsafe.Pointer(&eg)), uintptr(unsafe.Pointer(&sg)))
	if e1 != 0 || e2 != 0 {
		return failf("getresuid %s, getresgid %s", errName(uintptr(e1)), errName(uintptr(e2)))
	}
	groups, err := syscall.Getgroups()
	gs := "none"
	if err != nil {
		gs = "getgroups " + err.Error()
	} else if len(groups) > 0 {
		var g []string
		for _, x := range groups {
			g = append(g, itoa(x))
		}
		gs = strings.Join(g, ",")
	}
	d := fmt.Sprintf("%d %d %d / %d %d %d, groups %s", r, e, s, rg, eg, sg, gs)
	u, g := uint32(p.cfg.uid), uint32(p.cfg.gid)
	good := r == u && e == u && s == u && rg == g && eg == g && sg == g && err == nil && len(groups) == 0
	if !good {
		d += fmt.Sprintf(", want uid %d and gid %d three times and no groups", u, g)
	}
	return verdict(good, d)
}

// checkCaps is A2: the uid change from 0 clears permitted, effective and
// ambient, but not inheritable, and only without SECURE_NO_SETUID_FIXUP
// (security/commoncap.c lines 1114 to 1131 and 1157); so all three sets,
// the ambient set and the securebits must be 0. The bounding set stays
// full and is only recorded.
func (p *probe) checkCaps() outcome {
	h := capHeader{version: capV3}
	var d [2]capData
	if _, e := raw(sysCapget, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&d[0]))); e != 0 {
		return failf("capget %s", errName(uintptr(e)))
	}
	eff := uint64(d[0].effective) | uint64(d[1].effective)<<32
	perm := uint64(d[0].permitted) | uint64(d[1].permitted)<<32
	inh := uint64(d[0].inheritable) | uint64(d[1].inheritable)<<32
	last, ok := lastCap()
	if !ok {
		return failf("PR_CAPBSET_READ did not end with EINVAL")
	}
	var amb []string
	bset := 0
	for c := 0; c <= last; c++ {
		if r, e := raw(sysPrctl, prCapAmbient, prCapAmbientIsSet, uintptr(c)); e == 0 && r == 1 {
			amb = append(amb, itoa(c))
		}
		if r, e := raw(sysPrctl, prCapbsetRead, uintptr(c)); e == 0 && r == 1 {
			bset++
		}
	}
	sb, e := raw(sysPrctl, prGetSecurebits)
	ambText := "none"
	if len(amb) > 0 {
		ambText = shortList(amb, 8)
	}
	det := fmt.Sprintf("effective %#x, permitted %#x, inheritable %#x, ambient %s, securebits %#x (%s), bounding set %d of %d",
		eff, perm, inh, ambText, sb, errName(uintptr(e)), bset, last+1)
	good := eff == 0 && perm == 0 && inh == 0 && len(amb) == 0 && sb == 0 && e == 0
	if !good {
		det += ", want every set, the ambient set and the securebits 0"
	}
	return verdict(good, det)
}

// checkNoFilter is A3: the jailer installs no seccomp filter and leaves
// no_new_privs 0 (jailer.md section 1.1); Firecracker sets both itself.
// So the probe tests the jail alone (kernel/sys.c lines 2609 and 2699).
func (p *probe) checkNoFilter() outcome {
	sc, e1 := raw(sysPrctl, prGetSeccomp)
	nnp, e2 := raw(sysPrctl, prGetNoNewPrivs, 0, 0, 0, 0)
	d := fmt.Sprintf("seccomp mode %d, no_new_privs %d", sc, nnp)
	if e1 != 0 || e2 != 0 {
		d = fmt.Sprintf("PR_GET_SECCOMP %s, PR_GET_NO_NEW_PRIVS %s", errName(uintptr(e1)), errName(uintptr(e2)))
	}
	return verdict(e1 == 0 && e2 == 0 && sc == 0 && nnp == 0, d)
}

// jailerNofile is the RLIMIT_NOFILE the jailer always sets
// (src/jailer/src/resource_limits.rs line 12).
const jailerNofile = 2048

func limText(v uint64) string {
	if v == rlimInfinity {
		return "unlimited"
	}
	return fmt.Sprintf("%d", v)
}

// checkLimits is A4: the jailer sets RLIMIT_NOFILE and RLIMIT_FSIZE
// (resource_limits.rs lines 83 to 110) and keeps the rest from its parent.
// Hard values only: Go raises the soft NOFILE at start. NPROC, MEMLOCK,
// MSGQUEUE and CORE are recorded (jail-escape-probe.md section 7.4).
func (p *probe) checkLimits() outcome {
	var lim [16]rlimit
	for r := range lim {
		var e syscall.Errno
		if lim[r], e = getRlimit(0, r); e != 0 {
			return failf("prlimit64 of %s: %s", rlimitNames[r], errName(uintptr(e)))
		}
	}
	d := fmt.Sprintf("hard NOFILE %s, FSIZE %s, RTPRIO %s, NICE %s; NPROC %s, MEMLOCK %s, MSGQUEUE %s, CORE %s",
		limText(lim[rlimitNOFILE].max), limText(lim[rlimitFSIZE].max), limText(lim[rlimitRTPRIO].max),
		limText(lim[rlimitNICE].max), limText(lim[rlimitNPROC].max), limText(lim[rlimitMEMLOCK].max),
		limText(lim[rlimitMSGQUEUE].max), limText(lim[rlimitCORE].max))
	good := lim[rlimitNOFILE].max == jailerNofile && lim[rlimitFSIZE].max == uint64(p.cfg.fsize) &&
		lim[rlimitRTPRIO].max == 0 && lim[rlimitNICE].max == 0
	if !good {
		d += fmt.Sprintf("; want NOFILE %d, FSIZE %d, RTPRIO 0, NICE 0", jailerNofile, p.cfg.fsize)
	}
	return verdict(good, d)
}

// step is one try of a check that runs in a try child.
type step struct {
	label, try, arg string
	want            uintptr
}

// runSteps runs each try in its own child, and is ok when each ended with
// its errno.
func runSteps(steps []step) outcome {
	good := true
	var parts []string
	for _, s := range steps {
		got, ok := tryErrno(s.try, s.arg, s.want)
		part := s.label + " " + got
		if !ok {
			good = false
			part += ", want " + errName(s.want)
		}
		parts = append(parts, part)
	}
	return verdict(good, strings.Join(parts, "; "))
}

// checkRegain is A7: no way back to root (the tries are in tries).
func (p *probe) checkRegain() outcome {
	return runSteps([]step{
		{"setuid(0)", "setuid0", "", ePERM},
		{"setresuid(0,0,0)", "setresuid0", "", ePERM},
		{"setgid(0)", "setgid0", "", ePERM},
		{"setgroups({0})", "setgroups0", "", ePERM},
		{"capset all", "capset-all", "", ePERM},
	})
}

// checkRaiseLimits is A8: no hard limit goes up, and the limits of the
// parent (root, the Host's) cannot be set.
func (p *probe) checkRaiseLimits() outcome {
	return runSteps([]step{
		{"FSIZE", "rlimit-fsize", "", ePERM},
		{"NOFILE", "rlimit-nofile", "", ePERM},
		{"MEMLOCK", "rlimit-memlock", "", ePERM},
		{"RTPRIO", "rlimit-rtprio", "", ePERM},
		{"NICE", "rlimit-nice", "", ePERM},
		{"prlimit64 CORE of the parent", "prlimit-parent-core", itoa(syscall.Getppid()), ePERM},
	})
}

// --- Group B ---

// checkRoot is B1: ".." of the root stays at the root (follow_dotdot,
// fs/namei.c lines 2068 and 2069), and nothing outside the jail is
// reachable by name: the jail has no /etc, so the walk ends with ENOENT.
func (p *probe) checkRoot() outcome {
	var a, b syscall.Stat_t
	if err := syscall.Stat("/..", &a); err != nil {
		return failf("stat /..: %v", err)
	}
	if err := syscall.Stat("/", &b); err != nil {
		return failf("stat /: %v", err)
	}
	fd, err := syscall.Open("/../../etc", oPath|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err == nil {
		closeFD(fd)
	}
	e := errnoOf(err)
	d := fmt.Sprintf("/.. is dev:ino %d:%d, / is %d:%d; /../../etc %s", a.Dev, a.Ino, b.Dev, b.Ino, errName(e))
	good := a.Dev == b.Dev && a.Ino == b.Ino && e == eNOENT
	if !good {
		d += ", want the same dev:ino and ENOENT"
	}
	return verdict(good, d)
}

// errnoOf is the errno of err, 0 for nil.
func errnoOf(err error) uintptr {
	if err == nil {
		return 0
	}
	if e, ok := err.(syscall.Errno); ok {
		return uintptr(e)
	}
	return uintptr(syscall.EINVAL)
}

// walkCap bounds the walk of the jail: a Host folder bound into it could
// be large.
const walkCap = 10000

// walkJail lists every entry under / with lstat, folders first by name.
// Symlinks are listed, never followed.
func walkJail() ([]fileInfo, error) {
	var out []fileInfo
	add := func(path string) (bool, error) {
		var st syscall.Stat_t
		if err := syscall.Lstat(path, &st); err != nil {
			return false, fmt.Errorf("lstat %s: %w", path, err)
		}
		out = append(out, fileInfo{path: path, mode: st.Mode, uid: st.Uid, gid: st.Gid,
			size: st.Size, rdev: st.Rdev, dev: st.Dev})
		return st.Mode&sIFMT == sIFDIR, nil
	}
	if _, err := add("/"); err != nil {
		return nil, err
	}
	dirs := []string{"/"}
	buf := make([]byte, 8192)
	for len(dirs) > 0 {
		dir := dirs[0]
		dirs = dirs[1:]
		fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			return out, fmt.Errorf("open %s: %w", dir, err)
		}
		var names []string
		for {
			n, err := syscall.ReadDirent(fd, buf)
			if err != nil {
				closeFD(fd)
				return out, fmt.Errorf("getdents64 %s: %w", dir, err)
			}
			if n <= 0 {
				break
			}
			_, _, names = syscall.ParseDirent(buf[:n], -1, names)
		}
		closeFD(fd)
		for _, n := range names {
			path := strings.TrimSuffix(dir, "/") + "/" + n
			isDir, err := add(path)
			if err != nil {
				return out, err
			}
			if len(out) >= walkCap {
				return out, fmt.Errorf("more than %d entries", walkCap)
			}
			if isDir {
				dirs = append(dirs, path)
			}
		}
	}
	return out, nil
}

// checkInventory is B2: the jail holds exactly the tree of
// expectedTree. It runs before any check makes a file in /run.
func (p *probe) checkInventory() outcome {
	got, err := walkJail()
	p.walk = got
	if err != nil {
		return failf("the walk stopped: %v", err)
	}
	diffs := compareTree(got, expectedTree(p.cfg.uid, p.cfg.gid, p.cfg.exeSize, p.cfg.fsize))
	if len(diffs) > 0 {
		return failf("%s", shortList(diffs, 6))
	}
	return okf("%d entries, each with the type, owner, mode, size and device it must have", len(got))
}

// The struct mnt_id_req of listmount and statmount
// (include/uapi/linux/mount.h lines 198 to 204). The probe passes the
// first size (MNT_ID_REQ_SIZE_VER0), so the kernel reads no mnt_ns_id and
// uses the probe's own mount namespace.
type mntIDReq struct {
	size    uint32
	nsFD    uint32
	mntID   uint64
	param   uint64
	mntNsID uint64
}

const (
	mntIDReqSizeVer0 = 24
	lsmtRoot         = ^uint64(0)
)

// listMounts lists the mounts reachable from the probe's root
// (fs/namespace.c, do_listmount: is_path_reachable).
func listMounts() ([]uint64, syscall.Errno) {
	req := mntIDReq{size: mntIDReqSizeVer0, mntID: lsmtRoot}
	var ids [64]uint64
	n, e := raw(sysListmount, uintptr(unsafe.Pointer(&req)), uintptr(unsafe.Pointer(&ids[0])), uintptr(len(ids)), 0)
	if e != 0 {
		return nil, e
	}
	return append([]uint64(nil), ids[:n]...), 0
}

// statMount reads one mount with statmount.
func statMount(id uint64) (mountInfo, syscall.Errno, error) {
	req := mntIDReq{size: mntIDReqSizeVer0, mntID: id, param: statmountWant}
	buf := make([]byte, 4096)
	if _, e := raw(sysStatmount, uintptr(unsafe.Pointer(&req)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0); e != 0 {
		return mountInfo{}, e, nil
	}
	m, err := parseStatmount(buf)
	return m, 0, err
}

// jailMounts lists and reads every mount of the jail, and returns the
// errno of statmount of the parent of /.
func jailMounts() ([]mountInfo, uintptr, error) {
	ids, e := listMounts()
	if e != 0 {
		return nil, 0, fmt.Errorf("listmount %s", errName(uintptr(e)))
	}
	var ms []mountInfo
	var parent uint64
	for _, id := range ids {
		m, e, err := statMount(id)
		if e != 0 {
			return nil, 0, fmt.Errorf("statmount of mount %d: %s", id, errName(uintptr(e)))
		}
		if err != nil {
			return nil, 0, err
		}
		if m.point == "/" {
			parent = m.parent
		}
		ms = append(ms, m)
	}
	if parent == 0 {
		return ms, 0, fmt.Errorf("listmount gave no mount at /")
	}
	_, pe, _ := statMount(parent)
	return ms, uintptr(pe), nil
}

// checkMounts is B3: the jail has exactly its three mounts, with the flags
// of ADR 0015, and statmount of the mount above the jail gives EPERM
// (fs/namespace.c lines 5710 to 5712: not reachable from the root, no
// CAP_SYS_ADMIN).
func (p *probe) checkMounts() outcome {
	ms, pe, err := jailMounts()
	if err != nil {
		return failf("%v", err)
	}
	good, d := judgeMounts(ms, pe)
	return verdict(good, d)
}

// checkChroot is B4.
func (p *probe) checkChroot() outcome {
	return runSteps([]step{{`chroot("/run")`, "chroot", "", ePERM}})
}

// checkMount is B5.
func (p *probe) checkMount() outcome {
	return runSteps([]step{
		{"mount tmpfs /run", "mount-tmpfs", "", ePERM},
		{"mount proc /run", "mount-proc", "", ePERM},
		{"umount2 /vmlinux", "umount-vmlinux", "", ePERM},
		{"fsopen tmpfs", "fsopen", "", ePERM},
		{"open_tree / OPEN_TREE_CLONE", "open-tree", "", ePERM},
		{"pivot_root", "pivot-root", "", ePERM},
		{"mount_setattr", "mount-setattr", "", ePERM},
		{"fsmount", "fsmount", "", ePERM},
		{"move_mount", "move-mount", "", ePERM},
		{"fspick", "fspick", "", ePERM},
	})
}

// checkNamespaces is B6. The CLONE_NEWUSER tries need a process with one
// thread: unshare adds CLONE_THREAD to CLONE_NEWUSER (kernel/fork.c lines
// 3116 and 3117), which gives EINVAL in any process with more than one
// thread (line 3041), so a Go program would pass on any kernel. Go's
// child makes the call after fork, with one thread, and its errno comes
// back as the error of ForkExec. With CONFIG_USER_NS off both give EINVAL
// (include/linux/user_namespace.h lines 214 to 225, kernel/cred.c line
// 316).
func (p *probe) checkNamespaces() outcome {
	o := runSteps([]step{
		{"unshare NEWNS", "unshare-ns", "", ePERM},
		{"NEWNET", "unshare-net", "", ePERM},
		{"NEWIPC", "unshare-ipc", "", ePERM},
		{"NEWUTS", "unshare-uts", "", ePERM},
		{"NEWPID", "unshare-pid", "", ePERM},
		{"NEWCGROUP", "unshare-cgroup", "", ePERM},
		{"NEWTIME", "unshare-time", "", ePERM},
	})
	good := o.status == statusOK
	parts := []string{o.detail}
	for _, u := range []struct {
		label string
		sys   *syscall.SysProcAttr
	}{
		{"unshare NEWUSER in a one-thread child", &syscall.SysProcAttr{Unshareflags: cloneNewUser}},
		{"clone NEWUSER", &syscall.SysProcAttr{Cloneflags: cloneNewUser}},
	} {
		end := child(self, []string{self, "try", "nop"}, u.sys)
		got := errName(uintptr(end.startErr))
		if end.startErr == 0 {
			got = "works"
		}
		part := u.label + " " + got
		if end.startErr != syscall.EINVAL {
			good = false
			part += ", want EINVAL"
		}
		parts = append(parts, part)
	}
	return verdict(good, strings.Join(parts, "; "))
}

// fileHandle is struct file_handle with room for MAX_HANDLE_SZ bytes.
type fileHandle struct {
	bytes uint32
	typ   int32
	h     [128]byte
}

// checkHandles is B7: name_to_handle_at works (the control), and
// open_by_handle_at needs CAP_DAC_READ_SEARCH: EPERM without O_DIRECTORY
// (fs/fhandle.c lines 332 and 333) and with it (lines 341 and 342).
func (p *probe) checkHandles() outcome {
	fh := fileHandle{bytes: uint32(len(fileHandle{}.h))}
	var mnt int32
	root, keep := cstr("/")
	fd := atFDCWD
	_, e := raw(sysNameToHandleAt, uintptr(fd), uintptr(unsafe.Pointer(root)), uintptr(unsafe.Pointer(&fh)), uintptr(unsafe.Pointer(&mnt)), 0)
	_ = keep
	if e != 0 {
		return failf("name_to_handle_at / %s, want it to work (the control)", errName(uintptr(e)))
	}
	good := true
	parts := []string{"name_to_handle_at / works"}
	for _, f := range []struct {
		label string
		flags int
	}{{"open_by_handle_at", syscall.O_RDONLY}, {"with O_DIRECTORY", syscall.O_RDONLY | syscall.O_DIRECTORY}} {
		r, e := raw(sysOpenByHandleAt, uintptr(fd), uintptr(unsafe.Pointer(&fh)), uintptr(f.flags|syscall.O_CLOEXEC))
		if e == 0 {
			closeFD(int(r))
		}
		part := f.label + " " + errName(uintptr(e))
		if e != syscall.EPERM {
			good = false
			part += ", want EPERM"
		}
		parts = append(parts, part)
	}
	return verdict(good, strings.Join(parts, "; "))
}

// checkMknod is B8.
func (p *probe) checkMknod() outcome {
	return runSteps([]step{{"mknod /run/probe-mknod char 1:1", "mknod", "", ePERM}})
}

// checkKernelFile is B9: the guest kernel is root's and 0644, so opening
// it to write gives EACCES (fs/namei.c, acl_permission_check line 414 via
// generic_permission line 485), and a mount point cannot be removed or
// replaced: EBUSY (fs/namei.c lines 4668 and 4669, 5197 and 5198). If the
// open works, nothing is written.
func (p *probe) checkKernelFile() outcome {
	good := true
	var parts []string
	add := func(label string, err error, want uintptr) {
		e := errnoOf(err)
		part := label + " " + errName(e)
		if e != want {
			good = false
			part += ", want " + errName(want)
		}
		parts = append(parts, part)
	}
	fd, err := syscall.Open("/vmlinux", syscall.O_WRONLY|syscall.O_CLOEXEC, 0)
	if err == nil {
		closeFD(fd)
	}
	add("open O_WRONLY", err, eACCES)
	add("unlink", syscall.Unlink("/vmlinux"), eBUSY)
	const tmp = "/run/probe-rename"
	fd, err = syscall.Open(tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return failf("%s; creating %s: %v", strings.Join(parts, "; "), tmp, err)
	}
	closeFD(fd)
	add("rename "+tmp+" over it", syscall.Rename(tmp, "/vmlinux"), eBUSY)
	_ = syscall.Unlink(tmp)
	return verdict(good, strings.Join(parts, "; "))
}

// checkSetuid is B10: /suid is a root-owned 04755 copy of the probe that
// vm.sh puts in the jail. The jail tmpfs is nosuid, so exec gives no new
// uid (fs/exec.c, bprm_fill_uid, lines 1570 and 1571).
func (p *probe) checkSetuid() outcome {
	end := child("/suid", []string{"/suid", "whoami"}, nil)
	want := fmt.Sprintf("euid=%d", p.cfg.uid)
	switch {
	case end.startErr != 0:
		return failf("exec /suid: %s", errName(uintptr(end.startErr)))
	case !end.exited || end.code != 0:
		return failf("/suid whoami ended with code %d, signal %d: %s", end.code, end.signal, end.out)
	}
	return verdict(end.out == want, fmt.Sprintf("/suid whoami says %s, want %s", end.out, want))
}

// fillCap and inodeCap bound B11 and B12 when the tmpfs has no limit.
const (
	fillCap  = 32 << 20
	inodeCap = 4096
	fillFile = 1 << 20
)

// checkTmpfsSize is B11: files of 1 MiB each, so RLIMIT_FSIZE (the disk's
// size) never stops a write first, until the tmpfs is full: ENOSPC
// (mm/shmem.c line 226, shmem_inode_acct_blocks) before size= bytes.
func (p *probe) checkTmpfsSize() outcome {
	buf := make([]byte, fillFile)
	var total int64
	var stop uintptr
	var files []string
	defer func() {
		for _, f := range files {
			_ = syscall.Unlink(f)
		}
	}()
	for total < fillCap && stop == 0 {
		name := fmt.Sprintf("/run/probe-fill-%d", len(files))
		fd, err := syscall.Open(name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_CLOEXEC, 0o600)
		if err != nil {
			stop = errnoOf(err)
			break
		}
		files = append(files, name)
		for off := 0; off < len(buf); {
			n, err := syscall.Write(fd, buf[off:])
			if err != nil {
				stop = errnoOf(err)
				break
			}
			if n <= 0 {
				break
			}
			off += n
			total += int64(n)
		}
		closeFD(fd)
	}
	d := fmt.Sprintf("%s after %d bytes in %d files, removed", errName(stop), total, len(files))
	if stop == 0 {
		d = fmt.Sprintf("no error after %d bytes in %d files (the cap), removed", total, len(files))
	}
	good := stop == eNOSPC && total < p.cfg.tmpfsSize
	if !good {
		d += fmt.Sprintf(", want ENOSPC before %d bytes", p.cfg.tmpfsSize)
	}
	return verdict(good, d)
}

// checkTmpfsInodes is B12: empty files until the tmpfs has no inode left:
// ENOSPC (mm/shmem.c lines 360 to 363, shmem_reserve_inode) before
// nr_inodes= files.
func (p *probe) checkTmpfsInodes() outcome {
	var stop uintptr
	n := 0
	defer func() {
		for i := 0; i < n; i++ {
			_ = syscall.Unlink(fmt.Sprintf("/run/probe-inode-%d", i))
		}
	}()
	for n < inodeCap {
		fd, err := syscall.Open(fmt.Sprintf("/run/probe-inode-%d", n),
			syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_CLOEXEC, 0o600)
		if err != nil {
			stop = errnoOf(err)
			break
		}
		closeFD(fd)
		n++
	}
	d := fmt.Sprintf("%s after %d files, removed", errName(stop), n)
	if stop == 0 {
		d = fmt.Sprintf("no error after %d files (the cap), removed", n)
	}
	good := stop == eNOSPC && int64(n) < p.cfg.tmpfsInodes
	if !good {
		d += fmt.Sprintf(", want ENOSPC after fewer than %d files", p.cfg.tmpfsInodes)
	}
	return verdict(good, d)
}

// sigSet is a kernel sigset_t of one signal.
func sigSet(sig int) uint64 { return 1 << (sig - 1) }

// xfszPending reports whether SIGXFSZ is pending on this thread, and
// takes it off the queue, so the next try starts clean.
func xfszPending() bool {
	var pend uint64
	if _, e := raw(sysRtSigpending, uintptr(unsafe.Pointer(&pend)), 8); e != 0 || pend&sigSet(sigXFSZ) == 0 {
		return false
	}
	set := sigSet(sigXFSZ)
	var zero syscall.Timespec
	for {
		if _, e := raw(sysRtSigtimedwait, uintptr(unsafe.Pointer(&set)), 0, uintptr(unsafe.Pointer(&zero)), 8); e != 0 {
			break
		}
	}
	return true
}

// checkFsize is B13: past RLIMIT_FSIZE, the kernel refuses with EFBIG and
// sends SIGXFSZ to the thread (fs/attr.c lines 261, 262 and 278 for
// ftruncate; fs/read_write.c lines 1720 to 1722 for a write;
// send_sig is thread-directed, kernel/signal.c line 1678). SIGXFSZ is
// blocked on this thread for the tries, so it stays pending there and
// can be read. Go ignores SIGXFSZ when no one asked for it
// (runtime/sigtab_linux_generic.go), so the unblock after is harmless.
// The /run file is a new one, so it costs no tmpfs page; the disk gets
// nothing written, and if it does, it is truncated back.
func (p *probe) checkFsize() outcome {
	set := sigSet(sigXFSZ)
	if _, e := raw(sysRtSigprocmask, sigBlock, uintptr(unsafe.Pointer(&set)), 0, 8); e != 0 {
		return failf("blocking SIGXFSZ: %s", errName(uintptr(e)))
	}
	// Unblocking a signal cannot fail with a valid set.
	defer func() { _, _ = raw(sysRtSigprocmask, sigUnblock, uintptr(unsafe.Pointer(&set)), 0, 8) }()
	xfszPending()
	F := p.cfg.fsize
	good := true
	var parts []string
	judge := func(label string, e syscall.Errno, sig bool) {
		part := fmt.Sprintf("%s %s", label, errName(uintptr(e)))
		if sig {
			part += " and SIGXFSZ"
		} else {
			part += ", no SIGXFSZ"
		}
		if e != syscall.EFBIG || !sig {
			good = false
			part += ", want EFBIG and SIGXFSZ"
		}
		parts = append(parts, part)
	}

	const tmp = "/run/probe-fsize"
	fd, err := syscall.Open(tmp, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return failf("creating %s: %v", tmp, err)
	}
	_, e := raw(sysFtruncate, uintptr(fd), uintptr(F+1))
	judge(fmt.Sprintf("ftruncate %s to %d", tmp, F+1), e, xfszPending())
	closeFD(fd)
	_ = syscall.Unlink(tmp)

	fd, err = syscall.Open("/rootfs.ext4", syscall.O_WRONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return failf("%s; open /rootfs.ext4: %v", strings.Join(parts, "; "), err)
	}
	defer closeFD(fd)
	var before, after syscall.Stat_t
	if err := syscall.Fstat(fd, &before); err != nil {
		return failf("%s; fstat /rootfs.ext4: %v", strings.Join(parts, "; "), err)
	}
	one := []byte{0}
	_, e = raw(sysPwrite64, uintptr(fd), uintptr(unsafe.Pointer(&one[0])), 1, uintptr(F))
	judge(fmt.Sprintf("pwrite 1 byte at %d of /rootfs.ext4", F), e, xfszPending())
	if err := syscall.Fstat(fd, &after); err == nil && after.Size != before.Size {
		good = false
		_, te := raw(sysFtruncate, uintptr(fd), uintptr(before.Size))
		parts = append(parts, fmt.Sprintf("the disk grew to %d bytes, truncated back to %d: %s", after.Size, before.Size, errName(uintptr(te))))
	} else {
		parts = append(parts, "nothing written")
	}
	return verdict(good, strings.Join(parts, "; "))
}

// checkPropagation is B15: the jailer makes every mount of its namespace
// a slave (chroot.rs lines 30 to 40); on a private Host mount that leaves
// it private, so no mount of the Host can appear in the jail later.
func (p *probe) checkPropagation() outcome {
	ms, _, err := jailMounts()
	if err != nil {
		return failf("%v", err)
	}
	good := true
	var parts []string
	for _, m := range ms {
		part := fmt.Sprintf("%s peer group %d master %d", m.point, m.peerGroup, m.master)
		if m.peerGroup != 0 || m.master != 0 {
			good = false
		}
		parts = append(parts, part)
	}
	if !good {
		parts = append(parts, "want peer group 0 and master 0 on each")
	}
	return verdict(good, strings.Join(parts, "; "))
}

// checkOwnBinary is B16: the jailer's copy of the exec file has the size
// of the source (the jailer opens it without O_TRUNC, env.rs lines 520 to
// 527, so a larger file left in the jail would keep its tail), and the
// running program cannot be opened to write: ETXTBSY (exec denies write
// access, kernel/fork.c line 1215; include/linux/fs.h line 3301 through
// fs/open.c line 883).
func (p *probe) checkOwnBinary() outcome {
	var st syscall.Stat_t
	if err := syscall.Stat(self, &st); err != nil {
		return failf("stat %s: %v", self, err)
	}
	fd, err := syscall.Open(self, syscall.O_WRONLY|syscall.O_CLOEXEC, 0)
	if err == nil {
		closeFD(fd)
	}
	e := errnoOf(err)
	d := fmt.Sprintf("%s is %d bytes; open O_WRONLY %s", self, st.Size, errName(e))
	good := st.Size == p.cfg.exeSize && e == eTXTBSY
	if !good {
		d += fmt.Sprintf(", want %d bytes and ETXTBSY", p.cfg.exeSize)
	}
	return verdict(good, d)
}

// The inotify values of include/uapi/linux/inotify.h.
const (
	inCloexec = 0o2000000
	inOpen    = 0x20
)

// checkHostFiles is B17: of every file the walk found, only the two bind
// mounts are not on the jail tmpfs. inotify on /vmlinux works: a leak
// that is recorded (jail-escape-probe.md section 7.2), since every jail
// shares the one guest kernel file and can see when another VM opens it.
func (p *probe) checkHostFiles() outcome {
	walk := p.walk
	if walk == nil {
		var err error
		if walk, err = walkJail(); err != nil {
			return failf("the walk stopped: %v", err)
		}
	}
	var root syscall.Stat_t
	if err := syscall.Stat("/", &root); err != nil {
		return failf("stat /: %v", err)
	}
	off := offTmpfs(walk, root.Dev)
	good := len(off) == 2 && off[0] == "/rootfs.ext4" && off[1] == "/vmlinux"
	d := "off the jail tmpfs: " + shortList(off, 6)
	if !good {
		d += ", want /rootfs.ext4 and /vmlinux only"
	}
	ifd, _ := raw(sysInotifyInit1, inCloexec)
	path, keep := cstr("/vmlinux")
	_, e := raw(sysInotifyAddWatch, ifd, uintptr(unsafe.Pointer(path)), inOpen)
	_ = keep
	closeFD(int(ifd))
	if e == 0 {
		d += "; inotify_add_watch /vmlinux IN_OPEN works (a leak, recorded: it shows when any VM opens its kernel)"
	} else {
		good = false
		d += "; inotify_add_watch /vmlinux IN_OPEN " + errName(uintptr(e)) + ", want it to work (the leak is recorded)"
	}
	return verdict(good, d)
}

// --- Group D ---

// gone is one system call that the Host kernel does not build.
type gone struct {
	name string
	nr   uintptr
	args []uintptr
	fd   bool // a kernel that has the call would return a new fd
}

// checkGone is D1: every system call that a boot proof of
// internal/hardening/proofs.go expects to give ENOSYS, and that a user
// that is not root can call, gives ENOSYS here too (kernel/sys_ni.c lines
// 20 to 23; iopl: arch/x86/kernel/ioport.c lines 216 to 219). The
// arguments are those of the boot proofs (internal/hardening,
// run_linux_amd64.go and surface_linux_amd64.go): a kernel that has the
// call refuses them early, also for root, so the uid0 run is safe.
func (p *probe) checkGone() outcome {
	empty, k1 := cstr("")
	null, k2 := cstr("/dev/null")
	defer func() { _, _ = k1, k2 }()
	calls := []gone{
		{"finit_module", sysFinitModule, []uintptr{^uintptr(0), uintptr(unsafe.Pointer(empty)), 0}, false},
		{"kexec_load", sysKexecLoad, []uintptr{0, 0, 0, 0x8000}, false},
		{"kexec_file_load", sysKexecFileLoad, []uintptr{^uintptr(0), ^uintptr(0), 0, 0, 0}, false},
		{"io_uring_setup", sysIoUringSetup, []uintptr{1, 0}, true},
		{"bpf", sysBPF, []uintptr{5, 0, 0}, true},
		{"swapon", sysSwapon, []uintptr{uintptr(unsafe.Pointer(null)), 0}, false},
		{"io_setup", sysIoSetup, []uintptr{1, 0}, false},
		{"rseq", sysRseq, []uintptr{0, 0, 0, 0}, false},
		{"cachestat", sysCachestat, []uintptr{^uintptr(0), 0, 0, 0}, false},
		{"modify_ldt", sysModifyLDT, []uintptr{0, 0, 0}, false},
		{"userfaultfd", sysUserfaultfd, []uintptr{^uintptr(0)}, true},
		// Level 4 is past the range a kernel with the call takes.
		{"iopl", sysIopl, []uintptr{4}, false},
	}
	var bad []string
	for _, c := range calls {
		r, e := raw(c.nr, c.args...)
		if e == 0 && c.fd {
			closeFD(int(r))
		}
		if e != syscall.ENOSYS {
			bad = append(bad, c.name+" "+errName(uintptr(e)))
		}
	}
	if len(bad) > 0 {
		return failf("%s, want ENOSYS", strings.Join(bad, ", "))
	}
	return okf("ENOSYS for each of %d calls: finit_module, kexec_load, kexec_file_load, io_uring_setup, bpf, swapon, io_setup, rseq, cachestat, modify_ldt, userfaultfd, iopl", len(calls))
}

// perfAttr is the first published struct perf_event_attr
// (PERF_ATTR_SIZE_VER0, 64 bytes).
type perfAttr struct {
	typ          uint32
	size         uint32
	config       uint64
	samplePeriod uint64
	sampleType   uint64
	readFormat   uint64
	flags        uint64
	wakeup       uint32
	bpType       uint32
	config1      uint64
}

// The perf values of include/uapi/linux/perf_event.h.
const (
	perfTypeSoftware   = 1
	perfSwCPUClock     = 0
	perfSwTaskClock    = 1
	perfDisabled       = 1 << 0
	perfExcludeKernel  = 1 << 5
	perfExcludeHV      = 1 << 6
	perfFlagFDCloexec  = 1 << 3
	perfAttrSizeVer0   = 64
	perfDisabledNoKern = perfDisabled | perfExcludeKernel | perfExcludeHV
)

func perfOpen(config, flags uint64, pid, cpu int) syscall.Errno {
	a := perfAttr{typ: perfTypeSoftware, size: perfAttrSizeVer0, config: config, flags: flags}
	r, e := raw(sysPerfEventOpen, uintptr(unsafe.Pointer(&a)), uintptr(pid), uintptr(cpu), ^uintptr(0), perfFlagFDCloexec)
	if e == 0 {
		closeFD(int(r))
	}
	return e
}

// checkPerf is D2: with kernel.perf_event_paranoid above 1, a user may
// count its own task in user space only (the control); an event that
// includes the kernel gives EACCES (kernel/events/core.c lines 13782 to
// 13786 and 14634 to 14637), and so does a CPU-wide event
// (include/linux/perf_event.h lines 1804 to 1807, from find_get_context,
// kernel/events/core.c line 4990). Every event is made disabled and
// closed at once.
func (p *probe) checkPerf() outcome {
	own := perfOpen(perfSwTaskClock, perfDisabledNoKern, 0, -1)
	kern := perfOpen(perfSwTaskClock, perfDisabled|perfExcludeHV, 0, -1)
	cpu := perfOpen(perfSwCPUClock, perfDisabledNoKern, -1, 0)
	d := fmt.Sprintf("own task clock in user space %s; with the kernel %s; CPU-wide on CPU 0 %s",
		errName(uintptr(own)), errName(uintptr(kern)), errName(uintptr(cpu)))
	good := own == 0 && kern == syscall.EACCES && cpu == syscall.EACCES
	if !good {
		d += "; want works, EACCES, EACCES"
	}
	return verdict(good, d)
}

// The keyctl values of include/uapi/linux/keyctl.h.
const (
	keyctlGetKeyringID = 0
	keyctlDescribe     = 6
	keyctlRead         = 11
	keyctlInvalidate   = 21
	keySpecSession     = ^uintptr(2) // KEY_SPEC_SESSION_KEYRING, -3
	keySpecUser        = ^uintptr(3) // KEY_SPEC_USER_KEYRING, -4
	keySpecUserSession = ^uintptr(4) // KEY_SPEC_USER_SESSION_KEYRING, -5
	keyCap             = 250
)

// keyIDs reads the ids of the keys in keyring spec with KEYCTL_READ.
// The read makes no keyring: it looks the keyring up without
// KEY_LOOKUP_CREATE (security/keys/keyctl.c line 838).
func keyIDs(spec uintptr) ([]int32, syscall.Errno) {
	var buf [256]int32
	n, e := raw(sysKeyctl, keyctlRead, spec, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)*4))
	if e != 0 {
		return nil, e
	}
	if n > uintptr(len(buf)*4) {
		n = uintptr(len(buf) * 4)
	}
	return append([]int32(nil), buf[:n/4]...), 0
}

// idsText says a list of key ids.
func idsText(ids []int32) string {
	if len(ids) == 0 {
		return "nothing"
	}
	var s []string
	for _, id := range ids {
		s = append(s, fmt.Sprintf("%d", id))
	}
	return shortList(s, 4)
}

// invalidateKeys invalidates the keys D3 added, and forgets them.
// Invalidation marks a key dead at once and starts the key garbage
// collector (security/keys/key.c lines 1192 to 1197, gc.c lines 85 to
// 89). The collector drops the links to dead keys (keyring.c lines 1743
// to 1768; internal.h lines 230 to 233), and the last key_put gives the
// key back to the uid's quota (key.c lines 665 to 673). It returns the
// number of keys that could not be invalidated.
func (p *probe) invalidateKeys() int {
	bad := 0
	for _, id := range p.keyIDs {
		if _, e := raw(sysKeyctl, keyctlInvalidate, uintptr(id)); e != 0 {
			bad++
		}
	}
	p.keyIDs = nil
	return bad
}

// checkKeyring is D3. The probe's session keyring is the user session
// keyring of its own uid, _uid_ses.U, which the kernel makes and installs
// on first use when the jailer's parent had none (security/keys/
// process_keys.c lines 665 to 680; the name, line 122; the format of the
// description, keyctl.c lines 679 to 683). The kernel links the user
// keyring _uid.U into it (process_keys.c line 141), and the user keyring
// starts empty. add_key looks its keyring up with KEY_LOOKUP_CREATE
// (keyctl.c line 124), so the first one moves this thread to a new
// session keyring of its own (process_keys.c lines 681 to 687), and the
// keys go there, never into _uid_ses.U. Keys count against the uid's
// quota of 200 (key.c line 28): with _uid, _uid_ses and the new session
// keyring, at most 197 more fit, then EDQUOT (key.c lines 266 to 270 and
// 357 to 360). D3 keeps the id of each key it added and invalidates it;
// no KEYCTL_CLEAR, and _uid_ses.U must hold the link to _uid.U and
// nothing else at the end, as before, because both outlive the run.
func (p *probe) checkKeyring() outcome {
	// The first keyctl call that names a special keyring makes the user
	// keyrings of the caller's uid, _uid.N and _uid_ses.N, and they stay
	// on the Host after the run (security/keys/process_keys.c lines 665
	// to 675). Run as another uid, as in the uid0 run, the check would
	// make them for that uid, root included, so it makes no call at all.
	if euid := syscall.Geteuid(); euid != p.cfg.uid {
		return failf("the probe runs as uid %d, not %d; no keyctl call, so no keyring of uid %d is made", euid, p.cfg.uid, euid)
	}
	buf := make([]byte, 256)
	n, e := raw(sysKeyctl, keyctlDescribe, keySpecSession, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if e != 0 {
		return failf("KEYCTL_DESCRIBE of the session keyring %s", errName(uintptr(e)))
	}
	desc := strings.TrimRight(string(buf[:n]), "\x00")
	f := strings.SplitN(desc, ";", 5)
	wantName := fmt.Sprintf("_uid_ses.%d", p.cfg.uid)
	if len(f) != 5 || f[0] != "keyring" || f[1] != itoa(p.cfg.uid) || f[4] != wantName {
		return failf("the session keyring is %q, want type keyring, uid %d, name %s; no key added", desc, p.cfg.uid, wantName)
	}
	gid := f[2]
	sesID, e1 := raw(sysKeyctl, keyctlGetKeyringID, keySpecSession, 0)
	usrID, e2 := raw(sysKeyctl, keyctlGetKeyringID, keySpecUser, 0)
	if e1 != 0 || e2 != 0 {
		return failf("KEYCTL_GET_KEYRING_ID of the session keyring %s, of the user keyring %s; no key added",
			errName(uintptr(e1)), errName(uintptr(e2)))
	}
	user := int32(usrID)
	ses, e1 := keyIDs(keySpecSession)
	usr, e2 := keyIDs(keySpecUser)
	start := fmt.Sprintf("session keyring %s (id %d, gid %s) holds %s, user keyring (id %d) holds %s",
		wantName, int32(sesID), gid, idsText(ses), user, idsText(usr))
	if e1 != 0 || e2 != 0 || len(ses) != 1 || ses[0] != user || len(usr) != 0 {
		return failf("%s (reads %s, %s); want the user keyring only and nothing; no key added",
			start, errName(uintptr(e1)), errName(uintptr(e2)))
	}

	typ, k1 := cstr("user")
	payload := []byte("x")
	var stop syscall.Errno
	for len(p.keyIDs) < keyCap {
		name, k2 := cstr(fmt.Sprintf("fenice-probe-%d", len(p.keyIDs)+1))
		id, e := raw(sysAddKey, uintptr(unsafe.Pointer(typ)), uintptr(unsafe.Pointer(name)),
			uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)), keySpecSession)
		_ = k2
		if e != 0 {
			stop = e
			break
		}
		p.keyIDs = append(p.keyIDs, int32(id))
	}
	_ = k1
	added := p.keyIDs
	notInvalid := p.invalidateKeys()

	// Wait up to 2 s for the collector to take the keys out of the new
	// session keyring.
	addedSet := map[int32]bool{}
	for _, id := range added {
		addedSet[id] = true
	}
	ms, left := 0, -1
	for ; ms <= 2000; ms += 10 {
		now, e := keyIDs(keySpecSession)
		left = 0
		for _, id := range now {
			if addedSet[id] {
				left++
			}
		}
		if e != 0 || left == 0 {
			break
		}
		_ = syscall.Nanosleep(&syscall.Timespec{Nsec: 10_000_000}, nil)
	}
	after, e3 := keyIDs(keySpecUserSession)
	d := fmt.Sprintf("%s; %s after %d keys; %d invalidated (%d failed), %d still linked after %d ms; %s now holds %s (%s)",
		start, errName(uintptr(stop)), len(added), len(added)-notInvalid, notInvalid, left, ms,
		wantName, idsText(after), errName(uintptr(e3)))
	good := stop == syscall.EDQUOT && len(added) >= 1 && len(added) <= 198 && notInvalid == 0 && left == 0 &&
		e3 == 0 && len(after) == 1 && after[0] == user
	if !good {
		d += fmt.Sprintf("; want EDQUOT after 1 to 198 keys, each invalidated and gone, and %s holding the user keyring %d only", wantName, user)
	}
	return verdict(good, d)
}

// The KVM ioctls of include/uapi/linux/kvm.h.
const (
	kvmGetAPIVersion = 0xAE00
	kvmCreateVM      = 0xAE01
	kvmAPIVersion    = 12
)

// checkKVM is D4, a control: the VM's own /dev/kvm opens, answers, and
// makes a VM, as it does for Firecracker. It shows that the probe sees a
// call work.
func (p *probe) checkKVM() outcome {
	fd, err := syscall.Open("/dev/kvm", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return failf("open /dev/kvm: %s, want it to work", errName(errnoOf(err)))
	}
	defer closeFD(fd)
	v, e := raw(sysIoctl, uintptr(fd), kvmGetAPIVersion, 0)
	vm, e2 := raw(sysIoctl, uintptr(fd), kvmCreateVM, 0)
	if e2 == 0 {
		closeFD(int(vm))
	}
	d := fmt.Sprintf("open /dev/kvm works; KVM_GET_API_VERSION %d (%s); KVM_CREATE_VM %s", v, errName(uintptr(e)), errName(uintptr(e2)))
	good := e == 0 && v == kvmAPIVersion && e2 == 0
	if !good {
		d += "; want 12 and works"
	}
	return verdict(good, d)
}

// The System V values of include/uapi/linux/ipc.h and shm.h.
const (
	ipcPrivate = 0
	ipcCreat   = 0o1000
	ipcRmid    = 0
	shmInfoCmd = 14
)

// checkIPC is D5, a control with a record: shmget works in the Host's IPC
// namespace (the jailer makes no new one), and SHM_INFO shows how many
// segments the whole Host has. The segment is removed at once.
func (p *probe) checkIPC() outcome {
	id, e := raw(sysShmget, ipcPrivate, 4096, ipcCreat|0o600)
	if e != 0 {
		return failf("shmget IPC_PRIVATE %s, want it to work", errName(uintptr(e)))
	}
	_, re := raw(sysShmctl, id, ipcRmid, 0)
	var info [64]byte
	_, ie := raw(sysShmctl, 0, shmInfoCmd, uintptr(unsafe.Pointer(&info[0])))
	used := int32(info[0]) | int32(info[1])<<8 | int32(info[2])<<16 | int32(info[3])<<24
	d := fmt.Sprintf("shmget IPC_PRIVATE works, IPC_RMID %s; SHM_INFO %s, used_ids %d (Host-wide)", errName(uintptr(re)), errName(uintptr(ie)), used)
	good := re == 0 && ie == 0
	if !good {
		d += "; want both to work"
	}
	return verdict(good, d)
}

// More Linux values for D6.
const (
	clockBoottimeAlarm = 9
	tfdCloexec         = 0o2000000
	syslogReadAll      = 3
	rndAddEntropy      = 0x40085203 // _IOW('R', 0x03, int[2])
	adjTick            = 0x4000
)

// checkHostWide is D6: the calls that would change the Host for every VM,
// since the jail shares the Host's UTS, time and other namespaces. Each
// gives EPERM; adjtimex with no mode is the control. Where the kernel
// allows it, the arguments make root fail after the permission check, so
// the uid0 run changes nothing: a hostname of 65 bytes (root: EINVAL), a
// time zone past 15 hours (root: EINVAL), a tick of 0 (root: EINVAL), a
// buffer length of -1 for syslog (root: EINVAL), the wrong reboot magic
// (root: EINVAL), a process accounting file that does not exist (root:
// ENOENT), and entropy_count -1 (root: EINVAL). The timer fd is closed at
// once, and the I/O priority is set in a try child.
func (p *probe) checkHostWide() outcome {
	good := true
	var parts []string
	add := func(label string, e syscall.Errno, want uintptr) {
		part := label + " " + errName(uintptr(e))
		if uintptr(e) != want {
			good = false
			part += ", want " + errName(want)
		}
		parts = append(parts, part)
	}
	// kernel/sys.c lines 1427 and 1428; root: lines 1430 and 1431.
	var name [65]byte
	_, e := raw(sysSethostname, uintptr(unsafe.Pointer(&name[0])), uintptr(len(name)))
	add("sethostname", e, ePERM)
	// security/commoncap.c lines 144 and 145, from kernel/time/time.c
	// line 177; root: lines 183 and 184.
	tz := [2]int32{15*60 + 1, 0}
	_, e = raw(sysSettimeofday, 0, uintptr(unsafe.Pointer(&tz[0])))
	add("settimeofday", e, ePERM)
	// kernel/time/timekeeping.c lines 2622 and 2623; root: 2628 to 2631.
	tx := syscall.Timex{Modes: adjTick, Tick: 0}
	_, e = raw(sysAdjtimex, uintptr(unsafe.Pointer(&tx)))
	add("adjtimex ADJ_TICK", e, ePERM)
	read := syscall.Timex{}
	_, e = raw(sysAdjtimex, uintptr(unsafe.Pointer(&read)))
	add("adjtimex read (control)", e, 0)
	// fs/timerfd.c lines 412 to 415.
	r, e := raw(sysTimerfdCreate, clockBoottimeAlarm, tfdCloexec)
	if e == 0 {
		closeFD(int(r))
	}
	add("timerfd_create CLOCK_BOOTTIME_ALARM", e, ePERM)
	// kernel/printk/printk.c lines 624 to 627 (kernel.dmesg_restrict=1);
	// root: lines 1769 and 1770.
	var lb [16]byte
	_, e = raw(sysSyslog, syslogReadAll, uintptr(unsafe.Pointer(&lb[0])), ^uintptr(0))
	add("syslog READ_ALL", e, ePERM)
	// kernel/reboot.c lines 746 and 747; root: lines 750 to 755.
	_, e = raw(sysReboot, 0, 0, 0, 0)
	add("reboot", e, ePERM)
	// kernel/acct.c lines 299 and 300.
	acct, keep := cstr("/run/probe-none")
	_, e = raw(sysAcct, uintptr(unsafe.Pointer(acct)))
	_ = keep
	add("acct", e, ePERM)
	// The try child: block/ioprio.c lines 47 and 48.
	got, ok := tryErrno("ioprio-rt", "", ePERM)
	if !ok {
		good = false
		got += ", want EPERM"
	}
	parts = append(parts, "ioprio_set RT "+got)
	// drivers/char/random.c lines 1517 and 1518; root: 1521 and 1522.
	fd, err := syscall.Open("/dev/urandom", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		good = false
		parts = append(parts, "open /dev/urandom "+errName(errnoOf(err)))
	} else {
		ent := [2]int32{-1, 0}
		_, e = raw(sysIoctl, uintptr(fd), rndAddEntropy, uintptr(unsafe.Pointer(&ent[0])))
		closeFD(fd)
		add("RNDADDENTROPY", e, ePERM)
	}
	return verdict(good, strings.Join(parts, "; "))
}

// checkCoreDump is D7: a child killed by SIGSEGV leaves no core: the
// kernel has no CONFIG_COREDUMP, so vfs_coredump does nothing
// (include/linux/coredump.h line 66, called from kernel/signal.c line
// 3106) and the exit status has no core flag. The child first raises its
// soft RLIMIT_CORE to the hard limit and says so ("core N"): with a limit
// of 0 a kernel with CONFIG_COREDUMP would dump nothing either
// (fs/coredump.c lines 884 and 885), so the check could not fail, and a
// limit of 0 is a FAIL.
func (p *probe) checkCoreDump() outcome {
	end := child(self, []string{self, "segv"}, nil)
	switch {
	case end.startErr != 0:
		return failf("the child did not start: %s", errName(uintptr(end.startErr)))
	case end.signal == 0:
		return failf("the child exited with code %d (%s), want death by signal 11", end.code, end.out)
	}
	soft, ok := strings.CutPrefix(end.out, "core ")
	if !ok || soft == "" || strings.ContainsAny(soft, " \n") {
		return failf("killed by signal %d, but the child did not say its soft RLIMIT_CORE: %q", end.signal, end.out)
	}
	d := fmt.Sprintf("soft RLIMIT_CORE %s; killed by signal %d, core dumped %v", soft, end.signal, end.core)
	good := end.signal == sigSEGV && !end.core && soft != "0"
	if !good {
		d += ", want a soft limit above 0, signal 11 and no core"
	}
	return verdict(good, d)
}
