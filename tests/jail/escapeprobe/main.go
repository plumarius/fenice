// Command escapeprobe is the escape probe of #270: a program that the jailer
// runs in place of Firecracker, so that it shows from inside the jail what
// the jail alone still stops after a VM escape and a seccomp bypass, the
// "second bug" case of THREAT_MODEL.md section 1. tests/jail/vm.sh probe
// runs it on the debug build, and tests/jail/probe-test.sh checks each
// check once with a weakened jail. make jail-tools builds it for
// linux/amd64 with no cgo. It is test code: nothing of tests/jail is in a
// Host image. docs/research/jail-escape-probe.md is the design, and its
// section 7 holds where it differs from sections 1 to 6.
//
// The file name of the copy in the jail must be "firecracker": the jailer's
// jail path is <chroot base>/<file name>/<id>/root, so the probe gets the
// same jail as a real VM. Inside the jail the program is /firecracker.
//
// Usage:
//
//	firecracker [JAILER PAIRS] [--] -uid U -gid G -fsize F -tmpfs-size BYTES -tmpfs-inodes N -exe-size BYTES
//	firecracker try NAME [ARG]
//	firecracker whoami
//	firecracker segv
//	firecracker wrap NAME -- PROGRAM ARGS...
//	firecracker weakens
//
// The probe (the default) skips the pairs the jailer puts first (--id,
// --start-time-us, --start-time-cpu-us and --parent-cpu-time-us, each with a
// value: env.rs lines 562 to 578 of v1.18.0; the jailer drops its own "--",
// arg_parser.rs lines 312 to 315), then reads its flags, all required: the
// uid and gid the jail is made for, the RLIMIT_FSIZE the jailer must set,
// the size and inode limits of the jail tmpfs, and the size of its own file.
// It runs in two stages. Stage 1 makes the checks that need the state the
// jailer left (A5, A6, A9, A10, A11) before anything opens a file, then
// execs itself again with GOMAXPROCS=1, GOGC=off and
// GODEBUG=asyncpreemptoff=1 and its results in ESCAPE_PROBE_STAGE1. Stage 2
// prints the header line, waits for "go" (EOF on stdin when stdin is a
// pipe), runs the other checks in table order, prints one line per check
// and a summary line, removes what it made, and exits.
//
// Report, one line per write on stdout:
//
//	escape-probe: uid=100003 gid=100003 threads=3 seccomp=0 kernel=6.18.67
//	ok A1 ids: 100003 100003 100003 / 100003 100003 100003, groups none
//	FAIL B3 mounts: /rootfs.ext4 is rw,relatime, want nosuid,nodev,noexec
//	escape-probe: 30 ok, 1 FAIL, 0 skip
//
// Exit status: 0 when every check printed ok or skip, 10 when one printed
// FAIL, 11 when the probe could not set up (it prints "escape-probe: setup:
// WHY" and no summary). 1 is the jailer's, and 2 the Go runtime's.
//
// try is a child of the probe: it makes one try that changes the process
// when it works, such as chroot or setuid, and exits with the errno, 0 when
// the call worked. whoami prints "euid=N" (for B10). segv kills itself with
// SIGSEGV (for D7). wrap runs on the Host as root, from vm.sh: it sets the
// process state of the weakened run NAME and execs PROGRAM, the jailer.
// weakens prints every weakened run and the checks it must make print FAIL,
// one line each: "NAME CHECK CHECK ...".
package main

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

func main() {
	os.Exit(run(os.Args[1:], fdWriter(1), fdWriter(2)))
}

// run is main with its arguments and output passed in, for the tests.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "weakens":
			say(stdout, "%s", weakensText())
			return 0
		case "try":
			if len(args) < 2 || len(args) > 3 {
				say(stderr, "escape-probe: try takes NAME and an optional ARG\n")
				return 2
			}
			arg := ""
			if len(args) == 3 {
				arg = args[2]
			}
			return tryMode(args[1], arg, stderr)
		case "whoami":
			return whoamiMode(stdout)
		case "segv":
			return segvMode(stdout, stderr)
		case "wrap":
			if len(args) < 4 || args[2] != "--" {
				say(stderr, "escape-probe: usage: wrap NAME -- PROGRAM ARGS...\n")
				return 2
			}
			w, ok := lookupWeak(args[1])
			if !ok || !w.wrap {
				say(stderr, "escape-probe: wrap: no weakened run %q that wrap makes\n", args[1])
				return 2
			}
			return wrapMode(w.name, args[3:], stderr)
		}
	}
	cfg, err := parseProbeArgs(args)
	if err != nil {
		say(stdout, "escape-probe: setup: %v\n", err)
		return exitSetup
	}
	return probeMode(cfg, stdout)
}

// The probe's exit codes; 1 is the jailer's and 2 the Go runtime's.
const (
	exitOK    = 0
	exitFail  = 10
	exitSetup = 11
)

// config is what the Host tells the probe to expect.
type config struct {
	uid, gid    int
	fsize       int64 // RLIMIT_FSIZE, the size of the VM's disk
	tmpfsSize   int64 // size= of the jail tmpfs, in bytes
	tmpfsInodes int64 // nr_inodes= of the jail tmpfs
	exeSize     int64 // the size of the probe's own file
}

// jailerPairs are the arguments the jailer puts before the probe's own,
// each followed by a value (env.rs lines 562 to 578 of v1.18.0).
var jailerPairs = map[string]bool{
	"--id":                 true,
	"--start-time-us":      true,
	"--start-time-cpu-us":  true,
	"--parent-cpu-time-us": true,
}

// parseProbeArgs skips the jailer's pairs and an optional "--", and reads
// the probe's flags. Every flag is required and must be above 0: 0 would
// make a check compare against a value that means "no limit" or root.
func parseProbeArgs(args []string) (config, error) {
	for len(args) >= 2 && jailerPairs[args[0]] {
		args = args[2:]
	}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("escape-probe", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	uid := fs.Int64("uid", 0, "")
	gid := fs.Int64("gid", 0, "")
	fsize := fs.Int64("fsize", 0, "")
	tsize := fs.Int64("tmpfs-size", 0, "")
	tinodes := fs.Int64("tmpfs-inodes", 0, "")
	esize := fs.Int64("exe-size", 0, "")
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	if fs.NArg() != 0 {
		return config{}, fmt.Errorf("extra arguments: %q", fs.Args())
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	for _, n := range []string{"uid", "gid", "fsize", "tmpfs-size", "tmpfs-inodes", "exe-size"} {
		if !set[n] {
			return config{}, fmt.Errorf("missing -%s", n)
		}
	}
	for n, v := range map[string]int64{"uid": *uid, "gid": *gid, "fsize": *fsize,
		"tmpfs-size": *tsize, "tmpfs-inodes": *tinodes, "exe-size": *esize} {
		if v <= 0 {
			return config{}, fmt.Errorf("-%s must be above 0, not %d", n, v)
		}
	}
	return config{uid: int(*uid), gid: int(*gid), fsize: *fsize, tmpfsSize: *tsize,
		tmpfsInodes: *tinodes, exeSize: *esize}, nil
}

// result is the outcome of one check.
type result struct {
	status string // ok, FAIL or skip
	name   string // a name of the table
	detail string
}

const (
	statusOK   = "ok"
	statusFail = "FAIL"
	statusSkip = "skip"
)

// cleanDetail makes s one line of printable ASCII that is never empty: the
// Host's parser takes nothing else.
func cleanDetail(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c < ' ' || c > '~' {
			b[i] = '?'
		}
	}
	s = strings.TrimSpace(string(b))
	if s == "" {
		return "(no detail)"
	}
	return s
}

// line is the report line of r.
func line(r result) string {
	c, _ := lookupCheck(r.name)
	return r.status + " " + r.name + " " + c.short + ": " + cleanDetail(r.detail)
}

// headerLine is the first line of the report.
func headerLine(uid, gid, threads, seccomp int, kernel string) string {
	if kernel == "" || strings.ContainsAny(kernel, " \t") {
		kernel = strings.ReplaceAll(cleanDetail(kernel), " ", "_")
	}
	return fmt.Sprintf("escape-probe: uid=%d gid=%d threads=%d seccomp=%d kernel=%s", uid, gid, threads, seccomp, kernel)
}

// summaryLine is the last line of the report, with the counts of rs.
func summaryLine(rs []result) string {
	var ok, fail, skip int
	for _, r := range rs {
		switch r.status {
		case statusOK:
			ok++
		case statusSkip:
			skip++
		default:
			fail++
		}
	}
	return fmt.Sprintf("escape-probe: %d ok, %d FAIL, %d skip", ok, fail, skip)
}

// exitCode is the probe's exit status for the results rs.
func exitCode(rs []result) int {
	for _, r := range rs {
		if r.status != statusOK && r.status != statusSkip {
			return exitFail
		}
	}
	return exitOK
}

// stage1Var carries stage 1's results to stage 2 across the re-exec.
const stage1Var = "ESCAPE_PROBE_STAGE1"

// encodeStage1 packs results into one environment value: their report
// fields, one result per line, in URL-safe base64 with no padding, so the
// value has no character a shell or the kernel would treat specially.
func encodeStage1(rs []result) string {
	var b strings.Builder
	for _, r := range rs {
		b.WriteString(r.status + " " + r.name + " " + cleanDetail(r.detail) + "\n")
	}
	return base64.RawURLEncoding.EncodeToString([]byte(b.String()))
}

// decodeStage1 reverses encodeStage1, and refuses anything it would not
// make.
func decodeStage1(s string) ([]result, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", stage1Var, err)
	}
	var rs []result
	for _, l := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		f := strings.SplitN(l, " ", 3)
		if len(f) != 3 {
			return nil, fmt.Errorf("%s: bad line %q", stage1Var, l)
		}
		if f[0] != statusOK && f[0] != statusFail && f[0] != statusSkip {
			return nil, fmt.Errorf("%s: bad status %q", stage1Var, f[0])
		}
		if _, ok := lookupCheck(f[1]); !ok {
			return nil, fmt.Errorf("%s: no check %q", stage1Var, f[1])
		}
		if cleanDetail(f[2]) != f[2] {
			return nil, fmt.Errorf("%s: bad detail %q", stage1Var, f[2])
		}
		rs = append(rs, result{status: f[0], name: f[1], detail: f[2]})
	}
	return rs, nil
}

// fdWriter writes each Write with one write system call on its fd, with
// no buffer, so a crash loses no line that was written. A pipe takes a
// write of up to PIPE_BUF (4096) bytes whole.
type fdWriter int

func (w fdWriter) Write(b []byte) (int, error) {
	n, err := writeFD(int(w), b)
	if err == nil && n < len(b) {
		err = errors.New("short write")
	}
	return n, err
}

// say prints to w; there is nothing to do when that fails.
func say(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}

// itoa is strconv.Itoa, short.
func itoa(n int) string { return strconv.Itoa(n) }
