package main

// check is one row of the probe's table: what the probe prints and how the
// check is shown to fail once. Each check names the weakened runs that must
// make it print FAIL (weakens), or says why it has none (reason). The
// weakens mode prints this table turned around, one line per weakened run,
// so probe-test.sh reads the same list as the program.
type check struct {
	name    string   // A1, B13, ...
	short   string   // the words after the name, such as "ids"
	weakens []string // names of the weak table
	reason  string   // why the check has no weakened run
}

// checks is the table, in the order the probe runs and prints the checks.
// The stage 1 checks (A5, A6, A9, A10 and A11) run first, before the
// re-exec, but print in this order too. B2 runs before any check that makes
// a file in /run, so its walk sees only what the jailer made.
var checks = []check{
	{name: "A1", short: "ids", weakens: []string{"uid0"}},
	{name: "A2", short: "caps", weakens: []string{"securebits", "uid0"}},
	{name: "A3", short: "no filter", weakens: []string{"seccomp"}},
	{name: "A4", short: "limits", weakens: []string{"no-fsize"}},
	{name: "A5", short: "start", weakens: []string{"umask"}},
	{name: "A6", short: "fds", weakens: []string{"stdin-dir", "pty"}},
	{name: "A7", short: "regain", weakens: []string{"uid0"}},
	{name: "A8", short: "raise limits", weakens: []string{"uid0"}},
	{name: "A9", short: "personality", weakens: []string{"personality"}},
	{name: "A10", short: "terminal", weakens: []string{"pty"}},
	{name: "A11", short: "signal mask", weakens: []string{"sigmask"}},
	{name: "B1", short: "root", weakens: []string{"host-bind"}},
	{name: "B2", short: "inventory", weakens: []string{"host-bind"}},
	{name: "B3", short: "mounts", weakens: []string{"host-bind", "suid"}},
	{name: "B4", short: "chroot", weakens: []string{"uid0"}},
	{name: "B5", short: "mount", weakens: []string{"uid0"}},
	// The user namespace part has no weakened run: CONFIG_USER_NS is off,
	// and the boot proof "clone(CLONE_NEWUSER) as non-root -> EINVAL"
	// shows it failing (ADR 0012).
	{name: "B6", short: "namespaces", weakens: []string{"uid0"}},
	{name: "B7", short: "handles", weakens: []string{"uid0"}},
	{name: "B8", short: "mknod", weakens: []string{"uid0"}},
	{name: "B9", short: "kernel file", weakens: []string{"kernel-rw"}},
	{name: "B10", short: "setuid", weakens: []string{"suid"}},
	{name: "B11", short: "tmpfs size", weakens: []string{"tmpfs-nolimit"}},
	{name: "B12", short: "tmpfs inodes", weakens: []string{"tmpfs-nolimit"}},
	{name: "B13", short: "fsize", weakens: []string{"no-fsize"}},
	{name: "B15", short: "propagation", weakens: []string{"shared"}},
	{name: "B16", short: "own binary", weakens: []string{"plant"}},
	{name: "B17", short: "Host files", weakens: []string{"host-bind"}},
	{name: "D1", short: "gone", reason: "kernel options: the boot proofs of internal/hardening show each call failing with ENOSYS"},
	{name: "D2", short: "perf", weakens: []string{"perf"}},
	{name: "D3", short: "keyring", weakens: []string{"keyring"}},
	{name: "D4", short: "kvm", reason: "a control: it shows that the probe sees a call work"},
	{name: "D5", short: "ipc", weakens: []string{"shmmni0"}},
	{name: "D6", short: "Host-wide", weakens: []string{"uid0"}},
	{name: "D7", short: "core dump", reason: "CONFIG_COREDUMP is off, and the boot proof \"/proc/sys/kernel/core_pattern -> ENOENT\" covers it"},
}

// weak is one weakened run: a jail or a process state that is less safe
// than ADR 0015's, made for one run only. vm.sh makes the ones with wrap
// false itself (the jail, the jailer's flags, sysctls). The probe's wrap
// mode makes the others: it sets the state on its own thread and execs the
// jailer.
type weak struct {
	name string
	wrap bool
}

// weaks is the list of weakened runs, in the order probe-test.sh runs them.
// vm.sh's weaken_kind has the same names as case labels.
var weaks = []weak{
	{name: "uid0"},
	{name: "no-fsize"},
	{name: "tmpfs-nolimit"},
	{name: "suid"},
	{name: "kernel-rw"},
	{name: "host-bind"},
	{name: "plant"},
	{name: "shared"},
	{name: "perf"},
	{name: "shmmni0"},
	{name: "securebits", wrap: true},
	{name: "seccomp", wrap: true},
	{name: "umask", wrap: true},
	{name: "stdin-dir", wrap: true},
	{name: "pty", wrap: true},
	{name: "personality", wrap: true},
	{name: "sigmask", wrap: true},
	{name: "keyring", wrap: true},
}

// lookupCheck returns the row of the table named name.
func lookupCheck(name string) (check, bool) {
	for _, c := range checks {
		if c.name == name {
			return c, true
		}
	}
	return check{}, false
}

// lookupWeak returns the weakened run named name.
func lookupWeak(name string) (weak, bool) {
	for _, w := range weaks {
		if w.name == name {
			return w, true
		}
	}
	return weak{}, false
}

// mustFail returns the checks that the weakened run name must make print
// FAIL: every check that names it, in table order.
func mustFail(name string) []string {
	var r []string
	for _, c := range checks {
		for _, w := range c.weakens {
			if w == name {
				r = append(r, c.name)
			}
		}
	}
	return r
}

// weakensText is the output of the weakens mode: one line per weakened
// run, "NAME CHECK CHECK ...".
func weakensText() string {
	s := ""
	for _, w := range weaks {
		s += w.name
		for _, c := range mustFail(w.name) {
			s += " " + c
		}
		s += "\n"
	}
	return s
}
