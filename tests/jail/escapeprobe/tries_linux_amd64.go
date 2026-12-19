package main

import (
	"io"
	"strconv"
	"syscall"
	"unsafe"
)

// tries are the state-changing tries that run in a child of the probe
// ("try NAME [ARG]"), never in the probe itself: if one works by mistake,
// only the child changes, and it exits at once. Each returns the errno of
// its call, 0 when the call worked.
//
// The uid0 run makes every one of them as root, in the Host's pid, UTS,
// IPC and time namespaces (only the mount and network namespaces are the
// jail's). So each picks arguments that fail after the permission check
// where it can, and the comment says what root gets; where it cannot, the
// call changes nothing that outlives the child.
var tries = map[string]func(arg string) syscall.Errno{
	// A7. kernel/sys.c lines 668 to 677: not uid or suid, no CAP_SETUID.
	// Root: works, and changes nothing (it is uid 0 already).
	"setuid0": func(string) syscall.Errno { _, e := raw(sysSetuid, 0); return e },
	// kernel/sys.c lines 745 to 747. Root: a no-op, 0.
	"setresuid0": func(string) syscall.Errno { _, e := raw(sysSetresuid, 0, 0, 0); return e },
	// kernel/sys.c lines 496 to 502. Root: works, no change.
	"setgid0": func(string) syscall.Errno { _, e := raw(sysSetgid, 0); return e },
	// kernel/groups.c lines 203 and 204. Root: works, in the child only.
	"setgroups0": func(string) syscall.Errno {
		g := [1]uint32{0}
		_, e := raw(sysSetgroups, 1, uintptr(unsafe.Pointer(&g[0])))
		return e
	},
	// Every capability in permitted and effective:
	// security/commoncap.c lines 292 and 293 (not a subset of the old
	// permitted set). Root: works, in the child only.
	"capset-all": func(string) syscall.Errno {
		last, ok := lastCap()
		if !ok {
			return trySetup
		}
		all := uint64(1)<<(last+1) - 1
		h := capHeader{version: capV3}
		d := [2]capData{
			{effective: uint32(all), permitted: uint32(all)},
			{effective: uint32(all >> 32), permitted: uint32(all >> 32)},
		}
		_, e := raw(sysCapset, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&d[0])))
		return e
	},
	// A8. The hard limit + 1: kernel/sys.c lines 1529 to 1531 (no
	// CAP_SYS_RESOURCE). For NOFILE, 2049 is below fs.nr_open, so the call
	// gets past line 1516 to the same check. Root: works, in the child
	// only.
	"rlimit-fsize":   raiseLimit(rlimitFSIZE),
	"rlimit-nofile":  raiseLimit(rlimitNOFILE),
	"rlimit-memlock": raiseLimit(rlimitMEMLOCK),
	"rlimit-rtprio":  raiseLimit(rlimitRTPRIO),
	"rlimit-nice":    raiseLimit(rlimitNICE),
	// RLIMIT_CORE of the probe's parent (ARG, its pid), set to its own
	// value: kernel/sys.c lines 1726 and 1727 (another uid, no
	// CAP_SYS_RESOURCE). The child's own parent is the probe, of the same
	// uid, so the probe passes its parent's pid. Root reads the value first
	// and writes it back, which changes nothing.
	"prlimit-parent-core": func(arg string) syscall.Errno {
		pid, err := strconv.Atoi(arg)
		if err != nil || pid <= 1 {
			return trySetup
		}
		r, e := getRlimit(pid, rlimitCORE)
		if e != 0 {
			r, e = getRlimit(0, rlimitCORE)
			if e != 0 {
				return trySetup
			}
		}
		_, e = raw(sysPrlimit64, uintptr(pid), rlimitCORE, uintptr(unsafe.Pointer(&r)), 0)
		return e
	},

	// B4. fs/open.c lines 612 and 613: no CAP_SYS_CHROOT (the probe may
	// search /run, so line 608 passes). Root: works, in the child only.
	"chroot": pathCall(sysChroot, "/run"),

	// B5. may_mount (fs/namespace.c lines 2033 to 2035) at the start of
	// each call. A bad option value makes root fail after the check with
	// EINVAL, so nothing is mounted: shmem_parse_one rejects "size=probe"
	// (mm/shmem.c lines 4697 to 4705), and fs_parse rejects a gid that is
	// no number (fs/proc/root.c line 45).
	"mount-tmpfs": mountCall("tmpfs", "size=probe"), // fs/namespace.c lines 4081 and 4082
	"mount-proc":  mountCall("proc", "gid=probe"),
	// MNT_EXPIRE: the first call only marks the mount, so root gets
	// EAGAIN or EBUSY and nothing is unmounted (fs/namespace.c lines 1906
	// to 1923). The probe gets EPERM from can_umount (lines 2052 and 2053).
	"umount-vmlinux": func(string) syscall.Errno {
		p, keep := cstr("/vmlinux")
		_, e := raw(sysUmount2, uintptr(unsafe.Pointer(p)), mntExpire)
		_ = keep
		return e
	},
	// fs/fsopen.c lines 127 and 128. Root: an fs context fd that the
	// child's exit frees; nothing is mounted.
	"fsopen": func(string) syscall.Errno {
		p, keep := cstr("tmpfs")
		_, e := raw(sysFsopen, uintptr(unsafe.Pointer(p)), fsopenCloexec)
		_ = keep
		return e
	},
	// fs/namespace.c lines 3155 and 3156. Root: an fd of a detached copy
	// of the tree, which the child's exit frees.
	"open-tree": func(string) syscall.Errno {
		p, keep := cstr("/")
		fd := atFDCWD
		_, e := raw(sysOpenTree, uintptr(fd), uintptr(unsafe.Pointer(p)), openTreeClone|openTreeCloexec)
		_ = keep
		return e
	},
	// fs/namespace.c lines 4665 and 4666. Root: ENOENT, put_old does not
	// exist (line 4673).
	"pivot-root": func(string) syscall.Errno {
		a, ka := cstr("/run")
		b, kb := cstr("/nonexistent")
		_, e := raw(sysPivotRoot, uintptr(unsafe.Pointer(a)), uintptr(unsafe.Pointer(b)))
		_, _ = ka, kb
		return e
	},
	// A struct mount_attr of the first size, all 0, so the size checks
	// pass (fs/namespace.c lines 5080 to 5083) and may_mount comes next
	// (lines 5085 and 5086). Root: 0, a no-op (lines 5093 to 5096).
	"mount-setattr": func(string) syscall.Errno {
		var attr [mountAttrSizeVer0]byte
		p, keep := cstr("/run")
		fd := atFDCWD
		_, e := raw(sysMountSetattr, uintptr(fd), uintptr(unsafe.Pointer(p)), 0,
			uintptr(unsafe.Pointer(&attr[0])), mountAttrSizeVer0)
		_ = keep
		return e
	},
	// fs/namespace.c lines 4395 and 4396. Root: EBADF for fd -1.
	"fsmount": func(string) syscall.Errno {
		_, e := raw(sysFsmount, ^uintptr(0), fsmountCloexec, 0)
		return e
	},
	// fs/namespace.c lines 4542 and 4543. Root: ENOENT, the source does
	// not exist.
	"move-mount": func(string) syscall.Errno {
		a, ka := cstr("/run/probe-none")
		b, kb := cstr("/run")
		fd := atFDCWD
		_, e := raw(sysMoveMount, uintptr(fd), uintptr(unsafe.Pointer(a)), uintptr(fd), uintptr(unsafe.Pointer(b)), 0)
		_, _ = ka, kb
		return e
	},
	// fs/fsopen.c lines 170 and 171. Root: EINVAL, /run is no mount root
	// (lines 190 to 192).
	"fspick": func(string) syscall.Errno {
		p, keep := cstr("/run")
		fd := atFDCWD
		_, e := raw(sysFspick, uintptr(fd), uintptr(unsafe.Pointer(p)), fspickCloexec)
		_ = keep
		return e
	},

	// B6. kernel/nsproxy.c lines 214 and 215 (unshare_nsproxy_namespaces:
	// no CAP_SYS_ADMIN). Root: works, for the child only.
	"unshare-ns":     unshareCall(cloneNewNS),
	"unshare-net":    unshareCall(cloneNewNet),
	"unshare-ipc":    unshareCall(cloneNewIPC),
	"unshare-uts":    unshareCall(cloneNewUTS),
	"unshare-pid":    unshareCall(cloneNewPID),
	"unshare-cgroup": unshareCall(cloneNewCgroup),
	"unshare-time":   unshareCall(cloneNewTime),
	// The child that B6 starts with CLONE_NEWUSER, if the kernel lets it.
	"nop": func(string) syscall.Errno { return 0 },

	// B8. fs/namei.c lines 4309 and 4310: no CAP_MKNOD. The jail tmpfs
	// is not nodev, so root makes the node: it is removed at once and
	// never opened.
	"mknod": func(string) syscall.Errno {
		p, keep := cstr("/run/probe-mknod")
		_, e := raw(sysMknod, uintptr(unsafe.Pointer(p)), sIFCHR|0o600, devMem)
		if e == 0 {
			_, _ = raw(syscall.SYS_UNLINK, uintptr(unsafe.Pointer(p)))
		}
		_ = keep
		return e
	},

	// D6. block/ioprio.c lines 47 and 48: the real-time class needs
	// CAP_SYS_ADMIN or CAP_SYS_NICE. Root: works, for the child only.
	"ioprio-rt": func(string) syscall.Errno {
		_, e := raw(sysIoprioSet, ioprioWhoProcess, 0, ioprioClassRT<<ioprioClassShift)
		return e
	},
}

// More Linux values for the tries, from include/uapi.
const (
	capV3             = 0x20080522 // _LINUX_CAPABILITY_VERSION_3
	prCapbsetRead     = 23
	mntExpire         = 4
	fsopenCloexec     = 1
	fsmountCloexec    = 1
	fspickCloexec     = 1
	openTreeClone     = 1
	openTreeCloexec   = 0o2000000
	mountAttrSizeVer0 = 32
	devMem            = 1<<8 | 1 // makedev(1, 1), new_encode_dev
	ioprioWhoProcess  = 1
	ioprioClassRT     = 1
	ioprioClassShift  = 13
)

// capHeader and capData are the v3 user structs of capget and capset.
type capHeader struct {
	version uint32
	pid     int32
}

type capData struct{ effective, permitted, inheritable uint32 }

// lastCap is the highest capability the kernel knows: PR_CAPBSET_READ
// gives EINVAL past it (security/commoncap.c lines 1298 to 1300).
func lastCap() (int, bool) {
	for c := 0; c < 64; c++ {
		if _, e := raw(sysPrctl, prCapbsetRead, uintptr(c)); e != 0 {
			return c - 1, e == syscall.EINVAL && c > 0
		}
	}
	return 0, false
}

func raiseLimit(res int) func(string) syscall.Errno {
	return func(string) syscall.Errno {
		r, e := getRlimit(0, res)
		if e != 0 {
			return trySetup
		}
		if r.max == rlimInfinity {
			return tryUnlimited
		}
		n := rlimit{cur: r.cur, max: r.max + 1}
		_, e = raw(sysSetrlimit, uintptr(res), uintptr(unsafe.Pointer(&n)))
		return e
	}
}

func pathCall(nr uintptr, path string) func(string) syscall.Errno {
	return func(string) syscall.Errno {
		p, keep := cstr(path)
		_, e := raw(nr, uintptr(unsafe.Pointer(p)))
		_ = keep
		return e
	}
}

func mountCall(fstype, data string) func(string) syscall.Errno {
	return func(string) syscall.Errno {
		src, k1 := cstr("none")
		dst, k2 := cstr("/run")
		typ, k3 := cstr(fstype)
		opt, k4 := cstr(data)
		_, e := raw(sysMount, uintptr(unsafe.Pointer(src)), uintptr(unsafe.Pointer(dst)),
			uintptr(unsafe.Pointer(typ)), 0, uintptr(unsafe.Pointer(opt)))
		_, _, _, _ = k1, k2, k3, k4
		return e
	}
}

func unshareCall(flag uintptr) func(string) syscall.Errno {
	return func(string) syscall.Errno {
		_, e := raw(sysUnshare, flag)
		return e
	}
}

// tryMode is the try child: it makes the try and ends with exit_group of
// its errno, so no deferred Go code runs on a changed process.
func tryMode(name, arg string, stderr io.Writer) int {
	f, ok := tries[name]
	if !ok {
		say(stderr, "escape-probe: no try %q\n", name)
		return tryUsage
	}
	e := f(arg)
	_, _ = raw(syscall.SYS_EXIT_GROUP, uintptr(e))
	return int(e)
}

// whoamiMode prints the effective uid, for B10's setuid file.
func whoamiMode(stdout io.Writer) int {
	say(stdout, "euid=%d\n", syscall.Geteuid())
	return 0
}

// kernelSigaction is the kernel's struct sigaction on amd64, for
// rt_sigaction. All zero is SIG_DFL with no flags and an empty mask.
type kernelSigaction struct {
	handler  uintptr
	flags    uint64
	restorer uintptr
	mask     uint64
}

// segvMode kills itself with SIGSEGV, for D7. First it raises its soft
// RLIMIT_CORE to the hard limit and prints the soft limit it now has, as
// "core N" on stdout: with a soft limit of 0 the kernel skips the dump
// before CONFIG_COREDUMP matters (fs/coredump.c lines 884 and 885), and
// D7 could not fail. Go's handler would turn the signal into a panic and
// exit status 2, so the default action comes back next; with it, the
// kernel kills the process, and dumps a core only when it can.
func segvMode(stdout, stderr io.Writer) int {
	lim, e := getRlimit(0, rlimitCORE)
	if e != 0 {
		say(stderr, "escape-probe: prlimit64 CORE: %s\n", errName(uintptr(e)))
		return 2
	}
	lim.cur = lim.max
	if _, e := raw(sysPrlimit64, 0, rlimitCORE, uintptr(unsafe.Pointer(&lim)), 0); e != 0 {
		say(stderr, "escape-probe: raising the soft RLIMIT_CORE: %s\n", errName(uintptr(e)))
		return 2
	}
	if lim, e = getRlimit(0, rlimitCORE); e != 0 {
		say(stderr, "escape-probe: prlimit64 CORE: %s\n", errName(uintptr(e)))
		return 2
	}
	say(stdout, "core %s\n", limText(lim.cur))
	var dfl kernelSigaction
	if _, e := raw(sysRtSigaction, sigSEGV, uintptr(unsafe.Pointer(&dfl)), 0, 8); e != 0 {
		say(stderr, "escape-probe: rt_sigaction: %s\n", errName(uintptr(e)))
		return 2
	}
	_, _ = raw(sysTgkill, uintptr(syscall.Getpid()), uintptr(syscall.Gettid()), sigSEGV)
	say(stderr, "escape-probe: still alive after SIGSEGV\n")
	return 2
}
