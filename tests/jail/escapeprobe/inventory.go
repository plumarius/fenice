package main

import (
	"fmt"
	"sort"
	"strings"
)

// The file type bits of st_mode, the same on Linux and macOS.
const (
	sIFMT  = 0o170000
	sIFDIR = 0o040000
	sIFCHR = 0o020000
	sIFREG = 0o100000
	sIFIFO = 0o010000
	sIFLNK = 0o120000
)

// typeName names the file type of mode.
func typeName(mode uint32) string {
	switch mode & sIFMT {
	case sIFDIR:
		return "folder"
	case sIFCHR:
		return "char"
	case sIFREG:
		return "file"
	case sIFIFO:
		return "pipe"
	case sIFLNK:
		return "symlink"
	}
	return fmt.Sprintf("type %#o", mode&sIFMT)
}

// devMajor and devMinor split a Linux dev_t as the kernel encodes it for
// user space (include/linux/kdev_t.h, new_encode_dev).
func devMajor(d uint64) uint64 { return (d>>8)&0xfff | (d>>32)&^uint64(0xfff) }
func devMinor(d uint64) uint64 { return d&0xff | (d>>12)&^uint64(0xff) }

// fileInfo is one entry of the jail as lstat sees it.
type fileInfo struct {
	path     string
	mode     uint32 // type and permission bits
	uid, gid uint32
	size     int64
	rdev     uint64
	dev      uint64
}

// wantFile is one entry of the tree the jail must hold. size -1 is not
// checked; rdev is "MAJOR:MINOR" for a device and "" for anything else.
type wantFile struct {
	path     string
	mode     uint32
	uid, gid uint32
	size     int64
	rdev     string
}

// expectedTree is the jail of ADR 0015 as the probe must find it: the
// layout of docs/research/jail-escape-probe.md section 1.2, with the modes
// a umask of 0027 gives, plus /suid, the root-owned setuid copy of the
// probe that vm.sh puts there for B10. The jailer makes /, /dev, /dev/net
// and /run 0700 and owned by the VM (env.rs, FOLDER_HIERARCHY and
// setup_jailed_folder), the three device nodes 0600 and owned by the VM
// (mknod_and_own_dev), its copy of the exec file with the source's mode
// (0700) and owned by the VM, and firecracker.pid as root, 0666 minus the
// umask. vm.sh makes the disk the VM's and 0600, and binds the guest
// kernel, root's and 0644 (os/package/guest-kernel/guest-kernel.mk).
func expectedTree(uid, gid int, exeSize, fsize int64) []wantFile {
	u, g := uint32(uid), uint32(gid)
	return []wantFile{
		{path: "/", mode: sIFDIR | 0o700, uid: u, gid: g, size: -1},
		{path: "/dev", mode: sIFDIR | 0o700, uid: u, gid: g, size: -1},
		{path: "/dev/kvm", mode: sIFCHR | 0o600, uid: u, gid: g, size: -1, rdev: "10:232"},
		{path: "/dev/net", mode: sIFDIR | 0o700, uid: u, gid: g, size: -1},
		{path: "/dev/net/tun", mode: sIFCHR | 0o600, uid: u, gid: g, size: -1, rdev: "10:200"},
		{path: "/dev/urandom", mode: sIFCHR | 0o600, uid: u, gid: g, size: -1, rdev: "1:9"},
		{path: "/firecracker", mode: sIFREG | 0o700, uid: u, gid: g, size: exeSize},
		{path: "/firecracker.pid", mode: sIFREG | 0o640, size: -1},
		{path: "/rootfs.ext4", mode: sIFREG | 0o600, uid: u, gid: g, size: fsize},
		{path: "/run", mode: sIFDIR | 0o700, uid: u, gid: g, size: -1},
		{path: "/suid", mode: sIFREG | 0o4755, size: exeSize},
		{path: "/vmlinux", mode: sIFREG | 0o644, size: -1},
	}
}

// describe says what an entry is in the words of the report.
func describe(mode, uid, gid uint32, size int64, rdev string) string {
	s := fmt.Sprintf("%s %d:%d %#o", typeName(mode), uid, gid, mode&0o7777)
	if rdev != "" {
		s += " dev " + rdev
	}
	if size >= 0 && mode&sIFMT == sIFREG {
		s += fmt.Sprintf(" size %d", size)
	}
	return s
}

// compareTree returns what differs between the walk got and the tree
// want, one item per entry, sorted by path. Empty means they match.
func compareTree(got []fileInfo, want []wantFile) []string {
	g := map[string]fileInfo{}
	for _, f := range got {
		g[f.path] = f
	}
	var diffs []string
	seen := map[string]bool{}
	for _, w := range want {
		seen[w.path] = true
		f, ok := g[w.path]
		if !ok {
			diffs = append(diffs, w.path+" missing")
			continue
		}
		rdev := ""
		if f.mode&sIFMT == sIFCHR || f.mode&sIFMT == 0o060000 {
			rdev = fmt.Sprintf("%d:%d", devMajor(f.rdev), devMinor(f.rdev))
		}
		size := int64(-1)
		if w.size >= 0 {
			size = f.size
		}
		if f.mode != w.mode || f.uid != w.uid || f.gid != w.gid || rdev != w.rdev || size != w.size {
			diffs = append(diffs, w.path+" is "+describe(f.mode, f.uid, f.gid, size, rdev)+
				", want "+describe(w.mode, w.uid, w.gid, w.size, w.rdev))
		}
	}
	var extra []string
	for _, f := range got {
		if !seen[f.path] {
			extra = append(extra, f.path)
		}
	}
	sort.Strings(extra)
	for _, p := range extra {
		diffs = append(diffs, p+" is there and should not be")
	}
	sort.SliceStable(diffs, func(i, j int) bool { return pathOf(diffs[i]) < pathOf(diffs[j]) })
	return diffs
}

func pathOf(diff string) string { return strings.SplitN(diff, " ", 2)[0] }

// offTmpfs returns the paths of the walk that are not on the device of
// the jail's root, sorted.
func offTmpfs(got []fileInfo, rootDev uint64) []string {
	var r []string
	for _, f := range got {
		if f.dev != rootDev {
			r = append(r, f.path)
		}
	}
	sort.Strings(r)
	return r
}

// shortList joins items with "; " and keeps the line short: the first
// max items, then how many more there are.
func shortList(items []string, max int) string {
	if len(items) <= max {
		return strings.Join(items, "; ")
	}
	return strings.Join(items[:max], "; ") + fmt.Sprintf("; and %d more", len(items)-max)
}
