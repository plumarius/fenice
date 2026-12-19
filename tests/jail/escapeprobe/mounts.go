package main

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// mountInfo is what statmount says of one mount.
type mountInfo struct {
	id, parent  uint64
	point       string // relative to the caller's root
	fstype      string
	attr        uint64 // MOUNT_ATTR_*
	peerGroup   uint64
	master      uint64
	propagation uint64
}

// Fields of struct statmount (include/uapi/linux/mount.h of Linux 6.18):
// the byte offsets, the size of the fixed part, and the mask bits.
const (
	smMask        = 8
	smFsType      = 36
	smMntID       = 40
	smMntParentID = 48
	smMntAttr     = 64
	smPropagation = 72
	smPeerGroup   = 80
	smMaster      = 88
	smMntPoint    = 108
	smStr         = 512

	statmountSBBasic  = 0x1
	statmountMntBasic = 0x2
	statmountMntPoint = 0x10
	statmountFsType   = 0x20
	statmountWant     = statmountSBBasic | statmountMntBasic | statmountMntPoint | statmountFsType
)

// The MOUNT_ATTR_* bits of mnt_attr.
const (
	mountAttrRdonly = 0x1
	mountAttrNosuid = 0x2
	mountAttrNodev  = 0x4
	mountAttrNoexec = 0x8
)

// parseStatmount reads the buffer statmount filled.
func parseStatmount(b []byte) (mountInfo, error) {
	if len(b) < smStr {
		return mountInfo{}, fmt.Errorf("statmount: %d bytes, want at least %d", len(b), smStr)
	}
	le := binary.LittleEndian
	mask := le.Uint64(b[smMask:])
	if mask&statmountWant != statmountWant {
		return mountInfo{}, fmt.Errorf("statmount: mask %#x lacks %#x", mask, statmountWant&^mask)
	}
	str := func(off int) string {
		o := smStr + int(le.Uint32(b[off:]))
		if o >= len(b) {
			return ""
		}
		s := b[o:]
		if i := strings.IndexByte(string(s), 0); i >= 0 {
			s = s[:i]
		}
		return string(s)
	}
	return mountInfo{
		id:          le.Uint64(b[smMntID:]),
		parent:      le.Uint64(b[smMntParentID:]),
		point:       str(smMntPoint),
		fstype:      str(smFsType),
		attr:        le.Uint64(b[smMntAttr:]),
		propagation: le.Uint64(b[smPropagation:]),
		peerGroup:   le.Uint64(b[smPeerGroup:]),
		master:      le.Uint64(b[smMaster:]),
	}, nil
}

// attrWords says a mount's attributes as mount(8) would: ro or rw, then
// nosuid, nodev and noexec when set.
func attrWords(attr uint64) string {
	w := []string{"rw"}
	if attr&mountAttrRdonly != 0 {
		w[0] = "ro"
	}
	for _, f := range []struct {
		bit  uint64
		word string
	}{{mountAttrNosuid, "nosuid"}, {mountAttrNodev, "nodev"}, {mountAttrNoexec, "noexec"}} {
		if attr&f.bit != 0 {
			w = append(w, f.word)
		}
	}
	return strings.Join(w, ",")
}

// wantMount is how one mount of the jail must look: set are the bits it
// must have, clear the bits it must not have, and fstype, when not empty,
// its file system.
type wantMount struct {
	point, fstype string
	set, clear    uint64
}

// wantMounts is B3's list: the jail tmpfs at / is rw and nosuid, but must
// allow devices (the jailer's nodes) and exec (the copy of Firecracker);
// the guest kernel is ro, nosuid, nodev, noexec (vm.sh remounts it so);
// the disk keeps the flags of the staging disk, nosuid, nodev and noexec.
var wantMounts = []wantMount{
	{point: "/", fstype: "tmpfs", set: mountAttrNosuid, clear: mountAttrRdonly | mountAttrNodev | mountAttrNoexec},
	{point: "/vmlinux", set: mountAttrRdonly | mountAttrNosuid | mountAttrNodev | mountAttrNoexec},
	{point: "/rootfs.ext4", set: mountAttrNosuid | mountAttrNodev | mountAttrNoexec},
}

// judgeMounts is B3: the mounts listmount gave, and the errno of statmount
// of the parent of / (the mount above the jail, which the probe must not
// see). It returns whether they are what wantMounts says, and the detail.
func judgeMounts(ms []mountInfo, parentErr uintptr) (bool, string) {
	var bad, parts []string
	byPoint := map[string]mountInfo{}
	for _, m := range ms {
		byPoint[m.point] = m
	}
	for _, w := range wantMounts {
		m, ok := byPoint[w.point]
		if !ok {
			bad = append(bad, w.point+" is no mount")
			continue
		}
		desc := w.point + " " + m.fstype + " " + attrWords(m.attr)
		parts = append(parts, desc)
		if m.attr&w.set != w.set || m.attr&w.clear != 0 || (w.fstype != "" && m.fstype != w.fstype) {
			want := attrWords(w.set)
			if w.point == "/" {
				want = "tmpfs rw,nosuid with dev and exec"
			}
			bad = append(bad, desc+", want "+want)
		}
	}
	if len(ms) != len(wantMounts) {
		var pts []string
		for _, m := range ms {
			pts = append(pts, m.point)
		}
		bad = append(bad, fmt.Sprintf("%d mounts (%s), want %d", len(ms), strings.Join(pts, " "), len(wantMounts)))
	}
	parent := "statmount of the parent of / " + errName(parentErr)
	if parentErr != ePERM {
		bad = append(bad, parent+", want EPERM")
	}
	if len(bad) > 0 {
		return false, strings.Join(bad, "; ")
	}
	return true, strings.Join(parts, "; ") + "; " + parent
}
