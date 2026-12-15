package boot

import "testing"

// afterSwitch is the mount table of a good boot: the tmpfs root, the base
// mounts and cgroup2.
const afterSwitch = `22 1 0:20 / / rw,nosuid,relatime - tmpfs tmpfs rw,size=81920k,nr_inodes=10000,mode=755,noswap
23 22 0:5 / /dev rw,nosuid,noexec,relatime - devtmpfs devtmpfs rw,size=498736k,nr_inodes=124684,mode=755
24 22 0:21 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
25 22 0:22 / /sys rw,nosuid,nodev,noexec,relatime - sysfs sysfs rw
26 25 0:23 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw,nsdelegate,memory_recursiveprot
`

func TestParseMountInfo(t *testing.T) {
	// The optional field "shared:1" is part of the real format
	// (proc_pid_mountinfo(5)).
	got, err := ParseMountInfo("36 35 98:0 /mnt1 /mnt2 rw,noatime shared:1 - ext3 /dev/root rw,errors=continue\n")
	if err != nil {
		t.Fatal(err)
	}
	want := MountEntry{
		Point: "/mnt2", FSType: "ext3",
		Line: "36 35 98:0 /mnt1 /mnt2 rw,noatime shared:1 - ext3 /dev/root rw,errors=continue",
	}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("ParseMountInfo = %+v, want [%+v]", got, want)
	}
}

func TestParseMountInfoRefusesBrokenLines(t *testing.T) {
	for _, line := range []string{
		"22 1 0:20 / / rw tmpfs tmpfs rw\n", // no " - " separator
		"22 1 0:20 / - tmpfs tmpfs rw\n",    // too few fields before it
		"22 1 0:20 / / rw -\n",              // nothing after it
	} {
		if _, err := ParseMountInfo(line); err == nil {
			t.Errorf("ParseMountInfo(%q) gave no error", line)
		}
	}
}

func TestRootAndCgroup2(t *testing.T) {
	cases := []struct {
		name, mountinfo, root string
		cgroup2               bool
	}{
		{"good boot", afterSwitch, "tmpfs", true},
		{"still on rootfs, cgroup2 not mounted", "1 1 0:2 / / rw - rootfs rootfs rw\n", "rootfs", false},
		// A later mount on "/" covers the earlier one; the last line counts.
		{"the last root line wins", "1 1 0:2 / / rw - rootfs rootfs rw\n" + afterSwitch, "tmpfs", true},
		{"no root line", "", "unknown", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			entries, err := ParseMountInfo(c.mountinfo)
			if err != nil {
				t.Fatal(err)
			}
			if root, cgroup2 := RootAndCgroup2(entries); root != c.root || cgroup2 != c.cgroup2 {
				t.Errorf("RootAndCgroup2 = %q, %v; want %q, %v", root, cgroup2, c.root, c.cgroup2)
			}
		})
	}
}
