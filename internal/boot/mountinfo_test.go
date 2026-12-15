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
	// The optional field "shared:1" and the escaped space in the mount
	// point are part of the real format (proc_pid_mountinfo(5)).
	got, err := ParseMountInfo("36 35 98:0 /mnt1 /my\\040disk rw,noatime shared:1 - ext3 /dev/root rw,errors=continue\n")
	if err != nil {
		t.Fatal(err)
	}
	want := MountEntry{
		Point: "/my disk", FSType: "ext3", SuperOptions: "rw,errors=continue",
		Line: "36 35 98:0 /mnt1 /my\\040disk rw,noatime shared:1 - ext3 /dev/root rw,errors=continue",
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

func TestMountReport(t *testing.T) {
	cases := []struct {
		name, mountinfo, want string
	}{
		{"good boot", afterSwitch, "root=tmpfs cgroup2=ok"},
		{
			"still on rootfs, cgroup2 not mounted",
			"1 1 0:2 / / rw - rootfs rootfs rw\n",
			"root=rootfs cgroup2=missing",
		},
		{
			// A later mount on "/" covers the earlier one; the last line counts.
			"the last root line wins",
			"1 1 0:2 / / rw - rootfs rootfs rw\n" + afterSwitch,
			"root=tmpfs cgroup2=ok",
		},
		{
			"cgroup2 without nsdelegate",
			"22 1 0:20 / / rw - tmpfs tmpfs rw\n26 22 0:23 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw,memory_recursiveprot\n",
			"root=tmpfs cgroup2=missing-options",
		},
		{"no root line", "", "root=unknown cgroup2=missing"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			entries, err := ParseMountInfo(c.mountinfo)
			if err != nil {
				t.Fatal(err)
			}
			if got := MountReport(entries); got != c.want {
				t.Errorf("MountReport = %q, want %q", got, c.want)
			}
		})
	}
}
