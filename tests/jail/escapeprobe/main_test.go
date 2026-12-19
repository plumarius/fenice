package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// specChecks are the checks of issue #270's first pull request, in order.
var specChecks = []string{
	"A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8", "A9", "A10", "A11",
	"B1", "B2", "B3", "B4", "B5", "B6", "B7", "B8", "B9", "B10", "B11", "B12", "B13", "B15", "B16", "B17",
	"D1", "D2", "D3", "D4", "D5", "D6", "D7",
}

// specMustFail is the "Must FAIL" column of the weakened runs of the spec.
var specMustFail = map[string]string{
	"uid0":          "A1 A2 A7 A8 B4 B5 B6 B7 B8 D6",
	"no-fsize":      "A4 B13",
	"tmpfs-nolimit": "B11 B12",
	"suid":          "B3 B10",
	"kernel-rw":     "B9",
	"host-bind":     "B1 B2 B3 B17",
	"plant":         "B16",
	"shared":        "B15",
	"perf":          "D2",
	"shmmni0":       "D5",
	"securebits":    "A2",
	"seccomp":       "A3",
	"umask":         "A5",
	"stdin-dir":     "A6",
	"pty":           "A6 A10",
	"personality":   "A9",
	"sigmask":       "A11",
	"keyring":       "D3",
}

func TestTableHasEachCheckOnceInOrder(t *testing.T) {
	var got []string
	seen := map[string]bool{}
	for _, c := range checks {
		if seen[c.name] {
			t.Errorf("%s is in the table twice", c.name)
		}
		seen[c.name] = true
		got = append(got, c.name)
		if c.short == "" || strings.ContainsAny(c.short, ":\n") {
			t.Errorf("%s: bad short name %q", c.name, c.short)
		}
	}
	if !reflect.DeepEqual(got, specChecks) {
		t.Errorf("checks %v, want %v", got, specChecks)
	}
}

func TestEachCheckHasAWeakenOrAReason(t *testing.T) {
	for _, c := range checks {
		if (len(c.weakens) == 0) == (c.reason == "") {
			t.Errorf("%s: weakens %v and reason %q; want exactly one of them", c.name, c.weakens, c.reason)
		}
		for _, w := range c.weakens {
			if _, ok := lookupWeak(w); !ok {
				t.Errorf("%s names the weakened run %q, which is not in the list", c.name, w)
			}
		}
	}
}

func TestEachWeakenIsUsed(t *testing.T) {
	seen := map[string]bool{}
	for _, w := range weaks {
		if seen[w.name] {
			t.Errorf("weakened run %s is in the list twice", w.name)
		}
		seen[w.name] = true
		if len(mustFail(w.name)) == 0 {
			t.Errorf("no check names the weakened run %s", w.name)
		}
	}
}

func TestMustFailIsTheSpecTable(t *testing.T) {
	if len(weaks) != len(specMustFail) {
		t.Errorf("%d weakened runs, want %d", len(weaks), len(specMustFail))
	}
	for _, w := range weaks {
		want, ok := specMustFail[w.name]
		if !ok {
			t.Errorf("weakened run %s is not in the spec", w.name)
			continue
		}
		if got := strings.Join(mustFail(w.name), " "); got != want {
			t.Errorf("%s must make %q FAIL, want %q", w.name, got, want)
		}
	}
}

func TestWeakensOutput(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"weakens"}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != len(weaks) {
		t.Fatalf("%d lines, want %d: %q", len(lines), len(weaks), out.String())
	}
	if lines[0] != "uid0 "+specMustFail["uid0"] {
		t.Errorf("first line %q", lines[0])
	}
	if lines[len(lines)-1] != "keyring D3" {
		t.Errorf("last line %q", lines[len(lines)-1])
	}
}

// vmSh reads the vm.sh next to this program.
func vmSh(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../vm.sh")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestVMShHasTheSameWeakens compares the case labels of vm.sh's
// weaken_kind with the list: the names, and which of them wrap makes.
func TestVMShHasTheSameWeakens(t *testing.T) {
	sh := vmSh(t)
	start := strings.Index(sh, "\nweaken_kind() {\n")
	if start < 0 {
		t.Fatal("vm.sh has no weaken_kind function")
	}
	body := sh[start:]
	body = body[:strings.Index(body, "\n}\n")]
	label := regexp.MustCompile(`(?m)^\s*([a-z0-9| -]+)\)\s*echo (vm|wrap)\s*;;`)
	got := map[string]string{}
	for _, m := range label.FindAllStringSubmatch(body, -1) {
		for _, n := range strings.Split(m[1], "|") {
			n = strings.TrimSpace(n)
			if _, dup := got[n]; dup {
				t.Errorf("vm.sh names %s twice", n)
			}
			got[n] = m[2]
		}
	}
	want := map[string]string{}
	for _, w := range weaks {
		want[w.name] = "vm"
		if w.wrap {
			want[w.name] = "wrap"
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("vm.sh weaken_kind %v, want %v", got, want)
	}
}

// TestVMShHasTheSameChecks compares vm.sh's probe_checks, the names its
// report check wants a line for, with the table.
func TestVMShHasTheSameChecks(t *testing.T) {
	m := regexp.MustCompile(`(?m)^probe_checks="([^"]*)"$`).FindStringSubmatch(vmSh(t))
	if m == nil {
		t.Fatal("vm.sh has no probe_checks line")
	}
	var want []string
	for _, c := range checks {
		want = append(want, c.name)
	}
	if got := strings.Fields(m[1]); !reflect.DeepEqual(got, want) {
		t.Errorf("vm.sh probe_checks %v, want %v", got, want)
	}
}

var goodFlags = []string{"-uid", "100003", "-gid", "100004", "-fsize", "4194304",
	"-tmpfs-size", "16777216", "-tmpfs-inodes", "256", "-exe-size", "2000000"}

func TestParseProbeArgsSkipsTheJailerPrefix(t *testing.T) {
	want := config{uid: 100003, gid: 100004, fsize: 4194304, tmpfsSize: 16777216, tmpfsInodes: 256, exeSize: 2000000}
	prefix := []string{"--id", "vm-3", "--start-time-us", "1", "--start-time-cpu-us", "2", "--parent-cpu-time-us", "3"}
	for _, args := range [][]string{
		goodFlags,
		append(append([]string{}, prefix...), goodFlags...),
		append(append(append([]string{}, prefix...), "--"), goodFlags...),
	} {
		got, err := parseProbeArgs(args)
		if err != nil || got != want {
			t.Errorf("%q: got %+v, %v; want %+v", args, got, err, want)
		}
	}
}

func TestParseProbeArgsRefuses(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{goodFlags[2:], "missing -uid"},
		{goodFlags[:10], "missing -exe-size"},
		{append(append([]string{}, goodFlags...), "extra"), "extra arguments"},
		{append([]string{"-uid", "0"}, goodFlags[2:]...), "-uid must be above 0"},
		{append([]string{"-uid", "x"}, goodFlags[2:]...), "invalid value"},
		{append([]string{"--id", "vm-3", "-nope", "1"}, goodFlags...), "not defined"},
	} {
		_, err := parseProbeArgs(c.args)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: error %v, want %q", c.args, err, c.want)
		}
	}
}

func TestRunBadFlagsIsASetupFailure(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(goodFlags[2:], &out, &errOut); code != exitSetup {
		t.Errorf("exit %d, want %d", code, exitSetup)
	}
	if got := out.String(); got != "escape-probe: setup: missing -uid\n" {
		t.Errorf("stdout %q", got)
	}
}

func TestRunRefusesBadUsage(t *testing.T) {
	for _, args := range [][]string{
		{"try"},
		{"try", "a", "b", "c"},
		{"wrap", "umask"},
		{"wrap", "umask", "/sbin/jailer"},
		{"wrap", "nope", "--", "/sbin/jailer"},
		{"wrap", "uid0", "--", "/sbin/jailer"},
	} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != 2 {
			t.Errorf("%q: exit %d, want 2", args, code)
		}
		if errOut.Len() == 0 {
			t.Errorf("%q: nothing on stderr", args)
		}
	}
}

func TestReportLines(t *testing.T) {
	for _, c := range []struct {
		r    result
		want string
	}{
		{result{statusOK, "A1", "100003 100003 100003 / 100003 100003 100003, groups none"},
			"ok A1 ids: 100003 100003 100003 / 100003 100003 100003, groups none"},
		{result{statusFail, "B3", "/rootfs.ext4 is rw,relatime"}, "FAIL B3 mounts: /rootfs.ext4 is rw,relatime"},
		{result{statusFail, "B17", "a\nb\tc\x00"}, "FAIL B17 Host files: a?b?c?"},
		{result{statusOK, "D4", "  "}, "ok D4 kvm: (no detail)"},
		{result{statusOK, "A3", "caf\u00e9"}, "ok A3 no filter: caf??"},
	} {
		if got := line(c.r); got != c.want {
			t.Errorf("line %q, want %q", got, c.want)
		}
	}
	if got := headerLine(100003, 100003, 3, 0, "6.18.67"); got != "escape-probe: uid=100003 gid=100003 threads=3 seccomp=0 kernel=6.18.67" {
		t.Errorf("header %q", got)
	}
}

func TestSummaryAndExitCode(t *testing.T) {
	ok := []result{{statusOK, "A1", "x"}, {statusSkip, "A2", "y"}, {statusOK, "A3", "z"}}
	if got := summaryLine(ok); got != "escape-probe: 2 ok, 0 FAIL, 1 skip" {
		t.Errorf("summary %q", got)
	}
	if got := exitCode(ok); got != exitOK {
		t.Errorf("exit %d, want %d", got, exitOK)
	}
	bad := append(ok, result{statusFail, "B3", "w"})
	if got := summaryLine(bad); got != "escape-probe: 2 ok, 1 FAIL, 1 skip" {
		t.Errorf("summary %q", got)
	}
	if got := exitCode(bad); got != exitFail {
		t.Errorf("exit %d, want %d", got, exitFail)
	}
}

func TestStage1RoundTrips(t *testing.T) {
	rs := []result{
		{statusOK, "A5", "no variables, cwd /, umask 0027"},
		{statusFail, "A6", "fd 0 is a folder, want a pipe or char 1:3"},
		{statusOK, "A9", "0x0"},
	}
	enc := encodeStage1(rs)
	if strings.ContainsAny(enc, " =\n/+") {
		t.Errorf("encoding %q has a character it should not", enc)
	}
	got, err := decodeStage1(enc)
	if err != nil || !reflect.DeepEqual(got, rs) {
		t.Errorf("got %+v, %v; want %+v", got, err, rs)
	}
	for _, bad := range []string{"!!", encodeStage1(nil), "b2sgWjkgeA", "bWF5YmUgQTEgeA"} {
		if _, err := decodeStage1(bad); err == nil {
			t.Errorf("decodeStage1(%q) took it", bad)
		}
	}
}

// goodWalk is the walk of a jail that matches expectedTree(100003, 100003,
// 2000000, 4194304); dev 7 is the jail tmpfs.
func goodWalk() []fileInfo {
	u := uint32(100003)
	dev := func(maj, min uint64) uint64 { return maj<<8 | min }
	return []fileInfo{
		{path: "/", mode: sIFDIR | 0o700, uid: u, gid: u, dev: 7},
		{path: "/dev", mode: sIFDIR | 0o700, uid: u, gid: u, dev: 7},
		{path: "/dev/kvm", mode: sIFCHR | 0o600, uid: u, gid: u, rdev: dev(10, 232), dev: 7},
		{path: "/dev/net", mode: sIFDIR | 0o700, uid: u, gid: u, dev: 7},
		{path: "/dev/net/tun", mode: sIFCHR | 0o600, uid: u, gid: u, rdev: dev(10, 200), dev: 7},
		{path: "/dev/urandom", mode: sIFCHR | 0o600, uid: u, gid: u, rdev: dev(1, 9), dev: 7},
		{path: "/firecracker", mode: sIFREG | 0o700, uid: u, gid: u, size: 2000000, dev: 7},
		{path: "/firecracker.pid", mode: sIFREG | 0o640, size: 6, dev: 7},
		{path: "/rootfs.ext4", mode: sIFREG | 0o600, uid: u, gid: u, size: 4194304, dev: 9},
		{path: "/run", mode: sIFDIR | 0o700, uid: u, gid: u, dev: 7},
		{path: "/suid", mode: sIFREG | 0o4755, size: 2000000, dev: 7},
		{path: "/vmlinux", mode: sIFREG | 0o644, size: 30000000, dev: 8},
	}
}

func TestCompareTree(t *testing.T) {
	want := expectedTree(100003, 100003, 2000000, 4194304)
	if d := compareTree(goodWalk(), want); len(d) != 0 {
		t.Errorf("a good jail gives %q", d)
	}
	w := goodWalk()
	w[6].size = 2004096                                                 // a planted, larger /firecracker
	w[11].uid = 100003                                                  // /vmlinux not root's
	w = append(w[:5], w[6:]...)                                         // no /dev/urandom
	w = append(w, fileInfo{path: "/etc", mode: sIFDIR | 0o755, dev: 2}) // a Host folder
	w = append(w, fileInfo{path: "/etc/passwd", mode: sIFREG | 0o644, dev: 2})
	got := compareTree(w, want)
	wantDiffs := []string{
		"/dev/urandom missing",
		"/etc is there and should not be",
		"/etc/passwd is there and should not be",
		"/firecracker is file 100003:100003 0700 size 2004096, want file 100003:100003 0700 size 2000000",
		"/vmlinux is file 100003:0 0644, want file 0:0 0644",
	}
	if !reflect.DeepEqual(got, wantDiffs) {
		t.Errorf("diffs\n%q\nwant\n%q", got, wantDiffs)
	}
	if got := offTmpfs(w, 7); !reflect.DeepEqual(got, []string{"/etc", "/etc/passwd", "/rootfs.ext4", "/vmlinux"}) {
		t.Errorf("offTmpfs %q", got)
	}
}

// statmountBuf builds the buffer that statmount fills for one mount.
func statmountBuf(id, parent uint64, point, fstype string, attr, peer, master uint64) []byte {
	b := make([]byte, 4096)
	le := binary.LittleEndian
	le.PutUint64(b[smMask:], statmountWant)
	le.PutUint64(b[smMntID:], id)
	le.PutUint64(b[smMntParentID:], parent)
	le.PutUint64(b[smMntAttr:], attr)
	le.PutUint64(b[smPeerGroup:], peer)
	le.PutUint64(b[smMaster:], master)
	str := 0
	put := func(off int, s string) {
		le.PutUint32(b[off:], uint32(str))
		copy(b[smStr+str:], s)
		str += len(s) + 1
	}
	put(smFsType, fstype)
	put(smMntPoint, point)
	return b
}

func TestParseStatmount(t *testing.T) {
	m, err := parseStatmount(statmountBuf(42, 41, "/vmlinux", "tmpfs", 0xf, 5, 6))
	want := mountInfo{id: 42, parent: 41, point: "/vmlinux", fstype: "tmpfs", attr: 0xf, peerGroup: 5, master: 6}
	if err != nil || m != want {
		t.Errorf("got %+v, %v; want %+v", m, err, want)
	}
	b := statmountBuf(1, 0, "/", "tmpfs", 0, 0, 0)
	binary.LittleEndian.PutUint64(b[smMask:], statmountMntBasic)
	if _, err := parseStatmount(b); err == nil {
		t.Error("a mask without the fields was taken")
	}
}

func goodMounts() []mountInfo {
	return []mountInfo{
		{id: 10, parent: 2, point: "/", fstype: "tmpfs", attr: mountAttrNosuid},
		{id: 11, parent: 10, point: "/vmlinux", fstype: "tmpfs", attr: 0xf},
		{id: 12, parent: 10, point: "/rootfs.ext4", fstype: "ext4", attr: 0xe},
	}
}

func TestJudgeMounts(t *testing.T) {
	if ok, d := judgeMounts(goodMounts(), ePERM); !ok {
		t.Errorf("a good jail: %s", d)
	}
	for _, c := range []struct {
		name   string
		change func([]mountInfo) []mountInfo
		perr   uintptr
		want   string
	}{
		{"suid", func(m []mountInfo) []mountInfo { m[0].attr = 0; return m }, ePERM, "/ tmpfs rw, want tmpfs rw,nosuid"},
		{"rw kernel", func(m []mountInfo) []mountInfo { m[1].attr = 0xe; return m }, ePERM, "/vmlinux tmpfs rw,nosuid,nodev,noexec, want ro,nosuid,nodev,noexec"},
		{"host bind", func(m []mountInfo) []mountInfo {
			return append(m, mountInfo{id: 13, parent: 10, point: "/etc", fstype: "tmpfs", attr: 1})
		}, ePERM, "4 mounts (/ /vmlinux /rootfs.ext4 /etc), want 3"},
		{"parent seen", func(m []mountInfo) []mountInfo { return m }, 0, "statmount of the parent of / works, want EPERM"},
	} {
		ok, d := judgeMounts(c.change(goodMounts()), c.perr)
		if ok || !strings.Contains(d, c.want) {
			t.Errorf("%s: %v %q, want FAIL with %q", c.name, ok, d, c.want)
		}
	}
}

func TestShortList(t *testing.T) {
	items := []string{"a", "b", "c", "d"}
	sort.Strings(items)
	if got := shortList(items, 2); got != "a; b; and 2 more" {
		t.Errorf("got %q", got)
	}
	if got := shortList(items, 4); got != "a; b; c; d" {
		t.Errorf("got %q", got)
	}
}
