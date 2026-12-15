//go:build linux

package boot

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// sourceTree builds the cases the copy must keep: a read-only folder with a
// child, a setgid folder, a setuid file, three kinds of symlink, two hard
// links, a FIFO and an old mtime. It returns the tree and a folder next to
// it that a symlink points at.
func sourceTree(t *testing.T) (src, outside string) {
	t.Helper()
	base := t.TempDir()
	src, outside = filepath.Join(base, "src"), filepath.Join(base, "outside")
	must(t, os.Mkdir(src, 0o755))
	must(t, os.Mkdir(outside, 0o755))
	must(t, os.Mkdir(filepath.Join(src, "ro"), 0o755))
	must(t, os.WriteFile(filepath.Join(src, "ro", "f"), []byte("hello"), 0o644))
	must(t, os.Chmod(filepath.Join(src, "ro"), 0o555))
	must(t, os.Mkdir(filepath.Join(src, "sgid"), 0o750))
	must(t, os.Chmod(filepath.Join(src, "sgid"), 0o750|fs.ModeSetgid))
	must(t, os.WriteFile(filepath.Join(src, "suid"), []byte("#"), 0o755))
	must(t, os.Chmod(filepath.Join(src, "suid"), 0o755|fs.ModeSetuid))
	must(t, os.Symlink("/etc", filepath.Join(src, "abs")))
	must(t, os.Symlink("nope", filepath.Join(src, "dangling")))
	must(t, os.Symlink("../outside", filepath.Join(src, "escape")))
	must(t, os.WriteFile(filepath.Join(src, "h1"), []byte("same"), 0o600))
	must(t, os.Link(filepath.Join(src, "h1"), filepath.Join(src, "h2")))
	must(t, syscall.Mkfifo(filepath.Join(src, "fifo"), 0o640))
	must(t, os.Mkdir(filepath.Join(src, "empty"), 0o710))
	old := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	must(t, os.Chtimes(filepath.Join(src, "h1"), old, old))
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(src, "ro"), 0o755) })
	return src, outside
}

func TestCopyTreeKeepsWhatTheImageHas(t *testing.T) {
	src, outside := sourceTree(t)
	dst := t.TempDir()
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dst, "ro"), 0o755) })

	stats, err := CopyTree(src, dst)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Copied != 11 || stats.Skipped != 0 {
		t.Errorf("stats = %+v, want 11 copied and 0 skipped", stats)
	}

	modes := map[string]fs.FileMode{
		"ro":     fs.ModeDir | 0o555,
		"ro/f":   0o644,
		"sgid":   fs.ModeDir | fs.ModeSetgid | 0o750,
		"suid":   fs.ModeSetuid | 0o755,
		"h1":     0o600,
		"fifo":   fs.ModeNamedPipe | 0o640,
		"empty":  fs.ModeDir | 0o710,
		"abs":    fs.ModeSymlink | 0o777,
		"escape": fs.ModeSymlink | 0o777,
	}
	for name, want := range modes {
		fi, err := os.Lstat(filepath.Join(dst, name))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if fi.Mode() != want {
			t.Errorf("%s: mode %v, want %v", name, fi.Mode(), want)
		}
	}
	for name, want := range map[string]string{"abs": "/etc", "dangling": "nope", "escape": "../outside"} {
		if got, err := os.Readlink(filepath.Join(dst, name)); err != nil || got != want {
			t.Errorf("%s: link %q (%v), want %q", name, got, err, want)
		}
	}
	if b, err := os.ReadFile(filepath.Join(dst, "ro", "f")); err != nil || string(b) != "hello" {
		t.Errorf("ro/f: %q (%v), want hello", b, err)
	}
	h1, err1 := os.Stat(filepath.Join(dst, "h1"))
	h2, err2 := os.Stat(filepath.Join(dst, "h2"))
	if err1 != nil || err2 != nil || !os.SameFile(h1, h2) {
		t.Errorf("h1 and h2 are not one file (%v, %v)", err1, err2)
	}
	if want := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC); err1 == nil && !h1.ModTime().Equal(want) {
		t.Errorf("h1: mtime %v, want %v", h1.ModTime(), want)
	}
	if names, _ := os.ReadDir(outside); len(names) != 0 {
		t.Errorf("the copy wrote %d entries outside the destination", len(names))
	}
}

func TestCopyTreeDoesNotEnterTheDestination(t *testing.T) {
	src := t.TempDir()
	must(t, os.WriteFile(filepath.Join(src, "f"), []byte("x"), 0o644))
	dst := filepath.Join(src, "newroot")
	must(t, os.Mkdir(dst, 0o755))

	if _, err := CopyTree(src, dst); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dst, "f")); err != nil {
		t.Errorf("f was not copied: %v", err)
	}
	if names, err := os.ReadDir(filepath.Join(dst, "newroot")); err != nil || len(names) != 0 {
		t.Errorf("newroot/newroot: %d entries (%v), want an empty folder", len(names), err)
	}
}

func TestCopyTreeRefusesAnExistingName(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	must(t, os.WriteFile(filepath.Join(src, "f"), []byte("x"), 0o644))
	// A symlink already at the destination must not be followed.
	target := filepath.Join(t.TempDir(), "target")
	must(t, os.Symlink(target, filepath.Join(dst, "f")))

	if _, err := CopyTree(src, dst); err == nil {
		t.Fatal("CopyTree wrote through an existing name")
	}
	if _, err := os.Lstat(target); err == nil {
		t.Error("CopyTree followed a symlink at the destination")
	}
}

func TestCopyTreeKeepsOwners(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("giving a file to another user needs root")
	}
	src, dst := t.TempDir(), t.TempDir()
	must(t, os.Mkdir(filepath.Join(src, "d"), 0o750))
	must(t, os.WriteFile(filepath.Join(src, "d", "f"), []byte("x"), 0o640))
	must(t, os.Symlink("f", filepath.Join(src, "d", "l")))
	for _, name := range []string{"d", "d/f", "d/l"} {
		must(t, os.Lchown(filepath.Join(src, name), 1234, 5678))
	}

	if _, err := CopyTree(src, dst); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"d", "d/f", "d/l"} {
		var st syscall.Stat_t
		must(t, syscall.Lstat(filepath.Join(dst, name), &st))
		if st.Uid != 1234 || st.Gid != 5678 {
			t.Errorf("%s: owner %d:%d, want 1234:5678", name, st.Uid, st.Gid)
		}
	}
}

func TestCopyTreeDeviceNode(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mknod of a character device needs root")
	}
	src, dst := t.TempDir(), t.TempDir()
	// 5:1 is /dev/console, the node the cpio carries.
	must(t, syscall.Mknod(filepath.Join(src, "console"), syscall.S_IFCHR|0o600, 5<<8|1))
	must(t, os.Lchown(filepath.Join(src, "console"), 0, 5))

	if _, err := CopyTree(src, dst); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	must(t, syscall.Lstat(filepath.Join(dst, "console"), &st))
	if st.Mode != syscall.S_IFCHR|0o600 || st.Rdev != 5<<8|1 || st.Gid != 5 {
		t.Errorf("console: mode %o rdev %d gid %d, want %o 1281 5", st.Mode, st.Rdev, st.Gid, syscall.S_IFCHR|0o600)
	}
}

func TestMeasureTree(t *testing.T) {
	src, _ := sourceTree(t)
	got, err := MeasureTree(src)
	if err != nil {
		t.Fatal(err)
	}
	// 11 entries below src. Data pages: ro/f, suid and h1 (h2 is the same
	// file), one 4 KiB page each.
	if got.Entries != 11 || got.Bytes != 3*4096 {
		t.Errorf("MeasureTree = %+v, want 11 entries and %d bytes", got, 3*4096)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
