//go:build linux

package boot

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// oldRoot builds a tree to empty, with symlinks that point out of it, and a
// folder next to it that must survive.
func oldRoot(t *testing.T) (dir, outside string) {
	t.Helper()
	base := t.TempDir()
	dir, outside = filepath.Join(base, "old"), filepath.Join(base, "outside")
	must(t, os.MkdirAll(filepath.Join(dir, "a", "b"), 0o755))
	must(t, os.WriteFile(filepath.Join(dir, "a", "b", "f"), []byte("x"), 0o644))
	must(t, os.WriteFile(filepath.Join(dir, "init"), []byte("x"), 0o755))
	must(t, os.Mkdir(outside, 0o755))
	must(t, os.WriteFile(filepath.Join(outside, "keep"), []byte("x"), 0o644))
	must(t, os.Symlink(outside, filepath.Join(dir, "to-outside")))
	must(t, os.Symlink("/", filepath.Join(dir, "to-root")))
	return dir, outside
}

func openRoot(t *testing.T, dir string) (*os.Root, uint64) {
	t.Helper()
	r, err := os.OpenRoot(dir)
	must(t, err)
	t.Cleanup(func() { _ = r.Close() })
	fi, err := os.Lstat(dir)
	must(t, err)
	return r, statOf(fi).Dev
}

func TestEmptyTreeRemovesEverythingAndFollowsNoSymlink(t *testing.T) {
	dir, outside := oldRoot(t)
	r, dev := openRoot(t, dir)

	if failed := emptyTree(r, dev); failed != 0 {
		t.Errorf("emptyTree: %d failures, want 0", failed)
	}
	if names, err := os.ReadDir(dir); err != nil || len(names) != 0 {
		t.Errorf("%s still holds %d entries (%v)", dir, len(names), err)
	}
	if _, err := os.Stat(filepath.Join(outside, "keep")); err != nil {
		t.Errorf("a file outside the tree is gone: %v", err)
	}
}

func TestEmptyTreeLeavesOtherMounts(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mounting a tmpfs needs root")
	}
	dir, _ := oldRoot(t)
	inner := filepath.Join(dir, "a", "mnt")
	must(t, os.Mkdir(inner, 0o755))
	must(t, syscall.Mount("tmpfs", inner, "tmpfs", 0, "size=1m"))
	t.Cleanup(func() { _ = syscall.Unmount(inner, syscall.MNT_DETACH) })
	must(t, os.WriteFile(filepath.Join(inner, "keep"), []byte("x"), 0o644))
	r, dev := openRoot(t, dir)

	failed := emptyTree(r, dev)
	// "a" cannot go, because the mount is still in it.
	if failed != 1 {
		t.Errorf("emptyTree: %d failures, want 1 (the folder that holds the mount)", failed)
	}
	if _, err := os.Stat(filepath.Join(inner, "keep")); err != nil {
		t.Errorf("a file on the other mount is gone: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "init")); err == nil {
		t.Error("init was not removed")
	}
}
