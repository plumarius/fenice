//go:build linux

package boot

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// pageSize is what tmpfs counts per started page of file data.
const pageSize = 4096

// TreeSize is what a tree on one device needs on a new tmpfs.
type TreeSize struct {
	Bytes   uint64 // file data, in whole pages; hard links count once
	Entries uint64 // every name below the top folder
}

// MeasureTree measures the tree under src the way CopyTree copies it: it
// never follows a symlink and never enters a folder on another device.
func MeasureTree(src string) (TreeSize, error) {
	top, err := os.Lstat(src)
	if err != nil {
		return TreeSize{}, err
	}
	m := measurer{dev: statOf(top).Dev, seen: map[fileID]bool{}}
	err = m.dir(src)
	return m.size, err
}

type measurer struct {
	dev  uint64
	seen map[fileID]bool
	size TreeSize
}

func (m *measurer) dir(path string) error {
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	for _, e := range entries {
		child := filepath.Join(path, e.Name())
		fi, err := os.Lstat(child)
		if err != nil {
			return err
		}
		m.size.Entries++
		st := statOf(fi)
		switch {
		case fi.IsDir():
			if st.Dev == m.dev {
				if err := m.dir(child); err != nil {
					return err
				}
			}
		case fi.Mode().IsRegular():
			key := st.id()
			if !m.seen[key] {
				m.seen[key] = true
				m.size.Bytes += (uint64(fi.Size()) + pageSize - 1) / pageSize * pageSize
			}
		}
	}
	return nil
}

// CopyStats counts what CopyTree did.
type CopyStats struct {
	Copied  int // names made in the destination
	Skipped int // sockets, which a copy cannot carry
}

// CopyTree copies the tree under src into the folder dst, keeping owners,
// modes (setuid, setgid and sticky too), file mtimes, symlinks, hard links,
// device nodes and FIFOs. os.CopyFS cannot: it drops owners and setuid bits
// and refuses device nodes.
//
// It never follows a symlink: names are read with Lstat and written through
// an os.Root with O_EXCL, so nothing lands outside dst, and an existing name
// in dst is an error. A folder on another device (a mount point), and dst
// itself when it is inside src, is made empty and not entered. It stops at
// the first error.
func CopyTree(src, dst string) (CopyStats, error) {
	top, err := os.Lstat(src)
	if err != nil {
		return CopyStats{}, err
	}
	dstInfo, err := os.Lstat(dst)
	if err != nil {
		return CopyStats{}, err
	}
	root, err := os.OpenRoot(dst)
	if err != nil {
		return CopyStats{}, err
	}
	defer func() { _ = root.Close() }() // a read-only handle; nothing to flush
	c := copier{dst: root, dev: statOf(top).Dev, skip: dstInfo, links: map[fileID]string{}}
	err = c.dir(src, ".")
	return c.stats, err
}

type copier struct {
	dst   *os.Root
	dev   uint64      // the device of src; other devices are not entered
	skip  fs.FileInfo // dst, not entered when it is inside src
	links map[fileID]string
	stats CopyStats
}

func (c *copier) dir(src, rel string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		path := filepath.Join(src, e.Name())
		fi, err := os.Lstat(path)
		if err == nil {
			err = c.one(path, filepath.Join(rel, e.Name()), fi)
		}
		if err != nil {
			return fmt.Errorf("copy %s: %w", path, err)
		}
	}
	return nil
}

func (c *copier) one(src, rel string, fi fs.FileInfo) error {
	st := statOf(fi)
	if fi.IsDir() {
		// 0700 until the children are in, so a read-only folder cannot
		// block its own children.
		if err := c.dst.Mkdir(rel, 0o700); err != nil {
			return err
		}
		if st.Dev == c.dev && !os.SameFile(fi, c.skip) {
			if err := c.dir(src, rel); err != nil {
				return err
			}
		}
		c.stats.Copied++
		return c.meta(rel, fi, st)
	}
	key := st.id()
	if first, ok := c.links[key]; ok && st.Nlink > 1 {
		c.stats.Copied++
		return c.dst.Link(first, rel)
	}
	var err error
	switch fi.Mode().Type() {
	case 0:
		err = c.file(src, rel, fi, st)
	case fs.ModeSymlink:
		err = c.symlink(src, rel, st)
	case fs.ModeDevice, fs.ModeDevice | fs.ModeCharDevice, fs.ModeNamedPipe:
		err = c.node(rel, fi, st)
	default:
		c.stats.Skipped++
		return nil
	}
	if err != nil {
		return err
	}
	if st.Nlink > 1 {
		c.links[key] = rel
	}
	c.stats.Copied++
	return nil
}

func (c *copier) file(src, rel string, fi fs.FileInfo, st stat) error {
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }() // read only; nothing to flush
	out, err := c.dst.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		// chown clears setuid and setgid, so chmod comes after it.
		err = out.Chown(int(st.Uid), int(st.Gid))
	}
	if err == nil {
		err = out.Chmod(modeBits(fi))
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return c.dst.Chtimes(rel, fi.ModTime(), fi.ModTime())
}

// symlink copies the link itself. Its own mode and mtime are not kept: Linux
// ignores a symlink's mode, and its mtime needs utimensat, which syscall does
// not offer for a name below a folder handle.
func (c *copier) symlink(src, rel string, st stat) error {
	target, err := os.Readlink(src)
	if err != nil {
		return err
	}
	if err := c.dst.Symlink(target, rel); err != nil {
		return err
	}
	return c.dst.Lchown(rel, int(st.Uid), int(st.Gid))
}

// node makes a device node or a FIFO. os.Root has no Mknod, so it calls
// mknodat on a handle of the parent folder, which the Root opened.
func (c *copier) node(rel string, fi fs.FileInfo, st stat) error {
	parent, err := c.dst.Open(filepath.Dir(rel))
	if err != nil {
		return err
	}
	err = syscall.Mknodat(int(parent.Fd()), filepath.Base(rel), st.Mode, int(st.Rdev))
	if cerr := parent.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return c.meta(rel, fi, st)
}

// meta sets owner, then mode, then mtime of a folder or a node. Not for a
// symlink: Chmod and Chtimes follow it.
func (c *copier) meta(rel string, fi fs.FileInfo, st stat) error {
	if err := c.dst.Lchown(rel, int(st.Uid), int(st.Gid)); err != nil {
		return err
	}
	if err := c.dst.Chmod(rel, modeBits(fi)); err != nil {
		return err
	}
	return c.dst.Chtimes(rel, fi.ModTime(), fi.ModTime())
}

func modeBits(fi fs.FileInfo) fs.FileMode {
	return fi.Mode() & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky)
}

// stat holds the fields of syscall.Stat_t the copy needs, as fixed types:
// their Go types differ between Linux architectures.
type stat struct {
	Dev, Ino, Nlink, Rdev uint64
	Uid, Gid, Mode        uint32
}

// fileID names one file on one device; hard links share it.
type fileID struct{ dev, ino uint64 }

func (st stat) id() fileID { return fileID{st.Dev, st.Ino} }

func statOf(fi fs.FileInfo) stat {
	st := fi.Sys().(*syscall.Stat_t)
	return stat{
		Dev: uint64(st.Dev), Ino: uint64(st.Ino), Nlink: uint64(st.Nlink), Rdev: uint64(st.Rdev),
		Uid: st.Uid, Gid: st.Gid, Mode: st.Mode,
	}
}
