# Issue #40 step by step: copy the initramfs to tmpfs, switch_root, cgroup2

Date: 2026-12-15. Issue #40, PLAN.md decision 3, ADR 0008. This note goes
deeper than `docs/research/init-process-design.md` (section 4 there) and does
not repeat it.

Versions checked: Linux `v6.18.67` (git.kernel.org stable tree), Go
`go1.27.4` (tag), Firecracker `v1.18.0`, Buildroot `2026.11`. Other projects
are pinned to the commit named in each link. "Unconfirmed" marks every claim
that was not read in source or tested.

## Summary

Each item names the section with its sources.

1. **Two order changes make the switch simpler and safer than the issue's
   list.** Switch *before* mounting devtmpfs, proc and sysfs (LinuxKit), so
   step 3 is gone. Delete the old files *after* the move and chroot, through
   a handle opened before the move (util-linux, u-root, Talos, systemd), so
   the old tree holds no mount and a failed move leaves rootfs whole.
2. **The jailer's pivot_root should work after the switch** (read in source,
   not tested): the kernel needs a root with a parent mount and no shared
   parents
   ([namespace.c lines 4696 to 4713](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/fs/namespace.c?h=v6.18.67#n4696)).
   The new root's parent is rootfs, which is private. Keep it private
   (open choice 5).
3. **`mode=0755` and `size=` are needed**: a tmpfs root is `1777` by
   default, and may take half of RAM that OOM cannot free (Step 1).
4. **Mount the new root `nosuid` only**: `/init` runs from it, and the
   jailer makes `/dev/kvm` and copies Firecracker into its chroot (Step 1).
5. **Write a small copy walker, not `os.CopyFS`**: `Lstat`, `os.Root` for
   the destination, chown before chmod. There are no xattrs or file
   capabilities to copy (Step 2).
6. **statfs cannot tell rootfs from the new tmpfs**: check the fstype in
   `/proc/self/mountinfo` (Step 6).
7. **RAM is freed in two moments**: deleted files at once, `/init` at
   `execve`. The built-in cpio is already freed when `/init` starts, so
   re-unpacking it is not possible (Step 4).
8. **Reaper: one PID map, one mutex across `cmd.Start()` and the `Wait4`
   loop.** A global `Wait4(-1)` still breaks Go 1.27.4's pidfd-based
   `Cmd.Wait`. Linux 6.18 pidfs keeps exit codes for pidfd holders, a
   possible later design ("The reaper").
9. **No `golang.org/x/sys`**: it would need a committed vendor folder;
   `syscall` plus `os.Root` cover every call (open choice 7).

## The recommended sequence

Stage 1 is what the kernel starts. Stage 2 is the same binary after `execve`.

```
stage 1 (root is rootfs; no /dev, /proc, /sys mounted yet)
  0. Umask(0o027); catch signals (as today)
  1. statfs("/") must be tmpfs or ramfs; measure used bytes; choose size=
     mkdir /newroot; mount tmpfs on /newroot
  2. copy / -> /newroot (same device only; skip /newroot)
  3. (gone: nothing is mounted yet, so nothing to move)
  5. old := os.OpenRoot("/"); chdir("/newroot"); mount("/newroot", "/", MS_MOVE)
  6. chroot("."); chdir("/")
  4. delete everything under old (same device only); old.Close()
  8. execve("/init", ["/init", "stage2"])     -- PID stays 1
stage 2 (root is the tmpfs)
  0. Umask; signals; reaper (before any child)
  -  mount devtmpfs, proc, sysfs (BaseMounts, as today)
  7. reopen fd 0, 1, 2 on /dev/console (devtmpfs)
  9. mount cgroup2 on /sys/fs/cgroup
  -  check: mountinfo "/" is tmpfs; print "root=tmpfs cgroup2=ok"
```

If #40 keeps today's order (base mounts first), step 3 comes back.

## Step 1: mount the tmpfs

**Do**

- Check that the root is a RAM file system, like busybox and LinuxKit
  ([busybox lines 241 to 249](https://git.busybox.net/busybox/tree/util-linux/switch_root.c?id=394f1002438211793dd23e2dba2ecb36c987eef6#n241);
  [LinuxKit lines 206 to 218](https://github.com/linuxkit/linuxkit/blob/544500516d62d21f98e74654c78cdb12524783fb/pkg/init/cmd/init/init.go#L206-L218)):
  `TMPFS_MAGIC` `0x01021994` or `RAMFS_MAGIC` `0x858458f6` (not exported by
  `syscall`). The same `statfs("/")` gives the used bytes,
  `(Blocks - Bfree) * Bsize`, without `/proc`.
- Mount like this:

  ```go
  data := fmt.Sprintf("mode=0755,size=%d,nr_inodes=%d,noswap", size, inodes)
  err := syscall.Mount("tmpfs", "/newroot", "tmpfs", syscall.MS_NOSUID, data)
  ```

  - `mode=0755`: the default is `0777|S_ISVTX`
    ([shmem.c line 5444](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/mm/shmem.c?h=v6.18.67#n5444)); systemd fixes the
    same `1777` root in its initrd
    ([mount-setup.c lines 525 to 531](https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/shared/mount-setup.c#L525-L531)).
  - `size=`: a limit, not a reservation. The default is half of RAM, and "the
    OOM handler will not be able to free that memory"
    ([tmpfs.rst lines 76 to 98](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/filesystems/tmpfs.rst?h=v6.18.67#n76)).
  - `nr_inodes=`: the default is half the RAM pages
    ([shmem.c lines 147 to 160](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/mm/shmem.c?h=v6.18.67#n147)); xattrs use
    this budget too (tmpfs.rst lines 100 and 101).
  - `noswap`: no swap exists today, so it changes nothing now; it keeps the
    root out of swap if swap is ever added
    ([tmpfs.rst lines 103 to 108](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/filesystems/tmpfs.rst?h=v6.18.67#n103)).
  - `huge=`: leave it out; the default is `never`
    ([tmpfs.rst line 117](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/filesystems/tmpfs.rst?h=v6.18.67#n117);
    [shmem.c line 579](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/mm/shmem.c?h=v6.18.67#n579)).
  - Flags: `MS_NOSUID` only. Not `MS_NOEXEC`: `/init` runs from it. Not
    `MS_NODEV`: the jailer makes `/dev/kvm` with `mknod` in its chroot and
    copies Firecracker there
    ([env.rs lines 695 to 704](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/jailer/src/env.rs#L695-L704)),
    and its base defaults to `/srv/jailer` on the root
    ([main.rs line 188](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/jailer/src/main.rs#L188)).
- Choose the size with a pure function (see "Open choices"):

  ```go
  // rootSize returns size= for the new root: what the image uses now plus
  // a fixed budget for files written at run time, rounded up to 1 MiB.
  func rootSize(used, ram uint64) (uint64, error) {
  	const headroom, mib = 64 << 20, 1 << 20
  	size := (used + headroom + mib - 1) &^ (mib - 1)
  	if size > ram/4 {
  		return 0, fmt.Errorf("root needs %d MiB, more than a quarter of RAM", size/mib)
  	}
  	return size, nil
  }
  ```

  `ram` comes from `syscall.Sysinfo` (`Totalram * Unit`), which also needs no
  `/proc`.

**Do not**

- Do not mount with no options, as LinuxKit does
  ([init.go line 50](https://github.com/linuxkit/linuxkit/blob/544500516d62d21f98e74654c78cdb12524783fb/pkg/init/cmd/init/init.go#L50)):
  that gives `1777` and half of RAM.
- Do not use `initramfs_options=size=...` instead. It sets options of rootfs
  ([namespace.c lines 69 to 76 and 6120](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/fs/namespace.c?h=v6.18.67#n69)),
  but rootfs still has no parent, so pivot_root still fails.

**Failure.** `mkdir` or `mount` fails: print the error, skip the switch, and
keep booting on rootfs. The final line then says `root=rootfs`, so `make test`
fails and the console shows why. Never exit.

**Test.** Mac: table test of `rootSize` (rounding, the RAM limit, zero).
Linux as root: mount with the same data string in a private mount namespace
and read the options back from `/proc/self/mountinfo`. QEMU: stage 1 prints
`fenice-init: rootfs used=...k entries=... size=...k`.

## Step 2: copy the tree, on one device

**Do**

- Walk the source with `os.ReadDir` and `os.Lstat`, never `os.Stat`: a
  symlink is copied as a symlink and never entered.
- Write through `r, _ := os.OpenRoot("/newroot")`. `os.Root` keeps every
  name inside the root, also through symlinks and `..`
  ([root.go](https://github.com/golang/go/blob/go1.27.4/src/os/root.go#L130-L270)).
- Directories: `r.Mkdir(rel, 0o700)`, copy the children, *then* set owner,
  mode and time, so a `0555` directory cannot block its own children.
  `Root.Mkdir` refuses bits beyond `0o777`; setgid and sticky come from the
  later `Chmod`
  ([root.go lines 145 to 155](https://github.com/golang/go/blob/go1.27.4/src/os/root.go#L145-L155)).
  A directory on another device (a mount point) is created empty and not
  entered; skip `/newroot` by device and by name.
- Regular files: `O_CREATE|O_EXCL`, mode `0600`, copy, `f.Chown`, then
  `f.Chmod`, then `r.Chtimes`. chown clears setuid and setgid, so chmod comes
  last; the kernel unpacker uses the same order
  ([initramfs.c lines 397 to 407](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/init/initramfs.c?h=v6.18.67#n397)).
  The explicit `Chmod` also makes the umask irrelevant.
- Hard links: remember `(Dev, Ino)` of each non-directory with `Nlink > 1`
  and make the next name with `r.Link(first, rel)`. The kernel unpacker makes
  real hard links from the cpio
  ([initramfs.c lines 346 to 353](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/init/initramfs.c?h=v6.18.67#n346)).
- Symlinks: `os.Readlink`, `r.Symlink`, `r.Lchown`. Absolute targets such as
  `/run` stay as they are; they resolve in the new root after the chroot.
- Device nodes and FIFOs: `syscall.Mknodat(int(parent.Fd()), name, st.Mode,
  int(st.Rdev))` with `parent, _ := r.Open(dir)`; `os.Root` has no `Mknod`.
  LinuxKit passes `Rdev` back the same way
  ([init.go line 135](https://github.com/linuxkit/linuxkit/blob/544500516d62d21f98e74654c78cdb12524783fb/pkg/init/cmd/init/init.go#L135)).
  With the recommended order `/dev` is not mounted yet, so the cpio's
  `dev/console` is copied this way.
- Sockets: skip and count them; LinuxKit refuses them
  ([init.go lines 142 to 144](https://github.com/linuxkit/linuxkit/blob/544500516d62d21f98e74654c78cdb12524783fb/pkg/init/cmd/init/init.go#L142-L144)).
- Setuid files are copied as they are; `nosuid` disables them. #41's check
  of `rootfs.cpio` can refuse them.

```go
func (c *copier) one(src, rel string, fi fs.FileInfo) error {
	st := fi.Sys().(*syscall.Stat_t)
	if fi.IsDir() {
		if err := c.dst.Mkdir(rel, 0o700); err != nil {
			return err
		}
		if st.Dev == c.dev && src != "/newroot" { // a mount point stays empty
			if err := c.tree(src, rel); err != nil {
				return err
			}
		}
		return c.meta(rel, fi) // Lchown, Chmod, Chtimes, after the children
	}
	if st.Nlink > 1 {
		key := [2]uint64{st.Dev, st.Ino}
		if first, ok := c.links[key]; ok {
			return c.dst.Link(first, rel)
		}
		c.links[key] = rel
	}
	switch fi.Mode().Type() {
	case 0:
		return c.file(src, rel, fi) // O_EXCL 0600, copy, Chown, Chmod, Chtimes
	case fs.ModeSymlink:
		return c.symlink(src, rel, st) // Readlink, Root.Symlink, Root.Lchown
	case fs.ModeDevice, fs.ModeDevice | fs.ModeCharDevice, fs.ModeNamedPipe:
		return c.node(rel, st) // Mknodat on the parent fd, then meta
	default: // socket
		c.skipped++
		return nil
	}
}
```

`meta` and `file` set `fi.Mode() & (fs.ModePerm|fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky)`.

**Do not**

- Do not use `os.CopyFS`: it drops owners and setuid bits, refuses device
  nodes, and "Symbolic links in dir are followed"
  ([dir.go lines 127 to 190](https://github.com/golang/go/blob/go1.27.4/src/os/dir.go#L127-L190)).
  Do not open the destination with `O_CREATE` but no `O_EXCL`, as LinuxKit
  does
  ([init.go line 107](https://github.com/linuxkit/linuxkit/blob/544500516d62d21f98e74654c78cdb12524783fb/pkg/init/cmd/init/init.go#L107)):
  it follows a symlink at the destination.
- Do not `Chmod` or `Chown` a symlink by path: both follow it.
- Do not copy xattrs: the kernel unpacker sets only owner, mode and mtime,
  so the cpio gives none, and no `security.capability`
  ([initramfs.c lines 361 to 452](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/init/initramfs.c?h=v6.18.67#n361)).
- Do not delete each source file right after its copy, as LinuxKit does
  (see the comparison). fenice's image is small; two copies for a moment
  are fine.

**Failure.** Stop at the first error, unmount the half copy with
`Unmount("/newroot", MNT_DETACH)` (frees its RAM), keep booting on rootfs,
print `root=rootfs`. `ENOSPC` here means `size=` is too small.

**Test.** Mac (no root): a tree in `t.TempDir()` with a `0555` directory, a
setgid directory, a `04755` file, absolute, dangling and directory symlinks,
and two hard links. Copy it; check modes, link targets, `os.SameFile` for
the hard links, and that nothing appeared outside the destination. Inject
the "same device" test to fake a mount point. Build these files with
`//go:build unix`, not `linux`: `Stat_t` differs on darwin (`Dev` is
`int32`), so convert with `uint64(...)` and use `fi.ModTime()`. Linux as
root: other owners and `Mknodat`. QEMU: print `copied=N skipped=M`.

## Step 3: move /dev, /proc, /sys (only if already mounted)

With the recommended order nothing is mounted yet, and this step is gone.
If #40 keeps the base mounts first:

**Do.** `syscall.Mount("/dev", "/newroot/dev", "", syscall.MS_MOVE, "")`,
the same for `/proc` and `/sys`; a moved mount keeps its flags. Move only
real mount points (compare `st_dev` with "/"), as util-linux and u-root do
([switch_root.c lines 144 to 166](https://github.com/util-linux/util-linux/blob/29e8773166c9842f95b5b0a056fab4e07ec3e69c/sys-utils/switch_root.c#L144-L166);
[u-root lines 112 to 140](https://github.com/u-root/u-root/blob/aca3375e54d86cfd673b660667f3593aa531130b/pkg/mount/switch_root_linux.go#L112-L140)).
There is no `/run` today; later it gets its own tmpfs in stage 2.

**Do not.** Do not make a mount shared first: `MS_MOVE` returns `EINVAL`
when the parent of the source is shared
([namespace.c line 3610](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/fs/namespace.c?h=v6.18.67#n3610);
[mount(2) ERRORS](https://man7.org/linux/man-pages/man2/mount.2.html#ERRORS)).
systemd makes everything private before it moves for this reason
([switch-root.c lines 265 to 270](https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/shared/switch-root.c#L265-L270)).
Do not mount cgroup2 before the move.

**Failure.** util-linux falls back to `umount2(MNT_FORCE)` (lines 160 to
165). For fenice: move back what moved, unmount `/newroot`, stay on rootfs.

**Test.** QEMU: stage 2 prints the mountinfo lines of `/dev`, `/proc`,
`/sys`.

## Step 4: delete the old root's files (after the move)

**Do**

- Before the move: check `statfs("/")` is tmpfs or ramfs, keep `st_dev` of
  "/", and open `old, _ := os.OpenRoot("/")` (a `CLOEXEC` directory handle).
- After the chroot: empty `old`. Enter only real directories on the same
  device; remove everything else. This is the util-linux algorithm
  ([switch_root.c lines 53 to 124 and 194 to 208](https://github.com/util-linux/util-linux/blob/29e8773166c9842f95b5b0a056fab4e07ec3e69c/sys-utils/switch_root.c#L53-L124)),
  and in Go in u-root and Talos
  ([u-root lines 34 to 95](https://github.com/u-root/u-root/blob/aca3375e54d86cfd673b660667f3593aa531130b/pkg/mount/switch_root_linux.go#L34-L95);
  [Talos lines 116 to 179](https://github.com/siderolabs/talos/blob/996103cfc3be4b52710bb88cb85db25ddbd2708a/internal/pkg/mount/switchroot/switchroot.go#L116-L179)).

```go
// empty removes everything below dir on device dev, never following a
// symlink or entering another mount, and counts what it could not remove.
func empty(dir *os.Root, dev uint64) (failed int) {
	f, err := dir.Open(".")
	if err != nil {
		return 1
	}
	names, _ := f.Readdirnames(-1)
	f.Close()
	for _, name := range names {
		if fi, err := dir.Lstat(name); err == nil && fi.IsDir() {
			sub, err := dir.OpenRoot(name)
			if err != nil {
				failed++
				continue
			}
			st, err := sub.Stat(".")
			if err != nil || st.Sys().(*syscall.Stat_t).Dev != dev {
				sub.Close() // another mount: leave it
				continue
			}
			failed += empty(sub, dev)
			sub.Close()
		}
		if err := dir.Remove(name); err != nil { // unlinkat, or AT_REMOVEDIR
			failed++
		}
	}
	return failed
}
```

`Root.Remove` tries `unlinkat` and then `unlinkat(AT_REMOVEDIR)`
([root_unix.go lines 214 to 233](https://github.com/golang/go/blob/go1.27.4/src/os/root_unix.go#L214-L233)).
With raw `syscall` you would need `AT_REMOVEDIR`, which `syscall` does not
export
([ztypes_linux_amd64.go line 593](https://github.com/golang/go/blob/go1.27.4/src/syscall/ztypes_linux_amd64.go#L593)).

**Do not**

- Do not delete by path from "/" while `/newroot` is mounted below it, as
  busybox and LinuxKit do
  ([busybox lines 85 to 100 and 251 to 253](https://git.busybox.net/busybox/tree/util-linux/switch_root.c?id=394f1002438211793dd23e2dba2ecb36c987eef6#n85)).
  Only the `st_dev` check protects the new root there.
- Do not use `os.RemoveAll` or `Root.RemoveAll`: they do not stop at mounts.
- Do not drop the RAM file system check: a test on the build machine could
  otherwise empty a real disk. systemd refuses disks for the same reason
  ([rm-rf.c lines 359 to 375](https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/shared/rm-rf.c#L359-L375)).

**When is the RAM freed?** A tmpfs page is freed when the last name and the
last open reference are gone. Three things hold old files:

1. `/init`: the running program maps it until `execve` (step 8).
2. fd 0, 1, 2: the kernel opened them on the cpio's `/dev/console`
   ([main.c lines 1509 to 1520](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/init/main.c?h=v6.18.67#n1509)).
   A device inode is tiny; step 7 drops it.
3. The `old` handle and the old cwd: close `old`; step 6 moves the cwd.

The built-in cpio itself lives in the kernel's init section
([vmlinux.lds.h lines 974 to 979](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/include/asm-generic/vmlinux.lds.h?h=v6.18.67#n974)),
which `free_initmem()` frees before `/init` runs
([main.c lines 1452 and 1469](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/init/main.c?h=v6.18.67#n1452)).
The empty rootfs root stays forever; rootfs cannot be unmounted
([ramfs-rootfs-initramfs.rst lines 78 to 85](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/filesystems/ramfs-rootfs-initramfs.rst?h=v6.18.67#n78)).

**Failure.** Print the failure count and continue; only RAM is lost.

**Test.** Linux as root, in a child started with
`SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}` (Go then makes "/"
`MS_REC|MS_PRIVATE` in the child,
[exec_linux.go lines 470 to 474](https://github.com/golang/go/blob/go1.27.4/src/syscall/exec_linux.go#L470-L474)):
a tmpfs as fake old root, a second tmpfs inside it, a symlink to `/` and a
symlink to an outside directory. `empty` must leave the inner tmpfs and the
outside directory alone, and must refuse a non-tmpfs directory. QEMU: stage
1 prints `Blocks - Bfree` of the old root before and after; stage 2 prints
`Shmem:` from `/proc/meminfo`.

## Step 5: chdir, then move the new root onto /

**Do**

```go
if err := syscall.Chdir("/newroot"); err != nil { ... }
if err := syscall.Mount("/newroot", "/", "", syscall.MS_MOVE, ""); err != nil { ... }
```

This is the kernel's recipe, "cd /newmount; mount --move . /; chroot ."
([ramfs-rootfs-initramfs.rst lines 123 to 128](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/filesystems/ramfs-rootfs-initramfs.rst?h=v6.18.67#n123)),
and what util-linux, u-root, Talos and gokrazy do
([gokrazy.go lines 142 to 156](https://github.com/gokrazy/gokrazy/blob/451ecf75b67a0e8e3e1f3a6331da4b6f70bf7cb8/gokrazy.go#L142-L156)).
The kernel's rules
([namespace.c lines 3586 to 3657](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/fs/namespace.c?h=v6.18.67#n3586)):
the source must be a mount, its parent (rootfs) must not be shared, both
must be directories, and the target may not be inside the source. Go
threads share one `fs_struct`, so `chdir` and `chroot` apply to the whole
process (init-process-design.md, section 2).

**Do not.** Do not try `pivot_root`: on rootfs it returns `EINVAL`
([namespace.c lines 4708 and 4709](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/fs/namespace.c?h=v6.18.67#n4708)).
systemd tries it first and falls back to `MS_MOVE`
([switch-root.c lines 309 to 357](https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/shared/switch-root.c#L309-L357)).

**Failure.** Nothing changed yet: unmount `/newroot` and stay on rootfs.

**Test.** QEMU, for the real "/". A Linux root test could run stage 1 in a
child with its own mount namespace, chrooted into a fake old root on tmpfs
(not tried).

## Step 6: chroot(".") and chdir("/")

**Do**

```go
if err := syscall.Chroot("."); err != nil { ... }
if err := syscall.Chdir("/"); err != nil { ... }
```

After the move, this process's absolute paths still start at the old root
directory, which is now covered. `chroot(".")` makes the cwd (the new root)
the root. util-linux and gokrazy then `chdir("/")`
([switch_root.c lines 184 to 192](https://github.com/util-linux/util-linux/blob/29e8773166c9842f95b5b0a056fab4e07ec3e69c/sys-utils/switch_root.c#L184-L192)).

**Do not** start any goroutine that keeps a path or fd in the old root
across this step.

**Security.** chroot "does not close open file descriptors, and such file
descriptors may allow access to files outside the chroot tree"
([chroot(2)](https://man7.org/linux/man-pages/man2/chroot.2.html#DESCRIPTION)).
Here that is the point (the `old` handle of step 4). It is also why `old`
must be closed, and `CLOEXEC`, before `execve`.

**Failure.** Not expected (PID 1 has `CAP_SYS_CHROOT`). If it happens,
print it and run stage 2 in-process; the boot line shows the problem.

**Test.** Stage 2 reads `/proc/self/mountinfo`. Mounts not reachable from
the process root are skipped there
([proc_namespace.c lines 150 and 151](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/fs/proc_namespace.c?h=v6.18.67#n150)),
so after a good switch the "/" line has fstype `tmpfs` and no `rootfs` line
appears. statfs cannot make this check: rootfs is tmpfs here too
([do_mounts.c lines 498 to 521](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/init/do_mounts.c?h=v6.18.67#n498)),
and every tmpfs reports `TMPFS_MAGIC`
([shmem.c line 3900](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/mm/shmem.c?h=v6.18.67#n3900)).
That rootfs prints as `rootfs` (the name at do_mounts.c line 508) is
unconfirmed until a boot log shows it.

## Step 7: reopen fd 0, 1, 2 on /dev/console

**Do** (stage 2, after devtmpfs is mounted)

```go
fd, err := syscall.Open("/dev/console", syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
if err == nil {
	for _, n := range []int{0, 1, 2} {
		_ = syscall.Dup3(fd, n, 0) // flags 0: fds 0 to 2 stay open across execve
	}
	syscall.Close(fd)
}
```

busybox does this with `-c`
([busybox lines 266 to 273](https://git.busybox.net/busybox/tree/util-linux/switch_root.c?id=394f1002438211793dd23e2dba2ecb36c987eef6#n266));
util-linux, u-root, Talos and LinuxKit do not reopen at all. `os.Stdout`
stays valid, because it is fd 1. `O_NOCTTY` changes nothing:
`/dev/console` never becomes a controlling terminal
([tty_io.c lines 2165 to 2167](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/tty/tty_io.c?h=v6.18.67#n2165)).

**Do not.** `syscall.Open` does not add `O_CLOEXEC`; only `os.OpenFile`
does
([file_unix.go line 261](https://github.com/golang/go/blob/go1.27.4/src/os/file_unix.go#L261)).
Pass it on every raw open, or the fd leaks into every child.

**Failure.** Keep the old fds; they reach the same console.

**Test.** Stage 2 prints where `/proc/self/fd/0` to `2` point
(`/dev/console`, not `... (deleted)`) and expects only 0, 1, 2 and the
listing's own fd in `/proc/self/fd`: nothing leaked across `execve` (the
runtime's epoll and eventfd are `CLOEXEC`,
[netpoll_epoll.go lines 38 to 43](https://github.com/golang/go/blob/go1.27.4/src/runtime/netpoll_epoll.go#L38-L43)).

## Step 8: re-exec /init with a stage argument

**Do**

```go
err := syscall.Exec("/init", []string{"/init", "stage2"}, os.Environ())
say("error: exec /init: " + err.Error()) // only reached on failure
stage2()                                  // same code, same process
```

`execve` keeps the PID and every fd without `CLOEXEC`
([execve(2)](https://man7.org/linux/man-pages/man2/execve.2.html#DESCRIPTION)).
Caught signals return to the default, which the kernel drops for PID 1, so
the gap until the new `Notify` is safe (init-process-design.md, section 4).
No child may exist yet: it would survive, the reaper's map would not.

Decide the stage from the real state, not only from `argv`: the kernel
passes command line words without `=` to init as arguments
([main.c lines 551 to 561](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/init/main.c?h=v6.18.67#n551)).
The built-in line (decision 24) blocks that, and stage 2's mountinfo check
reports it anyway.

**Do not** call `os.Exit` or `log.Fatal` here or anywhere in PID 1.

**Failure.** Run stage 2 in-process. Only the old `/init` pages stay in RAM.

**Test.** Stage 2 prints `/proc/1/cmdline`: `/init stage2`.

## cgroup2 (after the switch)

**Do** (stage 2)

```go
err := syscall.Mount("cgroup2", "/sys/fs/cgroup", "cgroup2",
	syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC,
	"nsdelegate,memory_recursiveprot")
```

These are systemd's flags and options
([mount-setup.c lines 202 to 208](https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/shared/mount-setup.c#L202-L208));
gokrazy uses neither
([mount.go line 174](https://github.com/gokrazy/gokrazy/blob/451ecf75b67a0e8e3e1f3a6331da4b6f70bf7cb8/mount.go#L174)).
`nsdelegate` is system-wide and set only from the init namespace;
`memory_recursiveprot` makes `memory.min` and `memory.low` protect whole
subtrees
([cgroup-v2.rst lines 186 to 217](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/Documentation/admin-guide/cgroup-v2.rst?h=v6.18.67#n186)).
Do not `mkdir` the target: the kernel makes `/sys/fs/cgroup` in sysfs
([cgroup.c line 6415](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/cgroup/cgroup.c?h=v6.18.67#n6415)).

**Failure.** Print `cgroup2=error: ...` and continue. On `EBUSY`, a statfs
type of `0x63677270` (`CGROUP2_SUPER_MAGIC`) at the path means it is
already mounted: success.

**Test.** QEMU: the mountinfo line of `/sys/fs/cgroup` shows `cgroup2`,
`nosuid,nodev,noexec` and `nsdelegate,memory_recursiveprot`;
`cgroup.controllers` lists `cpuset memory pids`. The boot line is
`fenice-init: root=tmpfs cgroup2=ok`; set `BOOT_EXPECT` in the Makefile to
it.

## Umask

`syscall.Umask(0o027)` first in `main`, in both stages. Children inherit it
([umask(2)](https://man7.org/linux/man-pages/man2/umask.2.html)). It does
not change the copy (every mode is set with `Chmod`), but it does change
later code without a `Chmod`: `os.MkdirAll(target, 0o755)` in `MountAll`
makes `0750` directories. Check that for anything a non-root service such
as dnsmasq must read.

## The reaper

**Facts in go1.27.4**

- `os.StartProcess` gets a pidfd for every child when pidfds work
  ([pidfd_linux.go lines 26 to 48](https://github.com/golang/go/blob/go1.27.4/src/os/pidfd_linux.go#L26-L48)),
  and `Process.Wait` blocks in `waitid(P_PIDFD, WEXITED)`
  ([pidfd_linux.go lines 103 to 112](https://github.com/golang/go/blob/go1.27.4/src/os/pidfd_linux.go#L103-L112)).
  If a global `Wait4(-1)` reaped the child first, `waitid` returns `ECHILD`
  ([waitid(2) ERRORS](https://man7.org/linux/man-pages/man2/waitid.2.html#ERRORS))
  and the status is gone. So a global `Wait4(-1)` still breaks
  `exec.Cmd.Wait`, pidfd or not.
- `Process.Signal` uses `pidfd_send_signal`: after a reap it returns
  `ErrProcessDone` instead of hitting a reused PID
  ([pidfd_linux.go lines 126 to 137](https://github.com/golang/go/blob/go1.27.4/src/os/pidfd_linux.go#L126-L137)).
- `Cmd.Wait` closes the pipes even when `Process.Wait` failed
  ([exec.go lines 944 to 971](https://github.com/golang/go/blob/go1.27.4/src/os/exec/exec.go#L944-L971)),
  so call it after the reaper's status and ignore its `ECHILD`, as Talos does
  ([wait.go lines 24 to 37](https://github.com/siderolabs/go-cmd/blob/a2a31d3b9eab40a8bc43d5810e7a1fa45cf5800f/pkg/cmd/proc/reaper/wait.go#L24-L37)).

**Talos** sends every status to every subscriber and drops it when a
channel is full
([hunter.go lines 105 to 157](https://github.com/siderolabs/go-cmd/blob/a2a31d3b9eab40a8bc43d5810e7a1fa45cf5800f/pkg/cmd/proc/reaper/hunter.go#L105-L157);
buffer 8,
[process.go line 431](https://github.com/siderolabs/talos/blob/996103cfc3be4b52710bb88cb85db25ddbd2708a/internal/app/machined/pkg/system/runner/process/process.go#L431)),
so a busy runner can miss its own child. It has no periodic reap.

**Recommended: one map, one mutex.**

```go
type Reaper struct {
	mu      sync.Mutex
	waiting map[int]chan syscall.WaitStatus
}

// Start starts cmd; the channel gets its exit status once. The lock covers
// Start, so the child is in the map before reap can see it.
func (r *Reaper) Start(cmd *exec.Cmd) (<-chan syscall.WaitStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	ch := make(chan syscall.WaitStatus, 1)
	r.waiting[cmd.Process.Pid] = ch
	return ch, nil
}

// reap collects every exited child. Orphans are not in the map: dropped.
func (r *Reaper) reap() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
		if err == syscall.EINTR {
			continue
		}
		if pid <= 0 || err != nil { // 0: none exited yet; ECHILD: no children
			return
		}
		if ch, ok := r.waiting[pid]; ok {
			ch <- ws // buffer 1, one send per PID: never blocks
			delete(r.waiting, pid)
		}
	}
}
```

The lock must cover the `Wait4` loop too; otherwise `reap` can take the
status of a child that `Start` has not put in the map yet. Without
`WUNTRACED`, `Wait4` reports only exits.

**Signals and the 5 s timer**

```go
chld := make(chan os.Signal, 1) // one pending SIGCHLD is enough
signal.Notify(chld, syscall.SIGCHLD)
other := make(chan os.Signal, 16)
signal.Notify(other) // every signal, so none can stop PID 1
tick := time.NewTicker(5 * time.Second)
for {
	select {
	case <-chld:
		r.reap()
	case <-tick.C:
		r.reap() // in case a SIGCHLD was lost
	case s := <-other:
		if s == syscall.SIGCHLD || s == syscall.SIGURG {
			continue // SIGCHLD has its own channel; SIGURG is Go preemption
		}
		// SIGTERM, SIGINT: shutdown, later
	}
}
```

`Notify` with no list relays all signals, and "each channel receives copies
of incoming signals independently"
([signal.go lines 110 to 125](https://github.com/golang/go/blob/go1.27.4/src/os/signal/signal.go#L110-L125)),
so the loop drops `SIGCHLD` and `SIGURG` from `other`. A full `other` can
lose a `SIGTERM`, never the `SIGCHLD` on `chld`.

**pidfs, an option for later (not tested).** In 6.18, `release_task` calls
`pidfs_exit`, which stores the exit code if anyone ever held a pidfd for
the process
([exit.c line 264](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/exit.c?h=v6.18.67#n264);
[pidfs.c lines 682 to 722](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/fs/pidfs.c?h=v6.18.67#n682)).
`ioctl(pidfd, PIDFD_GET_INFO)` with `PIDFD_INFO_EXIT` returns it even after
another waiter reaped the child
([pidfs.c lines 344 to 370](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/fs/pidfs.c?h=v6.18.67#n344);
[pidfd.h](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/include/uapi/linux/pidfd.h?h=v6.18.67#n55)),
and a pidfd turns readable when the process exits
([pidfd_open(2) NOTES](https://man7.org/linux/man-pages/man2/pidfd_open.2.html#NOTES)).
So owners could watch their own pidfds behind a plain `Wait4(-1)` loop.
But go1.27.4 has no wrapper (no `PIDFD_GET_INFO` in its source).

**Test.** Linux, no root: start 200 short children through `Reaper.Start`
(each exits with its own code) while a goroutine calls `reap` in a loop;
each channel must get its own code. Add a child that leaves an orphan; the
test process must be a subreaper (`PR_SET_CHILD_SUBREAPER`) to see it, and
`reap` must drop it. QEMU: stage 2 starts `/init probe` (exits 3) and prints
`reaper=ok` when the status is 3.

## How the implementations compare

| | Delete when | Delete how | Moves | Console | Old-root check |
|---|---|---|---|---|---|
| util-linux | after chroot, in a forked child | fd, `fstatat` nofollow, `st_dev` | dev proc sys run | no | statfs ([L194-L208](https://github.com/util-linux/util-linux/blob/29e8773166c9842f95b5b0a056fab4e07ec3e69c/sys-utils/switch_root.c#L194-L208)) |
| busybox | before the move | path, `lstat`, `st_dev` | none | `-c DEV` | `/init` regular, statfs ([L224-L261](https://git.busybox.net/busybox/tree/util-linux/switch_root.c?id=394f1002438211793dd23e2dba2ecb36c987eef6#n224)) |
| u-root | after chroot | `openat(O_DIRECTORY\|O_NOFOLLOW)`, `fstat` | dev proc sys run | no | none ([L174-L204](https://github.com/u-root/u-root/blob/aca3375e54d86cfd673b660667f3593aa531130b/pkg/mount/switch_root_linux.go#L174-L204)) |
| systemd | after chroot | `rm_rf_children`, `st_dev`, refuses disks | bind dev sys proc run | no | `fd_is_temporary_fs` ([L231-L357](https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/shared/switch-root.c#L231-L357)) |
| dracut | runs util-linux `switch_root` | | | | ([init.sh L409](https://github.com/dracut-ng/dracut-ng/blob/71d2ac9bdcf580d94876168123532d033f3ddddb/modules.d/80base/init.sh#L409)) |
| LinuxKit | per file during copy, rest before move | path, `RemoveAll` | none (runs first) | no | statfs ([L157-L218](https://github.com/linuxkit/linuxkit/blob/544500516d62d21f98e74654c78cdb12524783fb/pkg/init/cmd/init/init.go#L157-L218)) |
| Talos | after chroot | like u-root, keeps listed paths | its mount list | no | none ([L39-L114](https://github.com/siderolabs/talos/blob/996103cfc3be4b52710bb88cb85db25ddbd2708a/internal/pkg/mount/switchroot/switchroot.go#L39-L114)) |
| gokrazy | no delete (disk root) | | | no | ([L131-L162](https://github.com/gokrazy/gokrazy/blob/451ecf75b67a0e8e3e1f3a6331da4b6f70bf7cb8/gokrazy.go#L131-L162)) |

Talos does not copy: it mounts a squashfs from the initramfs on the new root
([init/main.go lines 134 to 188](https://github.com/siderolabs/talos/blob/996103cfc3be4b52710bb88cb85db25ddbd2708a/internal/app/init/main.go#L134-L188)).
LinuxKit copies for fenice's reason: "pivot_root, which runc uses normally
will not work on a ramfs or tmpfs root filesystem"
([init.go lines 14 to 19](https://github.com/linuxkit/linuxkit/blob/544500516d62d21f98e74654c78cdb12524783fb/pkg/init/cmd/init/init.go#L14-L19)),
but deletes each file right after its copy
([lines 90 to 125](https://github.com/linuxkit/linuxkit/blob/544500516d62d21f98e74654c78cdb12524783fb/pkg/init/cmd/init/init.go#L90-L125)),
so a failure in the middle leaves neither root whole.

## Open choices

1. **Switch before or after the base mounts.** Before (LinuxKit): no
   `MS_MOVE` of three mounts, no mounts inside the old root except
   `/newroot`, and the console is reopened on the final devtmpfs. Cost:
   stage 1 has no `/proc` (use `statfs` and `Sysinfo`) and must `mknod` the
   cpio's `dev/console`. **Recommendation: before.**
2. **Delete before or after the move.** **Recommendation: after**, through
   `os.OpenRoot("/")`: the old tree then holds no mount, and a failed move
   leaves rootfs whole (Step 4).
3. **tmpfs size.** The default (half of RAM, not freeable by OOM), a fixed
   constant (the boot fails when the image grows), or used + 64 MiB computed
   at boot and refused above a quarter of RAM. **Recommendation: computed**,
   printed on the console. The 64 MiB is a guess: it must hold what services
   write to the root, mainly the jailer's copy of Firecracker per VM
   ([env.rs lines 499 to 545](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/jailer/src/env.rs#L499-L545)),
   until `/srv/jailer` gets its own mount. `nr_inodes`: twice the counted
   entries plus 8192 (also a guess).
4. **Copy in Go or re-unpack the cpio.** The built-in cpio is gone when
   `/init` runs (Step 4); re-unpacking needs a second embedded copy and a
   cpio reader. A Talos-style squashfs root needs loop and squashfs in the
   kernel. **Recommendation: copy in Go now**; revisit a read-only root in
   milestone 10.
5. **Propagation: private or shared.** The jailer works with either (it sets
   `MS_SLAVE|MS_REC`,
   [chroot.rs lines 27 to 40](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/src/jailer/src/chroot.rs#L27-L40)),
   but `MS_MOVE` and pivot_root refuse shared parents (Steps 3 and 5), and
   nothing in fenice needs propagation. systemd chooses shared for container
   tools
   ([mount-setup.c lines 515 to 523](https://github.com/systemd/systemd/blob/c8a2b3b1b3dc97d94d32f26346c20e9fd24e4761/src/shared/mount-setup.c#L515-L523);
   [mount_namespaces(7) NOTES](https://man7.org/linux/man-pages/man7/mount_namespaces.7.html#NOTES)).
   **Recommendation: private** (the kernel default), optionally made
   explicit in stage 2 with `Mount("", "/", "", MS_REC|MS_PRIVATE, "")`.
6. **Root mount flags.** **Recommendation: `nosuid` only** while
   `/srv/jailer` is on the root. When it gets its own tmpfs, the root can
   take `nodev`, and later a read-only remount.
7. **`golang.org/x/sys`.** Buildroot vendors only downloaded packages
   ([pkg-golang.mk line 101](https://github.com/buildroot/buildroot/blob/2026.11/package/pkg-golang.mk#L101))
   and builds with `GOPROXY=off`
   ([go.mk lines 18 and 23](https://github.com/buildroot/buildroot/blob/2026.11/package/go/go.mk#L18-L23)),
   and fenice-init is a local source with `-mod=readonly`
   (`os/package/fenice-init/fenice-init.mk`). Adding x/sys needs a committed
   `vendor/` folder. **Recommendation: no**; `syscall` and `os.Root` cover
   every call.
8. **Reaper: PID map, Talos broadcast, or pidfs exit info.**
   **Recommendation: the PID map**, lock across `Start` and `reap`.
9. **Timestamps.** **Recommendation: copy mtime of files and directories**
   (one call each); skip symlinks, which need a raw `utimensat`.

## Checklist for the pull request

- [ ] `syscall.Umask(0o027)` first in `main`; signals caught before the copy.
- [ ] Stage 1 runs only when `statfs("/")` is tmpfs or ramfs.
- [ ] tmpfs: `MS_NOSUID`, `mode=0755,size=<computed>,nr_inodes=<n>,noswap`.
- [ ] Copy: `Lstat`, no symlink entered, one device, `/newroot` skipped,
      writes through `os.Root` with `O_EXCL`, chown before chmod, directory
      metadata after children, hard links kept, sockets counted.
- [ ] Every raw `syscall.Open` has `O_CLOEXEC`; fds 0 to 2 do not.
- [ ] `os.OpenRoot("/")` before the move; `chdir`, `MS_MOVE`, `chroot(".")`,
      `chdir("/")`; delete through the handle with `st_dev` per directory;
      handle closed before `execve`.
- [ ] Before the move, every failure undoes the tmpfs and boots on rootfs;
      after it, failures are printed and the boot goes on; a failed `exec`
      runs stage 2 in-process. Nothing calls `os.Exit`.
- [ ] Stage 2: base mounts, console reopened, cgroup2 with
      `nosuid,nodev,noexec` and `nsdelegate,memory_recursiveprot`.
- [ ] Reaper (map and mutex), `SIGCHLD` channel of 1, catch-all channel that
      drops `SIGURG`, 5 s ticker, all before the first child.
- [ ] Console lines: used, size, copied and skipped, delete failures, the
      mountinfo of "/", `Shmem`, open fds, and the final
      `fenice-init: root=tmpfs cgroup2=ok`; `BOOT_EXPECT` set to it.
- [ ] Tests: `rootSize` and the copy on the Mac; `empty` and owners and
      device nodes as Linux root (skipped otherwise); the reaper on Linux;
      `make test`; `tests/layers` still passes (standard library only).
- [ ] THREAT_MODEL.md: the `1777` and size defaults that the tmpfs options
      close, and why the root is not `nodev`.
