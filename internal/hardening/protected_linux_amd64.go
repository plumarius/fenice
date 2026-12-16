package hardening

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"github.com/plumarius/fenice/internal/boot"
)

// The tries of the fs.protected_* sysctls, and of fs.suid_dumpable. Only
// root can build their test files: files of a third uid, ownerUID, in
// folders owned by root. So each proof runs as root, builds the files in a
// new folder, and starts a child without privileges in that folder for the
// check itself. The root child passes on the check's result, then removes
// the folder.
//
// The folder:
//
//	sticky/        root, 1777, like /tmp
//	  link         -> /proc/version, a symlink of ownerUID
//	  ro           a file of ownerUID, 0644
//	  rw           a file of ownerUID, 0666
//	group/         root, group childUID, 1770: only its group may write
//	  file         a file of ownerUID, 0666
//	  fifo         a FIFO of ownerUID, 0666
//
// The kernel allows a link or a file that belongs to the follower or to the
// folder's owner, so the files belong to neither. Modes are set with chmod,
// because PID 1 has umask 027.

// ownerUID owns the files of the checks. Nothing else on the Host uses it.
const ownerUID = 65531

// fixtureChecks are the checks that a root child starts in a child without
// privileges, by name, in the folder. They are not proofs; ChildMain finds
// them by name too.
var fixtureChecks = map[string]try{
	"check: symlink":  {asNobody, checkSymlink},
	"check: hardlink": {asNobody, checkHardlink},
	"check: regular":  {asNobody, checkSticky("group/file", 0)},
	"check: fifo":     {asNobody, checkSticky("group/fifo", syscall.O_NONBLOCK)},
}

// withFixture builds the folder, runs check in it as a child without
// privileges, and removes the folder.
func withFixture(check string) func() error {
	return func() (err error) {
		dir, err := os.MkdirTemp("", "fenice-proof-")
		if err != nil {
			return fmt.Errorf("control: %w", err)
		}
		defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
		if err := buildFixture(dir); err != nil {
			return fmt.Errorf("control: %w", err)
		}
		cmd := exec.Command("/proc/self/exe", ChildArg, check)
		cmd.Args[0] = "fenice-proof"
		cmd.Env = []string{}
		cmd.Dir = dir
		cmd.Stderr = os.Stderr
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{Uid: childUID, Gid: childUID},
		}
		out, err := cmd.Output()
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			return fmt.Errorf("control: %w", err)
		}
		return judgeReport(boot.ChildEnd{Status: cmd.ProcessState.Sys().(syscall.WaitStatus), Out: out})
	}
}

func buildFixture(dir string) error {
	sticky := filepath.Join(dir, "sticky")
	group := filepath.Join(dir, "group")
	steps := []func() error{
		func() error { return os.Chmod(dir, 0o755) },
		func() error { return mkdir(sticky, 0, 0o1777) },
		func() error { return os.Symlink("/proc/version", filepath.Join(sticky, "link")) },
		func() error { return os.Lchown(filepath.Join(sticky, "link"), ownerUID, ownerUID) },
		func() error { return file(filepath.Join(sticky, "ro"), 0o644) },
		func() error { return file(filepath.Join(sticky, "rw"), 0o666) },
		func() error { return mkdir(group, childUID, 0o1770) },
		func() error { return file(filepath.Join(group, "file"), 0o666) },
		func() error { return syscall.Mkfifo(filepath.Join(group, "fifo"), 0) },
		func() error { return own(filepath.Join(group, "fifo"), 0o666) },
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	return nil
}

// mkdir makes a folder of root with the group gid and the mode.
func mkdir(path string, gid int, mode os.FileMode) error {
	if err := os.Mkdir(path, 0); err != nil {
		return err
	}
	return errors.Join(os.Chown(path, 0, gid), chmod(path, mode))
}

// file makes an empty file of ownerUID with the mode.
func file(path string, mode os.FileMode) error {
	if err := os.WriteFile(path, nil, 0); err != nil {
		return err
	}
	return own(path, mode)
}

func own(path string, mode os.FileMode) error {
	return errors.Join(os.Chown(path, ownerUID, ownerUID), chmod(path, mode))
}

// chmod is os.Chmod with the sticky bit as the kernel spells it: os.Chmod
// takes os.ModeSticky, not 01000.
func chmod(path string, mode os.FileMode) error {
	return syscall.Chmod(path, uint32(mode))
}

// checkSymlink opens a file through a symlink of another user in a sticky
// folder that anyone may write to. fs.protected_symlinks=1 refuses that.
// The control is a symlink of its own to the same file, which opens.
func checkSymlink() error {
	if err := os.Symlink("/proc/version", "sticky/mine"); err != nil {
		return fmt.Errorf("control: %w", err)
	}
	f, err := os.Open("sticky/mine")
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	_ = f.Close()
	f, err = os.Open("sticky/link")
	if err == nil {
		_ = f.Close()
	}
	return wantErrno(err, syscall.EACCES)
}

// checkHardlink makes a hard link to a file of another user that it may
// read but not write. fs.protected_hardlinks=1 refuses that. The control is
// a link to a file that it may read and write, which the kernel allows.
func checkHardlink() error {
	if err := os.Link("sticky/rw", "sticky/rw-link"); err != nil {
		return fmt.Errorf("control: %w", err)
	}
	return wantErrno(os.Link("sticky/ro", "sticky/ro-link"), syscall.EPERM)
}

// checkSticky opens a file of another user with O_CREAT, in a sticky folder
// that only its group may write to. At level 2, fs.protected_regular and
// fs.protected_fifos refuse that; level 1 refuses it only in a folder that
// anyone may write to. The control is the same open without O_CREAT. A FIFO
// opens with O_NONBLOCK, so the open does not wait for a writer.
func checkSticky(path string, flags int) func() error {
	return func() error {
		flags |= syscall.O_RDONLY | syscall.O_CLOEXEC
		fd, err := syscall.Open(path, flags, 0)
		if err != nil {
			return fmt.Errorf("control: %w", err)
		}
		_ = syscall.Close(fd)
		fd, err = syscall.Open(path, flags|syscall.O_CREAT, 0)
		if err == nil {
			_ = syscall.Close(fd)
		}
		return wantErrno(err, syscall.EACCES)
	}
}

// trySuidDumpable changes this root child's uid to childUID, with no exec.
// The kernel then sets the dumpable flag to fs.suid_dumpable: at 0 the
// process cannot dump core and cannot be traced by its new uid. An exec
// would set the flag again, so the check reads it in the same process.
func trySuidDumpable() error {
	if err := syscall.Setuid(childUID); err != nil {
		return fmt.Errorf("control: %w", err)
	}
	dumpable, _, _ := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_GET_DUMPABLE, 0, 0)
	if dumpable != 0 {
		return fmt.Errorf("got dumpable %d", dumpable)
	}
	return nil
}
