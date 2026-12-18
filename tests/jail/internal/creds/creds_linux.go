package creds

import (
	"fmt"
	"syscall"
)

// Drop sets every uid and gid of the process to uid and gid, with no
// supplementary groups. Go's syscall package makes each call on every
// thread of the process on Linux. Going from uid 0 to another uid clears
// the permitted, effective and ambient capabilities (capabilities(7)).
// It then reads the ids back, so a call that changed nothing, such as one
// with (uid_t)-1, cannot pass.
func Drop(uid, gid int) error {
	if err := syscall.Setgroups(nil); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setresgid(gid, gid, gid); err != nil {
		return fmt.Errorf("setresgid %d: %w", gid, err)
	}
	if err := syscall.Setresuid(uid, uid, uid); err != nil {
		return fmt.Errorf("setresuid %d: %w", uid, err)
	}
	if syscall.Getuid() != uid || syscall.Geteuid() != uid || syscall.Getgid() != gid || syscall.Getegid() != gid {
		return fmt.Errorf("still uid %d, gid %d after the drop to %d, %d",
			syscall.Geteuid(), syscall.Getegid(), uid, gid)
	}
	return nil
}
