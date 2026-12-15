//go:build linux

// Package boot holds the steps that fenice-init, the Host's PID 1, runs at
// boot. Later issues add the root on tmpfs, the uplink and the clock.
//
// Buildroot builds fenice-init with no internet and no vendor folder, so this
// package and the program import only the standard library and the module's
// own leaf packages.
package boot

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

// A Mount is one file system that the Host mounts at boot.
type Mount struct {
	Source, Target, FSType string
	Flags                  uintptr
	Data                   string
}

// BaseMounts are the kernel file systems every later step needs. The kernel
// does not mount devtmpfs by itself when it starts from an initramfs.
var BaseMounts = []Mount{
	{"devtmpfs", "/dev", "devtmpfs", syscall.MS_NOSUID | syscall.MS_NOEXEC, "mode=0755"},
	{"proc", "/proc", "proc", syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC, ""},
	{"sysfs", "/sys", "sysfs", syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC, ""},
}

// MountAll creates each mount point and mounts the file systems in order. It
// stops at the first error.
func MountAll(mounts []Mount) error {
	for _, m := range mounts {
		if err := os.MkdirAll(m.Target, 0o755); err != nil {
			return fmt.Errorf("create %s: %w", m.Target, err)
		}
		if err := syscall.Mount(m.Source, m.Target, m.FSType, m.Flags, m.Data); err != nil {
			return fmt.Errorf("mount %s on %s: %w", m.FSType, m.Target, err)
		}
	}
	return nil
}

// Signals receives every signal that reaches PID 1. Make it first, so that no
// signal can stop the boot: a Go program stops on SIGTERM, SIGINT, SIGQUIT,
// SIGABRT and others, and when PID 1 exits, the kernel panics. The signals are
// caught, not ignored, because an ignored signal stays ignored in every
// program that PID 1 starts later.
type Signals struct {
	c chan os.Signal
}

// CatchSignals starts catching every signal.
func CatchSignals() *Signals {
	s := &Signals{c: make(chan os.Signal, 16)}
	signal.Notify(s.c)
	return s
}

// ReapForever never returns. As PID 1 it inherits every orphaned process,
// and it collects each one that exits, so no zombie stays behind. It drops
// every other signal.
//
// It collects every child, also one that a boot step started. So a step that
// needs the exit status of its own child must wait for it before
// ReapForever runs.
func (s *Signals) ReapForever() {
	for {
		reapExited()
		// Wait for the next SIGCHLD; one signal can stand for many exits.
		for sig := range s.c {
			if sig == syscall.SIGCHLD {
				break
			}
		}
	}
}

func reapExited() {
	for {
		pid, err := syscall.Wait4(-1, nil, syscall.WNOHANG, nil)
		if pid <= 0 || err != nil {
			return
		}
	}
}
