//go:build linux

// Command fenice-init is the Host's /init, PID 1. It runs the boot without a
// shell (PLAN.md, must have 1; ADR 0008) and never exits: when PID 1 exits,
// the kernel panics. It writes its lines to the console, the serial port.
//
// It runs in two stages. Stage 1, started by the kernel on rootfs, moves the
// system to a tmpfs and runs /init again with the argument "stage2". Stage 2
// mounts the kernel file systems and keeps running.
package main

import (
	"fmt"
	"os"
	"syscall"

	"github.com/plumarius/fenice/internal/boot"
	"github.com/plumarius/fenice/internal/version"
)

const stage2Arg = "stage2"

func main() {
	// Files that PID 1 and its children make are not readable by other
	// users unless a program asks for it.
	syscall.Umask(0o027)
	signals := boot.CatchSignals()
	if len(os.Args) > 1 && os.Args[1] == stage2Arg {
		stage2(signals)
	}
	say("starting " + version.String("fenice-init"))
	if err := boot.SwitchRoot(say); err != nil {
		say("error: switch root: " + err.Error())
	} else {
		// execve keeps PID 1 and frees the old /init. No child exists yet,
		// so nothing is lost.
		err := syscall.Exec("/init", []string{"/init", stage2Arg}, os.Environ())
		say("error: exec /init: " + err.Error())
	}
	stage2(signals) // after a failure, in this process; the boot line shows it
}

// stage2 never returns.
func stage2(signals *boot.Signals) {
	reaper := boot.NewReaper()
	if err := boot.MountAll(boot.BaseMounts); err != nil {
		say("error: " + err.Error())
	}
	if err := boot.ReopenConsole(); err != nil {
		say("error: console: " + err.Error())
	}
	state, rootLine, err := boot.MountState()
	if err != nil {
		state = "error: mount table: " + err.Error()
	}
	say("root mount: " + rootLine)
	say(state)
	signals.ReapForever(reaper)
}

// say prints one line on the console. A failed write is dropped: PID 1
// has no other place to report it.
func say(line string) {
	_, _ = fmt.Fprintln(os.Stdout, "fenice-init: "+line)
}
