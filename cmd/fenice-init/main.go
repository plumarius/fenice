//go:build linux

// Command fenice-init is the Host's /init, PID 1. It runs the boot without a
// shell (PLAN.md, must have 1; ADR 0008) and never exits: when PID 1 exits,
// the kernel panics. It writes its lines to the console, the serial port.
//
// It runs in two stages. Stage 1, started by the kernel on rootfs, moves the
// system to a tmpfs and runs /init again with the argument "stage2". Stage 2
// mounts the kernel file systems, brings up the uplink with DHCP, starts
// SNTP once the uplink has an address, and keeps running. Stage 1 first
// raises the clock to the floor.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/plumarius/fenice/internal/boot"
	"github.com/plumarius/fenice/internal/version"
)

const stage2Arg = "stage2"

// gettyPort is set only in debug builds (os/configs/debug.fragment), with
// -X main.gettyPort=ttyS0. Then fenice-init runs a login prompt on that
// port. A normal build has no getty (PLAN.md, must have 1).
var gettyPort string

func main() {
	// Files that PID 1 and its children make are not readable by other
	// users unless a program asks for it.
	syscall.Umask(0o027)
	signals := boot.CatchSignals()
	if len(os.Args) > 1 && os.Args[1] == stage2Arg {
		stage2(signals)
	}
	say("starting " + version.String("fenice-init"))
	// First, so that the files SwitchRoot copies and every later step see
	// a clock that is not in the past.
	raiseClock()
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
	if gettyPort != "" {
		go keepGetty(reaper, gettyPort)
	}
	var clockOnce sync.Once
	go boot.KeepUplink(say, func() {
		clockOnce.Do(func() {
			if floor, err := version.Floor(); err == nil {
				go boot.KeepClock(floor, say)
			}
		})
	})
	signals.ReapForever(reaper)
}

// raiseClock sets the clock to the floor when it is earlier, and says what
// it found.
func raiseClock() {
	floor, err := version.Floor()
	if err != nil {
		say("error: clock: " + err.Error())
		return
	}
	was, raised, err := boot.RaiseClockToFloor(floor)
	switch {
	case err != nil:
		say("error: clock: " + err.Error())
	case raised:
		say("clock=raised floor=" + floor.UTC().Format(time.RFC3339) + " was=" + was.UTC().Format(time.RFC3339))
	default:
		say("clock=ok floor=" + floor.UTC().Format(time.RFC3339) + " now=" + was.UTC().Format(time.RFC3339))
	}
}

// keepGetty runs BusyBox getty on port, and a new one each time it exits,
// such as after a logout. The pause keeps a getty that fails at once from
// filling the console.
func keepGetty(reaper *boot.Reaper, port string) {
	for {
		// getty opens the port itself and makes it its controlling tty.
		// "0" keeps the port's speed.
		done, err := reaper.Start(exec.Command("/sbin/getty", "-L", port, "0", "vt100"))
		if err != nil {
			say("error: getty: " + err.Error())
		} else {
			say(fmt.Sprintf("getty exited: status %d", (<-done).ExitStatus()))
		}
		time.Sleep(time.Second)
	}
}

// say prints one line on the console. A failed write is dropped: PID 1
// has no other place to report it.
func say(line string) {
	_, _ = fmt.Fprintln(os.Stdout, "fenice-init: "+line)
}
