//go:build linux

// Command fenice-init is the Host's /init, PID 1. It runs the boot without a
// shell (PLAN.md, must have 1; ADR 0008) and never exits: when PID 1 exits,
// the kernel panics. It writes its lines to the console, the serial port.
package main

import (
	"fmt"
	"os"

	"github.com/plumarius/fenice/internal/boot"
	"github.com/plumarius/fenice/internal/version"
)

func main() {
	signals := boot.CatchSignals()
	say("starting " + version.String("fenice-init"))
	if err := boot.MountAll(boot.BaseMounts); err != nil {
		say("error: " + err.Error())
	} else {
		say("started")
	}
	signals.ReapForever()
}

func say(line string) {
	fmt.Fprintln(os.Stdout, "fenice-init: "+line)
}
