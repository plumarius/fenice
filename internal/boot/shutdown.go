package boot

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// powerButtonSignal is the signal that the kernel's tiny power button driver
// sends to PID 1 when the button is pressed: its default,
// CONFIG_ACPI_TINY_POWER_BUTTON_SIGNAL=38, which glibc and systemd call
// SIGRTMIN+4.
const powerButtonSignal = syscall.Signal(38)

// restartSignal asks PID 1 for an orderly restart. It is SIGRTMIN+5, the
// signal systemd uses for "reboot", next to SIGRTMIN+4 for "power off".
const restartSignal = syscall.Signal(39)

// shutdownGrace is how long the other processes have to exit after SIGTERM,
// before they get SIGKILL.
const shutdownGrace = 10 * time.Second

// shutdownCommand is the last call of a shutdown.
type shutdownCommand int

const (
	powerOff shutdownCommand = iota + 1
	restart
)

func (c shutdownCommand) String() string {
	switch c {
	case powerOff:
		return "power off"
	case restart:
		return "restart"
	}
	return fmt.Sprintf("shutdownCommand(%d)", int(c))
}

// shutdownFor says whether sig shuts the Host down, and how it ends. SIGINT,
// which the kernel sends on Ctrl-Alt-Del, starts nothing, unlike in
// systemd: a person at the keyboard must not restart the Host, for example
// during an update. No build tag, so the choice and the steps below are
// tested on the Mac too.
func shutdownFor(sig os.Signal) (shutdownCommand, bool) {
	switch sig {
	case syscall.SIGTERM, powerButtonSignal:
		return powerOff, true
	case restartSignal:
		return restart, true
	}
	return 0, false
}

// handleSignal acts on a signal to PID 1 other than SIGCHLD. A shutdown
// signal starts a shutdown. The first request wins: signals that arrived
// in queued during the shutdown are dropped when it returns, and a shutdown
// signal among them gets a line. A request that arrives after a failed
// power off or restart starts a new shutdown, since another try can only
// help. SIGINT gets a line: it shows a person at the keyboard that
// Ctrl-Alt-Del arrived. Go cannot tell it from a kill -INT 1. Every other
// signal is dropped, such as the runtime's SIGURG.
func handleSignal(sig os.Signal, st shutdownSteps, queued <-chan os.Signal, say func(string)) {
	if cmd, ok := shutdownFor(sig); ok {
		st.shutdown(sig.(syscall.Signal), cmd, say)
		dropQueued(queued, say)
		return
	}
	if sig == syscall.SIGINT {
		say("SIGINT (Ctrl-Alt-Del?) ignored")
	}
}

// dropQueued takes every signal out of queued without waiting.
func dropQueued(queued <-chan os.Signal, say func(string)) {
	for {
		select {
		case sig := <-queued:
			if _, ok := shutdownFor(sig); ok {
				say(fmt.Sprintf("shutdown: signal %d ignored, already shutting down", int(sig.(syscall.Signal))))
			}
		default:
			return
		}
	}
}

// shutdownSteps are the system calls of a shutdown. Each is a field, so a
// test can record their order without stopping the machine it runs on.
type shutdownSteps struct {
	kill    func(syscall.Signal) error // sends the signal to every process but PID 1
	wait    func(time.Duration)        // reaps until no child is left or the time is over
	sync    func()
	unmount func() error                // unmounts what fenice-init mounted on disk
	reboot  func(shutdownCommand) error // powers off or restarts; returns only on an error
}

// shutdown writes one line, stops every other process, writes the caches to
// disk, unmounts the disk, and powers off or restarts, as cmd says. A failed
// step gets a line and the next step runs anyway: the Host must still go
// down. When the last call itself fails, shutdown returns, and PID 1 goes on
// reaping, since when PID 1 exits, the kernel panics.
func (st shutdownSteps) shutdown(sig syscall.Signal, cmd shutdownCommand, say func(string)) {
	say(fmt.Sprintf("shutdown: signal %d, %s", int(sig), cmd))
	st.killAll(syscall.SIGTERM, say)
	st.wait(shutdownGrace)
	st.killAll(syscall.SIGKILL, say)
	st.sync()
	if err := st.unmount(); err != nil {
		say("error: shutdown: unmount: " + err.Error())
	}
	if err := st.reboot(cmd); err != nil {
		say(fmt.Sprintf("error: shutdown: %s: %v", cmd, err))
	}
}

// killAll sends sig to every other process. ESRCH means that no other
// process is left, which is what the shutdown wants.
func (st shutdownSteps) killAll(sig syscall.Signal, say func(string)) {
	if err := st.kill(sig); err != nil && !errors.Is(err, syscall.ESRCH) {
		say(fmt.Sprintf("error: shutdown: kill signal %d: %v", int(sig), err))
	}
}
