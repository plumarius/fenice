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

// shutdownGrace is how long the other processes have to exit after SIGTERM,
// before they get SIGKILL.
const shutdownGrace = 10 * time.Second

// startsShutdown says whether sig shuts the Host down. SIGINT, which the
// kernel sends on Ctrl-Alt-Del, does not. No build tag, so the choice and
// the steps below are tested on the Mac too.
func startsShutdown(sig os.Signal) bool {
	return sig == syscall.SIGTERM || sig == powerButtonSignal
}

// shutdownSteps are the system calls of a shutdown. Each is a field, so a
// test can record their order without stopping the machine it runs on.
type shutdownSteps struct {
	kill    func(syscall.Signal) error // sends the signal to every process but PID 1
	wait    func(time.Duration)        // reaps until no child is left or the time is over
	sync    func()
	unmount func() error // unmounts what fenice-init mounted on disk
	reboot  func() error // powers off; returns only on an error
}

// shutdown writes one line, stops every other process, writes the caches to
// disk, unmounts the disk, and powers off. A failed step gets a line and the
// next step runs anyway: the Host must still power off. When the power off
// itself fails, shutdown returns, and PID 1 goes on reaping, since when PID 1
// exits, the kernel panics.
func (st shutdownSteps) shutdown(sig syscall.Signal, say func(string)) {
	say(fmt.Sprintf("shutdown: signal %d", int(sig)))
	st.killAll(syscall.SIGTERM, say)
	st.wait(shutdownGrace)
	st.killAll(syscall.SIGKILL, say)
	st.sync()
	if err := st.unmount(); err != nil {
		say("error: shutdown: unmount: " + err.Error())
	}
	if err := st.reboot(); err != nil {
		say("error: shutdown: power off: " + err.Error())
	}
}

// killAll sends sig to every other process. ESRCH means that no other
// process is left, which is what the shutdown wants.
func (st shutdownSteps) killAll(sig syscall.Signal, say func(string)) {
	if err := st.kill(sig); err != nil && !errors.Is(err, syscall.ESRCH) {
		say(fmt.Sprintf("error: shutdown: kill signal %d: %v", int(sig), err))
	}
}
