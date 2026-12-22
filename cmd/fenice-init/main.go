//go:build linux && amd64

// Command fenice-init is the Host's /init, PID 1. It runs the boot without a
// shell (PLAN.md, must have 1; ADR 0008) and never exits: when PID 1 exits,
// the kernel panics. It writes its lines to the console, the serial port, and
// in stage 2 mirrors structured operational logs to /run/fenice/init.ndjson
// and the Health snapshot to /run/fenice/health.json (ADR 0023).
//
// It runs in two stages. Stage 1, started by the kernel on rootfs, raises
// the clock to the floor, moves the system to a tmpfs, and runs /init again
// with the argument "stage2". Stage 2 mounts the kernel file systems, writes
// the hardening sysctls, tries what the hardening forbids (internal/
// hardening), brings up the uplink with DHCP, starts SNTP once the uplink
// has an address, and keeps running until SIGTERM or the power button's
// signal powers the Host off, or signal 39 restarts it (internal/boot).
// When every check has a result, it prints the health line, such as
// "fenice: HEALTHY root=tmpfs ...", or
// "fenice: FAILED ..." with the checks that failed. Each line ends with the
// time since the kernel started, such as "up=2.41s" (#156).
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/plumarius/fenice/internal/boot"
	"github.com/plumarius/fenice/internal/hardening"
	"github.com/plumarius/fenice/internal/oplog"
	"github.com/plumarius/fenice/internal/version"
)

const stage2Arg = "stage2"

// gettyPort is set only in debug builds (os/configs/debug.fragment), with
// -X main.gettyPort=ttyS0. Then fenice-init runs a login prompt on that
// port. A normal build has no getty (PLAN.md, must have 1).
var gettyPort string

// ringLogger writes stage 2 operational logs to /run/fenice/init.ndjson
// (ADR 0023). It is nil in stage 1, which stays console-only because
// switch_root replaces the root filesystem.
var ringLogger atomic.Pointer[slog.Logger]

// uplinkDeadline is how long the uplink has to get an address before the
// health line fails it. fenice-init keeps trying after it.
const uplinkDeadline = 30 * time.Second

// hardeningDeadline makes sure the health line prints even when a proof
// hangs. Each proof child has its own, shorter timeout.
const hardeningDeadline = 60 * time.Second

// clocksourceDeadline is how long PID 1 waits for Linux's temporary
// "tsc-early" refined calibration to settle to "tsc" or a fallback.
const clocksourceDeadline = 5 * time.Second

func main() {
	// A proof child is fenice-init started again by PID 1 (internal/hardening).
	// It runs one try and exits, before any step of PID 1.
	if hardening.IsChild(os.Getpid(), os.Args) {
		os.Exit(hardening.ChildMain(os.Args[2:]))
	}
	// A crash prints every goroutine on the console, not only the one that
	// failed.
	debug.SetTraceback("all")
	// Files that PID 1 and its children make are not readable by other
	// users unless a program asks for it.
	syscall.Umask(0o027)
	signals := boot.CatchSignals()
	// The checks of the health line, in its order.
	health := boot.NewHealth(func(line string) { _, _ = fmt.Fprintln(os.Stdout, boot.WithUptime(line, boot.Uptime())) },
		"root", "cgroup2", "sysctl", "hardening", "uplink", "ipv6", "clock", "kvm", "hypervisor", "ucode", "clocksource")
	if len(os.Args) > 1 && os.Args[1] == stage2Arg {
		stage2(signals, health)
	}
	say("starting " + version.String("fenice-init"))
	// After a panic here, stage 2 runs in this process, and the health line
	// fails the root, which is still rootfs. The stack shows the panic.
	health.Guard("stage 1", func() {
		// First, so that the files SwitchRoot copies and every later step
		// see a clock that is not in the past.
		raiseClock()
		if err := boot.SwitchRoot(say); err != nil {
			say("error: switch root: " + err.Error())
			return
		}
		// execve keeps PID 1 and frees the old /init. No child exists yet,
		// so nothing is lost.
		err := syscall.Exec("/init", []string{"/init", stage2Arg}, os.Environ())
		say("error: exec /init: " + err.Error())
	})
	stage2(signals, health) // after a failure, in this process; the health line shows it
}

// stage2 runs the checks of the health line, starts the long-running steps,
// and never returns. Everything runs under a guard of the health line, since
// a panic in PID 1 would panic the kernel: a check that panics fails, and the
// boot goes on, so the Host stays reachable (#506). A guard covers only the
// goroutine it runs in.
func stage2(signals *boot.Signals, health *boot.Health) {
	reaper := boot.NewReaper()
	checkMounts(health)
	health.Guard("clock", func() { checkClock(health) })
	health.Guard("kvm", func() { checkKVM(health) })
	underHypervisor := false
	health.GuardChecks([]string{"hypervisor", "ucode"}, func() { underHypervisor = checkCPU(health) })
	// KVM's PTP clock (KVM_HC_CLOCK_PAIRING) exposes /dev/ptp0 to guests only
	// when the Host uses tsc (#362). Under a hypervisor the value is only
	// reported. Run in a goroutine so a brief "tsc-early" calibration settles
	// in parallel with hardening and DHCP.
	go health.Guard("clocksource", func() {
		cs, err := boot.WaitClocksource(boot.CurrentClocksourcePath, underHypervisor, clocksourceDeadline, 100*time.Millisecond)
		health.Set("clocksource", cs, err)
	})

	// After the sysctls, which some proofs test. In a goroutine: a proof
	// child gives its exit status only to ReapForever, at the end.
	go health.Guard("hardening", func() { proveHardening(health, reaper) })
	time.AfterFunc(hardeningDeadline, func() {
		health.Guard("hardening", func() {
			health.FailIfPending("hardening", fmt.Errorf("no result after %v", hardeningDeadline))
		})
	})

	if gettyPort != "" {
		go health.Supervise("getty", func() { keepGetty(reaper, gettyPort) })
	}
	// A restarted KeepUplink calls back again, so the Once keeps it to
	// one SNTP loop. Their lines name addresses: the console shows them, and
	// the oplog handler replaces them in init.ndjson (ADR 0023).
	var clockOnce sync.Once
	go health.Supervise("uplink", func() {
		boot.KeepUplink(say, func(ifname string) {
			health.Set("uplink", ifname, nil)
			// The kernel adds IPv6 addresses only to an interface that is
			// up, so this is the first moment the check means something.
			checkIPv6(health)
			clockOnce.Do(func() {
				// "sntp" is not a check: clock=ok means the floor holds,
				// and a restarted loop does not change that.
				go health.Supervise("sntp", func() { boot.KeepClock(version.Floor(), say) })
			})
		})
	})
	time.AfterFunc(uplinkDeadline, func() {
		health.Guard("ipv6", func() {
			health.FailIfPending("uplink", fmt.Errorf("no address after %v", uplinkDeadline))
			// Without an uplink the check above never ran. The line needs a
			// result to print the failure.
			checkIPv6(health)
		})
	})
	// ReapForever never returns, so after a panic it starts again.
	health.Supervise("reaper", func() { signals.ReapForever(reaper, say) })
}

// checkMounts mounts the kernel file systems, writes the sysctls, opens the
// stage 2 operational log ring and health.json handoff on tmpfs, and checks
// that the root is the tmpfs and that cgroup2 is mounted. Each step has its
// own guard, so a panic in one does not skip the next.
func checkMounts(health *boot.Health) {
	mounts := []string{"root", "cgroup2"}
	mountPanicked := health.GuardChecks(mounts, func() {
		if err := boot.MountAll(boot.BaseMounts); err != nil {
			say("error: " + err.Error())
		}
	})
	// Right after /proc is mounted: before the getty, the uplink and any
	// other program.
	health.Guard("sysctl", func() { writeSysctls(health) })
	health.Guard("console", func() {
		if err := boot.ReopenConsole(); err != nil {
			say("error: console: " + err.Error())
		}
	})
	health.Guard("oplog", func() { setupStage2Logging(health) })
	health.Guard("fpdt", sayFirmwareTimes)
	if !mountPanicked { // else its result would hide the panic
		health.GuardChecks(mounts, func() { checkRoot(health) })
	}
}

// checkRoot reports whether the root is the tmpfs and cgroup2 is mounted.
func checkRoot(health *boot.Health) {
	root, cgroup2, rootLine, err := boot.MountState()
	if err != nil {
		health.Set("root", "", fmt.Errorf("mount table: %w", err))
		health.Set("cgroup2", "", fmt.Errorf("mount table: %w", err))
		return
	}
	say("root mount: " + rootLine)
	var rootErr, cgroupErr error
	if root != "tmpfs" {
		rootErr = fmt.Errorf("the root is %s, not tmpfs", root)
	}
	if !cgroup2 {
		cgroupErr = errors.New("not mounted")
	}
	health.Set("root", root, rootErr)
	health.Set("cgroup2", "ok", cgroupErr)
}

// checkClock reports whether the clock is at the floor or later.
func checkClock(health *boot.Health) {
	if floor := version.Floor(); time.Now().Before(floor) {
		health.Set("clock", "", fmt.Errorf("before the floor %s", floor.UTC().Format(time.RFC3339)))
		return
	}
	health.Set("clock", "ok", nil)
}

// checkKVM reports whether KVM works. kvm=no is not a failure: QEMU on the
// Mac has no KVM.
func checkKVM(health *boot.Health) {
	kvm := "yes"
	if err := boot.CheckKVM(); err != nil {
		say("kvm: " + err.Error())
		kvm = "no"
	}
	health.Set("kvm", kvm, nil)
}

// checkCPU reports the hypervisor and the microcode revision, and returns
// whether the Host runs under a hypervisor.
//
// hypervisor=yes is not a failure: make test and the test VM run the Host as
// a guest. It says that the side-channel controls depend on the outer
// hypervisor, so a Host on the laptop must say no. ucode=none is not a
// failure yet; milestone 7 compares it with the revision the image carries.
// A failed read gives hypervisor=no and ucode=none.
func checkCPU(health *boot.Health) bool {
	cpuinfo, _ := os.ReadFile("/proc/cpuinfo")
	underHypervisor := boot.UnderHypervisor(string(cpuinfo))
	hypervisor := "no"
	if underHypervisor {
		hypervisor = "yes"
	}
	health.Set("hypervisor", hypervisor, nil)
	health.Set("ucode", boot.UcodeRevision(string(cpuinfo)), nil)
	return underHypervisor
}

// setupStage2Logging opens /run/fenice/init.ndjson (512 KiB rotating ring) and
// wires /run/fenice/health.json atomic snapshots on tmpfs (ADR 0023). Any error
// is logged to the console and never stops PID 1.
func setupStage2Logging(health *boot.Health) {
	ring, err := oplog.OpenRingFile(oplog.InitLogPath, oplog.DefaultRingSegmentBytes)
	if err != nil {
		say("error: oplog: " + err.Error())
	} else {
		// Strict stays off in PID 1, so a key that is not allowed is redacted
		// and can never panic the kernel.
		jsonHandler := oplog.NewHandler(ring, &oplog.Options{Uptime: boot.Uptime}).
			WithAttrs([]slog.Attr{oplog.Component("init"), oplog.BootID(oplog.ReadBootID())})
		// A full tmpfs loses records; the next good write reports how many.
		jsonHandler = oplog.ReportDrops(jsonHandler, ring.Dropped)
		ringLogger.Store(slog.New(jsonHandler))
		say("oplog: " + oplog.InitLogPath)
	}

	var lastLine string
	var lastJSON []byte
	health.OnChange(func(snap boot.HealthSnapshot) {
		// A restarted check can set the same result again: skip the rewrite
		// when health.json would not change.
		if b, err := json.Marshal(snap); err == nil && !bytes.Equal(b, lastJSON) {
			if err := oplog.AtomicWriteFile(oplog.HealthPath, append(b, '\n'), 0o640); err != nil {
				say("error: health.json: " + err.Error())
			} else {
				lastJSON = b
			}
		}
		if snap.Line != "" && snap.Line != lastLine {
			lastLine = snap.Line
			if l := ringLogger.Load(); l != nil {
				l.LogAttrs(context.Background(), slog.LevelInfo, "health",
					slog.Bool("healthy", snap.Healthy), slog.String("line", snap.Line))
			}
		}
	})
}

// writeSysctls writes the table of hardening sysctls. Each failure gets its
// own line, and the health line names every failed sysctl.
func writeSysctls(health *boot.Health) {
	errs := boot.WriteSysctls("/proc/sys", boot.Sysctls)
	if len(errs) == 0 {
		say(fmt.Sprintf("sysctl: %d set", len(boot.Sysctls)))
		health.Set("sysctl", "ok", nil)
		return
	}
	msgs := make([]string, len(errs))
	for i, err := range errs {
		say("error: sysctl: " + err.Error())
		msgs[i] = err.Error()
	}
	health.Set("sysctl", "", errors.New(strings.Join(msgs, ", ")))
}

// proveHardening runs every proof of internal/hardening. Each failure gets
// its own line, and the health line names every failed proof.
func proveHardening(health *boot.Health, reaper *boot.Reaper) {
	// The kernel prints a line for each crash try that it kills, such as
	// "traps: exe[61] general protection fault", and an audit line with
	// type=1326 and sig=31 for the seccomp try.
	say(fmt.Sprintf("hardening: %d proofs; kernel lines about a fault, lockdown, ptrace or seccomp in exe or fenice-proof are expected", len(hardening.Proofs)))
	failures := hardening.Run(reaper)
	if len(failures) == 0 {
		say("hardening: every proof holds")
		health.SetProofs(len(hardening.Proofs), nil)
		health.Set("hardening", "ok", nil)
		return
	}
	msgs := make([]string, len(failures))
	for i, f := range failures {
		say("error: hardening: " + f.Error())
		msgs[i] = f.Error()
	}
	health.SetProofs(len(hardening.Proofs), msgs)
	health.Set("hardening", "", errors.New(strings.Join(msgs, ", ")))
}

// checkIPv6 reports ipv6=off when no interface has an IPv6 address. The
// built-in command line has ipv6.disable_ipv6=1, and the sysctl table adds
// a second layer.
func checkIPv6(health *boot.Health) {
	// One line per address.
	b, err := os.ReadFile("/proc/net/if_inet6")
	n := strings.Count(string(b), "\n")
	switch {
	case err != nil:
		health.Set("ipv6", "", err)
	case n > 0:
		health.Set("ipv6", "", fmt.Errorf("%d addresses in /proc/net/if_inet6", n))
	default:
		health.Set("ipv6", "off", nil)
	}
}

// sayFirmwareTimes prints the firmware's own record of the boot, when the
// firmware has one (CONFIG_ACPI_FPDT). It needs /sys.
func sayFirmwareTimes() {
	line, err := boot.FirmwareTimes(os.DirFS(boot.FPDTBootDir))
	switch {
	case err != nil:
		say("error: fpdt: " + err.Error())
	case line != "":
		say(line)
	}
}

// raiseClock sets the clock to the floor when it is earlier, and says what
// it found.
func raiseClock() {
	floor := version.Floor()
	was, err := boot.RaiseClockToFloor(floor)
	switch {
	case err != nil:
		say("error: clock: " + err.Error())
	case was.Before(floor):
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

// say logs one operational line: to /dev/console in stage 1, and to both
// /dev/console and /run/fenice/init.ndjson in stage 2. A failed write is
// dropped: PID 1 has no other place to report it.
func say(line string) {
	_, _ = fmt.Fprintln(os.Stdout, boot.WithUptime("fenice-init: "+line, boot.Uptime()))
	if l := ringLogger.Load(); l != nil {
		level := slog.LevelInfo
		if strings.HasPrefix(line, "error:") {
			level = slog.LevelError
		}
		l.LogAttrs(context.Background(), level, line)
	}
}
