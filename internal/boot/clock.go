//go:build linux

package boot

// Setting the clock: the floor at boot, then SNTP (decision 25). The
// design and its sources are in docs/research/clock-floor-and-sntp.md.
//
// M01 never marks the clock as synchronized (STA_UNSYNC stays set) and never
// writes the RTC: plain SNTP is not authenticated, so feniced must not
// trust it later. chrony with NTS will do both.

import (
	"context"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// timeServer is the Host's SNTP server: Cloudflare's anycast service. The
// NTP Pool asks products not to use pool.ntp.org without a vendor zone.
const timeServer = "time.cloudflare.com"

// adjtimex modes, from include/uapi/linux/timex.h; Go's syscall package
// does not have them.
const (
	adjSetOffset        = 0x0100 // add Time to the clock
	adjNano             = 0x2000 // Time.Usec holds nanoseconds
	adjOffsetSingleshot = 0x8001 // slew by Offset microseconds, as adjtime() does
)

// RaiseClockToFloor sets the clock to floor when it is earlier. It never
// moves the clock back. It returns the clock as it was.
func RaiseClockToFloor(floor time.Time) (time.Time, error) {
	was := time.Now()
	if !was.Before(floor) {
		return was, nil
	}
	tv := syscall.NsecToTimeval(floor.UnixNano())
	return was, syscall.Settimeofday(&tv)
}

// KeepClock sets the clock from SNTP, and again every 12 hours. It never
// returns. It needs the uplink's address and DNS servers.
//
// Each round asks up to three addresses of timeServer at once. After a
// failure it waits 64 s, then twice as long each time, up to 1 hour. A
// server that sends a kiss-o'-death DENY or RSTR is not asked again.
func KeepClock(floor time.Time, say func(string)) {
	say("clock: sntp started server=" + timeServer)
	denied := map[netip.Addr]bool{}
	wait := 64 * time.Second
	for {
		if err := syncClock(floor, denied, say); err != nil {
			say(fmt.Sprintf("clock: sntp: %v; trying again in %v", err, wait))
			time.Sleep(wait)
			wait = min(2*wait, time.Hour)
			continue
		}
		wait = 64 * time.Second
		// A random part, so that Hosts do not all ask at the same time.
		time.Sleep(12*time.Hour + mrand.N(time.Hour))
	}
}

// syncClock runs one round: resolve, ask, combine, set.
func syncClock(floor time.Time, denied map[netip.Addr]bool, say func(string)) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", timeServer)
	if err != nil {
		return err
	}
	addrs = slices.DeleteFunc(addrs, func(a netip.Addr) bool { return denied[a] })
	addrs = addrs[:min(len(addrs), 3)]

	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		samples []sntpSample
		errs    []string
	)
	for _, a := range addrs {
		wg.Go(func() {
			var s sntpSample
			err := func() (err error) {
				// A panic here would kill PID 1: the caller's guard does
				// not reach into this goroutine.
				defer func() {
					if r := recover(); r != nil {
						err = fmt.Errorf("panic: %v", r)
					}
				}()
				s, err = sntpQuery(netip.AddrPortFrom(a, 123), floor, 2*time.Second)
				return err
			}()
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				var kiss kissError
				if errors.As(err, &kiss) && kiss.stop() {
					denied[a] = true
				}
				errs = append(errs, fmt.Sprintf("%v: %v", a, err))
				return
			}
			samples = append(samples, s)
		})
	}
	wg.Wait()
	offset, err := combineOffsets(samples)
	if err != nil {
		if len(errs) > 0 {
			return fmt.Errorf("%w (%s)", err, strings.Join(errs, "; "))
		}
		return err
	}
	was := time.Now()
	how, err := adjustClock(offset)
	if err != nil {
		return err
	}
	say(fmt.Sprintf("clock: sntp answers=%d/%d offset=%v %s was=%s now=%s",
		len(samples), len(addrs), offset, how,
		was.UTC().Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339)))
	return nil
}

// adjustClock adds offset to the clock. From 0.5 s on it steps: the kernel
// adds the offset under its lock, so no time is lost between our
// measurement and the call. A smaller offset is slewed, at most 0.5 ms per
// second, so the clock never jumps for it.
func adjustClock(offset time.Duration) (string, error) {
	if offset > -500*time.Millisecond && offset < 500*time.Millisecond {
		tx := syscall.Timex{Modes: adjOffsetSingleshot, Offset: offset.Microseconds()}
		_, err := syscall.Adjtimex(&tx)
		return "slewed", err
	}
	sec, nsec := int64(offset/time.Second), int64(offset%time.Second)
	if nsec < 0 { // the kernel wants -0.3 s as -1 s + 0.7 s
		sec--
		nsec += int64(time.Second)
	}
	tx := syscall.Timex{Modes: adjSetOffset | adjNano}
	tx.Time.Sec, tx.Time.Usec = sec, nsec
	_, err := syscall.Adjtimex(&tx)
	return "stepped", err
}
