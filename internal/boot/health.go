package boot

// The health line: one line on the serial console that says whether the
// boot worked, for make test and the milestone check (#44). This file has
// no build tag, so its tests also run on the Mac. The research behind it is
// docs/research/health-line.md.

import (
	"fmt"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

// Health holds the result of each boot check. Goroutines set results, so a
// mutex guards them: concurrent map writes would kill PID 1, and recover
// cannot stop that.
type Health struct {
	mu      sync.Mutex
	names   []string // in the order of the line
	results map[string]checkResult
	print   func(string)
	printed string // the last line printed
}

type checkResult struct {
	value string
	err   error
}

// NewHealth makes the checks of the health line, in its order. print
// writes one line to the console.
func NewHealth(print func(string), names ...string) *Health {
	return &Health{names: names, results: map[string]checkResult{}, print: print}
}

// Set records the result of check name: a value, or an error when the check
// failed. Once every check has a result, it prints the health line, and
// again each time the line changes:
//
//	fenice: HEALTHY root=tmpfs cgroup2=ok uplink=eth0 clock=ok kvm=no ucode=none
//	fenice: FAILED uplink: no address after 30s
func (h *Health) Set(name, value string, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.results[name] = checkResult{value, err}
	h.printLine()
}

// FailIfPending fails check name with err, unless it has a result already.
func (h *Health) FailIfPending(name string, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.results[name]; !ok {
		h.results[name] = checkResult{err: err}
		h.printLine()
	}
}

func (h *Health) printLine() {
	var ok, failed []string
	for _, name := range h.names {
		r, done := h.results[name]
		switch {
		case !done:
			return
		case r.err != nil:
			failed = append(failed, name+": "+r.err.Error())
		default:
			ok = append(ok, name+"="+r.value)
		}
	}
	line := "fenice: HEALTHY " + strings.Join(ok, " ")
	if len(failed) > 0 {
		line = "fenice: FAILED " + strings.Join(failed, "; ")
	}
	if line != h.printed {
		h.print(line)
		h.printed = line
	}
}

// Guard runs f. A panic in f goes to the console with its stack, instead of
// killing PID 1, and fails the checks names. A name that is not a check of
// the health line, such as "getty", only labels the stack. It reports
// whether f panicked. It covers only f's own goroutine.
func (h *Health) Guard(f func(), names ...string) (panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			h.print(fmt.Sprintf("fenice-init: %s: panic: %v\n%s", strings.Join(names, ", "), r, debug.Stack()))
			for _, name := range names {
				h.Set(name, "", fmt.Errorf("panic: %v", r))
			}
			panicked = true
		}
	}()
	f()
	return false
}

// Supervise runs f, and again after each panic, waiting 1 s, then twice as
// long each time up to 1 minute. It returns when f returns.
func (h *Health) Supervise(name string, f func()) {
	for wait := time.Second; h.Guard(f, name); wait = min(2*wait, time.Minute) {
		time.Sleep(wait)
	}
}
