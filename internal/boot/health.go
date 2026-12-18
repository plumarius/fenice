package boot

// The health line: one line on the serial console that says whether the
// boot worked, for make test and the milestone check (#44). This file has
// no build tag, so its tests also run on the Mac. The research behind it is
// docs/research/health-line.md.

import (
	"fmt"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"
)

// CheckStatus is one check in a HealthSnapshot.
type CheckStatus struct {
	Name  string `json:"name"`
	Done  bool   `json:"done"`
	Value string `json:"value,omitempty"`
	Error string `json:"error,omitempty"`
}

// ProofSummary records the hardening Proof pass/fail totals for health.json.
type ProofSummary struct {
	Total  int      `json:"total"`
	Failed []string `json:"failed,omitempty"`
}

// HealthSnapshot is the structured form of the Health line written to
// /run/fenice/health.json for feniced and fenice bugreport (ADR 0023).
type HealthSnapshot struct {
	Healthy bool          `json:"healthy"`
	Pending bool          `json:"pending"`
	Line    string        `json:"line,omitempty"`
	Checks  []CheckStatus `json:"checks"`
	Proofs  *ProofSummary `json:"proofs,omitempty"`
}

// Health holds the result of each boot check. Goroutines set results, so a
// mutex guards them: concurrent map writes would kill PID 1, and recover
// cannot stop that. External I/O callbacks (print and onChange) and printed-
// line deduplication run under emitMu after releasing mu, so slow console or
// file writes never stall state updates or Snapshot calls, and the console
// always finishes on the newest Health line.
type Health struct {
	mu       sync.Mutex
	names    []string // in the order of the line
	results  map[string]checkResult
	proofs   *ProofSummary
	print    func(string)
	onChange func(HealthSnapshot)

	emitMu  sync.Mutex
	printed string // guarded by emitMu so console output is strictly monotonic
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

// OnChange registers fn to run whenever the Health state changes (or proofs
// are recorded) and immediately flushes the current snapshot when fn != nil.
func (h *Health) OnChange(fn func(HealthSnapshot)) {
	h.mu.Lock()
	h.onChange = fn
	h.mu.Unlock()
	if fn != nil {
		h.emit()
	}
}

// Snapshot returns an immutable copy of the current Health state.
func (h *Health) Snapshot() HealthSnapshot {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.snapshotLocked()
}

// SetProofs records the hardening Proof totals and any failure strings for
// health.json, without changing the console Health line format.
func (h *Health) SetProofs(total int, failed []string) {
	h.mu.Lock()
	h.proofs = &ProofSummary{
		Total:  total,
		Failed: slices.Clone(failed),
	}
	h.mu.Unlock()
	h.emit()
}

// Set records the result of check name: a value, or an error when the check
// failed. Once every check has a result, it prints the health line, and
// again each time the line changes:
//
//	fenice: HEALTHY root=tmpfs cgroup2=ok sysctl=ok hardening=ok uplink=eth0 ipv6=off clock=ok kvm=no hypervisor=yes ucode=none
//	fenice: FAILED uplink: no address after 30s
func (h *Health) Set(name, value string, err error) {
	h.mu.Lock()
	h.results[name] = checkResult{value, err}
	h.mu.Unlock()
	h.emit()
}

// FailIfPending fails check name with err, unless it has a result already.
func (h *Health) FailIfPending(name string, err error) {
	h.mu.Lock()
	if _, ok := h.results[name]; ok {
		h.mu.Unlock()
		return
	}
	h.results[name] = checkResult{err: err}
	h.mu.Unlock()
	h.emit()
}

func (h *Health) formatLineLocked() (line string, pending, healthy bool) {
	var ok, failed []string
	for _, name := range h.names {
		r, done := h.results[name]
		switch {
		case !done:
			return "", true, false
		case r.err != nil:
			failed = append(failed, name+": "+r.err.Error())
		default:
			ok = append(ok, name+"="+r.value)
		}
	}
	if len(failed) > 0 {
		return "fenice: FAILED " + strings.Join(failed, "; "), false, false
	}
	return "fenice: HEALTHY " + strings.Join(ok, " "), false, true
}

func (h *Health) snapshotLocked() HealthSnapshot {
	line, pending, healthy := h.formatLineLocked()
	checks := make([]CheckStatus, len(h.names))
	for i, name := range h.names {
		r, done := h.results[name]
		cs := CheckStatus{Name: name, Done: done, Value: r.value}
		if r.err != nil {
			cs.Error = r.err.Error()
		}
		checks[i] = cs
	}
	var proofs *ProofSummary
	if h.proofs != nil {
		p := ProofSummary{
			Total:  h.proofs.Total,
			Failed: slices.Clone(h.proofs.Failed),
		}
		proofs = &p
	}
	return HealthSnapshot{
		Healthy: healthy,
		Pending: pending,
		Line:    line,
		Checks:  checks,
		Proofs:  proofs,
	}
}

// emit reads the freshest state under h.mu and deduplicates/prints under
// h.emitMu (outside h.mu), ensuring concurrent updates never print an older
// Health line after a newer one.
func (h *Health) emit() {
	h.emitMu.Lock()
	defer h.emitMu.Unlock()

	h.mu.Lock()
	onChange := h.onChange
	var snap HealthSnapshot
	if onChange != nil {
		snap = h.snapshotLocked()
	} else {
		// Without a listener only the line is needed.
		snap.Line, _, _ = h.formatLineLocked()
	}
	h.mu.Unlock()

	// formatLineLocked returns "" exactly while a check is pending.
	if snap.Line != "" && snap.Line != h.printed {
		h.printed = snap.Line
		if h.print != nil {
			h.print(snap.Line)
		}
	}
	if onChange != nil {
		onChange(snap)
	}
}

func (h *Health) emitRaw(line string) {
	h.emitMu.Lock()
	defer h.emitMu.Unlock()
	if h.print != nil {
		h.print(line)
	}
}

// Guard runs f. A panic in f goes to the console with its stack, instead of
// killing PID 1, and fails check name. A name that is not a check of the
// health line, such as "getty", only labels the stack. It reports whether f
// panicked. It covers only f's own goroutine.
func (h *Health) Guard(name string, f func()) (panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			h.emitRaw(fmt.Sprintf("fenice-init: %s: panic: %v\n%s", name, r, debug.Stack()))
			h.Set(name, "", fmt.Errorf("panic: %v", r))
			panicked = true
		}
	}()
	f()
	return false
}

// Supervise runs f, and again after each panic, waiting 1 s, then twice as
// long each time up to 1 minute. It returns when f returns.
func (h *Health) Supervise(name string, f func()) {
	for wait := time.Second; h.Guard(name, f); wait = min(2*wait, time.Minute) {
		time.Sleep(wait)
	}
}
