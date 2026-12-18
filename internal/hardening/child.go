package hardening

// The proof child: fenice-init started again, to run one try in a process
// of its own. No build tag; the child itself is in child_linux_amd64.go.

import (
	"errors"
	"fmt"
	"strings"
)

// ChildArg, as the first argument, makes fenice-init a proof child. The
// second argument is the name of the proof.
const ChildArg = "proof-child"

// childUID is the uid and gid of a non-root proof child. Nothing else on the
// Host uses it, because two programs with one uid may signal and trace each
// other. No resolver runs as 65534 (nobody): each VM's resolver (feniced
// dns-worker) has its own uid, 200000 + n (ADR 0013, ADR 0015).
const childUID = 65532

// IsChild reports whether a process with this pid and these arguments is a
// proof child. PID 1 never is: a child exits, and when PID 1 exits the
// kernel panics.
func IsChild(pid int, args []string) bool {
	return pid != 1 && len(args) >= 2 && args[1] == ChildArg
}

// checkStatus checks, in the text of /proc/self/status, that a non-root
// child has dropped every privilege before it runs its try. The child does
// not trust the drop: a TIOCSTI try as root, for example, would type into
// the console.
func checkStatus(status string) error {
	lines := map[string]string{}
	for line := range strings.Lines(status) {
		if key, value, ok := strings.Cut(line, ":"); ok {
			lines[key] = strings.Join(strings.Fields(value), " ")
		}
	}
	ids := fmt.Sprintf("%d %[1]d %[1]d %[1]d", childUID)
	const noCaps = "0000000000000000"
	for _, want := range []struct{ key, value, shown string }{
		{"Uid", ids, ids},
		{"Gid", ids, ids},
		{"Groups", "", "none"},
		{"NoNewPrivs", "1", "1"},
		{"CapInh", noCaps, "0"},
		{"CapPrm", noCaps, "0"},
		{"CapEff", noCaps, "0"},
		{"CapAmb", noCaps, "0"},
	} {
		got, ok := lines[want.key]
		switch {
		case !ok:
			return errors.New("no " + want.key + " line")
		case got != want.value:
			return fmt.Errorf("%s is %s, want %s", want.key, got, want.shown)
		}
	}
	return nil
}
