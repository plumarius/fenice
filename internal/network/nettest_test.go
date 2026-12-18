package network

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// netTestScript is the test that proves each rule with two running VMs
// (#316). It runs by hand on the Proxmox test VM, not in CI, so this
// file is what keeps it in step with the templates.
const netTestScript = "../../tests/jail/net-test.sh"

// notInNetTest lists the drop counters that net-test.sh does not read,
// each with the reason or the issue that adds its check. A new drop rule
// gets a named counter (TestEveryDropIsCounted), and then either a check
// in net-test.sh or a line here.
var notInNetTest = map[string]string{
	"frag_from_vm":       "#420: the oversized and UFO frames from the TAP",
	"syn_on_established": "#420: the reconnect after the server resets a flow",
	"icmp_redirect":      "#420: a redirect from the uplink that quotes a guest's flow",
	"spoof_from_guest":   "a second layer: rp_filter=1 on tap0 drops a spoofed source first, in the routing step; net-test.sh checks the outcome and prints the counter",
	"spoof_to_local":     "a second layer, as spoof_from_guest",
}

// A per-VM counter, such as vm3_rate. net-test.sh reads VM 1's.
var perVM = regexp.MustCompile(`^vm[0-9]+_(.+)$`)

// TestEveryDropHasANetTest: each drop counter of the templates is read by
// a check (a line that starts with "check") of net-test.sh, through its helpers "counter fenice NAME" (the
// root table) or "ns_counter N NAME" (a VM namespace's table), or it is
// in notInNetTest. So a new drop rule cannot go in without a test or a
// written reason, and an entry of notInNetTest goes when its check comes.
func TestEveryDropHasANetTest(t *testing.T) {
	raw, err := os.ReadFile(netTestScript)
	if err != nil {
		t.Fatal(err)
	}
	// Only a check counts: an info line that prints a counter tests
	// nothing. A check may go on over lines ending in a backslash.
	var checks []byte
	for _, l := range strings.Split(strings.ReplaceAll(string(raw), "\\\n", " "), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "check ") {
			checks = append(checks, l+"\n"...)
		}
	}
	var names []string
	for _, text := range rendered(t) {
		for _, l := range rawStatements(text) {
			if m := counterDecl.FindStringSubmatch(l); m != nil {
				names = append(names, m[1])
			}
		}
	}
	sort.Strings(names)
	if len(names) < 20 {
		t.Fatalf("found %d drop counters in the templates; want 20 or more: %v", len(names), names)
	}
	seen := map[string]bool{}
	for _, name := range names {
		read := regexp.QuoteMeta(name)
		if m := perVM.FindStringSubmatch(name); m != nil {
			name = "vmN_" + m[1]
			read = "vm1_" + regexp.QuoteMeta(m[1])
		}
		seen[name] = true
		tested := regexp.MustCompile(`(counter fenice|ns_counter [0-9]+) ` + read + `\b`).Match(checks)
		reason, excused := notInNetTest[name]
		switch {
		case tested && excused:
			t.Errorf("%s: net-test.sh reads it now, so remove it from notInNetTest (%q)", name, reason)
		case !tested && !excused:
			t.Errorf("%s: no check of net-test.sh reads this drop counter: add one, or add it to notInNetTest with the reason", name)
		}
	}
	for name := range notInNetTest {
		if !seen[name] {
			t.Errorf("notInNetTest names %s, which is no drop counter of the templates", name)
		}
	}
}
