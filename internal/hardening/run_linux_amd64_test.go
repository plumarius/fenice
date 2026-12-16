package hardening

import "testing"

// TestRunMatchesProofs: every proof in the table has code, and all code
// belongs to a proof in the table.
func TestRunMatchesProofs(t *testing.T) {
	named := map[string]bool{}
	for _, p := range Proofs {
		named[p.Name] = true
		if _, ok := run[p.Name]; !ok {
			t.Errorf("proof %q has no code in run", p.Name)
		}
	}
	for name := range run {
		if !named[name] && !isTestTry(name) {
			t.Errorf("run has code for %q, which is not in Proofs", name)
		}
	}
}

func isTestTry(name string) bool {
	_, ok := testTries[name]
	return ok
}
