// Package vulncheck checks that the pinned govulncheck fails on a known
// vulnerability that the code can reach.
package vulncheck

import (
	"bytes"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestGovulncheckFindsFixture runs the pinned govulncheck on
// testdata/module against the fixture database in testdata/db, which marks
// strings.ToUpper as vulnerable in every Go version (GO-0000-0001).
// Package calls calls strings.ToUpper; package nocalls only imports strings.
//
// A file:// database is read from disk only, so the test needs no network.
// govulncheck exits with status 3 when the code calls a vulnerable function,
// and with 0 when it does not. make vulncheck relies on that status: a
// version of govulncheck that exits 0 on a finding fails this test.
func TestGovulncheckFindsFixture(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	vulncheck := strings.TrimSpace(string(run(t, root, "go", "tool", "-n",
		"-modfile="+filepath.Join(root, "tools/govulncheck/go.mod"), "govulncheck")))
	db := "file://" + filepath.Join(root, "tests/vulncheck/testdata/db")
	module := filepath.Join(root, "tests/vulncheck/testdata/module")

	tests := []struct {
		pattern string
		status  int
		found   bool
	}{
		{"./...", 3, true},
		{"./nocalls", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			cmd := exec.Command(vulncheck, "-db", db, tt.pattern)
			cmd.Dir = module
			out, err := cmd.CombinedOutput()
			status := 0
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				status = exit.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if status != tt.status {
				t.Fatalf("govulncheck %s: got exit status %d, want %d\n%s", tt.pattern, status, tt.status, out)
			}
			if found := bytes.Contains(out, []byte("Vulnerability #1: GO-0000-0001")); found != tt.found {
				t.Errorf("govulncheck %s: reported GO-0000-0001 is %v, want %v\n%s", tt.pattern, found, tt.found, out)
			}
		})
	}
}

// run runs name with args in dir and returns its standard output.
func run(t *testing.T, dir, name string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, stderr.String())
	}
	return out
}
