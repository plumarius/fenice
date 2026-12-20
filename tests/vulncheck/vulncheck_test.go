// Package vulncheck checks that the pinned govulncheck fails on a known
// vulnerability that the code can reach.
package vulncheck

import (
	"bytes"
	"errors"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestGovulncheckFindsFixture runs the pinned govulncheck on
// testdata/module against the fixture database in testdata/db, which marks
// strings.ToUpper as vulnerable in every Go version (GO-0000-0001). A
// file:// database is read from disk only, so the test needs no network.
// make vulncheck relies on exit status 3 for a finding: a version of
// govulncheck that exits 0 on a finding fails this test.
func TestGovulncheckFindsFixture(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	path, err := exec.Command("go", "tool", "-n",
		"-modfile="+filepath.Join(root, "tools/govulncheck/go.mod"), "govulncheck").Output()
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(string(bytes.TrimSpace(path)),
		"-db", "file://"+filepath.Join(root, "tests/vulncheck/testdata/db"), "./...")
	cmd.Dir = filepath.Join(root, "tests/vulncheck/testdata/module")
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 3 {
		t.Fatalf("govulncheck: got %v, want exit status 3\n%s", err, out)
	}
	if !bytes.Contains(out, []byte("Vulnerability #1: GO-0000-0001")) {
		t.Errorf("govulncheck did not report GO-0000-0001\n%s", out)
	}
}
