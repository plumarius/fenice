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

// The fixture database in testdata/db marks strings.ToUpper as vulnerable
// in every Go version (GO-0000-0001), and testdata/module calls it. A
// file:// database is read from disk only, so the tests need no network.
// make vulncheck and make vulncheck-image rely on exit status 3 for a
// finding: a version of govulncheck that exits 0 on a finding fails them.

// TestGovulncheckFindsFixture scans the source of testdata/module, as make
// vulncheck scans fenice.
func TestGovulncheckFindsFixture(t *testing.T) {
	expectFinding(t, "./...")
}

// TestGovulncheckFindsFixtureInBinary scans a binary built from
// testdata/module, as make vulncheck-image scans the binaries of the image.
func TestGovulncheckFindsFixtureInBinary(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "shout")
	build := exec.Command("go", "build", "-o", bin, "./shout")
	build.Dir = "testdata/module"
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	expectFinding(t, "-mode", "binary", bin)
}

// expectFinding runs the pinned govulncheck with args in testdata/module and
// fails the test unless it exits 3 with GO-0000-0001.
func expectFinding(t *testing.T, args ...string) {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	path, err := exec.Command("go", "tool", "-n",
		"-modfile="+filepath.Join(root, "tools/govulncheck/go.mod"), "govulncheck").Output()
	if err != nil {
		t.Fatal(err)
	}

	args = append([]string{"-db", "file://" + filepath.Join(root, "tests/vulncheck/testdata/db")}, args...)
	cmd := exec.Command(string(bytes.TrimSpace(path)), args...)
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
