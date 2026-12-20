// Package lint checks that the repository's golangci-lint config still
// rejects the code it is meant to reject.
package lint

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestGosecRejectsFixture runs the pinned golangci-lint with the
// repository's .golangci.yml on testdata/gosec, which has an http.Server
// without ReadHeaderTimeout, a call to http.ListenAndServe, a zip extraction
// that does not check names, and a tls.Config with InsecureSkipVerify. A
// config edit that drops G112, G114, G305 or G402, or turns gosec off, makes
// this test fail.
//
// golangci-lint reports paths relative to the config file, so the path
// rules of .golangci.yml see the fixture as tests/lint/testdata/gosec/...,
// as they would see any other file of the repository.
func TestGosecRejectsFixture(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	lint := strings.TrimSpace(string(run(t, root, "go", "tool", "-n",
		"-modfile="+filepath.Join(root, "tools/golangci-lint/go.mod"), "golangci-lint")))

	cmd := exec.Command(lint, "run", "-c", filepath.Join(root, ".golangci.yml"), "./...")
	cmd.Dir = filepath.Join(root, "tests/lint/testdata/gosec")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64")
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatalf("golangci-lint: got %v, want exit status 1\n%s", err, out)
	}
	for _, rule := range []string{"G112", "G114", "G305", "G402"} {
		if !bytes.Contains(out, []byte(rule)) {
			t.Errorf("golangci-lint did not report %s\n%s", rule, out)
		}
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
