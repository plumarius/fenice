package main

import (
	"path/filepath"
	"testing"
)

// TestPinsInRealRepository runs every pin reader on this repository, so
// that renaming a pin (FIRECRACKER_VERSION, for example) fails go test
// instead of making the weekly report say error.
func TestPinsInRealRepository(t *testing.T) {
	c := &checker{repo: filepath.Join("..", "..")}
	if v, err := c.firecrackerPin(); err != nil || !validVersion(v) {
		t.Errorf("Firecracker pin: %q, %v", v, err)
	}
	if v, err := c.buildrootPin(); err != nil || !buildrootTag.MatchString(v) {
		t.Errorf("Buildroot pin: %q, %v", v, err)
	}
	if v, err := c.goPin(); err != nil || !validVersion(v) {
		t.Errorf("go.mod go line: %q, %v", v, err)
	}
	if _, err := c.snapshotPin(); err != nil {
		t.Errorf("Debian snapshot: %v", err)
	}
	if got := c.ciGoVersions(); got == "none found" {
		t.Error("no go-version in .github/workflows")
	}

	pins, err := c.kernelPins()
	if err != nil || len(pins) == 0 {
		t.Fatalf("kernel pins: %q, %v", pins, err)
	}
	for _, p := range pins {
		if !validVersion(p) {
			t.Errorf("kernel pin %q is not a version", p)
		}
	}

	files, _ := filepath.Glob(filepath.Join(c.repo, "tools/*/go.mod"))
	if len(files) == 0 {
		t.Fatal("no tools/*/go.mod")
	}
	for _, f := range files {
		mods, err := toolModules(f)
		if err != nil || len(mods) == 0 {
			t.Errorf("%s: modules %v, %v", f, mods, err)
		}
		for _, m := range mods {
			if !validVersion(m.Version) {
				t.Errorf("%s: %s %s is not a release version", f, m.Path, m.Version)
			}
		}
	}
}
