package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// now is the fixed clock of every test: the evening of the day the
// testdata was saved from the real upstreams.
var now = time.Date(2026, 12, 19, 18, 0, 0, 0, time.UTC)

const (
	firecrackerURL     = "https://api.github.com/repos/firecracker-microvm/firecracker/releases?per_page=100"
	kernelURL          = "https://cdn.kernel.org/pub/linux/kernel/v6.x/"
	testKernelIndexURL = "https://www.kernel.org/releases.json"
	buildrootURL       = "https://api.github.com/repos/buildroot/buildroot/tags?per_page=100"
	bufListURL         = "https://proxy.golang.org/github.com/bufbuild/buf/@v/list"
	bufInfoURL         = "https://proxy.golang.org/github.com/bufbuild/buf/@v/v1.76.0.info"
	goURL              = "https://go.dev/dl/?mode=json"
)

// baseRepo holds the pins of the real repository on 2026-12-19.
var baseRepo = map[string]string{
	"os/package/firecracker/firecracker.mk": "FIRECRACKER_VERSION = 1.18.0\n",
	"os/configs/qemu_test_defconfig":        "BR2_LINUX_KERNEL_CUSTOM_VERSION=y\nBR2_LINUX_KERNEL_CUSTOM_VERSION_VALUE=\"6.18.67\"\n",
	"os/configs/laptop_defconfig":           "BR2_LINUX_KERNEL_CUSTOM_VERSION_VALUE=\"6.18.67\"\n",
	"Makefile":                              "BUILDROOT_VERSION := 2026.11\nBUILDROOT_SHA256  := 55ca\n",
	"tools/buf/go.mod": "module example.com/tools/buf\n\ngo 1.26.7\n\ntool github.com/bufbuild/buf/cmd/buf\n\n" +
		"require (\n\tgithub.com/bufbuild/buf v1.76.0 // indirect\n\tgithub.com/spf13/cobra v1.10.1 // indirect\n)\n",
	"go.mod":                       "module example.com/fenice\n\ngo 1.26.0\n",
	".github/workflows/ci.yml":     "jobs:\n  test:\n    steps:\n      - uses: actions/setup-go@abc\n        with:\n          go-version: 1.27.x\n",
	"guest/rootfs/debian/snapshot": "SNAPSHOT=20261215T000000Z\nSOURCE_DATE_EPOCH=1797292800\n",
}

// writeRepo writes baseRepo with changes into a new folder. A change to
// "" deletes the file.
func writeRepo(t *testing.T, changes map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{}
	for k, v := range baseRepo {
		files[k] = v
	}
	for k, v := range changes {
		files[k] = v
	}
	for name, body := range files {
		if body == "" {
			continue
		}
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// baseUpstream serves the saved answers of 2026-12-19.
func baseUpstream(t *testing.T) *upstream {
	u := newUpstream(t)
	for url, file := range map[string]string{
		firecrackerURL:     "firecracker-releases.json",
		kernelURL:          "kernel-v6.x.html",
		testKernelIndexURL: "kernel-releases.json",
		buildrootURL:       "buildroot-tags.json",
		bufListURL:         "buf.list",
		bufInfoURL:         "buf-v1.76.0.info",
		goURL:              "go-dl.json",
	} {
		body, err := os.ReadFile(filepath.Join("testdata", file))
		if err != nil {
			t.Fatal(err)
		}
		u.text(url, string(body))
	}
	return u
}

type result struct {
	code   int
	out    string
	stderr string
	rows   map[string][]string // name -> status, pinned, update-to, note
	marker string
}

// check runs the tool with -format markdown on repo and upstream u.
func check(t *testing.T, repo string, u *upstream, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	args = append([]string{"-repo", repo, "-format", "markdown"}, args...)
	code := runWith(args, &out, &errb, now, u.transport())
	r := result{code: code, out: out.String(), stderr: errb.String(), rows: map[string][]string{}}
	for _, line := range strings.Split(r.out, "\n") {
		if strings.HasPrefix(line, "<!-- checkdeps-behind:") {
			r.marker = line
		}
		if !strings.HasPrefix(line, "| ") || strings.HasPrefix(line, "| DEPENDENCY") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "| "), " | ")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		for len(cells) < 5 {
			cells = append(cells, "")
		}
		r.rows[cells[0]] = cells[1:]
	}
	return r
}

func (r result) row(t *testing.T, name string) []string {
	t.Helper()
	row, ok := r.rows[name]
	if !ok {
		t.Fatalf("no row %q in output:\n%s\nstderr:\n%s", name, r.out, r.stderr)
	}
	return row
}

func wantRow(t *testing.T, r result, name, status, pinned, target, note string) {
	t.Helper()
	got := r.row(t, name)
	want := []string{status, pinned, target, note}
	if strings.Join(got, " | ") != strings.Join(want, " | ") {
		t.Errorf("row %q:\n got  %q\n want %q", name, got, want)
	}
}

func TestFirecrackerNewerReleaseInCooldown(t *testing.T) {
	r := check(t, writeRepo(t, nil), baseUpstream(t))
	wantRow(t, r, "firecracker", "ok", "1.18.0", "1.18.0", "in cooldown: 1.19.0 (2d)")
}

func TestKernelNewerReleasesInCooldown(t *testing.T) {
	r := check(t, writeRepo(t, nil), baseUpstream(t))
	wantRow(t, r, "linux 6.18", "ok", "6.18.67", "6.18.67", "in cooldown: 6.18.68 (5d) 6.18.69 (0d)")
	wantRow(t, r, "linux newest longterm", "info", "", "", "6.18")
	if _, ok := r.rows["linux 6.18 end of life"]; ok {
		t.Error("6.18 is maintained, but an end of life row is printed")
	}
}

func TestBuildrootCurrent(t *testing.T) {
	r := check(t, writeRepo(t, nil), baseUpstream(t))
	wantRow(t, r, "buildroot 2026.11.x", "ok", "2026.11", "2026.11", "")
	wantRow(t, r, "buildroot newer series", "ok", "2026.11", "2026.11", "")
}

func TestGoToolCurrent(t *testing.T) {
	r := check(t, writeRepo(t, nil), baseUpstream(t))
	wantRow(t, r, "tools/buf: github.com/bufbuild/buf", "ok", "v1.76.0", "v1.76.0", "")
	for name := range r.rows {
		if strings.Contains(name, "cobra") {
			t.Errorf("row %q: cobra is required but is not a tool", name)
		}
	}
}

func TestGoVersionIsInfo(t *testing.T) {
	r := check(t, writeRepo(t, nil), baseUpstream(t))
	wantRow(t, r, "go", "info", "1.26.0", "", "newest Go 1.27.5; CI uses 1.27.x")
}

func TestDebianSnapshotAge(t *testing.T) {
	r := check(t, writeRepo(t, nil), baseUpstream(t))
	wantRow(t, r, "debian snapshot", "ok", "2026-12-15", "", "4 days old (limit 30)")

	old := writeRepo(t, map[string]string{"guest/rootfs/debian/snapshot": "SNAPSHOT=20261110T000000Z\n"})
	r = check(t, old, baseUpstream(t))
	wantRow(t, r, "debian snapshot", "stale", "2026-11-10", "", "39 days old (limit 30)")
}
