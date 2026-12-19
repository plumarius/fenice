package main

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestAllCurrentExitsZero(t *testing.T) {
	r := check(t, writeRepo(t, nil), baseUpstream(t))
	if r.code != 0 {
		t.Fatalf("exit %d, want 0\n%s\n%s", r.code, r.out, r.stderr)
	}
	if r.marker != "<!-- checkdeps-behind: -->" {
		t.Errorf("marker %q, want the empty marker", r.marker)
	}
	if strings.Contains(r.out, "Cooldown:") {
		t.Error("the default cooldown is announced, want no cooldown line")
	}
}

func TestCooldownZeroMakesNewReleasesBehind(t *testing.T) {
	r := check(t, writeRepo(t, nil), baseUpstream(t), "-cooldown", "0")
	if r.code != 1 {
		t.Fatalf("exit %d, want 1\n%s\n%s", r.code, r.out, r.stderr)
	}
	wantRow(t, r, "firecracker", "behind", "1.18.0", "1.19.0", "released 2026-12-17")
	wantRow(t, r, "linux 6.18", "behind", "6.18.67", "6.18.69", "released 2026-12-19")
	if want := "<!-- checkdeps-behind: firecracker=1.19.0 linux-6.18=6.18.69 -->"; r.marker != want {
		t.Errorf("marker\n got  %q\n want %q", r.marker, want)
	}
	if !strings.HasPrefix(r.out, "Cooldown: 0 days (not the default 7).\n") {
		t.Errorf("output does not start with the cooldown line:\n%s", r.out)
	}
}

func TestNegativeCooldownIsRejected(t *testing.T) {
	r := check(t, writeRepo(t, nil), baseUpstream(t), "-cooldown", "-1")
	if r.code != 2 {
		t.Fatalf("exit %d, want 2", r.code)
	}
}

func TestPinMissingUpstreamIsError(t *testing.T) {
	repo := writeRepo(t, map[string]string{"os/package/firecracker/firecracker.mk": "FIRECRACKER_VERSION = 1.18.5\n"})
	r := check(t, repo, baseUpstream(t))
	wantRow(t, r, "firecracker", "error", "1.18.5", "?", "pinned version not found upstream")
	if r.code != 2 {
		t.Errorf("exit %d, want 2", r.code)
	}
}

func TestKernelListingChangedShapeIsError(t *testing.T) {
	u := baseUpstream(t)
	u.text(kernelURL, "<html>a new design with no tarball links</html>")
	r := check(t, writeRepo(t, nil), u)
	wantRow(t, r, "linux 6.18", "error", "6.18.67", "?", "pinned version not found upstream")
}

func TestKernelBranchEndOfLife(t *testing.T) {
	u := baseUpstream(t)
	u.text(testKernelIndexURL, `{"releases":[
		{"moniker":"stable","version":"7.3.10","iseol":false},
		{"moniker":"longterm","version":"7.1.40","iseol":false},
		{"moniker":"longterm","version":"6.18.90","iseol":true}]}`)
	r := check(t, writeRepo(t, nil), u)
	wantRow(t, r, "linux 6.18 end of life", "behind", "6.18.67", "-", "branch is end of life")
	wantRow(t, r, "linux newest longterm", "info", "", "", "7.1")
	if r.code != 1 {
		t.Errorf("exit %d, want 1", r.code)
	}
}

func TestKernelIndexWithoutLongtermIsError(t *testing.T) {
	u := baseUpstream(t)
	u.text(testKernelIndexURL, `{"releases":[{"moniker":"mainline","version":"7.4-rc7","iseol":false}]}`)
	r := check(t, writeRepo(t, nil), u)
	wantRow(t, r, "linux newest longterm", "error", "", "?", "could not read kernel.org")
	if _, ok := r.rows["linux 6.18 end of life"]; ok {
		t.Error("an index that changed shape reports end of life")
	}
	if r.code != 2 {
		t.Errorf("exit %d, want 2", r.code)
	}
}

// buildrootUpstream serves Buildroot tags, each with a commit dated
// 2026-12-01.
func buildrootUpstream(t *testing.T, tags ...string) *upstream {
	u := baseUpstream(t)
	var list []string
	for i, tag := range tags {
		sha := fmt.Sprintf("%040x", i+1)
		list = append(list, fmt.Sprintf(`{"name":%q,"commit":{"sha":%q}}`, tag, sha))
		u.text("https://api.github.com/repos/buildroot/buildroot/commits/"+sha,
			`{"commit":{"committer":{"date":"2026-12-01T10:00:00Z"}}}`)
	}
	u.text(buildrootURL, "["+strings.Join(list, ",")+"]")
	return u
}

func TestBuildrootRegularSeriesBehind(t *testing.T) {
	u := buildrootUpstream(t, "2027.05", "2027.02.3", "2027.02", "2026.11.1", "2026.11", "2026.08.3")
	r := check(t, writeRepo(t, nil), u)
	wantRow(t, r, "buildroot 2026.11.x", "behind", "2026.11", "2026.11.1", "released 2026-12-01")
	wantRow(t, r, "buildroot newer series", "behind", "2026.11", "2027.05", "released 2026-12-01")
	if n := len(u.requests("api.github.com")); n != 1+1+4 {
		// Firecracker, the tag list, and one commit per tag newer than the pin.
		t.Errorf("%d requests to api.github.com, want 6", n)
	}
}

func TestBuildrootLongTermSeriesNewerSeriesIsInfo(t *testing.T) {
	u := buildrootUpstream(t, "2027.02", "2026.11", "2026.02.9", "2026.02")
	r := check(t, writeRepo(t, map[string]string{"Makefile": "BUILDROOT_VERSION := 2026.02\n"}), u)
	wantRow(t, r, "buildroot 2026.02.x", "behind", "2026.02", "2026.02.9", "released 2026-12-01")
	wantRow(t, r, "buildroot newer series", "info", "2026.02", "2027.02", "released 2026-12-01")
}

func TestGoToolBehind(t *testing.T) {
	u := baseUpstream(t)
	u.text(bufListURL, "v1.75.0\nv1.76.0\nv1.77.0\nv1.78.0-rc1\n")
	u.text("https://proxy.golang.org/github.com/bufbuild/buf/@v/v1.77.0.info", `{"Version":"v1.77.0","Time":"2026-12-05T09:00:00Z"}`)
	r := check(t, writeRepo(t, nil), u)
	wantRow(t, r, "tools/buf: github.com/bufbuild/buf", "behind", "v1.76.0", "v1.77.0", "released 2026-12-05")
}

func TestGoToolNewMajorIsInfo(t *testing.T) {
	u := baseUpstream(t)
	u.text("https://proxy.golang.org/github.com/bufbuild/buf/v2/@v/list", "v2.0.0\nv2.1.0-rc1\n")
	r := check(t, writeRepo(t, nil), u)
	wantRow(t, r, "tools/buf: github.com/bufbuild/buf new major", "info", "", "", "new major: github.com/bufbuild/buf/v2 v2.0.0")
	if r.code != 0 {
		t.Errorf("exit %d, want 0: a new major is only info", r.code)
	}
}

func TestUpstreamTextNeverReachesReport(t *testing.T) {
	u := baseUpstream(t)
	u.text(firecrackerURL, `[
		{"tag_name":"v1.20.0 @everyone see https://evil.example","published_at":"2026-12-01T00:00:00Z","draft":false,"prerelease":false},
		{"tag_name":"v1.18.0","published_at":"2026-11-09T14:08:01Z","draft":false,"prerelease":false}]`)
	r := check(t, writeRepo(t, nil), u)
	wantRow(t, r, "firecracker", "ok", "1.18.0", "1.18.0", "")
	for _, bad := range []string{"@everyone", "evil", "1.20.0"} {
		if strings.Contains(r.out, bad) {
			t.Errorf("output contains %q:\n%s", bad, r.out)
		}
	}
}

func TestErrorNoteHasNoURL(t *testing.T) {
	u := baseUpstream(t)
	u.handle(goURL, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	})
	r := check(t, writeRepo(t, nil), u)
	wantRow(t, r, "go", "error", "1.26.0", "?", "could not read go.dev")
	if strings.Contains(r.out, "https://") {
		t.Errorf("report contains a URL:\n%s", r.out)
	}
	if !strings.Contains(r.stderr, "go.dev") {
		t.Errorf("stderr has no detail of the error: %q", r.stderr)
	}
	if r.code != 2 {
		t.Errorf("exit %d, want 2", r.code)
	}
}

func TestBodyOverLimitIsError(t *testing.T) {
	u := baseUpstream(t)
	u.text(goURL, strings.Repeat(" ", maxBody+1))
	r := check(t, writeRepo(t, nil), u)
	wantRow(t, r, "go", "error", "1.26.0", "?", "could not read go.dev")
	if r.code != 2 {
		t.Errorf("exit %d, want 2", r.code)
	}
}

func TestTextFormat(t *testing.T) {
	var out, errb bytes.Buffer
	code := runWith([]string{"-repo", writeRepo(t, nil)}, &out, &errb, now, baseUpstream(t).transport())
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, errb.String())
	}
	lines := strings.Split(out.String(), "\n")
	if !strings.HasPrefix(lines[0], "DEPENDENCY") || !strings.Contains(lines[1], "firecracker") {
		t.Errorf("text output does not start with the header and firecracker:\n%s", out.String())
	}
	if strings.Contains(out.String(), "|") || strings.Contains(out.String(), "<!--") {
		t.Errorf("text output has Markdown in it:\n%s", out.String())
	}
}

func TestErrorWinsOverBehind(t *testing.T) {
	u := baseUpstream(t)
	u.handle(goURL, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	})
	// The snapshot row comes after the go row and is stale.
	repo := writeRepo(t, map[string]string{"guest/rootfs/debian/snapshot": "SNAPSHOT=20261110T000000Z\n"})
	r := check(t, repo, u)
	if r.code != 2 {
		t.Fatalf("exit %d with an error row and a stale row, want 2", r.code)
	}
}

func TestReleaseExactlyAtCooldownCounts(t *testing.T) {
	u := baseUpstream(t)
	u.text(bufListURL, "v1.76.0\nv1.77.0\n")
	// now is 2026-12-19 18:00 UTC: this release is exactly 7 days old.
	u.text("https://proxy.golang.org/github.com/bufbuild/buf/@v/v1.77.0.info", `{"Version":"v1.77.0","Time":"2026-12-12T18:00:00Z"}`)
	r := check(t, writeRepo(t, nil), u)
	wantRow(t, r, "tools/buf: github.com/bufbuild/buf", "behind", "v1.76.0", "v1.77.0", "released 2026-12-12")
}
