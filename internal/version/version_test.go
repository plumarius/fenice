package version

import (
	"regexp"
	"testing"
	"time"
)

// set gives a package variable a value for one test and puts the old value
// back after it. The tests change package variables, so none of them runs
// in parallel.
func set(t *testing.T, v *string, value string) {
	t.Helper()
	old := *v
	*v = value
	t.Cleanup(func() { *v = old })
}

func TestStringWithStampedCommit(t *testing.T) {
	for _, tc := range []struct {
		version, commit, want string
	}{
		{"0.4.0", "1419053", "fenice 0.4.0 (1419053)"},
		{"0.0.0-dev", "1419053-dirty", "fenice 0.0.0-dev (1419053-dirty)"},
	} {
		set(t, &Version, tc.version)
		set(t, &Commit, tc.commit)
		if got := String("fenice"); got != tc.want {
			t.Errorf("String with Version %q and Commit %q = %q, want %q", tc.version, tc.commit, got, tc.want)
		}
	}
}

// Without a Commit from the Makefile, String falls back to the revision
// that go build records. go test records none, but a later Go might, so
// both are accepted.
func TestStringWithoutStampedCommit(t *testing.T) {
	set(t, &Version, "0.0.0-dev")
	set(t, &Commit, "")
	got := String("feniced")
	if !regexp.MustCompile(`^feniced 0\.0\.0-dev \((unknown|[0-9a-f]{7})\)$`).MatchString(got) {
		t.Errorf("String without Commit = %q, want \"feniced 0.0.0-dev (unknown)\" or a 7 character revision", got)
	}
}

func TestFloor(t *testing.T) {
	for _, tc := range []struct {
		name, commitTime string
		want             time.Time
	}{
		{"valid", "1796307000", time.Unix(1796307000, 0)},
		// A plain go build sets no CommitTime: the floor is 1970.
		{"missing", "", time.Unix(0, 0)},
		// A value that is not a number gives the floor of a plain go build,
		// never a floor in the future.
		{"garbled", "17963x7000", time.Unix(0, 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set(t, &CommitTime, tc.commitTime)
			if got := Floor(); !got.Equal(tc.want) {
				t.Errorf("Floor with CommitTime %q = %v, want %v", tc.commitTime, got, tc.want)
			}
		})
	}
}
