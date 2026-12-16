package hardening

import (
	"errors"
	"slices"
	"syscall"
	"testing"

	"github.com/plumarius/fenice/internal/boot"
)

func TestRunAll(t *testing.T) {
	var calledInParent []string
	inParent := func(name string, err error) func() error {
		return func() error { calledInParent = append(calledInParent, name); return err }
	}
	proofs := []Proof{
		{Name: "a holds"}, {Name: "b fails"}, {Name: "c panics"}, {Name: "d has no code"},
		{Name: "e root child holds"}, {Name: "f nobody child fails"}, {Name: "g crash child holds"},
		{Name: "h child does not start"},
	}
	tries := map[string]try{
		"a holds":                {inInit, inParent("a", nil)},
		"b fails":                {inInit, inParent("b", errors.New("got success"))},
		"c panics":               {inInit, func() error { panic("boom") }},
		"e root child holds":     {asRoot, inParent("e", nil)},
		"f nobody child fails":   {asNobody, inParent("f", nil)},
		"g crash child holds":    {mustCrash, inParent("g", nil)},
		"h child does not start": {asRoot, inParent("h", nil)},
	}
	var started []string
	start := func(name string, _ try) (boot.ChildEnd, error) {
		started = append(started, name)
		switch name {
		case "e root child holds":
			return boot.ChildEnd{Out: []byte("ok\n")}, nil
		case "f nobody child fails":
			return boot.ChildEnd{Out: []byte("fail: got success\n")}, nil
		case "g crash child holds":
			return boot.ChildEnd{Status: syscall.WaitStatus(syscall.SIGSEGV), Out: []byte("armed\n")}, nil
		}
		return boot.ChildEnd{}, errors.New("fork/exec /proc/self/exe: permission denied")
	}

	var got []string
	for _, f := range runAll(proofs, tries, start) {
		got = append(got, f.Error())
	}
	want := []string{
		"b fails: got success",
		"c panics: panic: boom",
		"d has no code: no code in the run table",
		"f nobody child fails: got success",
		"h child does not start: fork/exec /proc/self/exe: permission denied",
	}
	if !slices.Equal(got, want) {
		t.Errorf("failures:\n%q\nwant\n%q", got, want)
	}
	// A child's try runs only in the child.
	if !slices.Equal(calledInParent, []string{"a", "b"}) {
		t.Errorf("tries called in the parent: %q, want only a and b", calledInParent)
	}
	if want := []string{"e root child holds", "f nobody child fails", "g crash child holds", "h child does not start"}; !slices.Equal(started, want) {
		t.Errorf("children started: %q, want %q", started, want)
	}
}
