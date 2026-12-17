package hardening

// Running the proofs: where each try runs, and the run over the table. No
// build tag; the code of the tries and the real child start are in the
// linux_amd64 files.

import (
	"errors"
	"fmt"
	"syscall"

	"github.com/plumarius/fenice/internal/boot"
)

// A place says where a try runs.
type place int

const (
	// inInit: in PID 1 itself. Only for one system call, or reads such as a
	// stat or a file in /proc, that cannot block and change nothing when
	// they work by mistake, such as finit_module(-1, "", 0).
	inInit place = iota
	// asRoot: in a child that stays root.
	asRoot
	// asNobody: in a child with no privileges (childUID), for hardening
	// that only limits unprivileged processes, like the jailed Firecracker.
	asNobody
	// mustCrash: in a child that the kernel must kill with SIGSEGV.
	mustCrash
)

// A try is the code of one proof. It returns nil when the dangerous thing
// failed the expected way, and an error that says what happened instead.
// A mustCrash try never returns when the hardening holds.
type try struct {
	where place
	f     func() error
}

// A Failure is one proof that did not hold.
type Failure struct {
	Proof string
	Err   error
}

func (f *Failure) Error() string { return f.Proof + ": " + f.Err.Error() }

// A starter runs the try of proof name in a child and gives its end.
type starter func(name string, t try) (boot.ChildEnd, error)

// runAll runs every proof, also after a failed one, and gives one Failure
// per failed proof, in the order of proofs.
func runAll(proofs []Proof, tries map[string]try, start starter) []*Failure {
	var failures []*Failure
	for _, p := range proofs {
		if err := runOne(p.Name, tries, start); err != nil {
			failures = append(failures, &Failure{p.Name, err})
		}
	}
	return failures
}

func runOne(name string, tries map[string]try, start starter) (err error) {
	t, ok := tries[name]
	if !ok {
		return errors.New("no code in the run table")
	}
	if t.where == inInit {
		// A panic must not reach PID 1.
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("panic: %v", p)
			}
		}()
		return t.f()
	}
	end, err := start(name, t)
	if err != nil {
		return err
	}
	if t.where == mustCrash {
		return judgeCrash(end, syscall.SIGSEGV)
	}
	return judgeReport(end)
}
