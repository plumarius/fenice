package hardening

import (
	"os"
	"strings"
	"testing"

	"github.com/plumarius/fenice/internal/boot"
)

// stock says what each proof does on a kernel without fenice's hardening,
// such as the Ubuntu kernel of the CI runner, as a user that is not root:
//
//	fails        the try runs and the proof fails, as it must
//	same: why    the stock kernel has the same hardening, so the proof holds
//
// A proof that cannot fail proves nothing. This test runs every "fails"
// proof on the stock kernel and wants it to fail. It also catches a wrong
// system call number written by hand: that gives ENOSYS, which would look
// like a pass on the Host.
var stock = map[string]string{
	// As a user that is not root: EPERM, because the call exists.
	"finit_module -> ENOSYS": "fails",
	// Ubuntu has IA32_EMULATION, so int 0x80 returns.
	"int 0x80 -> SIGSEGV": "fails",
	// The five calls exist on Ubuntu. As a user that is not root they give
	// EPERM, except io_uring_setup, which gives EFAULT.
	"kexec_load -> ENOSYS":      "fails",
	"kexec_file_load -> ENOSYS": "fails",
	"io_uring_setup -> ENOSYS":  "fails",
	"bpf -> ENOSYS":             "fails",
	"swapon -> ENOSYS":          "fails",
	// Ubuntu keeps the vsyscall page in mode XONLY, so the call returns.
	"call vsyscall page -> SIGSEGV": "fails",
	"syslog as non-root -> EPERM": "same: Ubuntu sets kernel.dmesg_restrict=1 too; " +
		"and a non-root child needs root to start",
}

func TestEveryProofFailsOnAStockKernel(t *testing.T) {
	r := boot.NewReaper()
	reapAllTheTime(t, r)
	for _, p := range Proofs {
		t.Run(p.Name, func(t *testing.T) {
			what, ok := stock[p.Name]
			switch {
			case !ok:
				t.Fatal("not in the stock table: say what the proof does on a stock kernel")
			case strings.HasPrefix(what, "same: ") && len(what) > len("same: "):
				t.Skip(what)
			case what != "fails":
				t.Fatalf("stock entry %q: want fails, or same: and a reason", what)
			}
			if err := runOne(p.Name, run, startChild(r)); err != nil {
				t.Logf("fails as it must: %v", err)
				return
			}
			// The developer's machine may run a hardened kernel too.
			if os.Getenv("CI") == "" {
				t.Skip("the proof holds on this kernel; CI runs it on a stock kernel")
			}
			t.Error("the proof holds on the stock kernel of CI, so it cannot fail")
		})
	}
}
