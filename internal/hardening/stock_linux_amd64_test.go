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
//	same: why    the proof holds on the stock kernel too, for the reason why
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
	"syslog as non-root -> EPERM": "same: Ubuntu sets kernel.dmesg_restrict=1 too; " +
		"and a non-root child needs root to start",
	// The five calls exist on Ubuntu. As a user that is not root they give
	// EPERM, except io_uring_setup, which gives EFAULT.
	"kexec_load -> ENOSYS":      "fails",
	"kexec_file_load -> ENOSYS": "fails",
	"io_uring_setup -> ENOSYS":  "fails",
	"bpf -> ENOSYS":             "fails",
	"swapon -> ENOSYS":          "fails",
	// Ubuntu keeps the vsyscall page in mode XONLY, so the call returns.
	"call vsyscall page -> SIGSEGV": "fails",
	// As a user that is not root, mknod gives EPERM.
	"open char 1:1 (mem) -> ENXIO":  "fails",
	"open char 1:4 (port) -> ENXIO": "fails",
	// Ubuntu has these files.
	"/proc/kcore -> ENOENT":                   "fails",
	"/proc/bootconfig -> ENOENT":              "fails",
	"/sys/kernel/kexec_loaded -> ENOENT":      "fails",
	"/sys/power/disk -> ENOENT":               "fails",
	"/sys/firmware/efi/runtime-map -> ENOENT": "fails",
	// As a user that is not root, mount gives EPERM.
	"mount debugfs -> ENODEV": "fails",
	// Ubuntu builds devices, freezer, net_cls and net_prio in.
	"/proc/cgroups lists no v1-only controller": "fails",
	"/sys/module/kvm_amd -> ENOENT": "same: Ubuntu builds kvm_amd as a module, " +
		"which the runner loads only on an AMD CPU",
	"microcode reload file -> ENOENT": "same: the kernel turns off the microcode " +
		"loader in a virtual machine, such as the runner",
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
			err := runOne(p.Name, run, startChild(r))
			switch {
			case err != nil && strings.HasPrefix(err.Error(), "control: ") && os.Getenv("CI") != "":
				// The try never ran, so a typing mistake in its path would
				// go unseen.
				t.Errorf("a control failed, not the try: %v", err)
				return
			case err != nil:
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
