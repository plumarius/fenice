package hardening

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	items := []string{"CONFIG_MODULES", "kernel.sysrq"}
	proofs := []Proof{{Name: "finit_module -> ENOSYS", Covers: []string{"CONFIG_MODULES"}}}
	tests := []struct {
		name       string
		proofs     []Proof
		exceptions map[string]Exception
		want       []string
	}{
		{
			name:       "every item has a proof or an exception",
			proofs:     proofs,
			exceptions: map[string]Exception{"kernel.sysrq": NoProof("root can still write /proc/sysrq-trigger")},
		},
		{
			name:   "an item with neither",
			proofs: proofs,
			want:   []string{"kernel.sysrq: no proof and no exception"},
		},
		{
			name:   "an item with both",
			proofs: proofs,
			exceptions: map[string]Exception{
				"CONFIG_MODULES": NoProof("y"),
				"kernel.sysrq":   NoProof("x"),
			},
			want: []string{"CONFIG_MODULES: has a proof and an exception"},
		},
		{
			name:   "a name that is no item anymore",
			proofs: []Proof{{Name: "kexec_load -> ENOSYS", Covers: []string{"CONFIG_MODULES", "CONFIG_KEXEC"}}},
			exceptions: map[string]Exception{
				"kernel.sysrq": NoProof("x"),
				"kernel.gone":  NotHardening("x"),
			},
			want: []string{
				`CONFIG_KEXEC: proof "kexec_load -> ENOSYS" covers it, but it is no item`,
				"kernel.gone: has an exception, but it is no item",
			},
		},
		{
			name:       "an exception with no reason",
			proofs:     proofs,
			exceptions: map[string]Exception{"kernel.sysrq": NotHardening("")},
			want:       []string{"kernel.sysrq: the exception gives no reason"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := check(items, tt.proofs, tt.exceptions)
			if !slices.Equal(got, tt.want) {
				t.Errorf("check() =\n%q\nwant\n%q", got, tt.want)
			}
		})
	}
}

// TestCoverage holds Proofs and Exceptions to the real files: every
// hardening item needs a proof, or an exception with a reason.
func TestCoverage(t *testing.T) {
	items, err := readItems("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, problem := range check(items, Proofs, Exceptions) {
		t.Error(problem)
	}
}

// TestBoardCmdline holds every Board's real command line to boardCmdline.
func TestBoardCmdline(t *testing.T) {
	problems, err := checkCmdline("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, problem := range problems {
		t.Error(problem)
	}
}

// TestBoardCmdlineLacks removes kvm_intel.nested=0 from a copy of a real
// Board fragment, and the check must name that Board and that parameter.
func TestBoardCmdlineLacks(t *testing.T) {
	const board = "dell-precision-5540"
	b, err := os.ReadFile(filepath.Join("../../os/board", board, "linux.config"))
	if err != nil {
		t.Fatal(err)
	}
	// The comments above the line name the parameter too, so only the
	// CONFIG_CMDLINE line is changed.
	const line = `CONFIG_CMDLINE="kvm_intel.nested=0 `
	if !strings.Contains(string(b), line) {
		t.Fatalf("%s: no %s line to change", board, line)
	}
	root := t.TempDir()
	file := filepath.Join(root, "os/board", board, "linux.config")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	b = []byte(strings.Replace(string(b), line, `CONFIG_CMDLINE="`, 1))
	if err := os.WriteFile(file, b, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := checkCmdline(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{file + ": CONFIG_CMDLINE lacks kvm_intel.nested=0"}
	if !slices.Equal(got, want) {
		t.Errorf("checkCmdline() =\n%q\nwant\n%q", got, want)
	}
}
