package hardening

import (
	"strings"
	"testing"
)

func TestIsChild(t *testing.T) {
	tests := []struct {
		pid  int
		args []string
		want bool
	}{
		{57, []string{"fenice-proof", ChildArg, "x"}, true},
		// PID 1 never: a child exits, and when PID 1 exits the kernel panics.
		{1, []string{"/init", ChildArg, "x"}, false},
		{57, []string{"/init", "stage2"}, false},
		{57, []string{"/init"}, false},
	}
	for _, tt := range tests {
		if got := IsChild(tt.pid, tt.args); got != tt.want {
			t.Errorf("IsChild(%d, %q) = %v, want %v", tt.pid, tt.args, got, tt.want)
		}
	}
}

// dropped is /proc/self/status of a child that dropped every privilege, in
// the lines checkStatus reads.
const dropped = `Name:	fenice-proof
Uid:	65532	65532	65532	65532
Gid:	65532	65532	65532	65532
Groups:	
NoNewPrivs:	1
CapInh:	0000000000000000
CapPrm:	0000000000000000
CapEff:	0000000000000000
CapBnd:	000001ffffffffff
CapAmb:	0000000000000000
`

func TestCheckStatus(t *testing.T) {
	tests := []struct {
		name, from, to, want string
	}{
		{"every privilege dropped", "", "", ""},
		{"still root", "Uid:	65532	65532	65532	65532", "Uid:	0	0	0	0", "Uid is 0 0 0 0, want 65532 65532 65532 65532"},
		{"the saved uid is root", "Uid:	65532	65532	65532	65532", "Uid:	65532	65532	0	65532", "Uid is 65532 65532 0 65532, want 65532 65532 65532 65532"},
		{"a group left", "Groups:	", "Groups:	0", "Groups is 0, want none"},
		{"no no_new_privs", "NoNewPrivs:	1", "NoNewPrivs:	0", "NoNewPrivs is 0, want 1"},
		{"capabilities left", "CapEff:	0000000000000000", "CapEff:	000001ffffffffff", "CapEff is 000001ffffffffff, want 0"},
		{"a line missing", "CapAmb:	0000000000000000\n", "", "no CapAmb line"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status := dropped
			if tt.from != "" {
				if !strings.Contains(status, tt.from) {
					t.Fatalf("%q not in the status", tt.from)
				}
				status = strings.Replace(status, tt.from, tt.to, 1)
			}
			if got := errText(checkStatus(status)); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}
