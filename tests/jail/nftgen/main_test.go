package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunRefusesBadUsage(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"root"},
		{"add"},
		{"add", "3", "4"},
		{"list", "3"},
		{"add", "0"},
		{"add", "100"},
		{"add", "-3"},
		{"add", "+3"},
		{"add", "07"},
		{"add", "x"},
		{"ns", ""},
	} {
		var out, errOut bytes.Buffer
		if got := run(args, &out, &errOut); got != 2 {
			t.Errorf("%q: exit %d, want 2", args, got)
		}
		if out.Len() != 0 || !strings.HasPrefix(errOut.String(), "usage: nftgen") {
			t.Errorf("%q: stdout %q, stderr %q; want only the usage on stderr", args, out.String(), errOut.String())
		}
	}
}

// A bad uplink name is the renderer's refusal, not a usage error.
func TestRunRefusesABadUplink(t *testing.T) {
	var out, errOut bytes.Buffer
	if got := run([]string{"root", "eth0 accept"}, &out, &errOut); got != 1 {
		t.Errorf("exit %d, want 1", got)
	}
	if out.Len() != 0 || !strings.Contains(errOut.String(), "uplink") {
		t.Errorf("stdout %q, stderr %q", out.String(), errOut.String())
	}
}

func TestRunPrintsEachFile(t *testing.T) {
	for _, c := range []struct {
		args []string
		want []string
	}{
		{[]string{"root", "enp1s0"}, []string{
			"table inet fenice {",
			`iifname "enp1s0" tcp dport 8443 ct state new accept`,
			`oifname "enp1s0" ip saddr { 10.122.0.0/16, 10.123.0.0/16 } masquerade fully-random`,
		}},
		{[]string{"add", "7"}, []string{
			"chain vm_7 {",
			"ct state new ct mark set 7",
			"log group 107 snaplen",
			`add element inet fenice vm_src { "vf-7" . 10.122.7.2, "vf-7" . 10.123.7.1 }`,
			`add element inet fenice egress { "vf-7" : jump vm_7 }`,
		}},
		{[]string{"del", "99"}, []string{
			`destroy element inet fenice vm_src { "vf-99" . 10.122.99.2, "vf-99" . 10.123.99.1 }`,
			"destroy chain inet fenice vm_99",
		}},
		{[]string{"ns", "1"}, []string{
			"table inet fenice_vm {",
			`iifname "tap0" ip saddr 10.122.1.2 ip daddr 10.122.1.1 tcp dport 40000-40999 accept`,
			`iifname "up0" ip daddr 10.123.1.1 accept`,
		}},
	} {
		var out, errOut bytes.Buffer
		if got := run(c.args, &out, &errOut); got != 0 {
			t.Errorf("%q: exit %d, want 0; stderr %q", c.args, got, errOut.String())
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(out.String(), w) {
				t.Errorf("%q: no %q in\n%s", c.args, w, out.String())
			}
		}
	}
}
