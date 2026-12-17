package vmnet

import (
	"net/netip"
	"testing"
)

// The reserved prefixes must not overlap each other, and must stay inside
// the private range 10.0.0.0/8, so that they never take a public address.
func TestReservedPrefixes(t *testing.T) {
	private := netip.MustParsePrefix("10.0.0.0/8")
	for i, p := range Reserved {
		if p != p.Masked() {
			t.Errorf("%v has host bits set", p)
		}
		if !private.Contains(p.Addr()) || p.Bits() < private.Bits() {
			t.Errorf("%v is not inside %v", p, private)
		}
		for _, q := range Reserved[i+1:] {
			if p.Overlaps(q) {
				t.Errorf("%v overlaps %v", p, q)
			}
		}
	}
}

func TestOverlap(t *testing.T) {
	for in, want := range map[string]string{
		"10.200.3.2/30":   "10.200.0.0/16",
		"10.201.3.1/31":   "10.201.0.0/16",
		"10.0.0.5/8":      "10.200.0.0/16",
		"192.168.1.20/24": "",
	} {
		got, ok := Overlap(netip.MustParsePrefix(in))
		if want == "" {
			if ok {
				t.Errorf("Overlap(%s) = %v, want none", in, got)
			}
		} else if !ok || got != netip.MustParsePrefix(want) {
			t.Errorf("Overlap(%s) = %v, %v, want %s", in, got, ok, want)
		}
	}
}
