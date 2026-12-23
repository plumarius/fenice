package vmnet

import (
	"net/netip"
	"testing"
)

func TestIsNonGlobal(t *testing.T) {
	for addr, want := range map[string]bool{
		"9.255.255.255": false, "10.0.0.0": true, "10.255.255.255": true, "11.0.0.0": false,
		"100.63.255.255": false, "100.64.0.0": true, "100.127.255.255": true, "100.128.0.0": false,
		"0.0.0.0": true, "127.0.0.1": true, "169.254.169.254": true, "192.168.1.1": true,
		"223.255.255.255": false, "224.0.0.1": true, "255.255.255.255": true,
		"1.1.1.1": false, "93.184.216.34": false,
	} {
		if got := IsNonGlobal(netip.MustParseAddr(addr)); got != want {
			t.Errorf("IsNonGlobal(%s) = %v; want %v", addr, got, want)
		}
	}
	for _, p := range Reserved {
		if !IsNonGlobal(p.Addr()) {
			t.Errorf("the VM prefix %v is not in NonGlobal, so DNS could name another VM", p)
		}
	}
}
