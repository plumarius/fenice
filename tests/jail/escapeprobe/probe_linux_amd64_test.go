package main

import "testing"

// TestEachCheckHasCode: every row of the table has one function, in
// stage 1 or in stage 2, and no function is for a name the table lacks.
func TestEachCheckHasCode(t *testing.T) {
	for _, c := range checks {
		_, one := stage1Checks[c.name]
		_, two := stage2Checks[c.name]
		if one == two {
			t.Errorf("%s: in stage 1 %v, in stage 2 %v; want exactly one", c.name, one, two)
		}
	}
	for n := range stage1Checks {
		if _, ok := lookupCheck(n); !ok {
			t.Errorf("stage 1 has code for %s, which is not in the table", n)
		}
	}
	for n := range stage2Checks {
		if _, ok := lookupCheck(n); !ok {
			t.Errorf("stage 2 has code for %s, which is not in the table", n)
		}
	}
}
