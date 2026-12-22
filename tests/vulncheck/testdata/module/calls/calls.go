// Package calls calls strings.ToUpper, which the fixture database marks as
// vulnerable, so govulncheck must report GO-0000-0001 here. The fixture
// module has its own go.mod, so ./... in the fenice module skips it.
package calls

import "strings"

// Shout returns s in upper case.
func Shout(s string) string {
	return strings.ToUpper(s)
}
