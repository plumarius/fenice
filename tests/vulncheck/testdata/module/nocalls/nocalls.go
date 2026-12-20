// Package nocalls imports strings but never calls strings.ToUpper, so
// govulncheck must not report GO-0000-0001 here: it reports only a
// vulnerable function that the code can reach.
package nocalls

import "strings"

// Whisper returns s in lower case.
func Whisper(s string) string {
	return strings.ToLower(s)
}
