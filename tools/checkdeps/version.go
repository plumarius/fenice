package main

import (
	"regexp"
	"strconv"
	"strings"
)

// versionPattern is the only shape of version the tool accepts from
// upstream or from the repository. Anything else is dropped, so that no
// text from upstream can reach the report.
var versionPattern = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+){1,3}$`)

func validVersion(v string) bool { return versionPattern.MatchString(v) }

// compareVersions compares two valid versions number by number, so that
// "2026.11" < "2026.11.1" < "2027.02" and "6.18.7" < "6.18.67".
func compareVersions(a, b string) int {
	na, nb := versionNumbers(a), versionNumbers(b)
	for i := 0; i < len(na) || i < len(nb); i++ {
		x, y := -1, -1
		if i < len(na) {
			x = na[i]
		}
		if i < len(nb) {
			y = nb[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func versionNumbers(v string) []int {
	parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
	out := make([]int, len(parts))
	for i, p := range parts {
		out[i], _ = strconv.Atoi(p)
	}
	return out
}
