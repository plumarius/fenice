// Package layers checks the package layers of PLAN.md section 6.
package layers

import (
	"fmt"
	"slices"
	"strings"
)

// Graph maps each package of the module to the packages of the module it
// imports. Paths are relative to the module root, such as "internal/core".
type Graph map[string][]string

// Violation is one import that breaks a rule. For the program rules, To may be
// reached through other packages.
type Violation struct {
	From, To string
	Rule     string
}

func (v Violation) String() string {
	if v.To == "" {
		return fmt.Sprintf("%s %s", v.From, v.Rule)
	}
	return fmt.Sprintf("%s -> %s: %s", v.From, v.To, v.Rule)
}

// lines are the two lines of the layer rule. A package may import only
// packages that stand to its right on a line they share.
var lines = [][][]string{
	{
		{"cmd/feniced"},
		{"internal/api/server"},
		{"internal/core"},
		{"internal/driver", "internal/network", "internal/store", "internal/backup", "internal/image"},
		{"internal/model", "internal/keys", "internal/version"},
	},
	{
		{"cmd/fenice"},
		{"internal/cli"},
		{"internal/api/client"},
		{"internal/model", "internal/keys", "internal/version"},
	},
}

// gen is the generated API code. Only the packages in genImporters may import
// it, so protobuf types never reach core or the packages below it. Like the
// leaves, it imports no other package of the module.
const gen = "internal/api/gen"

var genImporters = []string{"internal/api/server", "internal/api/client", "internal/cli"}

// programs lists, for each program, the packages it must never contain, even
// through other packages: the CLI runs on the Mac and must not carry host
// code, and the host agent must not carry the steps that run on the Mac.
var programs = []struct {
	main, rule string
	never      []string
}{
	{"cmd/fenice", "the CLI must not contain this package", []string{
		"internal/api/server", "internal/core",
		"internal/driver", "internal/network", "internal/store", "internal/backup", "internal/image",
	}},
	{"cmd/feniced", "the host agent must not contain this package", []string{
		"internal/cli", "internal/api/client",
	}},
}

// Check returns every import in g that breaks a rule, sorted by From and To.
func Check(g Graph) []Violation {
	var out []Violation
	for from, imports := range g {
		if group(from) == "" && !isTest(from) {
			out = append(out, Violation{From: from, Rule: "is in no layer; add it to the rules in PLAN.md section 6 and in this package"})
			continue
		}
		if isTest(from) {
			continue
		}
		for _, to := range imports {
			rule := broken(group(from), group(to))
			if isTest(to) {
				rule = ruleHarness
			}
			if rule != "" {
				out = append(out, Violation{From: from, To: to, Rule: rule})
			}
		}
	}
	for _, p := range programs {
		for _, pkg := range reach(g, p.main) {
			if slices.Contains(p.never, group(pkg)) {
				out = append(out, Violation{From: p.main, To: pkg, Rule: p.rule})
			}
		}
	}
	slices.SortFunc(out, func(a, b Violation) int {
		return strings.Compare(a.From+" "+a.To, b.From+" "+b.To)
	})
	return out
}

// group returns the named package that pkg belongs to: the package itself or
// the nearest named parent, so "internal/driver/firecracker" is in
// "internal/driver". It returns "" for a package that no rule names.
func group(pkg string) string {
	best := ""
	if pkg == gen || strings.HasPrefix(pkg, gen+"/") {
		return gen
	}
	for _, line := range lines {
		for _, layer := range line {
			for _, name := range layer {
				if (pkg == name || strings.HasPrefix(pkg, name+"/")) && len(name) > len(best) {
					best = name
				}
			}
		}
	}
	return best
}

// reach returns every package that start imports, directly or through other
// packages.
func reach(g Graph, start string) []string {
	seen := map[string]bool{start: true}
	todo := []string{start}
	var out []string
	for len(todo) > 0 {
		pkg := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		for _, next := range g[pkg] {
			if !seen[next] {
				seen[next] = true
				todo = append(todo, next)
				out = append(out, next)
			}
		}
	}
	return out
}

// isTest reports whether pkg is a test harness under tests/. Harnesses are in
// no layer and may import anything; no other package may import them.
func isTest(pkg string) bool {
	return pkg == "tests" || strings.HasPrefix(pkg, "tests/")
}

// Rule messages, one per rule of PLAN.md section 6.
const (
	ruleLine    = "may import only packages to its right on its line"
	ruleGen     = "only internal/api/server, internal/api/client and internal/cli may import internal/api/gen"
	ruleLeaf    = "internal/model, internal/keys, internal/version and internal/api/gen import no other package of the module"
	ruleHarness = "no package may import a test harness under tests/"
)

var leaves = []string{"internal/model", "internal/keys", "internal/version", gen}

// broken returns the rule that an import from group from to group to breaks,
// or "" when the import is allowed.
func broken(from, to string) string {
	switch {
	case from == to:
		return ""
	case slices.Contains(leaves, from):
		return ruleLeaf
	case to == gen && !slices.Contains(genImporters, from):
		return ruleGen
	case to == gen:
		return ""
	}
	for _, line := range lines {
		fr, tr := rank(line, from), rank(line, to)
		if fr >= 0 && tr > fr {
			return ""
		}
	}
	return ruleLine
}

func rank(line [][]string, name string) int {
	for i, layer := range line {
		if slices.Contains(layer, name) {
			return i
		}
	}
	return -1
}
