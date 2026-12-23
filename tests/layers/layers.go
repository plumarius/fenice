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
// reached through other packages. To is empty when From itself breaks a rule.
type Violation struct {
	From, To string
	Rule     string
}

// String returns the violation as one line, such as
// "internal/store -> internal/network: may import only ...".
func (v Violation) String() string {
	if v.To == "" {
		return fmt.Sprintf("%s %s", v.From, v.Rule)
	}
	return fmt.Sprintf("%s -> %s: %s", v.From, v.To, v.Rule)
}

// Rule messages, one per rule of PLAN.md section 6.
const (
	ruleLine    = "may import only packages to its right on its line"
	ruleLeaf    = "internal/model, internal/keys, internal/version, internal/vmnet, internal/oplog and internal/api/gen import no other package of the module"
	ruleGen     = "only internal/api/server, internal/api/client and internal/cli may import internal/api/gen"
	ruleNoLayer = "is in no layer; add it to the rules in PLAN.md section 6 and in this package"
	ruleHarness = "no package may import a test harness under tests/ or a Go tool under tools/"
	ruleCLI     = "the CLI must not contain this package"
	ruleAgent   = "the host agent must not contain this package"
)

// The three lines of the layer rule. A package may import only packages that
// stand to its right on a line they share.
var (
	leaves = []string{"internal/model", "internal/keys", "internal/version", "internal/vmnet", "internal/oplog"}

	hostLine = [][]string{
		{"cmd/feniced"},
		{"internal/api/server"},
		{"internal/core"},
		{"internal/driver", "internal/network", "internal/store", "internal/backup", "internal/image", "internal/dnsworker"},
		leaves,
	}
	cliLine = [][]string{
		{"cmd/fenice"},
		{"internal/cli"},
		{"internal/api/client"},
		leaves,
	}
	bootLine = [][]string{
		{"cmd/fenice-init"},
		{"internal/hardening"},
		{"internal/boot"},
		leaves,
	}
	lines = [][][]string{hostLine, cliLine, bootLine}
)

// gen is the generated API code. It is on no line: only genImporters may
// import it, so protobuf types never reach core or the packages below it.
const gen = "internal/api/gen"

var genImporters = []string{"internal/api/server", "internal/api/client", "internal/cli"}

// programs: each program must never contain, even through other packages, a
// package that is only on the other program's line. The CLI runs on the Mac
// and must not carry host code; the host agent must not carry Mac steps.
var programs = []struct {
	main       string
	own, other [][]string
	rule       string
}{
	{"cmd/fenice", cliLine, hostLine, ruleCLI},
	{"cmd/feniced", hostLine, cliLine, ruleAgent},
}

// Check returns every import in g that breaks a rule, sorted by From and To.
func Check(g Graph) []Violation {
	var out []Violation
	for from, imports := range g {
		if isHarness(from) {
			continue
		}
		if group(from) == "" {
			out = append(out, Violation{From: from, Rule: ruleNoLayer})
			continue
		}
		for _, to := range imports {
			if rule := brokenRule(from, to); rule != "" {
				out = append(out, Violation{From: from, To: to, Rule: rule})
			}
		}
	}
	for _, p := range programs {
		for _, pkg := range reach(g, p.main) {
			name := group(pkg)
			if onLine(p.other, name) && !onLine(p.own, name) {
				out = append(out, Violation{From: p.main, To: pkg, Rule: p.rule})
			}
		}
	}
	slices.SortFunc(out, func(a, b Violation) int {
		return strings.Compare(a.From+" "+a.To, b.From+" "+b.To)
	})
	return out
}

// brokenRule returns the rule that an import from package from to package to
// breaks, or "" when the import is allowed.
func brokenRule(from, to string) string {
	if isHarness(to) {
		return ruleHarness
	}
	from, to = group(from), group(to)
	switch {
	case from == to:
		return ""
	case from == gen || slices.Contains(leaves, from):
		return ruleLeaf
	case to == gen && slices.Contains(genImporters, from):
		return ""
	case to == gen:
		return ruleGen
	}
	for _, line := range lines {
		fromRank, toRank := rank(line, from), rank(line, to)
		if fromRank >= 0 && toRank > fromRank {
			return ""
		}
	}
	return ruleLine
}

// group returns the named package that pkg belongs to: the package itself or
// its nearest named parent, so "internal/driver/firecracker" is in
// "internal/driver". It returns "" for a package that no rule names.
func group(pkg string) string {
	best := ""
	for _, name := range append(slices.Concat(slices.Concat(lines...)...), gen) {
		if (pkg == name || strings.HasPrefix(pkg, name+"/")) && len(name) > len(best) {
			best = name
		}
	}
	return best
}

func onLine(line [][]string, name string) bool {
	return rank(line, name) >= 0
}

func rank(line [][]string, name string) int {
	for i, layer := range line {
		if slices.Contains(layer, name) {
			return i
		}
	}
	return -1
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

// isHarness reports whether pkg is a test harness under tests/ or a Go tool
// under tools/ (docs/agents/go-tools.md). They are in no layer and may
// import anything; no other package may import them.
func isHarness(pkg string) bool {
	return pkg == "tests" || strings.HasPrefix(pkg, "tests/") || strings.HasPrefix(pkg, "tools/")
}
