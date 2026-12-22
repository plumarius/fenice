package hardening

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/plumarius/fenice/internal/boot"
)

// scripts/check-kernel-config rejects a near-miss "not set" line, so the
// exact form in optionUnset sees every such rule.
var (
	optionSet   = regexp.MustCompile(`^(CONFIG_[A-Za-z0-9_]+)=`)
	optionUnset = regexp.MustCompile(`^# (CONFIG_[A-Za-z0-9_]+) is not set$`)
)

// readItems lists every item, once, from the repo at root: the options in
// os/kernel/rules.txt and os/kernel/hardening.config, the sysctls that
// fenice-init writes, and each parameter of each Board's CONFIG_CMDLINE as
// "cmdline:" and the parameter.
func readItems(root string) ([]string, error) {
	var items []string
	add := func(item string) {
		if !slices.Contains(items, item) {
			items = append(items, item)
		}
	}
	boards, err := filepath.Glob(filepath.Join(root, "os/board/*/linux.config"))
	if err != nil {
		return nil, err
	}
	files := append([]string{
		filepath.Join(root, "os/kernel/rules.txt"),
		filepath.Join(root, "os/kernel/hardening.config"),
	}, boards...)
	for _, file := range files {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		if slices.Contains(boards, file) {
			// Only the command line of a Board fragment holds items.
			params, err := cmdline(file, b)
			if err != nil {
				return nil, err
			}
			for _, param := range params {
				add("cmdline:" + param)
			}
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			if m := optionSet.FindStringSubmatch(line); m != nil {
				add(m[1])
			} else if m := optionUnset.FindStringSubmatch(line); m != nil {
				add(m[1])
			}
		}
	}
	for _, s := range boot.Sysctls {
		add(s.Name)
	}
	return items, nil
}

// boardCmdline lists the parameters that every Board's CONFIG_CMDLINE must
// have. The items come from each Board's own command line, so a parameter
// removed from a Board also removes its item, and the coverage test cannot
// see that; the runtime proof sees it only on the Board that boots. A
// parameter that only some Boards need, such as console=ttyS0, is not here.
var boardCmdline = []string{
	"kvm_intel.nested=0",
	"noinitrd",
	"ipv6.disable_ipv6=1",
	"page_alloc.shuffle=1",
}

// cmdline returns the parameters of the CONFIG_CMDLINE line in the Board
// fragment b, read from file, or none when it has no such line.
func cmdline(file string, b []byte) ([]string, error) {
	var params []string
	for _, line := range strings.Split(string(b), "\n") {
		if value, ok := strings.CutPrefix(line, "CONFIG_CMDLINE="); ok {
			s, err := strconv.Unquote(value)
			if err != nil {
				return nil, fmt.Errorf("%s: CONFIG_CMDLINE: %w", file, err)
			}
			params = append(params, strings.Fields(s)...)
		}
	}
	return params, nil
}

// checkCmdline returns one line for each parameter of boardCmdline that a
// Board in the repo at root lacks.
func checkCmdline(root string) ([]string, error) {
	boards, err := filepath.Glob(filepath.Join(root, "os/board/*/linux.config"))
	if err != nil {
		return nil, err
	}
	if len(boards) == 0 {
		return nil, fmt.Errorf("%s: no Board has a linux.config", root)
	}
	var problems []string
	for _, file := range boards {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		params, err := cmdline(file, b)
		if err != nil {
			return nil, err
		}
		for _, want := range boardCmdline {
			if !slices.Contains(params, want) {
				problems = append(problems, fmt.Sprintf("%s: CONFIG_CMDLINE lacks %s", file, want))
			}
		}
	}
	return problems, nil
}

// check returns one line for each way the proofs and exceptions fail to
// cover items: an item with neither, an item with both, a name that is no
// item, and an exception with no reason.
func check(items []string, proofs []Proof, exceptions map[string]Exception) []string {
	var problems []string
	proved := map[string]bool{}
	for _, p := range proofs {
		for _, item := range p.Covers {
			proved[item] = true
			if !slices.Contains(items, item) {
				problems = append(problems, fmt.Sprintf("%s: proof %q covers it, but it is no item", item, p.Name))
			}
		}
	}
	for _, item := range items {
		_, excepted := exceptions[item]
		switch {
		case proved[item] && excepted:
			problems = append(problems, item+": has a proof and an exception")
		case !proved[item] && !excepted:
			problems = append(problems, item+": no proof and no exception")
		}
	}
	names := make([]string, 0, len(exceptions))
	for name := range exceptions {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !slices.Contains(items, name) {
			problems = append(problems, name+": has an exception, but it is no item")
		}
		if exceptions[name].reason == "" {
			problems = append(problems, name+": the exception gives no reason")
		}
	}
	return problems
}
