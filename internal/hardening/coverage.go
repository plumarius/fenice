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
		board := slices.Contains(boards, file)
		for _, line := range strings.Split(string(b), "\n") {
			if board {
				// Only the command line of a Board fragment holds items.
				if cmdline, ok := strings.CutPrefix(line, "CONFIG_CMDLINE="); ok {
					params, err := strconv.Unquote(cmdline)
					if err != nil {
						return nil, fmt.Errorf("%s: CONFIG_CMDLINE: %w", file, err)
					}
					for _, param := range strings.Fields(params) {
						add("cmdline:" + param)
					}
				}
				continue
			}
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
