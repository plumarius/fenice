package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

const goProxy = "https://proxy.golang.org/"

var majorSuffix = regexp.MustCompile(`/v([0-9]+)$`)

// goTools checks the modules of the tool directives in tools/*/go.mod.
// Dependabot does not read the tool directive, so nothing else watches
// these.
func (c *checker) goTools() []row {
	files, err := filepath.Glob(filepath.Join(c.repo, "tools/*/go.mod"))
	if err != nil {
		return []row{c.errorRow("tools", "?", "could not read the repository", err)}
	}
	var rows []row
	for _, file := range files {
		dir := filepath.Base(filepath.Dir(file))
		mods, err := toolModules(file)
		if err != nil {
			rows = append(rows, c.errorRow("tools/"+dir, "?", "could not read go.mod", err))
			continue
		}
		for _, m := range mods {
			rows = append(rows, c.goModule("tools/"+dir+": "+m.Path, m.Path, m.Version)...)
		}
	}
	return rows
}

type module struct{ Path, Version string }

// toolModules returns the module of every tool directive in a go.mod, read
// by the go command itself. The module of a tool is the required module
// whose path is the longest prefix of the tool's package path that ends at
// a "/".
func toolModules(file string) ([]module, error) {
	out, err := exec.Command("go", "mod", "edit", "-json", "-modfile="+file).Output()
	if err != nil {
		return nil, err
	}
	var mf struct {
		Require []module
		Tool    []struct{ Path string }
	}
	if err := json.Unmarshal(out, &mf); err != nil {
		return nil, err
	}
	var mods []module
	seen := map[string]bool{}
	for _, tool := range mf.Tool {
		var best module
		for _, req := range mf.Require {
			if (tool.Path == req.Path || strings.HasPrefix(tool.Path, req.Path+"/")) && len(req.Path) > len(best.Path) {
				best = req
			}
		}
		if best.Path == "" {
			return nil, errors.New("no require line for tool " + tool.Path)
		}
		if !seen[best.Path] {
			seen[best.Path] = true
			mods = append(mods, best)
		}
	}
	return mods, nil
}

func (c *checker) goModule(name, path, pinned string) []row {
	if !validVersion(pinned) {
		return []row{c.errorRow(name, "?", "pin is not a release version", nil)}
	}
	versions, err := c.proxyList(path)
	if err != nil {
		return []row{c.errorRow(name, pinned, "could not read proxy.golang.org", err)}
	}
	newerVersions, found := newer(pinned, versions)
	if !found {
		return []row{c.errorRow(name, pinned, "pinned version not found upstream", nil)}
	}
	var rels []release
	for _, v := range newerVersions {
		body, err := c.fetch.get(goProxy + escapePath(path) + "/@v/" + v + ".info")
		var info struct{ Time string }
		if err == nil {
			err = json.Unmarshal(body, &info)
		}
		var rel release
		if err == nil {
			rel.version = v
			rel.date, err = parseTime(info.Time)
		}
		if err != nil {
			return []row{c.errorRow(name, pinned, "could not read proxy.golang.org", err)}
		}
		rels = append(rels, rel)
	}
	rows := []row{c.judge(name, pinned, rels)}

	// A new major version lives at another module path, so the list above
	// never shows it.
	next := nextMajor(path)
	nextVersions, err := c.proxyList(next)
	var status httpStatusError
	switch {
	case errors.As(err, &status) && (status.code == http.StatusNotFound || status.code == http.StatusGone):
	case err != nil:
		rows = append(rows, c.errorRow(name, pinned, "could not read proxy.golang.org", err))
	case len(nextVersions) > 0:
		newest := nextVersions[0]
		for _, v := range nextVersions {
			if compareVersions(v, newest) > 0 {
				newest = v
			}
		}
		rows = append(rows, row{name: name + " new major", status: statusInfo, note: "new major: " + next + " " + newest})
	}
	return rows
}

// proxyList returns the release versions of a module; pre-releases and
// pseudo-versions fail validVersion and are dropped.
func (c *checker) proxyList(path string) ([]string, error) {
	body, err := c.fetch.get(goProxy + escapePath(path) + "/@v/list")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, v := range strings.Fields(string(body)) {
		if validVersion(v) && strings.HasPrefix(v, "v") {
			out = append(out, v)
		}
	}
	return out, nil
}

// nextMajor returns the module path of the next major version:
// ".../v2" becomes ".../v3", and a path with no /vN gets "/v2".
func nextMajor(path string) string {
	if m := majorSuffix.FindStringSubmatch(path); m != nil {
		n, _ := strconv.Atoi(m[1])
		return strings.TrimSuffix(path, m[0]) + "/v" + strconv.Itoa(n+1)
	}
	return path + "/v2"
}

// escapePath applies the module proxy's case encoding:
// "github.com/Microsoft/x" becomes "github.com/!microsoft/x".
func escapePath(p string) string {
	var b strings.Builder
	for _, r := range p {
		if unicode.IsUpper(r) {
			b.WriteByte('!')
			r = unicode.ToLower(r)
		}
		b.WriteRune(r)
	}
	return b.String()
}
