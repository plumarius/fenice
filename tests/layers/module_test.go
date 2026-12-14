package layers

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestModuleFollowsLayers checks the real packages of the module, as built
// for each operating system that one of the programs runs on.
func TestModuleFollowsLayers(t *testing.T) {
	for _, target := range []struct{ goos, goarch string }{{"linux", "amd64"}, {"darwin", "arm64"}} {
		t.Run(target.goos, func(t *testing.T) {
			g := load(t, target.goos, target.goarch)
			if _, ok := g["tests/layers"]; !ok {
				t.Fatalf("go list found no tests/layers; the graph did not load: %v", g)
			}
			for _, v := range Check(g) {
				t.Error(v)
			}
		})
	}
}

// load returns the import graph of the module's packages for goos and goarch. Test files
// are left out: the rules are about the programs.
func load(t *testing.T, goos, goarch string) Graph {
	t.Helper()
	module := strings.TrimSpace(string(goList(t, nil, "-m")))
	out := goList(t, []string{"GOOS=" + goos, "GOARCH=" + goarch, "CGO_ENABLED=0"}, "-e", "-json", "./...")

	g := Graph{}
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var p struct {
			ImportPath string
			Imports    []string
			Error      *struct{ Err string }
		}
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("decode go list output: %v", err)
		}
		if p.Error != nil {
			if strings.Contains(p.Error.Err, "build constraints exclude all Go files") {
				continue
			}
			t.Fatalf("go list %s: %s", p.ImportPath, p.Error.Err)
		}
		var imports []string
		for _, imp := range p.Imports {
			if rel, ok := relative(module, imp); ok {
				imports = append(imports, rel)
			}
		}
		rel, ok := relative(module, p.ImportPath)
		if !ok {
			t.Fatalf("go list returned %s, which is outside the module %s", p.ImportPath, module)
		}
		g[rel] = imports
	}
	return g
}

// goList runs "go list" at the module root with env added to the environment.
func goList(t *testing.T, env []string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command("go", append([]string{"list"}, args...)...)
	cmd.Dir = "../.."
	cmd.Env = append(os.Environ(), env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list %v: %v\n%s", args, err, stderr.String())
	}
	return out
}

// relative returns path relative to the module root, and false for a path
// outside the module.
func relative(module, path string) (string, bool) {
	if path == module {
		return ".", true
	}
	return strings.CutPrefix(path, module+"/")
}
