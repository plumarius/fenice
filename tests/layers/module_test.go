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

const module = "github.com/plumarius/fenice"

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
	cmd := exec.Command("go", "list", "-e", "-json", "./...")
	cmd.Dir = "../.."
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, stderr.String())
	}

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
			if rel, ok := relative(imp); ok {
				imports = append(imports, rel)
			}
		}
		rel, _ := relative(p.ImportPath)
		g[rel] = imports
	}
	return g
}

func relative(path string) (string, bool) {
	if path == module {
		return ".", true
	}
	return strings.CutPrefix(path, module+"/")
}
