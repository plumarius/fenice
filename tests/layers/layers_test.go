package layers

import (
	"slices"
	"testing"
)

// validGraph follows every rule. Each case of TestCheck changes it a little.
func validGraph() Graph {
	return Graph{
		"cmd/feniced":                 {"internal/api/server", "internal/version"},
		"internal/api/server":         {"internal/api/gen/fenice/v1", "internal/core", "internal/model", "internal/keys"},
		"internal/core":               {"internal/driver", "internal/network", "internal/store", "internal/model"},
		"internal/driver":             {"internal/model"},
		"internal/driver/firecracker": {"internal/driver", "internal/model"},
		"internal/network":            nil,
		"internal/store":              {"internal/model"},
		"cmd/fenice":                  {"internal/cli", "internal/version"},
		"internal/cli":                {"internal/api/client", "internal/api/gen/fenice/v1", "internal/keys"},
		"internal/api/client":         {"internal/api/gen/fenice/v1", "internal/keys"},
		"internal/api/gen/fenice/v1":  nil,
		"internal/model":              nil,
		"internal/keys":               nil,
		"internal/version":            nil,
		"cmd/fenice-init":             {"internal/boot", "internal/version"},
		"internal/boot":               {"internal/model"},
		"tests/layers":                nil,
	}
}

func TestCheck(t *testing.T) {
	tests := []struct {
		name   string
		change func(Graph)
		want   []Violation
	}{
		{
			name:   "valid graph",
			change: func(Graph) {},
		},
		{
			name:   "upward import",
			change: func(g Graph) { g["internal/network"] = []string{"internal/core"} },
			want:   []Violation{{"internal/network", "internal/core", ruleLine}},
		},
		{
			name:   "import in the same layer",
			change: func(g Graph) { g["internal/store"] = []string{"internal/network"} },
			want:   []Violation{{"internal/store", "internal/network", ruleLine}},
		},
		{
			name:   "leaf imports the module",
			change: func(g Graph) { g["internal/model"] = []string{"internal/version"} },
			want:   []Violation{{"internal/model", "internal/version", ruleLeaf}},
		},
		{
			name:   "generated code imports the module",
			change: func(g Graph) { g["internal/api/gen/fenice/v1"] = []string{"internal/model"} },
			want:   []Violation{{"internal/api/gen/fenice/v1", "internal/model", ruleLeaf}},
		},
		{
			name:   "generated code imported outside the API",
			change: func(g Graph) { g["internal/core"] = []string{"internal/api/gen/fenice/v1"} },
			want:   []Violation{{"internal/core", "internal/api/gen/fenice/v1", ruleGen}},
		},
		{
			name:   "package in no layer",
			change: func(g Graph) { g["internal/util"] = nil },
			want:   []Violation{{"internal/util", "", ruleNoLayer}},
		},
		{
			name:   "test harness imports anything",
			change: func(g Graph) { g["tests/isolation"] = []string{"internal/core", "internal/cli"} },
		},
		{
			name:   "Go tool imports anything",
			change: func(g Graph) { g["tools/checkdeps"] = []string{"internal/core", "internal/cli"} },
		},
		{
			name: "package imports a Go tool",
			change: func(g Graph) {
				g["internal/core"] = []string{"tools/checkdeps"}
				g["tools/checkdeps"] = nil
			},
			want: []Violation{{"internal/core", "tools/checkdeps", ruleHarness}},
		},
		{
			name: "package imports a test harness",
			change: func(g Graph) {
				g["internal/core"] = []string{"tests/isolation"}
				g["tests/isolation"] = nil
			},
			want: []Violation{{"internal/core", "tests/isolation", ruleHarness}},
		},
		{
			name:   "CLI reaches host code",
			change: func(g Graph) { g["internal/cli"] = []string{"internal/core"} },
			want: []Violation{
				{"cmd/fenice", "internal/core", ruleCLI},
				{"cmd/fenice", "internal/driver", ruleCLI},
				{"cmd/fenice", "internal/network", ruleCLI},
				{"cmd/fenice", "internal/store", ruleCLI},
				{"internal/cli", "internal/core", ruleLine},
			},
		},
		{
			name:   "boot program imports host code",
			change: func(g Graph) { g["internal/boot"] = []string{"internal/network"} },
			want:   []Violation{{"internal/boot", "internal/network", ruleLine}},
		},
		{
			name:   "host agent imports the boot program",
			change: func(g Graph) { g["internal/core"] = []string{"internal/boot"} },
			want:   []Violation{{"internal/core", "internal/boot", ruleLine}},
		},
		{
			name:   "host agent reaches CLI code",
			change: func(g Graph) { g["internal/core"] = []string{"internal/api/client"} },
			want: []Violation{
				{"cmd/feniced", "internal/api/client", ruleAgent},
				{"internal/core", "internal/api/client", ruleLine},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := validGraph()
			tt.change(g)

			if got := Check(g); !slices.Equal(got, tt.want) {
				t.Errorf("Check() =\n%v\nwant\n%v", got, tt.want)
			}
		})
	}
}
