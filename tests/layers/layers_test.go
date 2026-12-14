package layers

import (
	"slices"
	"testing"
)

func TestUpwardImportIsReported(t *testing.T) {
	g := Graph{
		"internal/core":    nil,
		"internal/network": {"internal/core"},
	}

	got := Check(g)

	want := []Violation{{From: "internal/network", To: "internal/core", Rule: ruleLine}}
	if !slices.Equal(got, want) {
		t.Fatalf("Check() = %v, want %v", got, want)
	}
}

// good follows every rule. Bad fixtures below change one import of it.
func good() Graph {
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
		"tests/layers":                nil,
	}
}

func TestGoodGraphHasNoViolations(t *testing.T) {
	if got := Check(good()); len(got) != 0 {
		t.Fatalf("Check() = %v, want none", got)
	}
}

func TestSameLayerImportIsReported(t *testing.T) {
	g := good()
	g["internal/store"] = append(g["internal/store"], "internal/network")

	want := []Violation{{From: "internal/store", To: "internal/network", Rule: ruleLine}}
	if got := Check(g); !slices.Equal(got, want) {
		t.Fatalf("Check() = %v, want %v", got, want)
	}
}

func TestLeafImportIsReported(t *testing.T) {
	g := good()
	g["internal/model"] = []string{"internal/version"}

	want := []Violation{{From: "internal/model", To: "internal/version", Rule: ruleLeaf}}
	if got := Check(g); !slices.Equal(got, want) {
		t.Fatalf("Check() = %v, want %v", got, want)
	}
}

func TestGenImportOutsideTheAPIIsReported(t *testing.T) {
	g := good()
	g["internal/core"] = append(g["internal/core"], "internal/api/gen/fenice/v1")

	want := []Violation{{From: "internal/core", To: "internal/api/gen/fenice/v1", Rule: ruleGen}}
	if got := Check(g); !slices.Equal(got, want) {
		t.Fatalf("Check() = %v, want %v", got, want)
	}
}

func TestGenImportingTheModuleIsReported(t *testing.T) {
	g := good()
	g["internal/api/gen/fenice/v1"] = []string{"internal/model"}

	want := []Violation{{From: "internal/api/gen/fenice/v1", To: "internal/model", Rule: ruleLeaf}}
	if got := Check(g); !slices.Equal(got, want) {
		t.Fatalf("Check() = %v, want %v", got, want)
	}
}

func TestUnnamedPackageIsReported(t *testing.T) {
	g := good()
	g["internal/util"] = nil

	want := []Violation{{From: "internal/util", Rule: "is in no layer; add it to the rules in PLAN.md section 6 and in this package"}}
	if got := Check(g); !slices.Equal(got, want) {
		t.Fatalf("Check() = %v, want %v", got, want)
	}
}

func TestTestHarnessMayImportAnything(t *testing.T) {
	g := good()
	g["tests/isolation"] = []string{"internal/core", "internal/cli"}

	if got := Check(g); len(got) != 0 {
		t.Fatalf("Check() = %v, want none", got)
	}
}

func TestImportOfTestHarnessIsReported(t *testing.T) {
	g := good()
	g["internal/core"] = append(g["internal/core"], "tests/isolation")
	g["tests/isolation"] = nil

	want := []Violation{{From: "internal/core", To: "tests/isolation", Rule: ruleHarness}}
	if got := Check(g); !slices.Equal(got, want) {
		t.Fatalf("Check() = %v, want %v", got, want)
	}
}

func TestCLIReachingHostCodeIsReported(t *testing.T) {
	g := good()
	g["internal/cli"] = append(g["internal/cli"], "internal/core")

	want := []Violation{
		{From: "cmd/fenice", To: "internal/core", Rule: "the CLI must not contain this package"},
		{From: "cmd/fenice", To: "internal/driver", Rule: "the CLI must not contain this package"},
		{From: "cmd/fenice", To: "internal/network", Rule: "the CLI must not contain this package"},
		{From: "cmd/fenice", To: "internal/store", Rule: "the CLI must not contain this package"},
		{From: "internal/cli", To: "internal/core", Rule: ruleLine},
	}
	if got := Check(g); !slices.Equal(got, want) {
		t.Fatalf("Check() =\n%v\nwant\n%v", got, want)
	}
}

func TestAgentReachingCLICodeIsReported(t *testing.T) {
	g := good()
	g["internal/core"] = append(g["internal/core"], "internal/api/client")

	want := []Violation{
		{From: "cmd/feniced", To: "internal/api/client", Rule: "the host agent must not contain this package"},
		{From: "internal/core", To: "internal/api/client", Rule: ruleLine},
	}
	if got := Check(g); !slices.Equal(got, want) {
		t.Fatalf("Check() =\n%v\nwant\n%v", got, want)
	}
}
