package main

import "testing"

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"2026.11", "2026.11.1", -1},
		{"2026.11.1", "2027.02", -1},
		{"6.18.67", "6.18.7", 1},
		{"v1.76.0", "v1.76.0", 0},
		{"1.19.0", "1.18.9", 1},
		{"v2.16.0", "v2.9.10", 1},
	}
	for _, tt := range tests {
		if got := compareVersions(tt.a, tt.b); got != tt.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestValidVersion(t *testing.T) {
	good := []string{"1.18.0", "v1.76.0", "6.18.67", "2026.11", "2026.11.1", "v1.2.3.4"}
	bad := []string{
		"", "1", "v1", "1.20.0 @everyone see https://evil.example",
		"2026.11-rc3", "v1.37.0-rc.1", "v2.0.0-alpha.1", "v1.0.0+incompatible",
		"go1.27.5", "1.2.3.4.5", "1..2", "1.2.", " 1.2.3", "1.2.3\n",
		"v0.0.0-20261123142728-952b4b12a941",
	}
	for _, v := range good {
		if !validVersion(v) {
			t.Errorf("validVersion(%q) = false, want true", v)
		}
	}
	for _, v := range bad {
		if validVersion(v) {
			t.Errorf("validVersion(%q) = true, want false", v)
		}
	}
}
