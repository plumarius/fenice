package boot

import "testing"

const mib = 1 << 20

func TestRootSize(t *testing.T) {
	cases := []struct {
		name      string
		used, ram uint64
		want      uint64
		wantErr   bool
	}{
		{"empty image gets the headroom", 0, 4096 * mib, 64 * mib, false},
		{"rounds up to whole MiB", 10*mib + 1, 4096 * mib, 75 * mib, false},
		{"exact MiB stays", 10 * mib, 4096 * mib, 74 * mib, false},
		{"exactly a quarter of RAM is allowed", 192 * mib, 1024 * mib, 256 * mib, false},
		{"more than a quarter of RAM is refused", 193 * mib, 1024 * mib, 0, true},
		{"no RAM reported is refused", 0, 0, 0, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := RootSize(c.used, c.ram)
			if (err != nil) != c.wantErr {
				t.Fatalf("RootSize(%d, %d) error = %v, want error %v", c.used, c.ram, err, c.wantErr)
			}
			if got != c.want {
				t.Errorf("RootSize(%d, %d) = %d MiB, want %d MiB", c.used, c.ram, got/mib, c.want/mib)
			}
		})
	}
}

func TestRootInodes(t *testing.T) {
	cases := []struct{ entries, want uint64 }{
		{0, 8192},
		{100, 8392},
		{5000, 18192},
	}
	for _, c := range cases {
		if got := RootInodes(c.entries); got != c.want {
			t.Errorf("RootInodes(%d) = %d, want %d", c.entries, got, c.want)
		}
	}
}
