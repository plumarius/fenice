package boot

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckClocksource(t *testing.T) {
	write := func(t *testing.T, content string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "current_clocksource")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	cases := []struct {
		name            string
		path            func(t *testing.T) string
		underHypervisor bool
		wantVal         string
		wantErr         string
		wantIs          error
	}{
		{
			name:            "tsc on bare metal passes",
			path:            func(t *testing.T) string { return write(t, "tsc\n") },
			underHypervisor: false,
			wantVal:         "tsc",
		},
		{
			name:            "hpet on bare metal fails",
			path:            func(t *testing.T) string { return write(t, "hpet\n") },
			underHypervisor: false,
			wantVal:         "hpet",
			wantErr:         "hpet",
		},
		{
			name:            "acpi_pm on bare metal fails",
			path:            func(t *testing.T) string { return write(t, "acpi_pm\n") },
			underHypervisor: false,
			wantVal:         "acpi_pm",
			wantErr:         "acpi_pm",
		},
		{
			name:            "kvm-clock under hypervisor passes",
			path:            func(t *testing.T) string { return write(t, "kvm-clock\n") },
			underHypervisor: true,
			wantVal:         "kvm-clock",
		},
		{
			name:            "hpet under hypervisor passes",
			path:            func(t *testing.T) string { return write(t, "hpet\n") },
			underHypervisor: true,
			wantVal:         "hpet",
		},
		{
			name:            "tsc under hypervisor passes",
			path:            func(t *testing.T) string { return write(t, "tsc\n") },
			underHypervisor: true,
			wantVal:         "tsc",
		},
		{
			name:            "empty file on bare metal fails",
			path:            func(t *testing.T) string { return write(t, "\n") },
			underHypervisor: false,
			wantErr:         "empty",
		},
		{
			name:            "empty file under hypervisor fails",
			path:            func(t *testing.T) string { return write(t, "  \n") },
			underHypervisor: true,
			wantErr:         "empty",
		},
		{
			name:            "missing file on bare metal fails",
			path:            func(t *testing.T) string { return filepath.Join(t.TempDir(), "missing") },
			underHypervisor: false,
			wantIs:          fs.ErrNotExist,
		},
		{
			name:            "missing file under hypervisor fails",
			path:            func(t *testing.T) string { return filepath.Join(t.TempDir(), "missing") },
			underHypervisor: true,
			wantIs:          fs.ErrNotExist,
		},
		{
			// Passing a directory fails os.ReadFile even when tests run as root
			// (make check-linux).
			name:            "unreadable path on bare metal fails",
			path:            func(t *testing.T) string { return t.TempDir() },
			underHypervisor: false,
			wantErr:         "directory",
		},
		{
			name:            "unreadable path under hypervisor fails",
			path:            func(t *testing.T) string { return t.TempDir() },
			underHypervisor: true,
			wantErr:         "directory",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := CheckClocksource(c.path(t), c.underHypervisor)
			if got != c.wantVal {
				t.Errorf("value = %q, want %q", got, c.wantVal)
			}
			switch {
			case c.wantErr == "" && c.wantIs == nil:
				if err != nil {
					t.Errorf("err = %v, want nil", err)
				}
			case c.wantIs != nil:
				if !errors.Is(err, c.wantIs) {
					t.Errorf("err = %v, want %v", err, c.wantIs)
				}
			default:
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Errorf("err = %v, want error naming %q", err, c.wantErr)
				}
			}
		})
	}
}

func TestHealthLineClocksource(t *testing.T) {
	cases := []struct {
		name            string
		content         string
		underHypervisor bool
		wantLine        string
	}{
		{
			name:            "bare metal tsc",
			content:         "tsc\n",
			underHypervisor: false,
			wantLine:        "fenice: HEALTHY hypervisor=no clocksource=tsc",
		},
		{
			name:            "bare metal hpet",
			content:         "hpet\n",
			underHypervisor: false,
			wantLine:        "fenice: FAILED clocksource: got hpet, want tsc",
		},
		{
			name:            "hypervisor kvm-clock",
			content:         "kvm-clock\n",
			underHypervisor: true,
			wantLine:        "fenice: HEALTHY hypervisor=yes clocksource=kvm-clock",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "current_clocksource")
			if err := os.WriteFile(p, []byte(c.content), 0o600); err != nil {
				t.Fatal(err)
			}
			var got string
			h := NewHealth(func(line string) { got = line }, "hypervisor", "clocksource")
			hyp := "no"
			if c.underHypervisor {
				hyp = "yes"
			}
			h.Set("hypervisor", hyp, nil)
			cs, err := CheckClocksource(p, c.underHypervisor)
			h.Set("clocksource", cs, err)
			if got != c.wantLine {
				t.Errorf("line = %q, want %q", got, c.wantLine)
			}
		})
	}
}

func TestWaitClocksource(t *testing.T) {
	t.Run("settles from tsc-early to tsc on bare metal", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "current_clocksource")
		if err := os.WriteFile(p, []byte("tsc-early\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		tmp := filepath.Join(dir, "next")
		if err := os.WriteFile(tmp, []byte("tsc\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			time.Sleep(20 * time.Millisecond)
			_ = os.Rename(tmp, p)
		}()
		defer func() { <-done }()
		got, err := WaitClocksource(p, false, time.Second, 5*time.Millisecond)
		if err != nil || got != "tsc" {
			t.Fatalf("got (%q, %v), want (\"tsc\", nil)", got, err)
		}
	})

	t.Run("timeout on tsc-early fails on bare metal", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "current_clocksource")
		if err := os.WriteFile(p, []byte("tsc-early\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := WaitClocksource(p, false, 20*time.Millisecond, 5*time.Millisecond)
		if got != "tsc-early" || err == nil || !strings.Contains(err.Error(), "tsc-early") {
			t.Fatalf("got (%q, %v), want (\"tsc-early\", error naming tsc-early)", got, err)
		}
	})

	t.Run("timeout on tsc-early passes under hypervisor", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "current_clocksource")
		if err := os.WriteFile(p, []byte("tsc-early\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := WaitClocksource(p, true, 20*time.Millisecond, 5*time.Millisecond)
		if err != nil || got != "tsc-early" {
			t.Fatalf("got (%q, %v), want (\"tsc-early\", nil)", got, err)
		}
	})
}
