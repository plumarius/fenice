package boot

import (
	"testing"
	"testing/fstest"
)

// fpdtBoot is /sys/firmware/acpi/fpdt/boot as the 6.18 kernel writes it:
// one file per field of the firmware's boot record, in ns since reset.
func fpdtBoot(load string) fstest.MapFS {
	return fstest.MapFS{
		"firmware_start_ns":        {Data: []byte("0\n")},
		"bootloader_load_ns":       {Data: []byte(load + "\n")},
		"bootloader_launch_ns":     {Data: []byte("1456000000\n")},
		"exitbootservice_start_ns": {Data: []byte("2000000000\n")},
		"exitbootservice_end_ns":   {Data: []byte("2010500000\n")},
	}
}

// The firmware's own record of the boot, before the kernel: how long it
// took to start, and to load the EFI file.
func TestFirmwareTimesPrintsTheBootRecord(t *testing.T) {
	line, err := FirmwareTimes(fpdtBoot("1234000000"))
	want := "fpdt: firmware_start=0.000s bootloader_load=1.234s bootloader_launch=1.456s exitbootservice_start=2.000s exitbootservice_end=2.011s"
	if err != nil || line != want {
		t.Errorf("FirmwareTimes = %q, %v; want %q", line, err, want)
	}
}

// OVMF may publish no FPDT table, and then the kernel makes no folder. That
// is no error, and gives no line.
func TestFirmwareTimesSaysNothingWithoutTheTable(t *testing.T) {
	line, err := FirmwareTimes(fstest.MapFS{})
	if err != nil || line != "" {
		t.Errorf("FirmwareTimes = %q, %v; want no line and no error", line, err)
	}
}

func TestFirmwareTimesRejectsAValueThatIsNotANumber(t *testing.T) {
	if line, err := FirmwareTimes(fpdtBoot("soon")); err == nil {
		t.Errorf("FirmwareTimes = %q, want an error", line)
	}
}
