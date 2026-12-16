package boot

// The firmware's boot record (FPDT), for the console (#156). The kernel
// shows it under /sys/firmware/acpi/fpdt/boot with CONFIG_ACPI_FPDT
// (os/kernel/rules.txt). This file has no build tag, so its tests also run
// on the Mac.

import (
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
)

// FPDTBootDir is where the kernel shows the firmware's boot record.
const FPDTBootDir = "/sys/firmware/acpi/fpdt/boot"

// fpdtFields are the files of the boot record, in the order of the boot.
// Each holds a time in ns since the CPU's reset.
var fpdtFields = []string{
	"firmware_start", "bootloader_load", "bootloader_launch",
	"exitbootservice_start", "exitbootservice_end",
}

// FirmwareTimes reads the boot record from fsys, the folder FPDTBootDir,
// and gives one line with each time in seconds:
//
//	fpdt: firmware_start=0.000s bootloader_load=1.234s bootloader_launch=1.456s ...
//
// On fenice the boot loader is the EFI file itself, so bootloader_launch
// minus bootloader_load is the time the firmware takes to read the image.
// When the firmware has no FPDT table, the folder is missing, and the line
// is empty with no error.
func FirmwareTimes(fsys fs.FS) (string, error) {
	parts := []string{"fpdt:"}
	for _, name := range fpdtFields {
		b, err := fs.ReadFile(fsys, name+"_ns")
		if errors.Is(err, fs.ErrNotExist) && name == fpdtFields[0] {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		ns, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		if err != nil {
			return "", fmt.Errorf("%s_ns: %w", name, err)
		}
		// Rounded to ms with integers, so no float rounding moves a digit.
		ms := (ns + 500_000) / 1_000_000
		parts = append(parts, fmt.Sprintf("%s=%d.%03ds", name, ms/1000, ms%1000))
	}
	return strings.Join(parts, " "), nil
}
