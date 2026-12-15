#!/bin/sh
# The kernel has the EFI stub and the initramfs built in, so bzImage is the
# whole host OS as one EFI program. fenice.img is a disk with that program
# at the path the firmware boots by default, EFI/BOOT/BOOTX64.EFI: the boot
# test boots it in QEMU, and make test-vm in the test VM.
set -eu
cp "${BINARIES_DIR}/bzImage" "${BINARIES_DIR}/fenice.efi"
rm -rf "${BINARIES_DIR}/esp"
mkdir -p "${BINARIES_DIR}/esp/EFI/BOOT"
cp "${BINARIES_DIR}/fenice.efi" "${BINARIES_DIR}/esp/EFI/BOOT/BOOTX64.EFI"
support/scripts/genimage.sh -c "$(dirname "$0")/genimage.cfg"
