#!/bin/sh
# The kernel has the EFI stub and the initramfs built in, so bzImage is the
# whole host OS as one EFI program.
set -eu
cp "${BINARIES_DIR}/bzImage" "${BINARIES_DIR}/fenice.efi"
