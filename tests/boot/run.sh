#!/bin/sh
# The boot test. It boots a host image in QEMU with OVMF the way a real
# machine starts it: the firmware finds EFI/BOOT/BOOTX64.EFI on a FAT disk,
# with no UEFI shell step. Then it waits for one line on the serial console.
#
# Usage: BOOT_EXPECT=TEXT [BOOT_TIMEOUT=SECONDS] run.sh EFI LOG
#   EFI           the host image (bin/fenice-BOARD.efi)
#   LOG           where the serial console is written; kept after the test
#   BOOT_EXPECT   a fixed string; the test passes when a line of LOG has it
#   BOOT_TIMEOUT  how many seconds to wait, 120 by default
# The two settings come from the environment, so any characters survive the
# way from make, through the build machine, to here.
#
# QEMU uses TCG, not KVM, and has no network device yet (#42 adds one).
#
# Exit status: 0 when BOOT_EXPECT appeared, 1 when it did not (on timeout, or
# when QEMU stopped first, as after a kernel panic), 2 on bad input.
set -eu

bad_input() {
	echo "boot-test: $*" >&2
	exit 2
}

[ "$#" -eq 2 ] || bad_input "usage: BOOT_EXPECT=TEXT [BOOT_TIMEOUT=SECONDS] run.sh EFI LOG"
efi=$1
log=$2
expect=${BOOT_EXPECT:-}
timeout=${BOOT_TIMEOUT:-120}
ovmf_code=${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}
ovmf_vars=${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}

# An empty string would match the first line of any log.
[ -n "$expect" ] || bad_input "BOOT_EXPECT is empty"
case $timeout in
'' | *[!0-9]*) bad_input "BOOT_TIMEOUT must be a whole number of seconds, not \"$timeout\"" ;;
esac
command -v qemu-system-x86_64 >/dev/null || bad_input "qemu-system-x86_64 not found"
for f in "$efi" "$ovmf_code" "$ovmf_vars"; do
	[ -f "$f" ] || bad_input "$f: no such file"
done

work=$(mktemp -d)
pid=
# shellcheck disable=SC2317,SC2329 # called by the trap below (older shellcheck says SC2317)
cleanup() {
	if [ -n "$pid" ]; then
		kill "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	fi
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

# The EFI disk: QEMU shows the folder to the guest as a read-only FAT disk.
mkdir -p "$work/esp/EFI/BOOT"
cp "$efi" "$work/esp/EFI/BOOT/BOOTX64.EFI"
# OVMF writes its variables, so each run gets a fresh copy.
cp "$ovmf_vars" "$work/vars.fd"
mkdir -p "$(dirname "$log")"
: >"$log"

qemu-system-x86_64 -machine q35 -accel tcg -m 1024 \
	-nodefaults -display none -monitor none -no-reboot \
	-drive if=pflash,format=raw,readonly=on,file="$ovmf_code" \
	-drive if=pflash,format=raw,file="$work/vars.fd" \
	-drive if=virtio,format=raw,readonly=on,file=fat:"$work/esp" \
	-serial file:"$log" &
pid=$!

waited=0
while ! grep -qF -- "$expect" "$log"; do
	if ! kill -0 "$pid" 2>/dev/null; then
		reason="QEMU stopped"
		break
	fi
	if [ "$waited" -ge "$timeout" ]; then
		reason="no match after ${timeout}s"
		break
	fi
	sleep 1
	waited=$((waited + 1))
done

# QEMU can print the line and stop between the two checks above.
if grep -qF -- "$expect" "$log"; then
	echo "boot-test: found \"$expect\" after about ${waited}s"
	exit 0
fi
echo "boot-test: $reason, \"$expect\" did not appear. The end of $log:" >&2
# Only printable ASCII: the firmware writes terminal escape codes.
tail -n 30 "$log" | tr -cd '\n\t -~' >&2
exit 1
