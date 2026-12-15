#!/bin/sh
# The boot test. It boots a host image in QEMU with OVMF the way a real
# machine starts it: the firmware finds EFI/BOOT/BOOTX64.EFI on a FAT disk,
# with no UEFI shell step. Then it waits for lines on the serial console.
#
# Usage: BOOT_EXPECT=TEXT [BOOT_TIMEOUT=SECONDS] [BOOT_PLUG_AFTER=TEXT]
#        [BOOT_NIC=none] [BOOT_REJECT=TEXT] run.sh EFI LOG
#   EFI              the host image (bin/fenice-BOARD.efi)
#   LOG              where the serial console is written; kept after the test
#   BOOT_EXPECT      fixed strings, one per line; the test passes when each
#                    one is in a line of LOG
#   BOOT_TIMEOUT     how many seconds to wait, 120 by default
#   BOOT_PLUG_AFTER  when set, the network cable is unplugged at the start and
#                    plugged in once a line of LOG has this fixed string
#   BOOT_NIC         "none" boots with no network card at all
#   BOOT_REJECT      a fixed string that must not be in LOG when BOOT_EXPECT
#                    is found
# The settings come from the environment, so any characters survive the way
# from make, through the build machine, to here.
#
# QEMU uses TCG, not KVM. Its one network card is virtio-net on QEMU's user
# network, which gives the address, a router and DNS with DHCP. The cable is
# switched with QMP set_link, over two named pipes.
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
plug_after=${BOOT_PLUG_AFTER:-}
nic=${BOOT_NIC:-}
reject=${BOOT_REJECT:-}
ovmf_code=${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}
ovmf_vars=${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}

# An empty string would match the first line of any log.
[ -n "$expect" ] || bad_input "BOOT_EXPECT is empty"
case $nic in
'') set -- -netdev user,id=net0 -device virtio-net-pci,netdev=net0,id=nic0 ;;
none)
	[ -z "$plug_after" ] || bad_input "BOOT_PLUG_AFTER needs a network card"
	set -- -nic none
	;;
*) bad_input "BOOT_NIC must be empty or none" ;;
esac
case $timeout in
'' | *[!0-9]*) bad_input "BOOT_TIMEOUT must be a whole number of seconds, not \"$timeout\"" ;;
esac
command -v qemu-system-x86_64 >/dev/null || bad_input "qemu-system-x86_64 not found"
for f in "$efi" "$ovmf_code" "$ovmf_vars"; do
	[ -f "$f" ] || bad_input "$f: no such file"
done

work=$(mktemp -d)
pid=
qmp_reader=
# shellcheck disable=SC2317,SC2329 # called by the trap below (older shellcheck says SC2317)
cleanup() {
	for p in $pid $qmp_reader; do
		kill "$p" 2>/dev/null || true
		wait "$p" 2>/dev/null || true
	done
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

# QMP on two named pipes: QEMU reads commands from qmp.in and writes answers
# to qmp.out. Both sides open them for reading and writing: opening a named
# pipe that way never blocks, also when QEMU stops at once.
mkfifo "$work/qmp.in" "$work/qmp.out"
# The clock starts in 2000, as with an empty RTC battery: fenice-init must
# raise it to the floor.
qemu-system-x86_64 -machine q35 -accel tcg -m 1024 \
	-rtc base=2000-01-01 \
	-nodefaults -display none -monitor none -no-reboot \
	-drive if=pflash,format=raw,readonly=on,file="$ovmf_code" \
	-drive if=pflash,format=raw,file="$work/vars.fd" \
	-drive if=virtio,format=raw,readonly=on,file=fat:"$work/esp" \
	"$@" \
	-qmp pipe:"$work/qmp" -S \
	-serial file:"$log" &
pid=$!
cat "$work/qmp.out" >"$work/qmp.log" &
qmp_reader=$!
exec 3<>"$work/qmp.in"

# qmp COMMAND [ARGUMENTS]: QEMU runs the commands in order.
qmp() {
	printf '{"execute":"%s","arguments":{%s}}\n' "$1" "${2:-}" >&3
}
qmp qmp_capabilities
if [ -n "$plug_after" ]; then
	qmp set_link '"name":"nic0","up":false'
fi
qmp cont

# all_found: every line of BOOT_EXPECT is in LOG.
all_found() {
	printf '%s\n' "$expect" | while IFS= read -r line; do
		[ -z "$line" ] || grep -qF -- "$line" "$log" || exit 1
	done
}

waited=0
while ! all_found; do
	if [ -n "$plug_after" ] && grep -qF -- "$plug_after" "$log"; then
		echo "boot-test: plugging the cable in after about ${waited}s"
		qmp set_link '"name":"nic0","up":true'
		plug_after=
	fi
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

# QEMU can print the lines and stop between the two checks above. The cable
# must have been plugged in: else it was never unplugged, and the test
# proved nothing about waiting for carrier.
if [ -n "$plug_after" ]; then
	reason="\"$plug_after\" never appeared, so the cable was never plugged in"
elif [ -n "$reject" ] && grep -qF -- "$reject" "$log"; then
	reason="\"$reject\" appeared"
elif all_found; then
	echo "boot-test: found every line of BOOT_EXPECT after about ${waited}s"
	exit 0
fi
echo "boot-test: $reason. BOOT_EXPECT:" >&2
printf '%s\n' "$expect" | sed 's/^/  /' >&2
echo "The end of $log:" >&2
# Only printable ASCII: the firmware writes terminal escape codes.
tail -n 30 "$log" | tr -cd '\n\t -~' >&2
echo "QMP answers:" >&2
tail -n 10 "$work/qmp.log" >&2
exit 1
