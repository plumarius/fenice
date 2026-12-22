#!/bin/sh
# The boot test. It boots a host disk image in QEMU with OVMF the way a real
# machine starts it: the firmware finds EFI/BOOT/BOOTX64.EFI on the disk's
# EFI system partition, with no UEFI shell step. Then it waits for lines on
# the serial console.
#
# Usage: BOOT_EXPECT=TEXT [BOOT_TIMEOUT=SECONDS] [BOOT_PLUG_AFTER=TEXT]
#        [BOOT_NIC=none] [BOOT_REJECT=TEXT] [BOOT_POWERDOWN=TEXT]
#        [BOOT_KERNEL=FILE [BOOT_APPEND=TEXT] [BOOT_INITRD=FILE]] run.sh IMG LOG
#   IMG              the host disk image (bin/fenice-BOARD.img)
#   LOG              where the serial console is written; kept after the test
#   BOOT_EXPECT      fixed strings, one per line; the test passes when each
#                    one is in a line of LOG
#   BOOT_TIMEOUT     how many seconds to wait, 120 by default
#   BOOT_PLUG_AFTER  when set, the network cable is unplugged at the start and
#                    plugged in once a line of LOG has this fixed string
#   BOOT_NIC         "none" boots with no network card at all
#   BOOT_REJECT      fixed strings, one per line; the test fails when one of
#                    them is in a line of LOG
#   BOOT_POWERDOWN   fixed strings, one per line. When set, after BOOT_EXPECT
#                    the test presses the ACPI power button (QMP
#                    system_powerdown), and passes only when each string is
#                    in a line of LOG and QEMU has stopped by itself, within
#                    BOOT_TIMEOUT seconds more
#   BOOT_KERNEL      when set, QEMU starts this EFI file itself instead of
#                    the firmware starting the disk, the way a boot loader
#                    can; the disk stays attached
#   BOOT_APPEND      with BOOT_KERNEL: the boot loader's command line
#   BOOT_INITRD      with BOOT_KERNEL: an initrd the firmware offers to the
#                    kernel
# The settings come from the environment, so any characters survive the way
# from make, through the build machine, to here.
#
# QEMU uses TCG, not KVM. The machine has an Intel IOMMU with interrupt
# remapping, as the laptop has: without one the hardening proofs fail. Its one network card is virtio-net on QEMU's user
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

[ "$#" -eq 2 ] || bad_input "usage: BOOT_EXPECT=TEXT [BOOT_TIMEOUT=SECONDS] run.sh IMG LOG"
img=$1
log=$2
expect=${BOOT_EXPECT:-}
timeout=${BOOT_TIMEOUT:-120}
plug_after=${BOOT_PLUG_AFTER:-}
nic=${BOOT_NIC:-}
reject=${BOOT_REJECT:-}
powerdown=${BOOT_POWERDOWN:-}
kernel=${BOOT_KERNEL:-}
append=${BOOT_APPEND:-}
initrd=${BOOT_INITRD:-}
ovmf_code=${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}
ovmf_vars=${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}

# An empty string would match the first line of any log.
[ -n "$expect" ] || bad_input "BOOT_EXPECT is empty"
case $nic in
'') set -- -netdev user,id=net0 -device virtio-net-pci,netdev=net0,id=nic0 ;;
none) set -- -nic none ;;
*) bad_input "BOOT_NIC must be empty or none" ;;
esac
if [ -n "$kernel" ]; then
	[ -f "$kernel" ] || bad_input "$kernel: no such file"
	set -- "$@" -kernel "$kernel"
	[ -z "$append" ] || set -- "$@" -append "$append"
	if [ -n "$initrd" ]; then
		[ -f "$initrd" ] || bad_input "$initrd: no such file"
		set -- "$@" -initrd "$initrd"
	fi
elif [ -n "$append$initrd" ]; then
	bad_input "BOOT_APPEND and BOOT_INITRD need BOOT_KERNEL"
fi
case $timeout in
'' | *[!0-9]*) bad_input "BOOT_TIMEOUT must be a whole number of seconds, not \"$timeout\"" ;;
esac
command -v qemu-system-x86_64 >/dev/null || bad_input "qemu-system-x86_64 not found"
for f in "$img" "$ovmf_code" "$ovmf_vars"; do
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
	-device intel-iommu,intremap=on \
	-drive if=pflash,format=raw,readonly=on,file="$ovmf_code" \
	-drive if=pflash,format=raw,file="$work/vars.fd" \
	-drive if=virtio,format=raw,readonly=on,file="$img" \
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

# complete_lines: LOG without its last line while that line has no newline
# yet. The UART sends a line in pieces, and the test stops QEMU as soon as it
# matches, so a match on half a line would cut off the rest, such as the
# health line's up= (scripts/check-boot-budget).
complete_lines() {
	if [ -n "$(tail -c 1 "$log")" ]; then
		sed '$d' "$log"
	else
		cat "$log"
	fi
}

# all_found [TEXT]: every line of TEXT, BOOT_EXPECT by default, is in a
# complete line of LOG.
all_found() {
	complete_lines >"$work/complete.log"
	printf '%s\n' "${1-$expect}" | while IFS= read -r line; do
		[ -z "$line" ] || grep -qF -- "$line" "$work/complete.log" || exit 1
	done
}

# rejected: prints the first line of BOOT_REJECT that is in LOG.
rejected() {
	printf '%s\n' "$reject" | while IFS= read -r line; do
		if [ -n "$line" ] && grep -qF -- "$line" "$log"; then
			printf '%s\n' "$line"
			break
		fi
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
elif found=$(rejected) && [ -n "$found" ]; then
	reason="\"$found\" appeared"
elif all_found && [ -z "$powerdown" ]; then
	echo "boot-test: found every line of BOOT_EXPECT after about ${waited}s"
	exit 0
elif all_found; then
	echo "boot-test: found every line of BOOT_EXPECT after about ${waited}s; pressing the power button"
	qmp system_powerdown
	# Both: the lines show that the Host powered off and did not restart
	# (with -no-reboot QEMU stops on either), and the stop shows that the
	# power off reached the firmware.
	waited=0
	while ! { all_found "$powerdown" && ! kill -0 "$pid" 2>/dev/null; }; do
		if [ "$waited" -ge "$timeout" ]; then
			break
		fi
		sleep 1
		waited=$((waited + 1))
	done
	if ! all_found "$powerdown"; then
		reason="no power down lines after ${timeout}s"
	elif kill -0 "$pid" 2>/dev/null; then
		reason="QEMU still runs ${timeout}s after the power down lines"
	else
		echo "boot-test: powered off after about ${waited}s"
		exit 0
	fi
	expect=$powerdown
fi
echo "boot-test: $reason. Expected:" >&2
printf '%s\n' "$expect" | sed 's/^/  /' >&2
echo "The end of $log:" >&2
# Only printable ASCII: the firmware writes terminal escape codes.
tail -n 30 "$log" | tr -cd '\n\t -~' >&2
echo "QMP answers:" >&2
tail -n 10 "$work/qmp.log" >&2
exit 1
