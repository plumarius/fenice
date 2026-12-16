#!/bin/sh
# Tests scripts/check-build-id on small fake bzImage files that it writes
# itself: zeros, "HdrS" at 0x202, the version string's offset at 0x20E, and
# the string.
# Usage: tests/build-id/run.sh (from the repository root)
set -u

check="$PWD/scripts/check-build-id"
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
failed=0

# 1765746000 is Sun Dec 14 21:00:00 UTC 2025.
epoch=1765746000
good_time='Sun Dec 14 21:00:00 UTC 2025'

# image VERSION: a fake bzImage with VERSION at byte 0x400 (offset 0x200
# from 0x200), as the kernel's header.S places it after the setup header.
image() {
	dd if=/dev/zero bs=1024 count=2 2>/dev/null
}
write() {
	image >"$dir/fenice.efi"
	printf 'HdrS' | dd of="$dir/fenice.efi" bs=1 seek=514 conv=notrunc 2>/dev/null
	printf '\000\002' | dd of="$dir/fenice.efi" bs=1 seek=526 conv=notrunc 2>/dev/null
	printf '%s\000' "$1" | dd of="$dir/fenice.efi" bs=1 seek=1024 conv=notrunc 2>/dev/null
}

# expect WANT_EXIT WANT_TEXT NAME: runs the check on $dir/fenice.efi.
expect() {
	out=$("$check" "$dir/fenice.efi" "$epoch" 2>&1)
	got=$?
	if [ "$got" -ne "$1" ]; then
		echo "FAIL: $3: exit $got, want $1" >&2
		printf '%s\n' "$out" | sed 's/^/  /' >&2
		failed=1
	elif [ -n "$2" ] && ! printf '%s\n' "$out" | grep -qF -- "$2"; then
		echo "FAIL: $3: output does not name $2" >&2
		printf '%s\n' "$out" | sed 's/^/  /' >&2
		failed=1
	fi
}

write "6.18.67 (buildroot@buildroot) #1 SMP PREEMPT_DYNAMIC $good_time"
expect 0 '' 'a reproducible build'

# The string from a build before #35.
write '6.18.67 (goose@fenice-build) #3 SMP PREEMPT_DYNAMIC Mon Dec 14 21:58:21 CET 2026'
expect 1 'not (buildroot@buildroot) #1' 'a personal user and machine name'
expect 1 'not the commit time' 'a personal build: the time is checked too'
expect 1 'goose@fenice-build' 'a personal build: the string is printed'

write "6.18.67 (buildroot@buildroot) #2 SMP PREEMPT_DYNAMIC $good_time"
expect 1 'not (buildroot@buildroot) #1' 'a build number other than 1'

write '6.18.67 (buildroot@buildroot) #1 SMP PREEMPT_DYNAMIC Sun Dec 14 21:00:01 UTC 2025'
expect 1 'not the commit time' 'a time one second off'

write ''
expect 2 'empty version string' 'no version string'

image >"$dir/fenice.efi"
expect 2 'not a bzImage' 'a file with no setup header'
rm "$dir/fenice.efi"
expect 2 'not a bzImage' 'a missing file'

if [ "$failed" -ne 0 ]; then
	exit 1
fi
echo "check-build-id: all cases pass"
