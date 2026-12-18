#!/bin/sh
# Tests scripts/check-boot-budget on small serial logs that it writes
# itself. This is the proof for #156 that a slow boot fails make test.
# Usage: tests/boot-budget/run.sh (from the repository root)
set -u

check="$PWD/scripts/check-boot-budget"
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
failed=0

# expect WANT_EXIT WANT_TEXT NAME BUDGET: runs the check on $dir/serial.log.
expect() {
	out=$("$check" "$dir/serial.log" "$4" 2>&1)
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

# log LINE...: writes the lines to $dir/serial.log, each ending in CR LF as
# on a serial console, after a firmware escape code.
log() {
	printf '\033[2J\033[01;01H' >"$dir/serial.log"
	for line in "$@"; do
		printf '%s\r\n' "$line" >>"$dir/serial.log"
	done
}

healthy='fenice: HEALTHY root=tmpfs cgroup2=ok sysctl=ok hardening=ok uplink=eth0 ipv6=off clock=ok kvm=no hypervisor=yes ucode=none clocksource=tsc'

log 'fenice-init: starting fenice-init up=0.41s' "$healthy up=2.41s"
expect 0 'up=2.41s' 'a boot under the budget' 3.0
expect 0 '' 'a boot exactly at the budget' 2.41
expect 1 'over the budget of 2.4s' 'a boot over the budget' 2.4
expect 1 'over the budget of 2s' 'a whole-number budget' 2

# The first health line counts: a later HEALTHY, after a failed check came
# back, does not make a slow boot fast.
log "fenice: FAILED uplink: no address after 30s up=30.01s" "$healthy up=31.20s"
expect 1 'the first health line is not HEALTHY' 'a FAILED line first' 60

log "$healthy up=2.41s" "$healthy up=99.00s"
expect 0 '' 'only the first HEALTHY line counts' 3

# Firmware can write a NUL or a byte that is not UTF-8. GNU grep then calls
# the log binary and prints no line.
log 'fenice-init: starting fenice-init up=0.41s' "$healthy up=2.41s"
printf '\000\377\r\n' | cat - "$dir/serial.log" >"$dir/binary.log" && mv "$dir/binary.log" "$dir/serial.log"
expect 0 'up=2.41s' 'a log with a NUL and a byte that is not UTF-8' 3

log 'fenice-init: starting fenice-init up=0.41s'
expect 1 'no health line' 'a boot that never printed a health line' 3

log "$healthy"
expect 1 'no up=' 'a health line without the uptime' 3

: >"$dir/serial.log"
expect 2 'budget' 'a budget that is not a number' 'soon'
expect 2 'budget' 'an empty budget' ''
rm "$dir/serial.log"
expect 2 'no such file' 'a missing log' 3

exit "$failed"
