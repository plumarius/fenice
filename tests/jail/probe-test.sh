#!/bin/sh
# The escape probe's Host test (#270): runs tests/jail/escapeprobe in the
# jail of ADR 0015 with "vm.sh probe", first as the jail is, then once for
# each weakened run, which must make the checks it names print FAIL, and
# at the end as the jail is again, to show that each weakened run was put
# back. Runs on the debug build, as root, from the staging disk that
# tests/jail/stage builds (its header says how to attach and mount it).
# Needs KVM and the root sysctls of #403. Uses VM 3, whose disk is a
# placeholder that never boots. Prints one PASS, FAIL or INFO line per
# check, and exits 1 when a check failed.
# Usage: sh probe-test.sh
set -u

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=tests/jail/lib.sh
. "$here/lib.sh"
probe=$bin/escape-probe/firecracker

# normal_run WHAT: vm.sh probe 3 with no weakened run must exit 0.
normal_run() {
	out=$(vm probe 3 </dev/null 2>&1)
	r=$?
	echo "$out" | sed 's/^/  /'
	[ "$r" -eq 0 ]
	verdict "$1: vm.sh probe 3 exits 0 (got $r): every check ok"
}

# weakened_run NAME CHECK...: vm.sh probe 3 --weaken NAME must exit 10,
# with a FAIL line for each CHECK. Other checks may fail too, since a
# weakened run can break more than the checks it is for: they are shown
# as INFO and do not count.
weakened_run() {
	name=$1
	shift
	out=$(vm probe 3 --weaken "$name" </dev/null 2>&1)
	r=$?
	echo "$out" | sed 's/^/  /'
	missing=
	for c; do
		echo "$out" | grep -q "^FAIL $c " || missing="$missing $c"
	done
	for c in $(echo "$out" | sed -n 's/^FAIL \([A-Z][0-9]*\) .*/\1/p'); do
		case " $* " in
		*" $c "*) ;;
		*) info "2. $name: $c printed FAIL too" ;;
		esac
	done
	[ "$r" -eq 10 ] && [ -z "$missing" ]
	verdict "2. $name: vm.sh probe 3 exits 10 (got $r), with FAIL for $* (missing:${missing:- none})"
}

echo "== 0. The Host"
info "kernel $(uname -r), $(grep -c ^processor /proc/cpuinfo) CPUs, $(awk '/^MemTotal/ { print $2, $3 }' /proc/meminfo)"
vm setup-cgroup
[ -d "$cgroups" ] && [ -d "$base" ]
verdict "setup-cgroup made $cgroups and $base"
tools_up
verdict "the tools and the escape probe copied to their own tmpfs, $bin"
mkdir -p "$logs"
out=$(vm net-init 2>&1)
r=$?
info "net-init: $(echo "$out" | tr '\n' ' ')"
[ "$r" -eq 0 ]
verdict "net-init loaded the root table inet fenice and turned on ip_forward"
vm clean 3 --force

echo "== 1. The jail as it is"
normal_run "1. the jail of ADR 0015"

echo "== 2. Each weakened run"
weakens=$("$probe" weakens)
[ -n "$weakens" ]
verdict "2. the probe lists its weakened runs"
# A here-document, not a pipe: the loop must run in this shell, so a
# FAIL sets $failed.
while read -r line; do
	# shellcheck disable=SC2086 # NAME and the checks, as words
	weakened_run $line
done <<EOF
$weakens
EOF

echo "== 3. The jail as it is, again"
normal_run "3. every weakened run was put back"

echo "== End"
[ -z "$(ls "$base")" ] && [ -z "$(ls -d "$cgroups"/*/ 2>/dev/null)" ]
verdict "nothing left in $base or $cgroups"
check "no VM namespace is left in /var/run/netns" [ -z "$(ls /var/run/netns 2>/dev/null)" ]
check "no probe folder is left in /run" [ -z "$(ls -d /run/fenice-probe-* 2>/dev/null)" ]
tools_down
verdict "the tools tmpfs is gone"
finish probe-test
