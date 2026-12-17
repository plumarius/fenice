#!/bin/sh
# The Host tests of tests/jail/vm.sh (#225). Runs on the debug build, as
# root, from the staging disk that tests/jail/stage builds (its header says
# how to attach and mount it). Needs KVM. Prints one PASS, FAIL or INFO line
# per check, and exits 1 when a check failed.
# Usage: sh host-test.sh
set -u

here=$(cd "$(dirname "$0")" && pwd)
logs=$here/logs
base=/run/fenice/jail/firecracker
cgroups=/sys/fs/cgroup/fenice/vms
# memory.max and pids.max as vm.sh sets them: 512 MiB guest + 128 MiB.
want_mem=671088640
want_pids=64
failed=0

pass() { echo "PASS: $*"; }
fail() {
	echo "FAIL: $*"
	failed=1
}
info() { echo "INFO: $*"; }
# verdict NAME: PASS or FAIL by the exit code of the command just before.
verdict() {
	if [ $? -eq 0 ]; then pass "$1"; else fail "$1"; fi
}
# check NAME COMMAND...: PASS or FAIL by the command's exit code.
check() {
	name=$1
	shift
	"$@"
	verdict "$name"
}
vm() { sh "$here/vm.sh" "$@"; }
cur() { cat "$logs/vm-$1.current" 2>/dev/null; }
# size_of FILE and inode_of FILE: BusyBox has no stat.
# shellcheck disable=SC2012 # one file, named by the caller
size_of() { ls -ln "$1" | awk '{ print $5 }'; }
# shellcheck disable=SC2012 # one file, named by the caller
inode_of() { ls -i "$1" | awk '{ print $1 }'; }
# threads PID: the number and the names of the process's threads.
threads() {
	set -- "/proc/$1/task"/*
	echo "$# ($(for t; do cat "$t/comm"; done | tr '\n' ' '))"
}

# within SECONDS COMMAND...: runs the command every 0.1 s until it works.
within() {
	w=$(($1 * 10))
	shift
	while [ "$w" -gt 0 ]; do
		"$@" && return 0
		sleep 0.1
		w=$((w - 1))
	done
	return 1
}
console_has() { grep -q "$2" "$logs/vm-$1.$(cur "$1").console" 2>/dev/null; }
populated0() { grep -q '^populated 0$' "$cgroups/vm-$1/cgroup.events"; }
exit_is() { [ "$(cat "$logs/vm-$1.$2.exit" 2>/dev/null)" = "$3" ]; }
has_exit() { [ -f "$logs/vm-$1.$2.exit" ]; }

# pids_agree N PID: vm.sh's pid is Firecracker's: its comm, the cgroup's
# only process, and the jailer's pid file.
pids_agree() {
	[ -n "$2" ] &&
		[ "$(cat "/proc/$2/comm" 2>/dev/null)" = firecracker ] &&
		[ "$(cat "$cgroups/vm-$1/cgroup.procs" 2>/dev/null)" = "$2" ] &&
		[ "$(cat "$base/vm-$1/root/firecracker.pid" 2>/dev/null)" = "$2" ]
}

# gone N: no jail folder, no mount and no cgroup of VM N is left.
gone() {
	[ ! -d "$base/vm-$1" ] && [ ! -d "$cgroups/vm-$1" ] &&
		! grep -q " $base/vm-$1[ /]" /proc/self/mountinfo
}

# ids N PID: every uid and gid of the process is 100000 + N, and it has no
# supplementary groups.
ids() {
	awk -v want=$((100000 + $1)) '
		/^Uid:/ || /^Gid:/ { for (i = 2; i <= 5; i++) if ($i != want) bad = 1; seen++ }
		/^Groups:/ { if (NF != 1) bad = 1; seen++ }
		END { exit !(seen == 3 && !bad) }' "/proc/$2/status"
}

# mount_opts FILE MOUNTPOINT: prints "MOUNT-OPTIONS FSTYPE SOURCE
# SUPER-OPTIONS" of the mountinfo line of MOUNTPOINT.
mount_opts() {
	awk -v mp="$2" '$5 == mp {
		for (i = 7; $i != "-"; i++) ;
		print $6, $(i + 1), $(i + 2), $(i + 3)
	}' "$1"
}

# has_all LIST WORD...: every WORD is one of LIST's comma-separated items.
has_all() {
	list=,$1,
	shift
	for w; do
		case $list in *,"$w",*) ;; *) return 1 ;; esac
	done
}

# posture N PID: the checks of the issue's first Done-when bullet.
posture() {
	pn=$1
	pp=$2
	check "vm-$pn: Uid and Gid are $((100000 + pn)), Groups is empty" ids "$pn" "$pp"
	online=$(cat /sys/devices/system/cpu/online)
	check "vm-$pn: cpuset.cpus is the online CPUs ($online)" \
		[ "$(cat "$cgroups/vm-$pn/cpuset.cpus")" = "$online" ]
	check "vm-$pn: memory.max is $want_mem" [ "$(cat "$cgroups/vm-$pn/memory.max")" = "$want_mem" ]
	check "vm-$pn: pids.max is $want_pids" [ "$(cat "$cgroups/vm-$pn/pids.max")" = "$want_pids" ]
	size=$(size_of "$here/disks/vm-$pn.ext4")
	lim=$(awk '/^Max file size/ { print $4, $5 }' "/proc/$pp/limits")
	check "vm-$pn: Max file size is the disk's size, $size ($lim)" [ "$lim" = "$size $size" ]
	# This cannot fail through vm.sh alone: POSIX gives a background
	# command /dev/null as stdin when job control is off. It still guards
	# against a later change that hands Firecracker another stdin.
	check "vm-$pn: stdin is /dev/null" [ "$(readlink "/proc/$pp/fd/0")" = /dev/null ]
	# What Firecracker itself sees, in its own mount namespace.
	line=$(mount_opts "/proc/$pp/mountinfo" /)
	info "vm-$pn: the jail's / in Firecracker's namespace: $line"
	# shellcheck disable=SC2086 # four words
	set -- $line
	[ "${2:-}" = tmpfs ] && [ "${3:-}" = "jail-vm-$pn" ] && has_all "${1:-}" nosuid &&
		has_all "${4:-}" size=16384k nr_inodes=256 mode=700
	verdict "vm-$pn: the jail is its own tmpfs, nosuid, size=16m, nr_inodes=256, mode 0700"
	line=$(mount_opts "/proc/$pp/mountinfo" /vmlinux)
	info "vm-$pn: /vmlinux in Firecracker's namespace: $line"
	# shellcheck disable=SC2086 # four words
	set -- $line
	check "vm-$pn: the kernel is mounted ro,nosuid,nodev,noexec" has_all "${1:-}" ro nosuid nodev noexec
	ppid=$(awk '/^PPid:/ { print $2 }' "/proc/$pp/status")
	check "vm-$pn: Firecracker's parent is the supervisor shell ($ppid)" \
		[ "$ppid" = "$(cat "$logs/vm-$pn.$pp.supervisor")" ]
}

# direct N: runs the jailer with vm.sh's flags, but without vm.sh's cleanup,
# and prints its stderr.
direct() {
	/usr/bin/jailer --id "vm-$1" --exec-file /usr/bin/firecracker --uid $((100000 + $1)) \
		--gid $((100000 + $1)) --chroot-base-dir /run/fenice/jail --cgroup-version 2 \
		--parent-cgroup fenice/vms --cgroup "cpuset.cpus=$(cat /sys/devices/system/cpu/online)" \
		--cgroup "memory.max=$want_mem" --cgroup "pids.max=$want_pids" \
		--resource-limit "fsize=$(size_of "$here/disks/vm-$1.ext4")" \
		-- --api-sock /run/firecracker.socket </dev/null 2>&1 >/dev/null
}

# kill_only N: what a crash leaves: Firecracker is gone, the jail and the
# cgroup stay.
kill_only() {
	kp=$(cur "$1")
	echo 1 >"$cgroups/vm-$1/cgroup.kill"
	within 5 populated0 "$1" && within 5 has_exit "$1" "$kp"
}

# crash: VM 1 started without a config, then killed without vm.sh.
crash() {
	vm start 1 --no-config >/dev/null && kill_only 1
}

echo "== 0. The Host"
info "kernel $(uname -r), $(grep -c ^processor /proc/cpuinfo) CPUs, $(awk '/^MemTotal/ { print $2, $3 }' /proc/meminfo)"
cs=/sys/devices/system/clocksource/clocksource0
info "clocksource: $(cat $cs/current_clocksource) (available: $(cat $cs/available_clocksource))"
echo tsc >$cs/current_clocksource 2>/dev/null
info "clocksource after echo tsc: $(cat $cs/current_clocksource)"
vm setup-cgroup
[ -d "$cgroups" ] && [ -d "$base" ]
verdict "setup-cgroup made $cgroups and $base"
for n in 1 2; do vm clean "$n" --force; done
mkdir -p "$logs"

echo "== 1. Boot"
p1=$(vm start 1)
check "vm-1: start printed Firecracker's pid ($p1): comm, cgroup.procs and firecracker.pid agree" pids_agree 1 "$p1"
posture 1 "$p1"
check "vm-1: the console shows login: within 60 s" within 60 console_has 1 'login:'
within 60 console_has 1 'fenice-check:'
line=$(grep -a 'fenice-check:' "$logs/vm-1.$p1.console" | tr -d '\r' | tail -n 1)
info "vm-1: the guest says: ${line:-nothing}"
case $line in
*'ptp0=yes chrony=active'*) pass "vm-1: the guest has /dev/ptp0, and chrony.service is active" ;;
*ptp0=no*) fail "vm-1: the guest has no /dev/ptp0, so chrony.service is skipped. KVM's PTP clock needs the Host's clocksource to be tsc: see the clocksource lines above (a nested Host may need bare metal)" ;;
*) fail "vm-1: the guest's check line is missing or wrong" ;;
esac

echo "== 7. Measurements of vm-1 (512 MiB guest, booted)"
cg1=$cgroups/vm-1
info "vm-1: memory.current $(cat $cg1/memory.current), memory.peak $(cat $cg1/memory.peak)"
info "vm-1: memory.stat $(grep -E '^(anon|file|kernel|kernel_stack|pagetables|sock|shmem|slab) ' $cg1/memory.stat | tr '\n' ' ')"
# The guest's memory is the one mapping of exactly 512 MiB; the rest of
# the Rss is Firecracker's own.
info "vm-1: smaps $(awk -v g=$((512 * 1024)) '
	/^Size:/ { size = $2 }
	/^Rss:/ { rss += $2; if (size == g) { guest += $2; n++ } }
	END { printf "Rss total %d KiB; %d mapping(s) of %d KiB, the guest memory: Rss %d KiB; overhead (all other Rss) %d KiB", rss, n, g, guest, rss - guest }
	' "/proc/$p1/smaps")"
info "vm-1: threads after boot $(threads "$p1"), pids.current $(cat $cg1/pids.current), pids.peak $(cat $cg1/pids.peak)"

echo "== 8. SendCtrlAltDel"
# fcapi is on the staging disk, which is mounted noexec: run a copy from a
# small tmpfs of its own, nosuid and nodev.
bin=/run/fenice-test
fcapi=$bin/fcapi
cad='{"action_type":"SendCtrlAltDel"}'
sock() { echo "$base/vm-$1/root/run/firecracker.socket"; }
has_sock() { [ -S "$(sock "$1")" ]; }
mkdir -p "$bin" && mount -t tmpfs -o size=16m,mode=0700,nosuid,nodev fenice-test "$bin" &&
	cp "$here/fcapi" "$fcapi" && chmod 0700 "$fcapi"
verdict "fcapi copied to its own tmpfs, $bin"
p8=$(vm start 2)
check "vm-2: started, pids agree ($p8)" pids_agree 2 "$p8"
check "vm-2: the console shows login: within 60 s" within 60 console_has 2 'login:'
out=$("$fcapi" -wait-exit "$p8" -within 5s "$(sock 2)" PUT /actions "$cad" 2>&1)
r=$?
info "vm-2: fcapi: $(echo "$out" | tr '\n' ' ')"
[ "$r" -eq 0 ]
verdict "vm-2: SendCtrlAltDel ends Firecracker within 5 s"
within 5 has_exit 2 "$p8" && exit_is 2 "$p8" 0
verdict "vm-2: the supervisor recorded exit code 0 for pid $p8"
out=$(vm status 2)
r=$?
[ "$r" -eq 0 ] && case $out in *"exited with code 0"*) true ;; *) false ;; esac
verdict "status 2 exits 0 and says \"exited with code 0\""
check "vm-2: the console shows \"reboot: Restarting system\"" console_has 2 'reboot: Restarting system'
vm clean 2 && gone 2
verdict "vm-2: clean after the exit, nothing left"
# The check can fail: Firecracker without a guest answers SendCtrlAltDel
# with 400 ("not supported before starting the microVM") and keeps
# running, so fcapi must exit 1. The unit tests of fcapi cover the 5 s
# limit itself.
p8=$(vm start 21 --no-config)
pids_agree 21 "$p8" && within 5 has_sock 21
verdict "vm-21: started without a config, pids agree ($p8), the API socket is there"
out=$("$fcapi" -wait-exit "$p8" -within 1s "$(sock 21)" PUT /actions "$cad" 2>&1)
r=$?
info "vm-21: fcapi: $(echo "$out" | tr '\n' ' ')"
[ "$r" -eq 1 ] && pids_agree 21 "$p8"
verdict "vm-21: fcapi exits 1, and Firecracker still runs"
vm stop 21 && gone 21
verdict "vm-21: stop, nothing left"
umount "$bin" && rmdir "$bin"
verdict "the tmpfs of fcapi is gone"

echo "== 2. Two VMs at once"
p2=$(vm start 2)
check "vm-2: started, pids agree ($p2)" pids_agree 2 "$p2"
check "vm-2: Uid and Gid are 100002, Groups is empty" ids 2 "$p2"
check "vm-1 and vm-2 run as different uids" \
	[ "$(awk '/^Uid:/ { print $2 }' "/proc/$p1/status")" != "$(awk '/^Uid:/ { print $2 }' "/proc/$p2/status")" ]
check "vm-2: the console shows login: within 60 s" within 60 console_has 2 'login:'
vm stop 1
verdict "stop 1 exits 0"
check "vm-1: the supervisor recorded exit code 137 (SIGKILL) for pid $p1" exit_is 1 "$p1" 137
vm status 1 >/dev/null
verdict "status 1: exit code 137 after stop is not a failure"
check "vm-1: jail, mount and cgroup are gone" gone 1
check "vm-2: still the same pid $p2, Firecracker alive" pids_agree 2 "$p2"
check "vm-2: cgroup.events says populated 1" grep -q '^populated 1$' "$cgroups/vm-2/cgroup.events"
[ -n "$(mount_opts /proc/self/mountinfo "$base/vm-2")" ] &&
	[ -n "$(mount_opts /proc/self/mountinfo "$base/vm-2/root/vmlinux")" ] &&
	[ -n "$(mount_opts /proc/self/mountinfo "$base/vm-2/root/rootfs.ext4")" ]
verdict "vm-2: the jail tmpfs, kernel and disk are still mounted"

echo "== 3. Restart"
p2b=$(vm start 2)
[ "$p2b" != "$p2" ] && pids_agree 2 "$p2b"
verdict "vm-2: start while it runs gives a new Firecracker ($p2 -> $p2b), pids agree"
check "vm-2: the old run ended with 137" exit_is 2 "$p2" 137
check "vm-2: the new run shows login: within 60 s" within 60 console_has 2 'login:'
p1a=$(vm start 1)
p1b=$(vm start 1)
[ -n "$p1a" ] && [ "$p1a" != "$p1b" ] && pids_agree 1 "$p1b"
verdict "vm-1: start twice in a row ($p1a, then $p1b), pids agree"
check "vm-1: the first of the two ended with 137" exit_is 1 "$p1a" 137
check "vm-1: the second shows login: within 60 s" within 60 console_has 1 'login:'

echo "== 4. Without the cleanup a start fails"
err=$(direct 1)
info "the jailer in the jail of a running Firecracker: $err"
case $err in *"Text file busy"*) true ;; *) false ;; esac
verdict "vm-1: a start while Firecracker runs fails with ETXTBSY"
check "vm-1: kill only through cgroup.kill" kill_only 1
err=$(direct 1)
info "the jailer in the jail of a dead Firecracker: $err"
case $err in *mknod*"File exists"*) true ;; *) false ;; esac
verdict "vm-1: a start in a used jail fails with EEXIST at mknod"
vm clean 1 && gone 1
verdict "vm-1: clean after that works and leaves nothing"
vm stop 2 && gone 2
verdict "vm-2: stop, nothing left"

echo "== 5. 20 jails (Firecracker waits on its API)"
used() { df -k "$1" | tail -n 1 | awk '{ print $(NF - 3) }'; }
root0=$(used /)
info "df / before: $(df -k / | tail -n 1)"
ok=1
for n in $(seq 21 40); do
	p=$(vm start "$n" --no-config)
	pids_agree "$n" "$p" || {
		ok=
		fail "vm-$n: start or pid check failed ($p)"
	}
done
[ -n "$ok" ]
verdict "20 jails started, pids agree"
root1=$(used /)
info "df / after: $(df -k / | tail -n 1)"
info "used KiB: / $root0 -> $root1 (/run is on the same tmpfs)"
# Each jail adds one empty folder to the root tmpfs, and a folder holds no
# pages. 64 KiB covers anything else the Host may write in the meantime.
check "df / grew by at most 64 KiB" [ $((root1 - root0)) -le 64 ]
# Each tmpfs is capped at 16 MiB, so this only fails when a jail is full;
# the used size printed below is the real number.
ok=1
for n in $(seq 21 40); do
	[ "$(used "$base/vm-$n")" -lt 16384 ] || ok=
done
info "df of one jail: $(df -k $base/vm-21 | tail -n 1)"
[ -n "$ok" ]
verdict "each jail's df is under 16 MiB"
# dev:inode, from the jail's mountinfo line and ls -i. Two tmpfs instances
# can number their inodes alike, so the device counts too.
devino() { echo "$(awk -v mp="$1" '$5 == mp { print $3 }' /proc/self/mountinfo):$(inode_of "$1/root/firecracker")"; }
a=$(devino "$base/vm-21")
b=$(devino "$base/vm-22")
info "firecracker binaries: vm-21 $a, vm-22 $b, /usr/bin/firecracker inode $(inode_of /usr/bin/firecracker)"
check "two jails' firecracker binaries are different inodes" [ "$a" != "$b" ]
p21=$(cur 21)
info "vm-21 before InstanceStart: threads $(threads "$p21"), pids.current $(cat $cgroups/vm-21/pids.current), memory.current $(cat $cgroups/vm-21/memory.current)"
for n in $(seq 21 40); do vm stop "$n" || fail "vm-$n: stop failed"; done
ok=1
for n in $(seq 21 40); do gone "$n" || ok=; done
[ -n "$ok" ]
verdict "all 20 cleaned: no jail, mount or cgroup left"

echo "== 6. Cleanup when parts are already gone"
vm clean 3 && vm clean 3
verdict "clean twice, when nothing was ever there"
{ crash && umount -l "$base/vm-1"; } || fail "setup: a crash after umount"
vm clean 1 && gone 1
verdict "a crash after umount (jail folder and cgroup left): clean works"
{ crash && umount -l "$base/vm-1" && rmdir "$base/vm-1"; } || fail "setup: a crash after rmdir of the jail"
vm clean 1 && gone 1
verdict "a crash after rmdir of the jail (cgroup left): clean works"
{ crash && rmdir "$cgroups/vm-1"; } || fail "setup: the cgroup gone"
vm clean 1 && gone 1
verdict "the cgroup gone, the jail still mounted: clean works"
vm clean 1 && gone 1
verdict "clean again right after"
{ crash && umount -l "$base/vm-1" && touch "$base/vm-1/stray"; } || fail "setup: a file in the unmounted jail folder"
! vm clean 1 && [ -d "$cgroups/vm-1" ]
verdict "a real error stops the cleanup: a file in the unmounted jail folder fails clean, the cgroup stays"
rm -f "$base/vm-1/stray"
vm clean 1 && gone 1
verdict "and clean works once the file is gone"

echo "== End"
[ -z "$(ls "$base")" ] && [ -z "$(ls -d "$cgroups"/*/ 2>/dev/null)" ]
verdict "nothing left in $base or $cgroups"
if [ "$failed" -ne 0 ]; then
	echo "host-test: FAILED"
	exit 1
fi
echo "host-test: all checks pass"
