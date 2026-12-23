#!/bin/sh
# The Host tests of tests/jail/vm.sh: the jail (#225), each VM's network
# (#315, section 9), and the posture of a jailed Firecracker and its
# seccomp filter (#237, sections 1 and 12). Runs on the debug build, as
# root, from the staging disk that tests/jail/stage builds (its header says
# how to attach and mount it). Needs KVM, the root sysctls of #403, and an uplink with a
# default route to the internet. Prints one PASS, FAIL or INFO line per
# check, and exits 1 when a check failed.
# Usage: sh host-test.sh
set -u

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=tests/jail/lib.sh
. "$here/lib.sh"
# memory.max and pids.max as vm.sh sets them: 512 MiB guest + 128 MiB.
want_mem=671088640
want_pids=64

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

populated0() { grep -q '^populated 0$' "$cgroups/vm-$1/cgroup.events"; }
exit_is() { [ "$(cat "$logs/vm-$1.$2.exit" 2>/dev/null)" = "$3" ]; }
has_exit() { [ -f "$logs/vm-$1.$2.exit" ]; }

# ids N DIR: every uid and gid of the process or thread DIR (/proc/PID or
# /proc/PID/task/TID) is 100000 + N, and it has no supplementary groups.
ids() {
	awk -v want=$((100000 + $1)) '
		/^Uid:/ || /^Gid:/ { for (i = 2; i <= 5; i++) if ($i != want) bad = 1; seen++ }
		/^Groups:/ { if (NF != 1) bad = 1; seen++ }
		END { exit !(seen == 3 && !bad) }' "$2/status"
}

# thread_seccomp TASKDIR: the thread (/proc/PID/task/TID) runs under one
# seccomp filter, and with no_new_privs.
thread_seccomp() {
	awk '
		$1 == "Seccomp:" { s = $2 }
		$1 == "Seccomp_filters:" { f = $2 }
		$1 == "NoNewPrivs:" { n = $2 }
		END { exit !(s == "2" && f == "1" && n == "1") }' "$1/status"
}

# thread_creds N TASKDIR: every uid and gid of the thread is 100000 + N, it
# has no supplementary groups, and its inheritable, permitted, effective and
# ambient capability sets are empty.
thread_creds() {
	ids "$1" "$2" && awk '
		/^Cap(Inh|Prm|Eff|Amb):/ { if ($2 != "0000000000000000") bad = 1; seen++ }
		END { exit !(seen == 4 && !bad) }' "$2/status"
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

# posture N PID: the checks of the jail (#225) and of the posture of a
# jailed Firecracker after InstanceStart (#237).
posture() {
	pn=$1
	pp=$2
	# Every thread, not only the main one: each installs its own filter,
	# the main thread only after InstanceStart, and /proc/PID/status shows
	# only the main thread. The list also holds KVM's
	# kvm-nx-lpage-recovery thread (comm kvm-nx-lpage-re), with the main
	# thread's filter and uid (lab-verification.md section 4), so it is
	# not an exact list. The main thread loads its filter just after it
	# answers InstanceStart, so the seccomp check waits up to 2 s for it.
	info "vm-$pn: threads $(threads "$pp")"
	set -- "/proc/$pp/task"/*
	check "vm-$pn: at least 3 threads (main, fc_api and a vCPU): $#" [ "$#" -ge 3 ]
	for t; do
		tl="thread ${t##*/} ($(cat "$t/comm" 2>/dev/null))"
		check "vm-$pn: $tl: Seccomp 2, Seccomp_filters 1, NoNewPrivs 1" within 2 thread_seccomp "$t"
		check "vm-$pn: $tl: Uid and Gid are $((100000 + pn)), Groups is empty, CapInh, CapPrm, CapEff and CapAmb are 0" \
			thread_creds "$pn" "$t"
		# The jailer never drops the bounding set.
		info "vm-$pn: $tl: $(grep '^CapBnd:' "$t/status" | tr '\t' ' ')"
		check "vm-$pn: $tl: its cgroup is 0::/fenice/vms/vm-$pn" \
			[ "$(cat "$t/cgroup" 2>/dev/null)" = "0::/fenice/vms/vm-$pn" ]
	done
	# posture prints its own PASS, FAIL and INFO lines; check adds the verdict.
	check "vm-$pn: the root is the jail" "$posture" root "$pp" "$base/vm-$pn/root" 2>&1
	# The root and credential checks can fail: the jail folder's parent is
	# not the root, and the main thread's ids are not another VM's.
	! "$posture" root "$pp" "$base/vm-$pn" >/dev/null 2>&1
	verdict "vm-$pn: control: posture root fails for $base/vm-$pn, the jail folder's parent"
	! thread_creds $((pn + 1)) "/proc/$pp/task/$pp"
	verdict "vm-$pn: control: the main thread's credential check fails for VM $((pn + 1))'s ids"
	check "vm-$pn: every fd is 0 to 2, in the jail, an allowed anonymous inode or a socket" \
		"$posture" fds "$pp" "$base/vm-$pn/root" 2>&1
	# Nothing in milestone 2 sets a cookie; #78 sets it and proves it.
	"$posture" cookie "$pp" 2>&1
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
tools_up
verdict "fcapi, nftgen, tapframe, netprobe, sshprobe and posture copied to their own tmpfs, $bin"
mkdir -p "$logs"
out=$(vm net-init 2>&1)
r=$?
info "net-init: $(echo "$out" | tr '\n' ' ')"
[ "$r" -eq 0 ]
verdict "net-init loaded the root table inet fenice and turned on ip_forward"
for n in 1 2; do vm clean "$n" --force; done

echo "== 1. Boot"
p1=$(vm start 1)
check "vm-1: start printed Firecracker's pid ($p1): comm and cgroup.procs agree" pids_agree 1 "$p1"
posture 1 "$p1"
# After the guest has run, the jail's / belongs to the VM's uid, and a
# Firecracker that got out of seccomp could put a FIFO in place of
# firecracker.pid (root plants it here, in its place). pids_agree must not
# read it: a read would block until a writer comes.
rm "$base/vm-1/root/firecracker.pid" && mkfifo "$base/vm-1/root/firecracker.pid"
verdict "vm-1: firecracker.pid replaced by a FIFO"
# A blocked check would never write its exit code to the file.
rm -f "$logs/pids_agree.rc"
(
	pids_agree 1 "$p1"
	echo $? >"$logs/pids_agree.rc"
) &
pa=$!
within 5 [ -s "$logs/pids_agree.rc" ] && [ "$(cat "$logs/pids_agree.rc")" = 0 ]
verdict "vm-1: pids_agree returns, and passes, within 5 s with a FIFO as firecracker.pid"
kill "$pa" 2>/dev/null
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
cad='{"action_type":"SendCtrlAltDel"}'
sock() { echo "$base/vm-$1/root/run/firecracker.socket"; }
has_sock() { [ -S "$(sock "$1")" ]; }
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

echo "== 2. Two VMs at once"
p2=$(vm start 2)
check "vm-2: started, pids agree ($p2)" pids_agree 2 "$p2"
check "vm-2: Uid and Gid are 100002, Groups is empty" ids 2 "/proc/$p2"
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

echo "== 9. Network"
# One check per Done-when item of #315, with VM 3 (and 4) started
# without a config, so Firecracker never opens tap0 and tapframe can, and
# VMs 1 and 2 booted.
uplink=$(route_dev "$(ip -4 route show default)")
lan=$(ip -4 route show default | awk '{ print $3; exit }')
info "the uplink is $uplink, and its default gateway, a LAN address, is $lan"
has_vm_table() { ip netns exec "vm-$1" nft list table inet fenice_vm >/dev/null 2>&1; }
# frame N ARGS: tapframe as VM N's uid, in its namespace, on tap0.
frame() {
	fn=$1
	shift
	ip netns exec "vm-$fn" "$tapframe" -uid $((100000 + fn)) -gid $((100000 + fn)) tap0 "$@"
}
# vm_state N: VM N's elements in the root table and its root route; fails
# when one is missing.
vm_state() {
	nft get element inet fenice vm_src "{ \"vf-$1\" . 10.122.$1.2, \"vf-$1\" . 10.123.$1.1 }" &&
		nft get element inet fenice egress "{ \"vf-$1\" }" &&
		ip route show "10.122.$1.0/30" | grep .
}

# a. ip_forward is 0 in the VM namespace until its table is loaded.
VMSH_STOP_AFTER=namespace vm start 3 --no-config >/dev/null 2>&1 &&
	[ "$(nsread 3 ipv4/ip_forward)" = 0 ] && ! has_vm_table 3
verdict "a. vm-3: stopped after step 1, ip_forward reads 0, and there is no table inet fenice_vm"
vm clean 3 && gone 3
verdict "a. vm-3: clean after that, nothing left"

# b. The values of steps 3 to 5.
p9=$(vm start 3 --no-config)
check "b. vm-3: started without a config, pids agree ($p9)" pids_agree 3 "$p9"
check "b. vm-3: ip_forward reads 1" [ "$(nsread 3 ipv4/ip_forward)" = 1 ]
check "b. vm-3: the table inet fenice_vm is loaded" has_vm_table 3
for d in all tap0; do
	v="$(nsread 3 "ipv4/conf/$d/arp_accept") $(nsread 3 "ipv4/conf/$d/arp_ignore") $(nsread 3 "ipv4/conf/$d/rp_filter")"
	check "b. vm-3: on $d, arp_accept, arp_ignore and rp_filter read 0 2 1 ($v)" [ "$v" = "0 2 1" ]
done
v=$(nsread 3 ipv4/ip_local_reserved_ports)
check "b. vm-3: ip_local_reserved_ports reads 40000-40999 ($v)" [ "$v" = 40000-40999 ]
txoff() { ip netns exec vm-3 ethtool -k up0 | grep -q '^tx-checksumming: off'; }
check "b. vm-3: ethtool -k up0 says tx-checksumming: off" txoff
v=$(ip netns exec vm-3 cat /sys/class/net/tap0/owner /sys/class/net/tap0/group | tr '\n' ' ')
check "b. vm-3: tap0's owner and group are 100003 ($v)" [ "$v" = "100003 100003 " ]

# c. Another VM's Firecracker cannot attach to the tap (tun_permitted).
out=$(ip netns exec vm-3 "$tapframe" -uid 100004 -gid 100004 tap0 attach 2>&1)
r=$?
info "c. tapframe as uid 100004: $out"
[ "$r" -eq 1 ] && case $out in *EPERM*) true ;; *) false ;; esac
verdict "c. vm-3: uid and gid 100004 cannot attach to tap0: EPERM"
out=$(frame 3 attach 2>&1)
r=$?
info "c. tapframe as uid 100003: $out"
[ "$r" -eq 0 ]
verdict "c. vm-3: the control: its own uid and gid 100003 attach"

# d. The checksum offload frame: the kernel writes the checksum over the
# destination port. With TX checksum offload off on up0 it does so in the
# VM namespace, so the root's conntrack and the uplink see the same port.
# The test table counts after the masquerade (srcnat is 100).
cat >"$logs/fenice_test.nft" <<EOF
table inet fenice_test {
	counter to_dport {}
	counter to_other_port {}
	chain postrouting {
		type filter hook postrouting priority 110; policy accept;
		oifname "$uplink" ip daddr 1.1.1.1 udp dport 4443 counter name "to_dport"
		oifname "$uplink" ip daddr 1.1.1.1 udp dport != 4443 counter name "to_other_port"
	}
}
EOF
nft -f "$logs/fenice_test.nft"
verdict "d. the test table inet fenice_test is loaded"
out=$(frame 3 csum 10.122.3.2 1.1.1.1 4443 2>&1)
r=$?
info "d. tapframe: $out"
[ "$r" -eq 0 ]
verdict "d. vm-3: tapframe wrote the checksum offload frame"
ct4443() {
	conntrack -L -m 3 2>/dev/null | grep -q 'udp .* src=10\.122\.3\.2 dst=1\.1\.1\.1 sport=[0-9]* dport=4443 '
}
check "d. conntrack shows the flow with mark 3 and dport 4443" within 2 ct4443
v="$(counter fenice_test to_dport) $(counter fenice_test to_other_port)"
check "d. on the uplink: 1 packet to port 4443 and 0 to any other port ($v)" [ "$v" = "1 0" ]
nft delete table inet fenice_test
verdict "d. the test table is deleted"

# e. A stop deletes the VM's conntrack entries by mark, and only its own.
# The ruleset never lets the uplink open a connection to a VM (ADR 0020:
# the Mac reaches a VM only through feniced), so the SSH entry from a LAN
# address is planted, to show that the deletion goes by mark.
conntrack -I -p tcp -s 10.122.3.2 -d 1.1.1.1 --sport 50001 --dport 443 --state ESTABLISHED -t 300 -m 3 >/dev/null 2>&1 &&
	conntrack -I -p tcp -s "$lan" -d 10.122.3.2 --sport 50002 --dport 22 --state ESTABLISHED -t 300 -m 3 >/dev/null 2>&1 &&
	conntrack -I -p tcp -s 10.122.4.2 -d 1.1.1.1 --sport 50003 --dport 443 --state ESTABLISHED -t 300 -m 4 >/dev/null 2>&1
verdict "e. planted: mark 3 to 1.1.1.1:443, mark 3 SSH from $lan to 10.122.3.2:22, mark 4 to 1.1.1.1:443"
info "e. entries with mark 3 before the stop: $(conntrack -L -m 3 2>/dev/null | wc -l)"
vm stop 3 && gone 3
verdict "e. vm-3: stop, nothing left"
check "e. conntrack -L -m 3 is empty" [ -z "$(conntrack -L -m 3 2>/dev/null)" ]
mark4() { conntrack -L -m 4 2>/dev/null | grep -q 'src=10\.122\.4\.2 dst=1\.1\.1\.1 sport=50003 dport=443 '; }
check "e. the mark 4 entry, another VM's, is still there" mark4
conntrack -D -p tcp -s 10.122.4.2 -d 1.1.1.1 --sport 50003 --dport 443 >/dev/null 2>&1 && ! mark4
verdict "e. the mark 4 entry is deleted by hand"

# f. With the root table missing, the VM table keeps a guest packet to a
# LAN address in the VM namespace, and no new VM starts.
p9=$(vm start 3 --no-config)
check "f. vm-3: started without a config, pids agree ($p9)" pids_agree 3 "$p9"
nft delete table inet fenice
verdict "f. the root table inet fenice is deleted"
out=$(frame 3 udp 10.122.3.2 "$lan" 9 2>&1)
info "f. tapframe: $out"
check "f. vm-3: private_from_guest counted the guest's packet to $lan: 1" within 2 ns_counter_is 3 private_from_guest 1
out=$(vm start 4 --no-config 2>&1)
r=$?
info "f. start 4: $(echo "$out" | tr '\n' ' ')"
[ "$r" -ne 0 ] && [ ! -e /var/run/netns/vm-4 ]
verdict "f. vm-4: start refuses with no root table, and makes no namespace"
vm clean 3 && gone 3
verdict "f. vm-3: clean with no root table, nothing left"
out=$(vm net-init 2>&1)
r=$?
info "f. net-init: $(echo "$out" | tr '\n' ' ')"
[ "$r" -eq 0 ]
verdict "f. net-init loads the root table again"

# g. Two VMs answer on TCP 22 on the path feniced will use, and not from
# the root namespace (counter host_to_vm).
p1=$(vm start 1)
p2=$(vm start 2)
check "g. vm-1: started, pids agree ($p1)" pids_agree 1 "$p1"
check "g. vm-2: started, pids agree ($p2)" pids_agree 2 "$p2"
check "g. vm-1: the console shows login: within 60 s" within 60 console_has 1 'login:'
check "g. vm-2: the console shows login: within 60 s" within 60 console_has 2 'login:'
# sshd may start after the login prompt: try for 60 s. Each VM gets its
# own source port per check: a port that just connected waits in
# TIME_WAIT, and the same 4-tuple cannot connect again soon.
check "g. vm-1: TCP 22 answers from 10.122.1.1, source port 40000" retry 60 ssh_open 1 40000
check "g. vm-2: TCP 22 answers from 10.122.2.1, source port 40000" retry 60 ssh_open 2 40000
h0=$(counter fenice host_to_vm)
! nc -z -w 2 10.122.1.2 22 >/dev/null 2>&1 && [ "$(counter fenice host_to_vm)" -gt "$h0" ]
verdict "g. control: from the root namespace, TCP 22 of 10.122.1.2 fails, and host_to_vm grew ($h0 -> $(counter fenice host_to_vm))"

# h. Stopping VM 1 leaves VM 2's elements, route and flows as they were.
s0=$(vm_state 2)
r=$?
conntrack -I -p udp -s 10.122.2.2 -d 1.1.1.1 --sport 50004 --dport 53 -t 300 -m 2 >/dev/null 2>&1 && [ "$r" -eq 0 ]
verdict "h. vm-2: its elements and route are recorded, and a mark 2 entry is planted"
vm stop 1 && gone 1
verdict "h. vm-1: stop, nothing left"
s1=$(vm_state 2)
check "h. vm-2: its vm_src and egress elements and its route are as they were" [ "$s1" = "$s0" ]
mark2() { conntrack -L -m 2 2>/dev/null | grep -q 'src=10\.122\.2\.2 dst=1\.1\.1\.1 sport=50004 dport=53 '; }
check "h. vm-2: the mark 2 entry is still there" mark2
check "h. vm-2: still pids agree ($p2)" pids_agree 2 "$p2"
check "h. vm-2: TCP 22 still answers from 10.122.2.1, source port 40001" retry 10 ssh_open 2 40001
vm stop 2 && gone 2
verdict "h. vm-2: stop, nothing left"
check "h. no conntrack entry with mark 1 or 2 is left" [ -z "$(conntrack -L -m 1 2>/dev/null)$(conntrack -L -m 2 2>/dev/null)" ]

echo "== 10. The kvm-pit thread (#164)"
# KVM makes kvm-pit/<Firecracker's pid> when the VM is built and leaves it
# in the root cgroup; vm.sh start moves it into the VM's cgroup. VM 1 runs
# on CPU 1 only, and its fenice-pit unit (tests/jail/stage) programs the
# PIT in a loop: periodic, which kvm.min_timer_period_us limits, and
# one-shot, which it does not. The thread must do that work in the VM's
# cgroup, so its CPU time counts in the VM's cpu.stat, and only on CPU 1.
# ticks TID: the thread's user and system time, in clock ticks.
ticks() { awk '{ print $14 + $15 }' "/proc/$1/stat"; }
for mode in periodic oneshot; do
	pp=$(VMSH_CPUS=1 VMSH_BOOT_ARGS="fenice.pit=$mode" vm start 1)
	check "$mode: vm-1 started on CPU 1, pids agree ($pp)" pids_agree 1 "$pp"
	read -r tid before <"$logs/vm-1.$pp.pit"
	info "$mode: kvm-pit/$pp is tid $tid; its cgroup before the move was $before"
	# The canary: it fails once a kernel puts the thread into the VM's
	# cgroup itself. Then remove the move from vm.sh (and from feniced),
	# and keep the checks after this one.
	check "$mode: canary: the kernel left kvm-pit/$pp in the root cgroup, so vm.sh's move is still needed (if this fails, the kernel now places it itself: remove the move, keep the checks below)" \
		[ "$before" = "0::/" ]
	check "$mode: kvm-pit/$pp is in the VM's cgroup" [ "$(cat "/proc/$tid/cgroup")" = "0::/fenice/vms/vm-1" ]
	allowed=$(awk '/^Cpus_allowed_list:/ { print $2 }' "/proc/$tid/status")
	check "$mode: kvm-pit/$pp may run only on CPU 1, not CPU 0 ($allowed)" [ "$allowed" = 1 ]
	check "$mode: the guest's console shows fenice-pit: $mode within 60 s" \
		within 60 console_has 1 "fenice-pit: $mode"
	t0=$(ticks "$tid")
	sleep 10
	t1=$(ticks "$tid")
	# Without this the checks above would pass for an idle thread too.
	check "$mode: the loop makes kvm-pit/$pp work: $((t1 - t0)) ticks in 10 s, at least 2" [ $((t1 - t0)) -ge 2 ]
	vm stop 1 && gone 1
	verdict "$mode: vm-1: stop, nothing left"
done

echo "== 11. Boot timings and guest analysis (#162)"
out=$(vm measure 1 2>&1)
r=$?
printf '%s\n' "$out" | sed 's/^/INFO: /'
[ "$r" -eq 0 ]
verdict "11. vm-1: vm.sh measure 1 exits 0"
p11=$(cur 1)
check "11. vm-1: pids agree ($p11)" pids_agree 1 "$p11"
for label in 'jailer started:' 'InstanceStart returned:' 'TCP port 22 accepts:' 'SSH banner read:' 'SSH-2.0-'; do
	case $out in
	*"$label"*) pass "11. vm-1: measure output contains \"$label\"" ;;
	*) fail "11. vm-1: measure output is missing \"$label\"" ;;
	esac
done
tf=$logs/vm-1.$p11.timings
t3=$(sed -n 's/^jailer_started_ns=//p' "$tf" 2>/dev/null)
t4=$(sed -n 's/^instance_start_ns=//p' "$tf" 2>/dev/null)
t5=$(sed -n 's/^tcp_ns=//p' "$tf" 2>/dev/null)
t6=$(sed -n 's/^banner_ns=//p' "$tf" 2>/dev/null)
[ -n "$t3" ] && [ -n "$t4" ] && [ -n "$t5" ] && [ -n "$t6" ] &&
	[ "$t3" -gt 0 ] && [ "$t4" -ge "$t3" ] && [ "$t5" -ge "$t4" ] && [ "$t6" -ge "$t5" ]
verdict "11. vm-1: recorded monotonic timestamps are ordered (t3=$t3 <= t4=$t4 <= t5=$t5 <= t6=$t6)"
f_sum=$logs/vm-1.$p11.systemd-analyze.txt
f_blame=$logs/vm-1.$p11.systemd-analyze-blame.txt
f_chain=$logs/vm-1.$p11.systemd-analyze-critical-chain.txt
check "11. vm-1: saved systemd-analyze is non-empty and reports Startup finished" grep -q 'Startup finished in' "$f_sum"
check "11. vm-1: saved systemd-analyze blame is non-empty" [ -s "$f_blame" ]
check "11. vm-1: saved critical-chain ssh.service passes check-chain" vm check-chain "$f_chain"
info "11. vm-1: systemd-analyze:"
sed 's/^/INFO:   /' "$f_sum"
info "11. vm-1: systemd-analyze critical-chain ssh.service:"
sed 's/^/INFO:   /' "$f_chain"
info "11. vm-1: systemd-analyze blame (top 20):"
head -n 20 "$f_blame" | sed 's/^/INFO:   /'
pss=$(awk '/^Pss:/ { print $2 }' "/proc/$p11/smaps_rollup" 2>/dev/null)
mem_cur=$(cat "$cgroups/vm-1/memory.current" 2>/dev/null)
info "11. vm-1: idle smaps_rollup: $(grep -E '^(Rss|Pss|Pss_Anon|Pss_File|Pss_Shmem):' "/proc/$p11/smaps_rollup" | tr '\n' ' ')"
info "11. vm-1: idle cgroup memory.current=$mem_cur bytes"
[ "${pss:-0}" -gt 0 ] && [ "${mem_cur:-0}" -gt 0 ]
verdict "11. vm-1: idle Firecracker Pss from smaps_rollup ($pss KiB) and cgroup memory.current ($mem_cur bytes) are positive"
vm stop 1 && gone 1
verdict "11. vm-1: stop after measure, nothing left"

echo "== 12. The seccomp filter (#237)"
# Firecracker's filters, vmm.bpf, api.bpf and vcpu.bpf, made from the JSON of
# the release the Host's firecracker comes from (tests/jail/stage). Each
# try runs in a child of posture, as uid and gid 100050, which no VM here
# uses: under its filter it must die by SIGSYS, and with no filter it must
# return, so the check can fail. A jailed Firecracker would exit with 148
# instead, from its own SIGSYS handler (lab-verification.md section 5).
check "12. each try dies by SIGSYS under its filter and returns with none, and each control returns" \
	"$posture" seccomp -uid 100050 -gid 100050 "$here/seccomp" 2>&1
# The thread check of section 1 can fail: Firecracker with --no-seccomp
# installs no filter on any thread.
p12=$(VMSH_FC_ARGS=--no-seccomp vm start 1)
check "12. vm-1 with --no-seccomp: started, pids agree ($p12)" pids_agree 1 "$p12"
info "12. vm-1 with --no-seccomp: threads $(threads "$p12")"
ok=1
nt=0
for t in "/proc/$p12/task"/*; do
	# An empty or wrong pid leaves the glob as it is: count only real
	# threads, so the verdict below cannot pass on none.
	[ -r "$t/status" ] || continue
	nt=$((nt + 1))
	info "12. vm-1 with --no-seccomp: thread ${t##*/} ($(cat "$t/comm" 2>/dev/null)): $(grep -E '^(Seccomp|Seccomp_filters|NoNewPrivs):' "$t/status" | tr '\t\n' '  ')"
	thread_seccomp "$t" && ok=
done
[ "$nt" -ge 3 ] && [ -n "$ok" ]
verdict "12. vm-1 with --no-seccomp: $nt threads, and no thread passes the check of section 1, so that check can fail"
vm stop 1 && gone 1
verdict "12. vm-1: stop, nothing left"

echo "== 13. The serial console's rate limiter (#163)"
# Firecracker's limiter bounds what a guest can write to the Host through
# its console. VM 1's fenice-flood unit (tests/jail/stage) writes to the
# console in a loop for 10 s. A token bucket passes at most its size plus
# the refill since it was made, at the VM's start: it adds the refill only
# once it is empty, so time before the loop counts too. The control without
# the limiter must pass more than that bound: else the loop is too slow to
# prove anything.
s_size=$(sed -n 's/^serial_size=//p' "$here/vm.sh")
s_ms=$(sed -n 's/^serial_refill_ms=//p' "$here/vm.sh")
check "13. vm.sh has the limiter's numbers (size $s_size bytes, refill $s_ms ms)" [ $((${s_size:-0} * ${s_ms:-0})) -gt 0 ]
# dropped N: the bytes that the limiter of VM N dropped. Firecracker runs
# with --metrics-path, and each flush appends one JSON line with the
# counts since the flush before it.
dropped() {
	"$fcapi" "$(sock "$1")" PUT /actions '{"action_type":"FlushMetrics"}' >/dev/null &&
		grep -o '"rate_limiter_dropped_bytes":[0-9]*' "$base/vm-$1/root/metrics" |
		awk -F: '{ n += $2 } END { if (NR == 0) exit 1; print n }'
}
# guest_bytes: the bytes in the console file of VM 1 that the guest wrote.
# Firecracker's own log lines go to the same file, but not through the
# serial limiter.
guest_bytes() {
	gf=$logs/vm-1.$(cur 1).console
	own=$(grep -a -o '20[0-9-]*T[0-9:.]* \[vm-1:.*' "$gf" | wc -c)
	echo $(($(wc -c <"$gf") - own))
}
# flood: waits for the loop's first line and 10 s more. Sets wrote (the
# guest's bytes since the start) and bound (the most that the limiter may
# pass in that time).
flood() {
	within 60 console_has 1 'fenice-flood: begin' || return 1
	sleep 10
	wrote=$(guest_bytes)
	ms=$((($("$fcapi" -now) - $(cat "$logs/vm-1.$(cur 1).t3")) / 1000000))
	bound=$((s_size + ms * s_size / s_ms))
}

# A normal boot fits in the burst. measure waits for the last line that the
# guest writes at boot, so the count covers all of it.
out=$(VMSH_FC_ARGS='--metrics-path /metrics' vm measure 1 2>&1)
verdict "13. vm-1: a normal boot with the limiter, measured"
d=$(dropped 1)
info "13. vm-1: the console of a normal boot has $(guest_bytes) bytes from the guest"
check "13. vm-1: a normal boot loses no console text (dropped ${d:-unknown} bytes)" [ "${d:-1}" = 0 ]
vm stop 1 && gone 1
verdict "13. vm-1: stop, nothing left"

p13=$(VMSH_BOOT_ARGS=fenice.flood=1 VMSH_FC_ARGS='--metrics-path /metrics' vm start 1)
check "13. flood: vm-1 started, pids agree ($p13)" pids_agree 1 "$p13"
flood
verdict "13. flood: the guest's loop started"
d=$(dropped 1)
check "13. flood: the Host got ${wrote:-unknown} bytes from the guest, at most ${bound:-unknown}" [ "${wrote:-1}" -le "${bound:-0}" ]
check "13. flood: the limiter dropped bytes (${d:-unknown})" [ "${d:-0}" -gt 0 ]
vm stop 1 && gone 1
verdict "13. flood: vm-1: stop, nothing left"

wrote=
bound=
p13=$(VMSH_SERIAL=unlimited VMSH_BOOT_ARGS=fenice.flood=1 vm start 1)
check "13. control: vm-1 without the limiter started, pids agree ($p13)" pids_agree 1 "$p13"
flood
verdict "13. control: the guest's loop started"
check "13. control: without the limiter the same loop wrote ${wrote:-unknown} bytes, more than ${bound:-unknown}" [ "${wrote:-0}" -gt "${bound:-0}" ]
vm stop 1 && gone 1
verdict "13. control: vm-1: stop, nothing left"

echo "== End"
[ -z "$(ls "$base")" ] && [ -z "$(ls -d "$cgroups"/*/ 2>/dev/null)" ]
verdict "nothing left in $base or $cgroups"
check "no VM namespace is left in /var/run/netns" [ -z "$(ls /var/run/netns 2>/dev/null)" ]
tools_down
verdict "the tools tmpfs is gone"
finish host-test
