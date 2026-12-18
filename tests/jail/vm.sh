#!/bin/sh
# Starts, stops and cleans up VMs under Firecracker's jailer, as ADR 0015
# says, each with its network as ADR 0013 lays it out (#315). Throwaway
# code for milestone 2 (#225): feniced replaces it in milestone 3. It runs
# only on the debug build, the one Host image with a shell (BusyBox ash)
# and with iproute2, nftables, ethtool and conntrack-tools, as root.
# tests/jail/stage puts it on a staging disk next to the guest disks, and
# tests/jail/host-test.sh tests it there.
#
# Usage: vm.sh COMMAND [N] [OPTIONS], N being the VM's short id, 1 to 99
#   setup-cgroup        make the cgroup fenice/vms, the jail base and the
#                       link /var/run (once per boot; start runs it too)
#   net-init            load the root table inet fenice and turn on
#                       ip_forward (once per boot, before any start; again
#                       after the table was deleted)
#   start N [--no-config] [--force]
#                       clean up, make the VM's network, set up the jail,
#                       start Firecracker under the jailer, and print
#                       Firecracker's pid. With --no-config Firecracker waits
#                       on its API, never boots the guest and never opens
#                       tap0, so tapframe can.
#   status N            the latest run's jailer stderr, the end of its
#                       console, and its exit code; exits 1 for a failed run
#   clean N [--force]   kill the VM, unmount and remove its jail and cgroup
#   stop N [--force]    the same as clean
#   supervise N ARGS    run $JAILER with ARGS, wait for it, and record its
#                       exit code (start runs it in the background)
#
# A run that ends with exit code 148, a seccomp violation, keeps its jail and
# cgroup for inspection (ADR 0015): start and clean refuse to touch that VM
# until they get --force.
#
# The network of VM N (ADR 0013, with the default prefixes of ADR 0017):
# the namespace vm-N; the veth vf-N (root, 10.123.N.0/31) to up0 (vm-N,
# 10.123.N.1/31, default route via 10.123.N.0); the root route
# 10.122.N.0/30 via 10.123.N.1; tap0 in vm-N with 10.122.N.1/30, owned by
# the VM's uid and gid; the guest 10.122.N.2, with the MAC address
# 06:00:0a:7a:XX:02 (XX: N in hex). start refuses to make it unless the
# root table inet fenice is loaded and the root's ARP and neighbour
# sysctls are fenice-init's (#403). The steps and their order are #315's:
# a wrong order fails open.
#
# Test only: with VMSH_STOP_AFTER=namespace in the environment, start
# stops right after it made the namespace and wrote ip_forward=0 there,
# and exits 0, so host-test.sh can read the values in between.
# VMSH_CPUS sets cpuset.cpus (default: all online CPUs), and
# VMSH_BOOT_ARGS adds words to the guest's command line, so host-test.sh can keep a VM off CPU 0
# and tell the guest's fenice-pit unit what to do (section 10).
#
# The kvm-pit thread (#164): KVM makes one kernel thread per VM, named
# kvm-pit/<Firecracker's pid>, when the VM is built, and leaves it in the
# root cgroup, so its CPU would count to no VM and could run on any core.
# A booting start moves it into the VM's cgroup and fails when it cannot.
# The thread's cgroup before the move goes to vm-N.PID.pit, so
# host-test.sh can see when a kernel starts to place it by itself. A
# start with --no-config never builds the VM, so it has no such thread.
#
# Files: disks/vm-N.ext4 next to this script is the VM's disk. The logs go to
# $JAIL_LOGS (default: logs/ next to this script). Each run's files carry
# Firecracker's pid, so a late writer of an old run never mixes with a new
# one: vm-N.PID.console (Firecracker's stdout: the guest's serial console and
# Firecracker's own log), vm-N.PID.jailer.log (stderr of the jailer and of
# Firecracker), vm-N.PID.exit, and vm-N.PID.supervisor (the pid of the shell
# that waits for it). vm-N.current holds the pid of the latest run. The
# nftables files that vm.sh loads go there too: fenice.nft (the root
# table), vm-N.ns.nft, vm-N.add.nft and vm-N.del.nft. nftgen
# (tests/jail/nftgen) renders them; it runs from $JAIL_TOOLS (default
# /run/fenice-test), because the staging disk is mounted noexec.
set -u

here=$(cd "$(dirname "$0")" && pwd)
self=$here/$(basename "$0")
JAILER=${JAILER:-/usr/bin/jailer}
logs=${JAIL_LOGS:-$here/logs}
tools=${JAIL_TOOLS:-/run/fenice-test}
kernel=/usr/lib/fenice/guest/vmlinux
base=/run/fenice/jail
cgroups=/sys/fs/cgroup/fenice/vms
# PF_KTHREAD (include/linux/sched.h): the flag in field 9 of
# /proc/PID/stat that only kernel threads have.
pf_kthread=2097152
# The guest: 1 vCPU and 512 MiB. memory.max adds a margin for Firecracker
# itself and the page cache of the disk; host-test.sh measures both.
vcpus=1
guest_mib=512
margin_mib=128
pids_max=64
# No i8042.nopnp: it breaks SendCtrlAltDel (lab-verification.md section 11).
# start adds ip= for the VM's network.
boot_args='console=ttyS0 reboot=k panic=1 i8042.noaux i8042.nomux i8042.dumbkbd'
# iproute2 keeps a namespace made by "ip netns add" in this folder (its
# Makefile's NETNS_RUN_DIR); setup-cgroup and net-init make /var/run a
# link to /run (var_run).
netns_dir=/var/run/netns
# The forward port range of ADR 0020, as in nftgen ns.
forward_ports=40000-40999

# die: prints the message and exits 1. During a start, once the cleanup
# before it has run (undo is set), it first runs clean, so a failed start
# leaves no namespace, tap, root elements or route behind (#315: "on stop
# or failure, the reverse"). A run that ended with 148 still keeps its
# jail, as clean refuses it without --force.
undo=
die() {
	echo "vm.sh: $*" >&2
	if [ -n "$undo" ]; then
		undo=
		clean >&2 || echo "vm.sh: $id: the cleanup after the failure failed too" >&2
	fi
	exit 1
}

usage() {
	die "usage: vm.sh setup-cgroup | net-init | start N [--no-config] [--force] | status N | clean N [--force] | stop N [--force] | supervise N ARGS"
}

# vm N: checks the short id and sets the names of the VM's parts.
vm() {
	case $1 in
	[1-9] | [1-9][0-9]) ;;
	*) die "the short id must be 1 to 99: \"$1\"" ;;
	esac
	n=$1
	id=vm-$n
	uid=$((100000 + n))
	jail=$base/firecracker/$id
	cg=$cgroups/$id
	disk=$here/disks/$id.ext4
	netns=$netns_dir/$id
	veth=vf-$n
	gateway=10.122.$n.1
	guest=10.122.$n.2
	mac=06:00:0a:7a:$(printf %02x "$n"):02
}

# current: the pid of the VM's latest run, or nothing.
current() {
	cat "$logs/$id.current" 2>/dev/null
}

# refuse_148: fails when the latest run ended with 148 and --force was not
# given, so a new start or a cleanup never removes the evidence.
refuse_148() {
	[ -z "$force" ] || return 0
	r=$(current)
	[ -n "$r" ] && [ "$(cat "$logs/$id.$r.exit" 2>/dev/null)" = 148 ] || return 0
	echo "vm.sh: $id: its last run (pid $r) ended with 148, a seccomp violation; its jail is kept for inspection: use --force to remove it" >&2
	return 1
}

# show PID: prints the jailer's stderr and the last lines of the console of
# the VM's run PID.
show() {
	echo "$id: jailer stderr ($logs/$id.$1.jailer.log):"
	sed 's/^/  /' "$logs/$id.$1.jailer.log" 2>/dev/null
	echo "$id: console, last 20 lines ($logs/$id.$1.console):"
	tail -n 20 "$logs/$id.$1.console" 2>/dev/null | sed 's/^/  /'
}

# result PID CODE: prints the run's logs and its exit code, and returns 1 for
# a failed run. A run fails unless it exited 0, or 137 (SIGKILL) after clean
# marked it as stopped. 148 is a seccomp violation (ADR 0015).
result() {
	show "$1"
	echo "$id: firecracker pid $1 exited with code $2"
	case $2 in
	0) return 0 ;;
	137)
		if [ -f "$logs/$id.$1.stopped" ]; then
			echo "$id: killed by stop or clean, as expected"
			return 0
		fi
		;;
	148)
		echo "$id: seccomp violation: the jail and the cgroup are kept for inspection; start and clean need --force"
		;;
	esac
	echo "$id: the run FAILED"
	return 1
}

# supervise ARGS: runs the jailer with ARGS and stays the parent of
# Firecracker: the jailer execs Firecracker in place (no --daemonize, no
# --new-pid-ns), so $! is Firecracker's pid, and wait gets its exit code.
supervise() {
	mkdir -p "$logs" || exit 1
	"$JAILER" "$@" </dev/null >"$logs/$id.sv$$.console" 2>"$logs/$id.sv$$.jailer.log" &
	pid=$!
	# Pids repeat after a reboot, and the logs live on the staging disk:
	# files of an older run with this pid must not count for this one.
	rm -f "$logs/$id.$pid.exit" "$logs/$id.$pid.stopped"
	mv "$logs/$id.sv$$.console" "$logs/$id.$pid.console"
	mv "$logs/$id.sv$$.jailer.log" "$logs/$id.$pid.jailer.log"
	echo $$ >"$logs/$id.$pid.supervisor"
	echo "$pid" >"$logs/$id.current.new" && mv -f "$logs/$id.current.new" "$logs/$id.current"
	wait "$pid"
	code=$?
	echo "$code" >"$logs/$id.$pid.exit.new" && mv -f "$logs/$id.$pid.exit.new" "$logs/$id.$pid.exit"
	result "$pid" "$code"
}

# var_run: "ip netns add" makes $netns_dir with one mkdir, and the Host
# has no /var: give it the usual link to /run.
var_run() {
	[ -e /var/run ] || { mkdir -p /var && ln -s ../run /var/run; }
}

setup_cgroup() {
	var_run || return 1
	# The jailer turns on the controllers in every ancestor itself
	# (cgroup.rs lines 384 to 402), so only the parent folder is needed.
	mkdir -p "$cgroups" || return 1
	# shellcheck disable=SC2174 # only the last folder needs 0700
	mkdir -p -m 0700 "$base/firecracker" || return 1
}

# nftgen ARGS: runs nftgen from $tools, or fails with a message.
nftgen() {
	if [ ! -x "$tools/nftgen" ]; then
		echo "vm.sh: no $tools/nftgen: the staging disk is mounted noexec, so copy nftgen to a tmpfs and set JAIL_TOOLS to it (host-test.sh does this in its section 0)" >&2
		return 1
	fi
	"$tools/nftgen" "$@"
}

# load FILE ARGS: renders "nftgen ARGS" into FILE and loads it in the root
# namespace with one "nft -f", so the whole file is one transaction.
load() {
	f=$1
	shift
	nftgen "$@" >"$f" && nft -f "$f"
}

# root_sysctls: fails, and says which, unless the root namespace has the
# ARP and neighbour values that fenice-init writes (#403). A new namespace
# copies "all" and "default" from the root (net/ipv4/devinet.c lines 2780
# to 2797), and the neighbour table is shared by every namespace.
root_sysctls() {
	bad=0
	for kv in conf/all/arp_ignore=2 conf/all/arp_accept=0 conf/default/arp_accept=0 \
		neigh/default/gc_thresh2=4096 neigh/default/gc_thresh3=8192; do
		k=${kv%=*}
		got=$(cat "/proc/sys/net/ipv4/$k" 2>/dev/null)
		if [ "$got" != "${kv#*=}" ]; then
			echo "vm.sh: net.ipv4.$(echo "$k" | tr / .) is \"$got\", not ${kv#*=} (#403: fenice-init writes it)" >&2
			bad=1
		fi
	done
	return "$bad"
}

# root_table: fails, with a message, when the root table is missing.
root_table() {
	nft list table inet fenice >/dev/null 2>&1 && return 0
	echo "vm.sh: the root table inet fenice is missing: run vm.sh net-init" >&2
	return 1
}

# net_init: loads the root table, then turns on forwarding (#315: the
# other order would forward VM packets to the LAN without NAT).
net_init() {
	root_sysctls || die "the root namespace's sysctls are not #403's, so no network is set up"
	# The uplink is the device of the default route: "default via A dev D".
	uplink=$(ip -4 route show default | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }')
	[ -n "$uplink" ] || die "no default route, so no uplink"
	var_run || die "cannot make the link /var/run"
	mkdir -p "$logs" || exit 1
	# One transaction: the old table, if any, goes and the new one comes
	# at once, so a reload never leaves a moment with no table. destroy,
	# unlike delete, is no error when there is no table.
	{ echo 'destroy table inet fenice' && nftgen root "$uplink"; } >"$logs/fenice.nft" ||
		die "rendering the root table failed"
	nft -f "$logs/fenice.nft" || die "loading the root table failed"
	root_table || exit 1
	{ echo 1 >/proc/sys/net/ipv4/ip_forward && [ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ]; } ||
		die "net.ipv4.ip_forward did not take 1"
	echo "the root table inet fenice is loaded on the uplink $uplink, and ip_forward is 1"
}

# in_ns COMMAND...: runs a command in the VM's namespace.
in_ns() {
	ip netns exec "$id" "$@"
}

# ns_set KEY VALUE: writes /proc/sys/net/KEY in the VM's namespace and
# reads it back.
ns_set() {
	# shellcheck disable=SC2016 # expanded by the inner shell
	{ in_ns sh -c 'echo "$2" >"/proc/sys/net/$1"' sh "$1" "$2" &&
		[ "$(in_ns cat "/proc/sys/net/$1")" = "$2" ]; } ||
		die "$id: net.$(echo "$1" | tr / .) did not take $2"
}

# net_up: the per-VM steps 1 to 6 of #315, each checked before the next.
# A step that fails stops the start, and die removes what it left.
net_up() {
	# 1. The namespace. It copies forwarding from the root, where it is
	# on, so turn it off at once: tap0 must not forward before step 5
	# loads the table.
	ip netns add "$id" || die "$id: ip netns add failed"
	ns_set ipv4/ip_forward 0
	if [ "${VMSH_STOP_AFTER:-}" = namespace ]; then
		echo "vm.sh: $id: stopped after the namespace, as VMSH_STOP_AFTER says" >&2
		exit 0
	fi
	ip link add "$veth" type veth peer name up0 netns "$id" || die "$id: making the veth $veth failed"
	{ ip addr add "10.123.$n.0/31" dev "$veth" && ip link set "$veth" up; } ||
		die "$id: setting up $veth failed"
	in_ns ip link set lo up || die "$id: lo up failed"
	{ ip -n "$id" addr add "10.123.$n.1/31" dev up0 && ip -n "$id" link set up0 up &&
		ip -n "$id" route add default via "10.123.$n.0"; } || die "$id: setting up up0 failed"
	# 2. The root's route to the guest.
	ip route add "10.122.$n.0/30" via "10.123.$n.1" dev "$veth" || die "$id: the root route failed"
	# 3. tap0, new on every start: its owner can change it without any
	# capability (TUNSETPERSIST, TUNSETOWNER, SIOCSIFHWADDR and
	# TUNSETCARRIER: drivers/net/tun.c lines 3230, 3249, 3333 and 3403),
	# so a stop must not leave it for the next start. The namespace is
	# new, so the tap is too.
	ip -n "$id" tuntap add dev tap0 mode tap user "$uid" group "$uid" || die "$id: making tap0 failed"
	{ ip -n "$id" addr add "$gateway/30" dev tap0 && ip -n "$id" link set tap0 up; } ||
		die "$id: setting up tap0 failed"
	# 4. The kernel uses the larger of "all" and the device's value for
	# rp_filter, arp_ignore, arp_accept and arp_announce, and sends
	# redirects when either says 1 (include/linux/inetdevice.h lines 93
	# to 138), so each is set on both, and send_redirects on up0 too.
	# rp_filter=1 keeps a guest from filling the neighbour table that
	# every namespace shares with ARP from many sender addresses;
	# arp_ignore=2 and arp_accept=0 are second layers under it (#315,
	# #403).
	for dev in all tap0; do
		ns_set "ipv4/conf/$dev/rp_filter" 1
		ns_set "ipv4/conf/$dev/arp_ignore" 2
		ns_set "ipv4/conf/$dev/arp_accept" 0
		ns_set "ipv4/conf/$dev/arp_announce" 2
		ns_set "ipv4/conf/$dev/send_redirects" 0
	done
	ns_set ipv4/conf/up0/send_redirects 0
	# Per namespace, and empty in a new one: without it, a socket that
	# binds port 0 here could take a port of feniced's forwards (ADR 0020).
	ns_set ipv4/ip_local_reserved_ports "$forward_ports"
	# With TX checksum offload on up0, a guest frame with
	# VIRTIO_NET_HDR_F_NEEDS_CSUM keeps its checksum unwritten until the
	# uplink, so it could write the checksum over a port after the
	# root's conntrack and rules saw another one. With it off, the
	# kernel writes it here, in the VM namespace.
	{ in_ns ethtool -K up0 tx off >/dev/null && in_ns ethtool -k up0 | grep -q '^tx-checksumming: off'; } ||
		die "$id: turning off TX checksum offload on up0 failed"
	# 5. The VM namespace's table, in one transaction, and only then
	# forwarding.
	{ nftgen ns "$n" >"$logs/$id.ns.nft" && in_ns nft -f "$logs/$id.ns.nft" &&
		in_ns nft list table inet fenice_vm >/dev/null; } || die "$id: loading the table inet fenice_vm failed"
	ns_set ipv4/ip_forward 1
	# 6. The VM's parts in the root table, in one transaction.
	{ load "$logs/$id.add.nft" add "$n" && nft list chain inet fenice "vm_$n" >/dev/null; } ||
		die "$id: adding the VM to the root table failed"
}

# net_down: the reverse of net_up, after the VM is killed. Like clean, each
# step looks at the state first and skips what is gone; a step that runs
# and fails stops the cleanup. Only this VM's elements, mark, route and
# namespace are touched.
net_down() {
	# vm-del.nft.tmpl uses destroy, so it can run twice, but the kernel
	# still fails it when the table is gone
	# (net/netfilter/nf_tables_api.c lines 7999 to 8003); then nothing
	# of the VM is in it either.
	if nft list table inet fenice >/dev/null 2>&1; then
		load "$logs/$id.del.nft" del "$n" || {
			echo "vm.sh: $id: removing its parts from the root table failed" >&2
			return 1
		}
	fi
	# conntrack exits 1 both when it deleted nothing and on a real error
	# (conntrack-tools 1.4.8, src/conntrack.c, print_stats and the end of
	# main), so tell them apart by its message.
	out=$(conntrack -D -m "$n" 2>&1) || case $out in
	*" 0 flow entries have been deleted."*) ;;
	*)
		echo "vm.sh: $id: conntrack -D -m $n failed: $out" >&2
		return 1
		;;
	esac
	if [ -n "$(ip route show "10.122.$n.0/30")" ]; then
		ip route del "10.122.$n.0/30" || {
			echo "vm.sh: $id: removing the root route failed" >&2
			return 1
		}
	fi
	# This removes up0, tap0 and vf-N with the namespace.
	if [ -e "$netns" ]; then
		ip netns del "$id" || {
			echo "vm.sh: $id: ip netns del failed" >&2
			return 1
		}
	fi
	# The kernel takes the namespace's links down in a work queue once
	# nothing holds the namespace, so wait for vf-N to go: a new start
	# could not make it again before.
	i=0
	while [ -e "/sys/class/net/$veth" ]; do
		i=$((i + 1))
		if [ "$i" -gt 500 ]; then
			echo "vm.sh: $id: $veth is still there 5 s after its namespace was deleted" >&2
			return 1
		fi
		sleep 0.01
	done
}

# clean: ADR 0015's cleanup. Each step looks at the state first and skips
# what is already gone; a step that runs and fails is a real error, and the
# cleanup stops there. BusyBox umount and rmdir exit 1 for every error, so
# the errno cannot tell "already gone" from a real error.
clean() {
	refuse_148 || return 1
	r=$(current)
	if [ -d "$cg" ]; then
		if [ -n "$r" ] && [ ! -f "$logs/$id.$r.exit" ]; then
			: >"$logs/$id.$r.stopped"
		fi
		echo 1 >"$cg/cgroup.kill" || {
			echo "vm.sh: $id: cannot write $cg/cgroup.kill" >&2
			return 1
		}
		i=0
		until grep -q '^populated 0$' "$cg/cgroup.events"; do
			i=$((i + 1))
			if [ "$i" -gt 500 ]; then
				echo "vm.sh: $id: $cg is still populated after 5 s" >&2
				return 1
			fi
			sleep 0.01
		done
	fi
	# Wait for the old supervisor to record the exit code, so it cannot
	# write after a new start.
	if [ -n "$r" ] && [ ! -f "$logs/$id.$r.exit" ]; then
		sv=$(cat "$logs/$id.$r.supervisor" 2>/dev/null)
		i=0
		# After a reboot the pid may belong to another process: wait only
		# while it is still a supervise of this script.
		while [ ! -f "$logs/$id.$r.exit" ] && [ -n "$sv" ] &&
			tr '\0' ' ' <"/proc/$sv/cmdline" 2>/dev/null | grep -q 'vm\.sh supervise'; do
			i=$((i + 1))
			if [ "$i" -gt 500 ]; then
				echo "vm.sh: $id: the supervisor $sv of pid $r did not end within 5 s" >&2
				return 1
			fi
			sleep 0.01
		done
	fi
	net_down || return 1
	# MNT_DETACH: the bind mounts in the jail go with it.
	if mountpoint -q "$jail"; then
		umount -l "$jail" || {
			echo "vm.sh: $id: umount -l $jail failed" >&2
			return 1
		}
	fi
	if [ -d "$jail" ]; then
		rmdir "$jail" || {
			echo "vm.sh: $id: rmdir $jail failed" >&2
			return 1
		}
	fi
	# The kvm-pit thread can keep the cgroup busy for a short time after
	# populated 0 (lab-verification.md section 6): retry every 10 ms, 2 s.
	i=0
	while [ -d "$cg" ]; do
		rmdir "$cg" 2>/dev/null && break
		i=$((i + 1))
		if [ "$i" -gt 200 ]; then
			echo "vm.sh: $id: rmdir $cg still fails after 2 s" >&2
			return 1
		fi
		sleep 0.01
	done
}

# pit_move PID: waits for the kernel thread kvm-pit/PID and moves it into
# the VM's cgroup. A kernel thread is its own process, so it is in the
# list of /proc. Firecracker can give one of its own threads that name
# (PR_SET_NAME), so only a thread with PF_KTHREAD counts. Only
# cgroup.procs can move it: cgroup.threads gives EOPNOTSUPP
# (lab-verification.md section 6). A missing thread or a failed write
# means the kernel changed (a new name, a vhost_task,
# PF_NO_SETAFFINITY), so it stops the start rather than leave the thread
# outside the VM's cgroup. Moving a thread into the cgroup it is in
# already does nothing, so this also works on a kernel that puts it there.
pit_move() {
	pf=$1
	i=0
	tid=
	while [ -z "$tid" ]; do
		for d in /proc/[0-9]*; do
			read -r c <"$d/comm" 2>/dev/null || continue
			[ "$c" = "kvm-pit/$pf" ] || continue
			read -r st <"$d/stat" 2>/dev/null || continue
			# The comm in field 2 has no space, so field 9 is the 9th word.
			# shellcheck disable=SC2086 # split into words on purpose
			set -- $st
			[ $(($9 & pf_kthread)) -ne 0 ] && tid=${d#/proc/} && break
		done
		[ -z "$tid" ] || break
		i=$((i + 1))
		[ "$i" -le 500 ] ||
			die "$id: no kernel thread kvm-pit/$pf within 5 s of the start: did the kernel rename it or make it a vhost_task? (#164)"
		sleep 0.01
	done
	read -r before <"/proc/$tid/cgroup"
	echo "$tid" >"$cg/cgroup.procs" ||
		die "$id: moving kvm-pit/$pf (tid $tid) into $cg failed: does the kernel forbid it now? (#164)"
	echo "$tid $before" >"$logs/$id.$pf.pit"
}

start() {
	config=1
	for a; do
		case $a in
		--no-config) config= ;;
		--force) force=1 ;;
		*) usage ;;
		esac
	done
	refuse_148 || exit 1
	# Before anything is touched: without the root table, or with the
	# root's ARP values wrong, the VM's network would fail open.
	ready=1
	root_sysctls || ready=
	root_table || ready=
	[ -n "$ready" ] || die "$id: the root namespace is not ready for a VM's network, so the VM is not started"
	# clean writes the VM's del file to the logs folder.
	mkdir -p "$logs" || exit 1
	clean || die "$id: the cleanup failed, so the VM is not started"
	undo=1
	setup_cgroup || die "cannot make /var/run, $cgroups or $base/firecracker"
	[ -f "$disk" ] || die "$id: no disk $disk"
	[ -f "$kernel" ] || die "no guest kernel $kernel"
	net_up
	# shellcheck disable=SC2012 # BusyBox has no stat
	size=$(ls -ln "$disk" | awk '{ print $5 }')
	cpus=${VMSH_CPUS:-$(cat /sys/devices/system/cpu/online)}
	extra=${VMSH_BOOT_ARGS:+ $VMSH_BOOT_ARGS}
	mem=$(((guest_mib + margin_mib) * 1024 * 1024))

	mkdir -m 0700 "$jail" || die "$id: mkdir $jail failed"
	mount -t tmpfs -o size=16m,nr_inodes=256,mode=0700,nosuid "jail-$id" "$jail" ||
		die "$id: mounting the jail tmpfs failed"
	mkdir -m 0700 "$jail/root" || die "$id: mkdir $jail/root failed"
	touch "$jail/root/vmlinux" "$jail/root/rootfs.ext4" || die "$id: touch in $jail/root failed"
	mount --bind "$kernel" "$jail/root/vmlinux" || die "$id: binding the kernel failed"
	mount -o remount,bind,ro,nosuid,nodev,noexec "$jail/root/vmlinux" ||
		die "$id: remounting the kernel read-only failed"
	chown "$uid:$uid" "$disk" || die "$id: chown of $disk failed"
	chmod 0600 "$disk" || die "$id: chmod of $disk failed"
	mount --bind "$disk" "$jail/root/rootfs.ext4" || die "$id: binding the disk failed"

	# Firecracker reads the config as its own uid after the jailer's
	# pivot_root, and panics when it cannot (main.rs lines 387 to 390). So
	# the VM's gid may read it, and only read it.
	set --
	# ip= (Documentation/admin-guide/nfs/nfsroot.rst): the guest's
	# address, no server, the gateway, the /30 mask, the hostname, the
	# device, no autoconfiguration, and the DNS server. The guest image
	# takes its hostname and resolver from it (guest/rootfs/debian/
	# customize.sh).
	ip_arg="ip=$guest::$gateway:255.255.255.252:$id:eth0:off:$gateway"
	if [ -n "$config" ]; then
		cat >"$jail/root/vm.json" <<EOF || die "$id: writing the config failed"
{
  "boot-source": {"kernel_image_path": "/vmlinux", "boot_args": "$boot_args $ip_arg$extra"},
  "drives": [{"drive_id": "rootfs", "path_on_host": "/rootfs.ext4", "is_root_device": true, "is_read_only": false}],
  "network-interfaces": [{"iface_id": "eth0", "host_dev_name": "tap0", "guest_mac": "$mac"}],
  "machine-config": {"vcpu_count": $vcpus, "mem_size_mib": $guest_mib}
}
EOF
		chown "root:$uid" "$jail/root/vm.json" || die "$id: chown of the config failed"
		chmod 0440 "$jail/root/vm.json" || die "$id: chmod of the config failed"
		set -- --config-file /vm.json
	fi

	# The flags of ADR 0015. fsize: the guest writes up to the end of its
	# disk. The console file is a regular file too, so the limit also caps
	# it. --netns: the jailer enters the VM namespace before it execs
	# Firecracker, which then opens tap0 there.
	rm -f "$logs/$id.current"
	setsid sh "$self" supervise "$n" \
		--id "$id" --exec-file /usr/bin/firecracker --uid "$uid" --gid "$uid" \
		--chroot-base-dir "$base" --netns "$netns" --cgroup-version 2 --parent-cgroup fenice/vms \
		--cgroup "cpuset.cpus=$cpus" --cgroup "memory.max=$mem" --cgroup "pids.max=$pids_max" \
		--resource-limit "fsize=$size" \
		-- --api-sock /run/firecracker.socket "$@" \
		</dev/null >>"$logs/$id.supervise.log" 2>&1 &

	i=0
	until [ -s "$logs/$id.current" ]; do
		i=$((i + 1))
		[ "$i" -le 500 ] || die "$id: the supervisor did not start the jailer within 5 s"
		sleep 0.01
	done
	pid=$(current)
	# The jailer writes firecracker.pid just before it execs Firecracker
	# (jailer.md section 1.1, step 17b), so wait for both.
	i=0
	until [ "$(cat "$jail/root/firecracker.pid" 2>/dev/null)" = "$pid" ] &&
		[ "$(cat "/proc/$pid/comm" 2>/dev/null)" = firecracker ]; do
		if [ -f "$logs/$id.$pid.exit" ]; then
			result "$pid" "$(cat "$logs/$id.$pid.exit")" >&2
			die "$id: the jailer or Firecracker ended during the start"
		fi
		i=$((i + 1))
		[ "$i" -le 500 ] || die "$id: Firecracker (pid $pid) did not start within 5 s"
		sleep 0.01
	done
	procs=$(cat "$cg/cgroup.procs")
	[ "$procs" = "$pid" ] || die "$id: cgroup.procs is \"$procs\", not Firecracker's pid $pid"
	[ -z "$config" ] || pit_move "$pid"
	undo=
	echo "$pid"
}

status() {
	r=$(current)
	[ -n "$r" ] || die "$id: no run recorded in $logs"
	if [ -f "$logs/$id.$r.exit" ]; then
		result "$r" "$(cat "$logs/$id.$r.exit")"
		exit
	fi
	show "$r"
	echo "$id: firecracker pid $r is running"
}

[ $# -ge 1 ] || usage
cmd=$1
shift
if [ "$cmd" = setup-cgroup ]; then
	setup_cgroup || die "cannot make /var/run, $cgroups or $base/firecracker"
	exit 0
fi
if [ "$cmd" = net-init ]; then
	[ $# -eq 0 ] || usage
	net_init
	exit 0
fi
[ $# -ge 1 ] || usage
vm "$1"
shift
force=
case $cmd in
start) start "$@" ;;
status) status ;;
clean | stop)
	for a; do
		case $a in
		--force) force=1 ;;
		*) usage ;;
		esac
	done
	clean || exit 1
	;;
supervise) supervise "$@" ;;
*) usage ;;
esac
