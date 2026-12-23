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
#                       start Firecracker under the jailer, configure it and
#                       send InstanceStart via fcapi, and print Firecracker's
#                       pid. With --no-config Firecracker waits on its API,
#                       never boots the guest and never opens tap0, so
#                       tapframe can.
#   measure N [--force] start VM N, wait for TCP port 22 and the SSH banner,
#                       print the four boot timestamps (jailer started,
#                       InstanceStart returned, TCP port 22 accepts, SSH
#                       banner read), save systemd-analyze / blame /
#                       critical-chain ssh.service from the guest, check that
#                       chrony-wait.service and e2scrub_reap.service are not
#                       on the path to ssh.service, and print idle memory.
#   probe-run N DIR COMMAND...
#                       test only: run COMMAND as probe runs the jailer
#                       (stdin a FIFO in the empty folder DIR, "go" after
#                       the first line of stdout), wait for it, and print
#                       "vm.sh: probe-run vm-N exit CODE"; run.sh uses it
#                       with a fake jailer
#   check-report FILE   check a saved report of the escape probe, as probe
#                       does; exits 1 and says why when it is not valid
#   check-chain FILE    check a saved systemd-analyze critical-chain
#                       ssh.service file for forbidden units
#   status N            the latest run's jailer stderr, the end of its
#                       console, and its exit code; exits 1 for a failed run
#   clean N [--force]   kill the VM, unmount and remove its jail and cgroup
#   stop N [--force]    the same as clean
#   supervise N ARGS    run $JAILER with ARGS, wait for it, and record its
#                       exit code (start runs it in the background)
#   probe N [--weaken NAME]
#                       clean up, make the VM's network and the jail of
#                       start, and run the escape probe
#                       (tests/jail/escapeprobe) in it under the jailer
#                       instead of Firecracker; check its report, print it
#                       and "vm.sh: probe vm-N exit CODE", and clean up
#                       again. Exits 0 for a valid report with no FAIL, 10
#                       for a valid report with FAIL lines, 1 otherwise.
#                       --weaken NAME makes the jail or the process state
#                       less safe for this run only (weaken_kind lists the
#                       names), and puts the Host back after it.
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
# VMSH_FC_ARGS adds words to Firecracker's own arguments, such as
# --no-seccomp, so host-test.sh can show that its seccomp check of every
# thread can fail (section 12).
# VMSH_SERIAL=unlimited leaves out the serial console's rate limiter, so
# host-test.sh can show what the limiter stops (section 13).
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
# Firecracker), vm-N.PID.exit, vm-N.PID.supervisor (the pid of the shell
# that waits for it), vm-N.PID.t3 (CLOCK_MONOTONIC ns when jailer started),
# vm-N.PID.timings, and (from measure) vm-N.PID.systemd-analyze.txt,
# vm-N.PID.systemd-analyze-blame.txt and
# vm-N.PID.systemd-analyze-critical-chain.txt. vm-N.current holds the pid of
# the latest run. The nftables files that vm.sh loads go there too:
# fenice.nft (the root table), vm-N.ns.nft, vm-N.add.nft and vm-N.del.nft.
# probe writes the probe's report to vm-N.probe.report and its stderr
# to vm-N.probe.stderr.
# fcapi, nftgen, sshprobe and the escape probe (escape-probe/firecracker)
# run from $JAIL_TOOLS (default /run/fenice-test), because the staging disk
# is mounted noexec.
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
# The jail tmpfs of ADR 0015: 16 MiB and 256 inodes.
jail_mib=16
jail_inodes=256
# No i8042.nopnp: it breaks SendCtrlAltDel (lab-verification.md section 11).
# start adds ip= for the VM's network. quiet: each byte on the serial
# console is a VM exit, and dmesg in the guest still has every message
# (#163). console=ttyS0 stays, for fenice console. The last three skip the
# crypto self-tests, SELinux (Debian installs no policy) and audit (no
# auditd): about 280 ms less to the SSH banner on the test VM (#163). They
# check or guard only the guest itself, which is no security layer for the
# Host.
boot_args='console=ttyS0 quiet reboot=k panic=1 i8042.noaux i8042.nomux i8042.dumbkbd cryptomgr.notests selinux=0 audit=0'
# The rate limiter of the serial console (#163), a token bucket in bytes and
# milliseconds: a burst of 48 KiB, then 4 KiB/s. Firecracker drops the bytes
# over it. A guest writes about 3 KB at boot, and 37 KB without quiet. The
# limiter bounds the console log on the Host, not the guest's CPU time,
# which the cgroup bounds. host-test.sh reads both numbers from here.
serial_size=49152
serial_refill_ms=12000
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
# jail, as clean refuses it without --force. During a probe (restore is
# set) it then puts the Host back: the sysctls and the files of the
# weakened run.
undo=
restore=
die() {
	echo "vm.sh: $*" >&2
	if [ -n "$undo" ]; then
		undo=
		clean >&2 || echo "vm.sh: $id: the cleanup after the failure failed too" >&2
	fi
	if [ -n "$restore" ]; then
		restore=
		probe_restore >&2 || echo "vm.sh: $id: putting the Host back after the probe failed too" >&2
	fi
	exit 1
}

usage() {
	die "usage: vm.sh setup-cgroup | net-init | start N [--no-config] [--force] | measure N [--force] | probe N [--weaken NAME] | check-report FILE | check-chain FILE | status N | clean N [--force] | stop N [--force] | supervise N ARGS"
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
	t3=
	if [ -x "$tools/fcapi" ]; then
		t3=$("$tools/fcapi" -now 2>/dev/null) || t3=
	fi
	"$JAILER" "$@" </dev/null >"$logs/$id.sv$$.console" 2>"$logs/$id.sv$$.jailer.log" &
	pid=$!
	# Pids repeat after a reboot, and the logs live on the staging disk:
	# files of an older run with this pid must not count for this one.
	rm -f "$logs/$id.$pid.exit" "$logs/$id.$pid.stopped" "$logs/$id.$pid.t3" "$logs/$id.$pid.timings"
	mv "$logs/$id.sv$$.console" "$logs/$id.$pid.console"
	mv "$logs/$id.sv$$.jailer.log" "$logs/$id.$pid.jailer.log"
	if [ -n "$t3" ]; then
		echo "$t3" >"$logs/$id.$pid.t3.new" && mv -f "$logs/$id.$pid.t3.new" "$logs/$id.$pid.t3"
	fi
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

# fcapi ARGS: runs fcapi from $tools, or fails with a message.
fcapi() {
	if [ ! -x "$tools/fcapi" ]; then
		echo "vm.sh: no $tools/fcapi: copy fcapi to a tmpfs and set JAIL_TOOLS to it (host-test.sh does this in its section 0)" >&2
		return 1
	fi
	"$tools/fcapi" "$@"
}

# require_sshprobe: fails with a message unless sshprobe is executable in $tools.
require_sshprobe() {
	if [ ! -x "$tools/sshprobe" ]; then
		echo "vm.sh: no $tools/sshprobe: copy sshprobe to a tmpfs and set JAIL_TOOLS to it (host-test.sh does this in its section 0)" >&2
		return 1
	fi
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

# jail_up OPTIONS KERNEL RO: makes the jail of ADR 0015 for start and
# probe: the tmpfs at $jail with the mount OPTIONS, the folder root in it,
# KERNEL bound at root/vmlinux (read-only, nosuid, nodev and noexec when RO
# is "ro"), and the disk, the VM's and 0600, bound at root/rootfs.ext4.
# start always passes the options and the kernel of ADR 0015; only a
# weakened probe passes others.
jail_up() {
	mkdir -m 0700 "$jail" || die "$id: mkdir $jail failed"
	mount -t tmpfs -o "$1" "jail-$id" "$jail" ||
		die "$id: mounting the jail tmpfs failed"
	mkdir -m 0700 "$jail/root" || die "$id: mkdir $jail/root failed"
	touch "$jail/root/vmlinux" "$jail/root/rootfs.ext4" || die "$id: touch in $jail/root failed"
	mount --bind "$2" "$jail/root/vmlinux" || die "$id: binding the kernel failed"
	if [ "$3" = ro ]; then
		mount -o remount,bind,ro,nosuid,nodev,noexec "$jail/root/vmlinux" ||
			die "$id: remounting the kernel read-only failed"
	fi
	chown "$uid:$uid" "$disk" || die "$id: chown of $disk failed"
	chmod 0600 "$disk" || die "$id: chmod of $disk failed"
	mount --bind "$disk" "$jail/root/rootfs.ext4" || die "$id: binding the disk failed"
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
	case ${VMSH_SERIAL:-} in
	'') serial=",
  \"serial\": {\"rate_limiter\": {\"size\": $serial_size, \"refill_time\": $serial_refill_ms}}" ;;
	unlimited) serial= ;;
	*) die "$id: VMSH_SERIAL is \"$VMSH_SERIAL\", not empty or unlimited" ;;
	esac

	jail_up "size=${jail_mib}m,nr_inodes=$jail_inodes,mode=0700,nosuid" "$kernel" ro

	# ip= (Documentation/admin-guide/nfs/nfsroot.rst): the guest's
	# address, no server, the gateway, the /30 mask, the hostname, the
	# device, no autoconfiguration, and the DNS server. The guest image
	# takes its hostname and resolver from it (guest/rootfs/debian/
	# customize.sh).
	ip_arg="ip=$guest::$gateway:255.255.255.252:$id:eth0:off:$gateway"
	if [ -n "$config" ]; then
		cat >"$logs/$id.config.json" <<EOF || die "$id: writing the config failed"
{
  "boot-source": {"kernel_image_path": "/vmlinux", "boot_args": "$boot_args $ip_arg$extra"},
  "drives": [{"drive_id": "rootfs", "path_on_host": "/rootfs.ext4", "is_root_device": true, "is_read_only": false}],
  "network-interfaces": [{"iface_id": "eth0", "host_dev_name": "tap0", "guest_mac": "$mac"}],
  "machine-config": {"vcpu_count": $vcpus, "mem_size_mib": $guest_mib}$serial
}
EOF
	fi

	# The flags of ADR 0015. fsize: the guest writes up to the end of its
	# disk. The console file is a regular file too, so the limit also caps
	# it. --netns: the jailer enters the VM namespace before it execs
	# Firecracker, which then opens tap0 there.
	rm -f "$logs/$id.current"
	# shellcheck disable=SC2086 # VMSH_FC_ARGS is a list of words
	setsid sh "$self" supervise "$n" \
		--id "$id" --exec-file /usr/bin/firecracker --uid "$uid" --gid "$uid" \
		--chroot-base-dir "$base" --netns "$netns" --cgroup-version 2 --parent-cgroup fenice/vms \
		--cgroup "cpuset.cpus=$cpus" --cgroup "memory.max=$mem" --cgroup "pids.max=$pids_max" \
		--resource-limit "fsize=$size" \
		-- --api-sock /run/firecracker.socket ${VMSH_FC_ARGS:-} \
		</dev/null >>"$logs/$id.supervise.log" 2>&1 &

	i=0
	until [ -s "$logs/$id.current" ]; do
		i=$((i + 1))
		[ "$i" -le 500 ] || die "$id: the supervisor did not start the jailer within 5 s"
		sleep 0.01
	done
	pid=$(current)
	# The jailer writes firecracker.pid just before it execs Firecracker
	# (jailer.md section 1.1, step 17b), so wait for both. Only here,
	# before InstanceStart: the jail's / belongs to the VM's uid, so once
	# the guest has run, a Firecracker that got out of seccomp could put a
	# FIFO or a symlink there, and a read by root would block or follow it.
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
	if [ -n "$config" ]; then
		# Configure the microVM and send InstanceStart over the API socket,
		# so we get an exact CLOCK_MONOTONIC timestamp for InstanceStart
		# returned (#162). fcapi polls the socket every 1 ms.
		boot_out=$(fcapi -boot "$logs/$id.config.json" -within 5s \
			-exit-file "$logs/$id.$pid.exit" "$jail/root/run/firecracker.socket") || {
			if [ -f "$logs/$id.$pid.exit" ]; then
				result "$pid" "$(cat "$logs/$id.$pid.exit")" >&2
			fi
			die "$id: configuring or starting Firecracker (pid $pid) failed"
		}
		t3=$(cat "$logs/$id.$pid.t3" 2>/dev/null)
		t4=$(printf '%s\n' "$boot_out" | sed -n 's/^instance_start_ns=//p')
		[ -n "$t3" ] && [ -n "$t4" ] || die "$id: missing boot timestamps (t3=\"$t3\" t4=\"$t4\")"
		cat >"$logs/$id.$pid.timings" <<EOF
jailer_started_ns=$t3
instance_start_ns=$t4
EOF
	fi
	procs=$(cat "$cg/cgroup.procs")
	[ "$procs" = "$pid" ] || die "$id: cgroup.procs is \"$procs\", not Firecracker's pid $pid"
	[ -z "$config" ] || pit_move "$pid"
	undo=
	echo "$pid"
}

# The checks of the escape probe, in the order of its table
# (tests/jail/escapeprobe/table.go; its unit test compares the two). The
# report must have one line for each.
probe_checks="A1 A2 A3 A4 A5 A6 A7 A8 A9 A10 A11 B1 B2 B3 B4 B5 B6 B7 B8 B9 B10 B11 B12 B13 B15 B16 B17 D1 D2 D3 D4 D5 D6 D7"
# The probe's memory.max: the probe needs far less than a guest.
probe_mem=268435456

# weaken_kind NAME: prints "vm" for a weakened run that vm.sh makes, and
# "wrap" for one that the probe's wrap mode makes before it execs the
# jailer; fails for any other name. The probe's table has the same names
# (tests/jail/escapeprobe/table.go; its unit test compares the two).
weaken_kind() {
	case $1 in
	uid0 | no-fsize | tmpfs-nolimit | suid | kernel-rw | host-bind | plant | shared | perf | shmmni0) echo vm ;;
	securebits | seccomp | umask | stdin-dir | pty | personality | sigmask | keyring) echo wrap ;;
	*) return 1 ;;
	esac
}

# probe_set KEY VALUE: writes kernel.KEY for a weakened run, after probe
# saved the old value, and reads it back.
probe_set() {
	{ echo "$2" >"/proc/sys/kernel/$1" && [ "$(cat "/proc/sys/kernel/$1")" = "$2" ]; } ||
		die "$id: kernel.$1 did not take $2"
}

# probe_restore: puts back what a weakened run changed on the Host: the
# sysctls, and the folder $pdir with the FIFO and the kernel file of
# kernel-rw. It runs after clean, so nothing uses them any more.
probe_restore() {
	rc=0
	if [ -n "$saved_paranoid" ]; then
		echo "$saved_paranoid" >/proc/sys/kernel/perf_event_paranoid || rc=1
	fi
	if [ -n "$saved_shmmni" ]; then
		echo "$saved_shmmni" >/proc/sys/kernel/shmmni || rc=1
	fi
	rm -rf "$pdir" || rc=1
	return "$rc"
}

# probe_run COMMAND...: runs COMMAND, the jailer or the probe's wrap, with
# the umask of fenice-init, stdin the FIFO $pdir/in, stdout a pipe to the
# report file and stderr a pipe to the stderr file, and writes its exit
# code to $pdir/code. A pipe is S_IFIFO, as A6 wants for fds 0 to 2, and it
# ends by itself when the probe dies; an open of a FIFO for writing would
# wait for ever for a reader that never came. probe_go runs it in a
# subshell that has closed fd 3, its end of the stdin FIFO, so only vm.sh
# holds that end.
probe_run() {
	{
		{
			(umask 0027 && exec "$@") <"$pdir/in" 2>&1 >&4 4>&-
			echo "$?" >"$pdir/code.new" && mv -f "$pdir/code.new" "$pdir/code"
		} | cat >"$logs/$id.probe.stderr" 4>&-
	} 4>&1 | cat >"$logs/$id.probe.report"
}

# probe_kill WHY: kills the run, waits up to 5 s for its exit code, and
# fails with WHY.
probe_kill() {
	echo 1 2>/dev/null >"$cg/cgroup.kill"
	exec 3>&-
	i=0
	while [ ! -f "$pdir/code" ] && [ "$i" -lt 500 ]; do
		i=$((i + 1))
		sleep 0.01
	done
	die "$id: $1, so the probe was killed"
}

# probe_go COMMAND...: makes the FIFO $pdir/in and runs COMMAND with
# probe_run in the background. It waits up to 5 s for the first line of
# the report (the header), then says "go": it closes its end of the
# FIFO, and the probe's read of stdin sees EOF. Then it waits for the exit
# code, 60 s in all, and sets code. On a timeout it kills the run with
# probe_kill.
probe_go() {
	mkfifo -m 0600 "$pdir/in" || die "$id: mkfifo $pdir/in failed"
	rm -f "$logs/$id.probe.report" "$logs/$id.probe.stderr"
	# Opening a FIFO for reading and writing does not wait for the other
	# end, and with fd 3 open the probe's read waits until vm.sh says go.
	exec 3<>"$pdir/in" || die "$id: opening $pdir/in failed"
	# The subshell closes fd 3 with exec, for good, before probe_run.
	# "probe_run ... 3>&-" would not do: for a redirection of a function
	# call, BusyBox ash and dash first save fd 3 to a high fd, and the
	# subshells that probe_run forks keep that saved copy, a write end of
	# the FIFO, so the probe's read would never see EOF.
	(
		exec 3>&-
		probe_run "$@"
	) &
	i=0
	until [ -s "$logs/$id.probe.report" ] || [ -f "$pdir/code" ]; do
		i=$((i + 1))
		[ "$i" -le 500 ] || probe_kill "the probe printed no header within 5 s"
		sleep 0.01
	done
	exec 3>&-
	i=0
	until [ -f "$pdir/code" ]; do
		i=$((i + 1))
		[ "$i" -le 550 ] || probe_kill "the probe did not end within 60 s"
		sleep 0.1
	done
	code=$(cat "$pdir/code")
}

# check_report FILE: checks the escape probe's report, every line, and
# says why it is not valid: a header first; then check lines of the
# grammar "(ok|FAIL|skip) NAME SHORT: DETAIL", one at most for each name
# of probe_checks; the summary last, with the counts of the lines, written
# with no leading zeros; a line for each check, and no skip. Any other
# line, such as a "Warning!" of the jailer on stdout, makes it not valid,
# and so does a last line with no newline: the probe writes whole lines,
# so a part line means its output was cut.
check_report() {
	if [ ! -f "$1" ]; then
		echo "vm.sh: no report file $1"
		return 1
	fi
	# $(...) drops a trailing newline, so this is empty only when the
	# file is empty or ends with one.
	if [ -n "$(tail -c 1 "$1")" ]; then
		echo "vm.sh: the last line of the report has no newline"
		return 1
	fi
	awk -v checks="$probe_checks" '
	function bad_line(why) {
		printf "vm.sh: report line %d: %s: %s\n", NR, why, $0
		bad = 1
	}
	BEGIN {
		n = split(checks, c, " ")
		for (i = 1; i <= n; i++) known[c[i]] = 1
	}
	NR == 1 {
		if ($0 !~ /^escape-probe: uid=[0-9]+ gid=[0-9]+ threads=[0-9]+ seccomp=[0-9]+ kernel=[!-~]+$/) bad_line("not the header")
		next
	}
	summary {
		bad_line("a line after the summary")
		next
	}
	/^escape-probe: (0|[1-9][0-9]*) ok, (0|[1-9][0-9]*) FAIL, (0|[1-9][0-9]*) skip$/ {
		summary = 1
		s_ok = $2
		s_fail = $4
		s_skip = $6
		next
	}
	/^(ok|FAIL|skip) [A-Z][0-9]+ [^:]+: [ -~]*[!-~]$/ {
		if (!($2 in known)) bad_line("no check of that name")
		else if ($2 in seen) bad_line("a second line for the check")
		else {
			seen[$2] = 1
			count[$1]++
		}
		next
	}
	{ bad_line("not a line of the report") }
	END {
		if (NR == 0) {
			print "vm.sh: the report is empty"
			exit 1
		}
		if (!summary) {
			print "vm.sh: the report has no summary"
			bad = 1
		} else if (s_ok != count["ok"] + 0 || s_fail != count["FAIL"] + 0 || s_skip != count["skip"] + 0) {
			printf "vm.sh: the summary says %d ok, %d FAIL, %d skip, but the lines are %d, %d, %d\n", s_ok, s_fail, s_skip, count["ok"], count["FAIL"], count["skip"]
			bad = 1
		}
		for (i = 1; i <= n; i++)
			if (!(c[i] in seen)) {
				printf "vm.sh: the report has no line for %s\n", c[i]
				bad = 1
			}
		if (count["skip"] > 0) {
			print "vm.sh: the report has skip lines, and no skip is allowed"
			bad = 1
		}
		exit bad
	}' "$1"
}

# probe_signal: the trap of probe for INT, TERM and HUP. die runs clean,
# which kills the run through cgroup.kill, and probe_restore, and exits 1.
probe_signal() {
	trap - INT TERM HUP
	die "$id: the probe was stopped by a signal"
}

# probe [--weaken NAME]: runs the escape probe in the jail of start under
# the jailer, with start's flags (ADR 0015) but its own memory.max, and
# checks its report (#270). The probe is the exec file, so the jailer
# copies it to the jail as /firecracker. vm.sh also puts /suid there, a
# root-owned setuid copy of the probe, for B10. A weakened run changes only
# this run: the jail, the jailer's flags, or a sysctl, all put back after.
probe() {
	weaken=
	while [ $# -gt 0 ]; do
		case $1 in
		--weaken)
			[ $# -ge 2 ] || usage
			weaken=$2
			shift 2
			;;
		*) usage ;;
		esac
	done
	kind=
	if [ -n "$weaken" ]; then
		kind=$(weaken_kind "$weaken") || die "$id: no weakened run \"$weaken\""
	fi
	probe_bin=$tools/escape-probe/firecracker
	if [ ! -x "$probe_bin" ]; then
		die "no $probe_bin: copy the escape probe to a tmpfs and set JAIL_TOOLS to it (probe-test.sh does this in its section 0)"
	fi
	ready=1
	root_sysctls || ready=
	root_table || ready=
	[ -n "$ready" ] || die "$id: the root namespace is not ready for a VM's network, so the probe does not run"
	mkdir -p "$logs" || exit 1
	# From here on, INT, TERM or HUP also cleans up and puts the Host
	# back, as a failure does.
	trap probe_signal INT TERM HUP
	clean || die "$id: the cleanup failed, so the probe does not run"
	undo=1
	setup_cgroup || die "cannot make /var/run, $cgroups or $base/firecracker"
	[ -f "$disk" ] || die "$id: no disk $disk"
	[ -f "$kernel" ] || die "no guest kernel $kernel"
	net_up
	# shellcheck disable=SC2012 # BusyBox has no stat
	size=$(ls -ln "$disk" | awk '{ print $5 }')
	# shellcheck disable=SC2012 # BusyBox has no stat
	exe=$(ls -ln "$probe_bin" | awk '{ print $5 }')
	cpus=${VMSH_CPUS:-$(cat /sys/devices/system/cpu/online)}

	# The run's folder, root's only: the stdin FIFO, the exit code, and
	# the kernel file of kernel-rw.
	pdir=/run/fenice-probe-$n
	saved_paranoid=
	saved_shmmni=
	restore=1
	rm -rf "$pdir" || die "$id: removing the old $pdir failed"
	mkdir -m 0700 "$pdir" || die "$id: mkdir $pdir failed"

	opts="size=${jail_mib}m,nr_inodes=$jail_inodes,mode=0700,nosuid"
	kfile=$kernel
	kro=ro
	case $weaken in
	tmpfs-nolimit) opts=mode=0700,nosuid ;;
	suid) opts="size=${jail_mib}m,nr_inodes=$jail_inodes,mode=0700" ;;
	kernel-rw)
		kfile=$pdir/vmlinux
		kro=
		{ head -c 4096 /dev/zero >"$kfile" && chown "$uid:$uid" "$kfile" && chmod 0644 "$kfile"; } ||
			die "$id: making $kfile failed"
		;;
	perf)
		saved_paranoid=$(cat /proc/sys/kernel/perf_event_paranoid) || die "$id: reading kernel.perf_event_paranoid failed"
		probe_set perf_event_paranoid 1
		;;
	shmmni0)
		saved_shmmni=$(cat /proc/sys/kernel/shmmni) || die "$id: reading kernel.shmmni failed"
		probe_set shmmni 0
		;;
	esac
	jail_up "$opts" "$kfile" "$kro"
	# chown before chmod: chown clears the setuid bit.
	{ cp "$probe_bin" "$jail/root/suid" && chown 0:0 "$jail/root/suid" && chmod 04755 "$jail/root/suid"; } ||
		die "$id: making $jail/root/suid failed"
	case $weaken in
	host-bind)
		{ mkdir "$jail/root/etc" && mount --bind /etc "$jail/root/etc" &&
			mount -o remount,bind,ro "$jail/root/etc"; } || die "$id: binding /etc into the jail failed"
		;;
	plant)
		# The jailer opens its copy without O_TRUNC, so this tail stays.
		{ head -c $((exe + 4096)) /dev/zero >"$jail/root/firecracker" && chmod 0755 "$jail/root/firecracker"; } ||
			die "$id: planting $jail/root/firecracker failed"
		;;
	shared) mount --make-rshared "$jail" || die "$id: making the jail tmpfs shared failed" ;;
	esac

	juid=$uid
	[ "$weaken" != uid0 ] || juid=0
	set -- --id "$id" --exec-file "$probe_bin" --uid "$juid" --gid "$juid" \
		--chroot-base-dir "$base" --netns "$netns" --cgroup-version 2 --parent-cgroup fenice/vms \
		--cgroup "cpuset.cpus=$cpus" --cgroup "memory.max=$probe_mem" --cgroup "pids.max=$pids_max"
	[ "$weaken" = no-fsize ] || set -- "$@" --resource-limit "fsize=$size"
	set -- "$@" -- -uid "$uid" -gid "$uid" -fsize "$size" \
		-tmpfs-size $((jail_mib * 1024 * 1024)) -tmpfs-inodes "$jail_inodes" -exe-size "$exe"
	if [ "$kind" = wrap ]; then
		set -- "$probe_bin" wrap "$weaken" -- "$JAILER" "$@"
	else
		set -- "$JAILER" "$@"
	fi

	probe_go "$@"
	# clean kills anything left in the cgroup, so the pipes close, and
	# wait returns.
	undo=
	clean || die "$id: the cleanup after the probe failed"
	wait
	restore=
	probe_restore || die "$id: putting the Host back after the probe failed"
	trap - INT TERM HUP

	report=$logs/$id.probe.report
	cat "$report"
	valid=1
	check_report "$report" || valid=
	fails=$(grep -c '^FAIL ' "$report")
	echo "vm.sh: probe $id exit $code"
	if [ -n "$valid" ] && [ "$code" = 0 ] && [ "$fails" = 0 ]; then
		exit 0
	fi
	if [ -n "$valid" ] && [ "$code" = 10 ] && [ "$fails" != 0 ]; then
		exit 10
	fi
	echo "vm.sh: $id: the probe run FAILED; its stderr ($logs/$id.probe.stderr):"
	sed 's/^/  /' "$logs/$id.probe.stderr" 2>/dev/null
	exit 1
}

# check_chain FILE: fails unless FILE is non-empty, names ssh.service, and
# does not list chrony-wait.service or e2scrub_reap.service (#162).
check_chain() {
	f=$1
	[ -s "$f" ] || {
		echo "vm.sh: critical-chain file is missing or empty: $f" >&2
		return 1
	}
	# A line that starts with ssh.service: an error of systemd-analyze,
	# such as "Failed to get ID for unit ssh.service", only mentions it.
	grep -q '^ssh\.service\( \|$\)' "$f" || {
		echo "vm.sh: critical-chain has no line for ssh.service: $f" >&2
		return 1
	}
	bad=0
	for u in chrony-wait.service e2scrub_reap.service; do
		if grep -qF "$u" "$f"; then
			echo "vm.sh: $u is on the path to ssh.service ($f)" >&2
			bad=1
		fi
	done
	return "$bad"
}

# extract_prefixed FILE PREFIX: strips NUL and CR from FILE and prints the
# text after PREFIX from the last fenice-analyze:begin block (if any), so a
# retry after serial-getty's vhangup() never duplicates lines.
extract_prefixed() {
	tr -d '\000\r' <"$1" | awk -v p="$2" '{
		if (index($0, "fenice-analyze:begin") > 0) {
			n = 0
			next
		}
		i = index($0, p)
		if (i > 0) {
			lines[++n] = substr($0, i + length(p))
		}
	}
	END {
		for (k = 1; k <= n; k++) print lines[k]
	}'
}

# measure [--force]: starts VM N, times jailer started -> InstanceStart ->
# TCP port 22 accept -> SSH banner read, saves systemd-analyze / blame /
# critical-chain ssh.service from the guest, checks the critical chain, and
# prints idle memory (#162).
measure() {
	for a; do
		case $a in
		--force) ;;
		*) usage ;;
		esac
	done
	require_sshprobe || exit 1
	pid=$(start "$@") || exit 1
	timings=$logs/$id.$pid.timings
	t3=$(sed -n 's/^jailer_started_ns=//p' "$timings")
	t4=$(sed -n 's/^instance_start_ns=//p' "$timings")
	[ -n "$t3" ] && [ -n "$t4" ] || die "$id: missing t3/t4 in $timings"

	# -v: why each attempt failed, and when, goes to vm-N.PID.sshprobe.log.
	probe_log=$logs/$id.$pid.sshprobe.log
	probe_out=$(in_ns "$tools/sshprobe" -v -local "$gateway" -ports "$forward_ports" -within 60s "$guest:22" 2>"$probe_log") ||
		die "$id: sshprobe failed: $(tail -n 1 "$probe_log")"
	t5=$(printf '%s\n' "$probe_out" | sed -n 's/^tcp_ns=//p')
	t6=$(printf '%s\n' "$probe_out" | sed -n 's/^banner_ns=//p')
	banner=$(printf '%s\n' "$probe_out" | sed -n 's/^banner=//p')
	[ -n "$t5" ] && [ -n "$t6" ] && [ -n "$banner" ] || die "$id: bad sshprobe output: $probe_out"
	cat >>"$timings" <<EOF
tcp_ns=$t5
banner_ns=$t6
banner=$banner
EOF

	# Subtract in 64-bit integer arithmetic before formatting in awk so
	# large CLOCK_MONOTONIC values never lose precision in float64.
	d4=$((t4 - t3))
	d5=$((t5 - t3))
	d6=$((t6 - t3))
	s5=$((t5 - t4))
	s6=$((t6 - t5))
	awk -v id="$id" -v pid="$pid" -v d4="$d4" -v d5="$d5" -v d6="$d6" \
		-v s5="$s5" -v s6="$s6" -v banner="$banner" 'BEGIN {
		printf "%s (pid %s): boot timings (from jailer started):\n", id, pid
		printf "  jailer started:          0.0 ms\n"
		printf "  InstanceStart returned:  %.1f ms (+%.1f ms)\n", d4 / 1e6, d4 / 1e6
		printf "  TCP port 22 accepts:     %.1f ms (+%.1f ms)\n", d5 / 1e6, s5 / 1e6
		printf "  SSH banner read:         %.1f ms (+%.1f ms) [%s]\n", d6 / 1e6, s6 / 1e6, banner
	}'

	console=$logs/$id.$pid.console
	i=0
	until grep -a -q 'fenice-analyze:done' "$console" 2>/dev/null; do
		if grep -a -q 'fenice-analyze:error:' "$console" 2>/dev/null; then
			err_line=$(extract_prefixed "$console" 'fenice-analyze:error:' | tail -n 1)
			die "$id: guest boot analysis failed: $err_line"
		fi
		if [ -f "$logs/$id.$pid.exit" ]; then
			die "$id: Firecracker (pid $pid) exited before fenice-analyze finished"
		fi
		i=$((i + 1))
		[ "$i" -le 600 ] || die "$id: guest fenice-analyze did not finish within 60 s"
		sleep 0.1
	done

	f_summary=$logs/$id.$pid.systemd-analyze.txt
	f_blame=$logs/$id.$pid.systemd-analyze-blame.txt
	f_chain=$logs/$id.$pid.systemd-analyze-critical-chain.txt
	extract_prefixed "$console" 'fenice-analyze:summary:' >"$f_summary"
	extract_prefixed "$console" 'fenice-analyze:blame:' >"$f_blame"
	extract_prefixed "$console" 'fenice-analyze:chain:' >"$f_chain"
	[ -s "$f_summary" ] || die "$id: empty systemd-analyze output in $f_summary"
	[ -s "$f_blame" ] || die "$id: empty systemd-analyze blame output in $f_blame"
	check_chain "$f_chain" || exit 1
	echo "$id: saved systemd-analyze to $f_summary"
	echo "$id: saved systemd-analyze blame to $f_blame"
	echo "$id: saved systemd-analyze critical-chain ssh.service to $f_chain"
	echo "$id: critical-chain check ok (chrony-wait.service and e2scrub_reap.service not on path to ssh.service)"

	# The guest's CLOCK_MONOTONIC misses about 1 s of real time on the test
	# VM: it starts late, and early in boot it runs on the jiffies clock
	# source while the kernel writes its buffered log to ttyS0 with
	# interrupts off ("sched_clock: Marking stable" in the guest's dmesg
	# shows the difference; quiet makes this part short). So
	# systemd-analyze's kernel time is too short, and the boot times to
	# compare are the Host's t4 to t6. Both lines are printed so that the
	# difference stays visible.
	ssh_us=$(extract_prefixed "$console" 'fenice-analyze:ssh-active-us:' | tail -n 1)
	case $ssh_us in
	'' | *[!0-9]*) die "$id: bad ssh.service ActiveEnterTimestampMonotonic: \"$ssh_us\"" ;;
	esac
	echo "guest_ssh_active_us=$ssh_us" >>"$timings"
	awk -v ssh="$ssh_us" -v s5="$((t5 - t4))" 'BEGIN {
		printf "  guest: ssh.service active at %.1f ms of the guest clock\n", ssh / 1e3
		printf "  host:  TCP port 22 accepts %.1f ms after InstanceStart returned\n", s5 / 1e6
	}'
	echo "$id: sshprobe attempts (why each failed) are in $probe_log:"
	awk -v t4="$t4" '$1 == "sshprobe:" {
		printf "  +%.1f ms after InstanceStart: %s\n", ($2 - t4) / 1e6, substr($0, index($0, "attempt"))
	}' "$probe_log"

	pss=$(awk '/^Pss:/ { print $2, $3 }' "/proc/$pid/smaps_rollup" 2>/dev/null)
	mem_cur=$(cat "$cg/memory.current" 2>/dev/null)
	echo "$id: idle memory: firecracker Pss=${pss:-unknown}, cgroup memory.current=${mem_cur:-unknown} bytes"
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
if [ "$cmd" = check-report ]; then
	[ $# -eq 1 ] || usage
	check_report "$1" || exit 1
	exit 0
fi
if [ "$cmd" = check-chain ]; then
	[ $# -eq 1 ] || usage
	check_chain "$1" || exit 1
	exit 0
fi
[ $# -ge 1 ] || usage
vm "$1"
shift
force=
case $cmd in
start) start "$@" ;;
measure) measure "$@" ;;
probe) probe "$@" ;;
probe-run)
	# Test only: probe_go as probe calls it, with no jail, cgroup or
	# network, so run.sh can show that "go" reaches the command.
	[ $# -ge 2 ] || usage
	pdir=$1
	shift
	mkdir -p "$logs" || exit 1
	probe_go "$@"
	wait
	echo "vm.sh: probe-run $id exit $code"
	;;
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
