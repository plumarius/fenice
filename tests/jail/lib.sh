# shellcheck shell=sh
# The helpers that host-test.sh, net-test.sh and probe-test.sh share. Each script sets
# "here" to its own folder and then reads this file with ".": the staging
# disk is mounted noexec, and "." only reads.
# shellcheck disable=SC2034 # the variables are the callers'
# shellcheck disable=SC2154 # the caller sets here

logs=$here/logs
base=/run/fenice/jail/firecracker
cgroups=/sys/fs/cgroup/fenice/vms
# The tools, run from a small tmpfs of their own (tools_up).
bin=/run/fenice-test
fcapi=$bin/fcapi
tapframe=$bin/tapframe
netprobe=$bin/netprobe
posture=$bin/posture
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
# finish NAME: the last line, and exit 1 when a check failed.
finish() {
	if [ "$failed" -ne 0 ]; then
		echo "$1: FAILED"
		exit 1
	fi
	echo "$1: all checks pass"
}
vm() { sh "$here/vm.sh" "$@"; }
cur() { cat "$logs/vm-$1.current" 2>/dev/null; }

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
# retry TRIES COMMAND...: runs the command up to TRIES times, 1 s apart,
# until it works. For a command that may itself wait seconds, such as nc,
# where within's tries of 0.1 s would be wrong.
retry() {
	t=$1
	shift
	while [ "$t" -gt 0 ]; do
		"$@" && return 0
		t=$((t - 1))
		[ "$t" -eq 0 ] || sleep 1
	done
	return 1
}
console_has() { grep -q "$2" "$logs/vm-$1.$(cur "$1").console" 2>/dev/null; }

# pids_agree N PID: vm.sh's pid is Firecracker's: its comm, and in the
# cgroup. The cgroup's only other process may be Firecracker's kvm-pit
# thread, which vm.sh moves there (#164). The jailer's pid file is not
# read here: it lies in the jail, which the VM's uid controls once the
# guest has run; vm.sh start checks it before InstanceStart.
pids_agree() {
	[ -n "$2" ] &&
		[ "$(cat "/proc/$2/comm" 2>/dev/null)" = firecracker ] &&
		grep -qx "$2" "$cgroups/vm-$1/cgroup.procs" || return 1
	while read -r p; do
		[ "$p" = "$2" ] || [ "$(cat "/proc/$p/comm" 2>/dev/null)" = "kvm-pit/$2" ] || return 1
	done <"$cgroups/vm-$1/cgroup.procs"
}

# gone N: no jail folder, no mount, no cgroup, no namespace and no veth of
# VM N is left.
gone() {
	[ ! -d "$base/vm-$1" ] && [ ! -d "$cgroups/vm-$1" ] &&
		! grep -q " $base/vm-$1[ /]" /proc/self/mountinfo &&
		[ ! -e "/var/run/netns/vm-$1" ] && [ ! -e "/sys/class/net/vf-$1" ]
}

# route_dev ROUTE: the device of a route, such as "default via A dev D".
route_dev() { echo "$1" | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }'; }
# nsread N KEY: /proc/sys/net/KEY in VM N's namespace.
nsread() { ip netns exec "vm-$1" cat "/proc/sys/net/$2" 2>/dev/null; }
# counter TABLE NAME: the packets of a named counter in the root.
counter() { nft list counter inet "$1" "$2" 2>/dev/null | awk '/packets/ { print $2 }'; }
# ns_counter N NAME: the packets of a named counter of VM N's table inet
# fenice_vm.
ns_counter() {
	ip netns exec "vm-$1" nft list counter inet fenice_vm "$2" 2>/dev/null | awk '/packets/ { print $2 }'
}
# ns_counter_is N NAME WANT: VM N's table inet fenice_vm counted WANT
# packets in NAME.
ns_counter_is() { [ "$(ns_counter "$1" "$2")" = "$3" ]; }

# ssh_open N PORT: the path feniced will use (ADR 0020): from inside VM
# N's namespace, from the gateway address, with a source port PORT from
# the forward range, to the guest's TCP port 22.
ssh_open() {
	ip netns exec "vm-$1" nc -z -w 2 -s "10.122.$1.1" -p "$2" "10.122.$1.2" 22 >/dev/null 2>&1
}

# tools_up: copies the tools to their own tmpfs, nosuid and nodev, and
# runs them from there: the staging disk is mounted noexec. vm.sh runs
# fcapi, nftgen, sshprobe and the escape probe from there too
# ($JAIL_TOOLS, by default this folder). The escape probe gets a folder of
# its own and the name firecracker: the jailer copies its exec file into
# the jail under the file's name, and makes the jail in a folder of that
# name.
tools_up() {
	mkdir -p "$bin" && mount -t tmpfs -o size=48m,mode=0700,nosuid,nodev fenice-test "$bin" &&
		for t in fcapi nftgen tapframe netprobe sshprobe posture; do
			cp "$here/$t" "$bin/" && chmod 0700 "$bin/$t" || return 1
		done &&
		mkdir -m 0700 "$bin/escape-probe" && cp "$here/escapeprobe" "$bin/escape-probe/firecracker" &&
		chmod 0700 "$bin/escape-probe/firecracker"
}
tools_down() { umount "$bin" && rmdir "$bin"; }
