#!/bin/sh
# Starts, stops and cleans up VMs under Firecracker's jailer, as ADR 0015
# says: the jail only, with no network device yet (#315 adds it). Throwaway
# code for milestone 2 (#225): feniced replaces it in milestone 3. It runs
# only on the debug build, the one Host image with a shell (BusyBox ash), as
# root. tests/jail/stage puts it on a staging disk next to the guest disks,
# and tests/jail/host-test.sh tests it there.
#
# Usage: vm.sh COMMAND [N] [OPTIONS], N being the VM's short id, 1 to 99
#   setup-cgroup        make the cgroup fenice/vms and the jail base (once
#                       per boot; start runs it too)
#   start N [--no-config] [--force]
#                       clean up, set up the jail, start Firecracker under the
#                       jailer, and print Firecracker's pid. With --no-config
#                       Firecracker waits on its API and never boots the guest.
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
# Files: disks/vm-N.ext4 next to this script is the VM's disk. The logs go to
# $JAIL_LOGS (default: logs/ next to this script). Each run's files carry
# Firecracker's pid, so a late writer of an old run never mixes with a new
# one: vm-N.PID.console (Firecracker's stdout: the guest's serial console and
# Firecracker's own log), vm-N.PID.jailer.log (stderr of the jailer and of
# Firecracker), vm-N.PID.exit, and vm-N.PID.supervisor (the pid of the shell
# that waits for it). vm-N.current holds the pid of the latest run.
set -u

here=$(cd "$(dirname "$0")" && pwd)
self=$here/$(basename "$0")
JAILER=${JAILER:-/usr/bin/jailer}
logs=${JAIL_LOGS:-$here/logs}
kernel=/usr/lib/fenice/guest/vmlinux
base=/run/fenice/jail
cgroups=/sys/fs/cgroup/fenice/vms
# The guest: 1 vCPU and 512 MiB. memory.max adds a margin for Firecracker
# itself and the page cache of the disk; host-test.sh measures both.
vcpus=1
guest_mib=512
margin_mib=128
pids_max=64
# No i8042.nopnp: it breaks SendCtrlAltDel (lab-verification.md section 11).
# No ip=: the VM has no network device.
boot_args='console=ttyS0 reboot=k panic=1 i8042.noaux i8042.nomux i8042.dumbkbd'

die() {
	echo "vm.sh: $*" >&2
	exit 1
}

usage() {
	die "usage: vm.sh setup-cgroup | start N [--no-config] [--force] | status N | clean N [--force] | stop N [--force] | supervise N ARGS"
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

setup_cgroup() {
	# The jailer turns on the controllers in every ancestor itself
	# (cgroup.rs lines 384 to 402), so only the parent folder is needed.
	mkdir -p "$cgroups" || return 1
	# shellcheck disable=SC2174 # only the last folder needs 0700
	mkdir -p -m 0700 "$base/firecracker" || return 1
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
	clean || die "$id: the cleanup failed, so the VM is not started"
	setup_cgroup || die "cannot make $cgroups or $base/firecracker"
	mkdir -p "$logs" || exit 1
	[ -f "$disk" ] || die "$id: no disk $disk"
	[ -f "$kernel" ] || die "no guest kernel $kernel"
	# shellcheck disable=SC2012 # BusyBox has no stat
	size=$(ls -ln "$disk" | awk '{ print $5 }')
	cpus=$(cat /sys/devices/system/cpu/online)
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
	if [ -n "$config" ]; then
		cat >"$jail/root/vm.json" <<EOF || die "$id: writing the config failed"
{
  "boot-source": {"kernel_image_path": "/vmlinux", "boot_args": "$boot_args"},
  "drives": [{"drive_id": "rootfs", "path_on_host": "/rootfs.ext4", "is_root_device": true, "is_read_only": false}],
  "machine-config": {"vcpu_count": $vcpus, "mem_size_mib": $guest_mib}
}
EOF
		chown "root:$uid" "$jail/root/vm.json" || die "$id: chown of the config failed"
		chmod 0440 "$jail/root/vm.json" || die "$id: chmod of the config failed"
		set -- --config-file /vm.json
	fi

	# The flags of ADR 0015, without --netns. fsize: the guest writes up to
	# the end of its disk. The console file is a regular file too, so the
	# limit also caps it.
	rm -f "$logs/$id.current"
	setsid sh "$self" supervise "$n" \
		--id "$id" --exec-file /usr/bin/firecracker --uid "$uid" --gid "$uid" \
		--chroot-base-dir "$base" --cgroup-version 2 --parent-cgroup fenice/vms \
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
	setup_cgroup || die "cannot make $cgroups or $base/firecracker"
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
