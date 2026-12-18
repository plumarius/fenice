#!/bin/sh
# Tests the result rule of tests/jail/vm.sh with fake jailers. Only the
# supervise and status commands run here, start and clean as far as their
# refusal after a seccomp violation, and start and net-init as far as their
# refusal when the root namespace is not ready for a VM's network: the rest
# needs root, mounts, cgroups, KVM and the network tools, and
# tests/jail/host-test.sh runs it on the debug build.
# Usage: tests/jail/run.sh (from the repository root)
set -u

vm="$PWD/tests/jail/vm.sh"
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
failed=0
export JAILER="$dir/jailer" JAIL_LOGS="$dir/logs"

# fake LAST: writes a fake jailer that prints its arguments to stderr and a
# line to stdout, saves what it reads on stdin, and then runs LAST.
fake() {
	cat >"$dir/jailer" <<EOF
#!/bin/sh
echo "fake jailer stderr: \$*" >&2
echo "fake console line"
cat >"$dir/stdin"
$1
EOF
	chmod +x "$dir/jailer"
}

# expect WANT_EXIT NAME TEXT... runs vm.sh with the arguments in $args and
# text on its stdin, and checks the exit code and that each TEXT is in the
# output.
expect() {
	want=$1
	name=$2
	shift 2
	# shellcheck disable=SC2086 # $args is a list of words
	out=$(echo "typed on the terminal" | sh "$vm" $args 2>&1)
	got=$?
	if [ "$got" -ne "$want" ]; then
		echo "FAIL: $name: exit $got, want $want" >&2
		printf '%s\n' "$out" | sed 's/^/  /' >&2
		failed=1
		return
	fi
	for t; do
		if ! printf '%s\n' "$out" | grep -qF -- "$t"; then
			echo "FAIL: $name: the output does not have \"$t\"" >&2
			printf '%s\n' "$out" | sed 's/^/  /' >&2
			failed=1
		fi
	done
}

# recorded CODE NAME: vm-7.current names the run, and its exit file holds
# CODE; the jailer read nothing on stdin.
recorded() {
	pid=$(cat "$dir/logs/vm-7.current" 2>/dev/null)
	if [ -z "$pid" ] || [ "$(cat "$dir/logs/vm-7.$pid.exit" 2>/dev/null)" != "$1" ]; then
		echo "FAIL: $2: no exit file with $1 for the run in vm-7.current (\"$pid\")" >&2
		failed=1
	fi
	if [ -s "$dir/stdin" ]; then
		echo "FAIL: $2: the jailer read from stdin: $(cat "$dir/stdin")" >&2
		failed=1
	fi
}

args='supervise 7 --id vm-7 -- --api-sock /run/firecracker.socket'

fake 'exit 0'
expect 0 'exit 0' 'fake jailer stderr: --id vm-7 -- --api-sock /run/firecracker.socket' \
	'fake console line' 'exited with code 0'
recorded 0 'exit 0'

fake 'exit 1'
expect 1 'exit 1' 'fake jailer stderr: --id vm-7' 'exited with code 1' 'FAILED'
recorded 1 'exit 1'

# A kill by SIGKILL is a failure, unless clean marked the run as stopped
# first. The fake jailer's own pid is Firecracker's pid here.
fake 'kill -9 $$'
expect 1 'SIGKILL without stop' 'exited with code 137' 'FAILED'
recorded 137 'SIGKILL without stop'
# Like clean, the fake marks the run only once vm-7.current names it.
# shellcheck disable=SC2016 # the fake jailer expands these
fake 'until [ "$(cat "$JAIL_LOGS/vm-7.current" 2>/dev/null)" = $$ ]; do sleep 0.01; done; : >"$JAIL_LOGS/vm-7.$$.stopped"; kill -9 $$'
expect 0 'SIGKILL after stop' 'exited with code 137' 'killed by stop or clean'
recorded 137 'SIGKILL after stop'

fake 'exit 148'
expect 1 'exit 148' 'fake jailer stderr: --id vm-7' 'exited with code 148' 'seccomp violation'
recorded 148 'exit 148'
args='status 7'
expect 1 'status after 148' 'exited with code 148' 'seccomp violation'
# Both refuse before they touch anything, so they run on the Mac too.
args='clean 7'
expect 1 'clean after 148' 'ended with 148' 'use --force'
args='start 7'
expect 1 'start after 148' 'ended with 148' 'use --force'
# The network checks refuse before anything is touched, so they run here
# too: here the root namespace has neither #403's ARP values nor the table
# inet fenice (no nft, or no root).
args='start 8'
expect 1 'start with the root not ready' 'net.ipv4.conf.all.arp_ignore is' \
	'inet fenice is missing' 'not ready for a VM'"'"'s network'
args='net-init'
expect 1 'net-init without the #403 values' 'net.ipv4.conf.all.arp_ignore is' 'no network is set up'
args='net-init 3'
expect 1 'net-init takes no short id' 'usage: vm.sh'

# Pids repeat after a reboot: exit and stop files of an older run with the
# same pid must not count for a new run. Plant them for the next pids.
fake 'sleep 1; exit 0'
p=$(sh -c 'echo $$')
i=1
while [ "$i" -le 400 ]; do
	echo 148 >"$dir/logs/vm-7.$((p + i)).exit"
	: >"$dir/logs/vm-7.$((p + i)).stopped"
	i=$((i + 1))
done
rm -f "$dir/logs/vm-7.current"
sh "$vm" supervise 7 --id vm-7 >"$dir/sv.out" 2>&1 &
sv=$!
i=0
until [ -s "$dir/logs/vm-7.current" ] || [ "$i" -gt 100 ]; do sleep 0.01; i=$((i + 1)); done
args='status 7'
expect 0 'status while running, with stale files of the same pid' 'running'
wait "$sv"
recorded 0 'a new run with stale files of the same pid'
pid=$(cat "$dir/logs/vm-7.current")
if [ -e "$dir/logs/vm-7.$pid.stopped" ]; then
	echo "FAIL: a stale stop mark is left for the new run $pid" >&2
	failed=1
fi

# supervise records t3 (CLOCK_MONOTONIC ns) when $JAIL_TOOLS/fcapi exists.
mkdir -p "$dir/tools"
cat >"$dir/tools/fcapi" <<'EOF'
#!/bin/sh
[ "$1" = -now ] && echo 123456789000
EOF
chmod +x "$dir/tools/fcapi"
export JAIL_TOOLS="$dir/tools"
fake 'exit 0'
args='supervise 7 --id vm-7'
expect 0 'supervise with fcapi records t3' 'exited with code 0'
pid=$(cat "$dir/logs/vm-7.current" 2>/dev/null)
if [ "$(cat "$dir/logs/vm-7.$pid.t3" 2>/dev/null)" != 123456789000 ]; then
	echo "FAIL: supervise did not write t3 for pid $pid" >&2
	failed=1
fi

# check-chain accepts a clean critical-chain ssh.service and rejects empty,
# unrelated, chrony-wait.service or e2scrub_reap.service chains (#162).
cat >"$dir/chain-ok.txt" <<'EOF'
ssh.service +290ms
'-basic.target @1.626s
  '-sysinit.target @1.622s
EOF
args="check-chain $dir/chain-ok.txt"
expect 0 'check-chain clean'

cat >"$dir/chain-chrony.txt" <<'EOF'
ssh.service +290ms
'-chrony-wait.service @8.000s
EOF
args="check-chain $dir/chain-chrony.txt"
expect 1 'check-chain rejects chrony-wait.service' 'chrony-wait.service is on the path to ssh.service'

cat >"$dir/chain-scrub.txt" <<'EOF'
ssh.service +290ms
'-e2scrub_reap.service @1.200s
EOF
args="check-chain $dir/chain-scrub.txt"
expect 1 'check-chain rejects e2scrub_reap.service' 'e2scrub_reap.service is on the path to ssh.service'

: >"$dir/chain-empty.txt"
args="check-chain $dir/chain-empty.txt"
expect 1 'check-chain rejects empty file' 'missing or empty'

echo "basic.target @1.0s" >"$dir/chain-nossh.txt"
args="check-chain $dir/chain-nossh.txt"
expect 1 'check-chain rejects missing ssh.service' 'has no line for ssh.service'

# An error of systemd-analyze names ssh.service, but has no chain in it.
echo 'Failed to get ID for unit ssh.service: Unit ssh.service not loaded.' >"$dir/chain-err.txt"
args="check-chain $dir/chain-err.txt"
expect 1 'check-chain rejects an error of systemd-analyze' 'has no line for ssh.service'

if [ "$failed" -ne 0 ]; then
	exit 1
fi
echo "vm.sh supervise: all cases pass"
