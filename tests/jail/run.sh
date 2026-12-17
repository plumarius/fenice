#!/bin/sh
# Tests the result rule of tests/jail/vm.sh with fake jailers. Only the
# supervise and status commands run here, and start and clean as far as
# their refusal after a seccomp violation: the rest needs root, mounts,
# cgroups and KVM, and tests/jail/host-test.sh runs it on the debug build.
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
# shellcheck disable=SC2016 # the fake jailer expands these
fake ': >"$JAIL_LOGS/vm-7.$$.stopped"; kill -9 $$'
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

if [ "$failed" -ne 0 ]; then
	exit 1
fi
echo "vm.sh supervise: all cases pass"
