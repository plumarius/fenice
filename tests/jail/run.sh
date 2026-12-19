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

# probe-run: the "go" of probe must reach the command. The fake probe
# prints a header and then, like the escape probe, reads stdin until EOF.
# If any process still held a write end of the stdin FIFO, it would wait
# for ever, and vm.sh would kill the run after 60 s; the fake's own
# watchdog ends it after 70 s, so a failure cannot hang this script. It
# reads with the shell's read, not cat: a cat would outlive the kill and
# keep the pipes open. Under bash, the Mac's sh, the case passes also with
# the old "probe_run ... 3>&- &": the hang needs dash or BusyBox ash,
# which keep a saved copy of fd 3 in the subshells of the function.
mkdir "$dir/probe-run"
cat >"$dir/fake-probe" <<'EOF'
#!/bin/sh
(sleep 70 && kill $$) </dev/null >/dev/null 2>&1 &
echo 'fake header'
while read -r _; do :; done
echo 'after go'
echo 'fake stderr line' >&2
exit 7
EOF
chmod +x "$dir/fake-probe"
args="probe-run 7 $dir/probe-run $dir/fake-probe"
expect 0 'probe-run: the command sees EOF on stdin after its first line' 'vm.sh: probe-run vm-7 exit 7'
if [ "$(cat "$dir/logs/vm-7.probe.report" 2>/dev/null)" != "fake header
after go" ] || [ "$(cat "$dir/logs/vm-7.probe.stderr" 2>/dev/null)" != 'fake stderr line' ]; then
	echo "FAIL: probe-run did not keep the command's stdout and stderr apart" >&2
	failed=1
fi

# check-report: the report check of probe. report-ok.txt is a valid
# report with one FAIL line; each other file breaks one rule.
{
	echo 'escape-probe: uid=100003 gid=100003 threads=3 seccomp=0 kernel=6.18.67'
	for c in A1 A2 A3 A4 A5 A6 A7 A8 A9 A10 A11 B1 B2 B3 B4 B5 B6 B7 B8 B9 B10 B11 B12 B13 B15 B16 B17 D1 D2 D3 D4 D5 D6; do
		echo "ok $c short name: a detail: with a colon"
	done
	echo 'FAIL D7 core dump: soft RLIMIT_CORE unlimited; killed by signal 11, core dumped true'
	echo 'escape-probe: 33 ok, 1 FAIL, 0 skip'
} >"$dir/report-ok.txt"
args="check-report $dir/report-ok.txt"
expect 0 'check-report takes a valid report'
sed 's/^ok A5 .*/ok A4 limits: again/' "$dir/report-ok.txt" >"$dir/report-twice.txt"
args="check-report $dir/report-twice.txt"
expect 1 'check-report rejects a repeated check' 'a second line for the check' 'no line for A5'
sed 's/^ok B9 .*/ok B14 inotify: not in this table/' "$dir/report-ok.txt" >"$dir/report-unknown.txt"
args="check-report $dir/report-unknown.txt"
expect 1 'check-report rejects a check it does not know' 'no check of that name' 'no line for B9'
sed '/^ok B9 /d; s/33 ok/32 ok/' "$dir/report-ok.txt" >"$dir/report-missing.txt"
args="check-report $dir/report-missing.txt"
expect 1 'check-report rejects a missing check' 'no line for B9'
sed 's/33 ok, 1 FAIL/34 ok, 1 FAIL/' "$dir/report-ok.txt" >"$dir/report-count.txt"
args="check-report $dir/report-count.txt"
expect 1 'check-report rejects wrong counts' 'the summary says 34 ok, 1 FAIL, 0 skip, but the lines are 33, 1, 0'
awk 'NR == 2 { print "Warning! Could not create /dev/urandom" } { print }' "$dir/report-ok.txt" >"$dir/report-warning.txt"
args="check-report $dir/report-warning.txt"
expect 1 'check-report rejects a line of the jailer' 'not a line of the report: Warning! Could not create /dev/urandom'
sed '1s/.*/escape-probe: uid=100003 threads=3/' "$dir/report-ok.txt" >"$dir/report-header.txt"
args="check-report $dir/report-header.txt"
expect 1 'check-report rejects a bad header' 'report line 1: not the header'
sed '$d' "$dir/report-ok.txt" >"$dir/report-nosummary.txt"
args="check-report $dir/report-nosummary.txt"
expect 1 'check-report rejects a report without a summary' 'the report has no summary'
sed 's/^ok A1 /skip A1 /; s/33 ok, 1 FAIL, 0 skip/32 ok, 1 FAIL, 1 skip/' "$dir/report-ok.txt" >"$dir/report-skip.txt"
args="check-report $dir/report-skip.txt"
expect 1 'check-report rejects a skip line' 'no skip is allowed'
sed 's/33 ok, 1 FAIL/33 ok, 01 FAIL/' "$dir/report-ok.txt" >"$dir/report-zero.txt"
args="check-report $dir/report-zero.txt"
expect 1 'check-report rejects a summary with a leading zero' \
	'not a line of the report: escape-probe: 33 ok, 01 FAIL' 'the report has no summary'
printf '%s' "$(cat "$dir/report-ok.txt")" >"$dir/report-cut.txt"
args="check-report $dir/report-cut.txt"
expect 1 'check-report rejects a last line with no newline' 'the last line of the report has no newline'
: >"$dir/report-empty.txt"
args="check-report $dir/report-empty.txt"
expect 1 'check-report rejects an empty report' 'the report is empty'
args="check-report $dir/report-none.txt"
expect 1 'check-report rejects a missing file' "no report file $dir/report-none.txt"
args='check-report'
expect 1 'check-report needs a file' 'usage: vm.sh'

# probe refuses a bad command line, an unknown weakened run, a missing
# escape probe, and a root namespace that is not ready, before it touches
# anything, so these run here too. The fake probe leaves a file if it ever
# runs.
args='probe 8 --weaken nope'
expect 1 'probe with an unknown weakened run' 'no weakened run "nope"'
args='probe 8 --weaken'
expect 1 'probe with --weaken and no name' 'usage: vm.sh'
args='probe 8 extra'
expect 1 'probe with an extra argument' 'usage: vm.sh'
args='probe 8'
expect 1 'probe with no escape probe' "no $dir/tools/escape-probe/firecracker"
mkdir -p "$dir/tools/escape-probe"
cat >"$dir/tools/escape-probe/firecracker" <<EOF
#!/bin/sh
: >"$dir/probe-ran"
EOF
chmod +x "$dir/tools/escape-probe/firecracker"
args='probe 8 --weaken umask'
expect 1 'probe with the root not ready' 'net.ipv4.conf.all.arp_ignore is' \
	'inet fenice is missing' 'not ready for a VM'"'"'s network, so the probe does not run'
if [ -e "$dir/probe-ran" ] || [ -e "$dir/logs/vm-8.probe.report" ]; then
	echo "FAIL: probe ran the escape probe although it refused" >&2
	failed=1
fi

if [ "$failed" -ne 0 ]; then
	exit 1
fi
echo "vm.sh supervise: all cases pass"
