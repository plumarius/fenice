#!/bin/sh
# Tests scripts/kernel-metrics on small fake .config files: the count, the
# metrics file it writes, and the check that CI runs in make kernel-config.
# Usage: tests/kernel-metrics/run.sh (from the repository root)
set -u

metrics="$PWD/scripts/kernel-metrics"
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
failed=0

# Three options on. The module, the string, the number and the option that
# is not set are not counted.
cat >"$dir/a.config" <<'END'
# A comment.
CONFIG_EFI=y
CONFIG_EFI_STUB=y
CONFIG_64BIT=y
CONFIG_DRM=m
CONFIG_CMDLINE="console=ttyS0 CONFIG_X=y"
CONFIG_NR_CPUS=64
# CONFIG_KEXEC is not set
END
# One option on.
cat >"$dir/b.config" <<'END'
CONFIG_EFI=y
# CONFIG_MODULES is not set
END

# run_expect WANT_EXIT WANT_TEXT NAME COMMAND...: runs the command and
# compares its exit status and output.
run_expect() {
	want_exit=$1
	want_text=$2
	name=$3
	shift 3
	out=$("$@" 2>&1)
	got=$?
	if [ "$got" -ne "$want_exit" ]; then
		echo "FAIL: $name: exit $got, want $want_exit" >&2
		printf '%s\n' "$out" | sed 's/^/  /' >&2
		failed=1
	elif [ -n "$want_text" ] && ! printf '%s\n' "$out" | grep -qF -- "$want_text"; then
		echo "FAIL: $name: output does not name $want_text" >&2
		printf '%s\n' "$out" | sed 's/^/  /' >&2
		failed=1
	fi
}

# same NAME WANT GOT: compares two texts.
same() {
	if [ "$2" != "$3" ]; then
		echo "FAIL: $1: got:" >&2
		printf '%s\n' "$3" | sed 's/^/  /' >&2
		echo "  want:" >&2
		printf '%s\n' "$2" | sed 's/^/  /' >&2
		failed=1
	fi
}

# count: only =y lines.
same 'count: only the =y lines' 3 "$("$metrics" count "$dir/a.config")"
same 'count: one option on' 1 "$("$metrics" count "$dir/b.config")"
# The toolchain options are not counted. A name that has such a word only
# later, or that starts with the same letters, is.
cat >"$dir/cc.config" <<'END'
CONFIG_CC_HAS_X=y
CONFIG_AS_AVX512=y
CONFIG_LD_IS_BFD=y
CONFIG_GCC_PLUGINS=y
CONFIG_RUSTC_HAS_Y=y
CONFIG_TOOLCHAIN_HAS_Z=y
CONFIG_PAHOLE_HAS_W=y
CONFIG_OBJTOOL_V=y
CONFIG_ACCESSIBILITY=y
CONFIG_LDISC_AUTOLOAD=y
CONFIG_ASN1=y
CONFIG_X86_CC_LD=y
END
same 'count: no toolchain options' 4 "$("$metrics" count "$dir/cc.config")"
printf '# CONFIG_EFI is not set\n' >"$dir/none.config"
same 'count: no option on' 0 "$("$metrics" count "$dir/none.config")"
run_expect 2 'no such file' 'count: a missing config' "$metrics" count "$dir/missing.config"
run_expect 2 'usage:' 'count: no config' "$metrics" count
run_expect 2 'usage:' 'no subcommand' "$metrics"
run_expect 2 'usage:' 'an unknown subcommand' "$metrics" sum "$dir/a.config"

# write: the Boards come in reverse name order and are written sorted.
tab=$(printf '\t')
want="# Made by make kernel-metrics. Do not edit by hand.
board${tab}options_on
alpha${tab}1
zeta${tab}3"
run_expect 0 '' 'write: two Boards' "$metrics" write "$dir/metrics.txt" zeta "$dir/a.config" alpha "$dir/b.config"
same 'write: the file' "$want" "$(cat "$dir/metrics.txt")"
[ ! -e "$dir/metrics.txt.tmp" ] || { echo "FAIL: write: metrics.txt.tmp was left behind" >&2; failed=1; }
run_expect 2 'usage:' 'write: a Board with no config' "$metrics" write "$dir/odd.txt" zeta "$dir/a.config" alpha
run_expect 2 'usage:' 'write: no Board' "$metrics" write "$dir/odd.txt"
run_expect 2 "$dir/missing.config: no such file" 'write: a missing config' \
	"$metrics" write "$dir/new.txt" zeta "$dir/a.config" alpha "$dir/missing.config"
if [ -e "$dir/new.txt" ] || [ -e "$dir/new.txt.tmp" ]; then
	echo "FAIL: write: a missing config still wrote a file" >&2
	failed=1
fi

# check: against the file written above.
run_expect 0 '' 'check: a matching count' "$metrics" check zeta "$dir/a.config" "$dir/metrics.txt"
run_expect 0 '' 'check: the other Board' "$metrics" check alpha "$dir/b.config" "$dir/metrics.txt"
run_expect 1 'says 1 options on, the config has 3' 'check: a different count' "$metrics" check alpha "$dir/a.config" "$dir/metrics.txt"
run_expect 1 'run make kernel-metrics and commit os/kernel/metrics.txt' 'check: a different count says what to do' \
	"$metrics" check alpha "$dir/a.config" "$dir/metrics.txt"
run_expect 1 'no line for beta' 'check: a Board missing from the file' "$metrics" check beta "$dir/a.config" "$dir/metrics.txt"
# The header line is not a Board named "board".
run_expect 1 'no line for board' 'check: the header is not a Board' "$metrics" check board "$dir/a.config" "$dir/metrics.txt"
run_expect 2 "$dir/missing.txt: no such file" 'check: a missing file' "$metrics" check zeta "$dir/a.config" "$dir/missing.txt"
run_expect 2 "$dir/missing.config: no such file" 'check: a missing config' "$metrics" check zeta "$dir/missing.config" "$dir/metrics.txt"
run_expect 2 'usage:' 'check: no file' "$metrics" check zeta "$dir/a.config"

if [ "$failed" -ne 0 ]; then
	exit 1
fi
echo "kernel-metrics: all cases pass"
