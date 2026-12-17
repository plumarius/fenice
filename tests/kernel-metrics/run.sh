#!/bin/sh
# Tests scripts/kernel-metrics on small fake .config files and fake build
# folders: the count, the metrics file it writes, the check that CI runs in
# make kernel-config, and the comparison that the Image workflow runs.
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

# Fake size and nm, in the GNU format, so the test runs on a Mac too, where
# size and nm are not GNU binutils. size -A lists sections whose names only
# start like the four that are measured, and .init.* sections, which are
# left out. nm lists two functions (T and t) and two other symbols.
mkdir "$dir/bin"
cat >"$dir/bin/size" <<'END'
#!/bin/sh
[ "$1" = -A ] || { echo "fake size: want -A" >&2; exit 1; }
[ -f "$2" ] || { echo "fake size: $2: no such file" >&2; exit 1; }
cat <<EOF
$2  :
section                  size                   addr
.text                    1000   18446744071578845184
.rodata                   200   18446744071597719552
.data                      30   18446744071604011008
.init.text                 99   18446744071610646528
.init.data                 77   18446744071611129856
.data..percpu              55   18446744071621386240
.bss                        4   18446744071621582848
.brk                        8   18446744071622885376
Total                    1523
EOF
END
cat >"$dir/bin/nm" <<'END'
#!/bin/sh
[ -f "$1" ] || { echo "fake nm: $1: no such file" >&2; exit 1; }
cat <<EOF
ffffffff81000000 T _stext
ffffffff81000100 t do_one
ffffffff82000000 D some_data
ffffffff81332280 W __x64_sys_write
EOF
END
chmod +x "$dir/bin/size" "$dir/bin/nm"
SIZE=$dir/bin/size
NM=$dir/bin/nm
export SIZE NM

# mkbuild DIR CONFIG: a fake kernel build folder whose .config is CONFIG.
# The table has a common, a 64 and an x32 entry, and a reserved number with
# no entry point. read is built (T) and write is not (W), so one system call
# counts. The x32 entry has no __x64_ symbol, which is fine: it is skipped.
mkbuild() {
	mkdir -p "$1/arch/x86/entry/syscalls"
	cp "$2" "$1/.config"
	echo 'not a real vmlinux' >"$1/vmlinux"
	cat >"$1/System.map" <<'END'
ffffffff81000000 T _stext
ffffffff81332280 T __x64_sys_ni_syscall
ffffffff81332300 T __x64_sys_read
ffffffff81332380 W __x64_sys_write
ffffffff81332400 T __ia32_sys_read
END
	cat >"$1/arch/x86/entry/syscalls/syscall_64.tbl" <<'END'
# The 64-bit system call numbers and entry points.
0	common	read			sys_read
1	64	write			sys_write
2	x32	readv			compat_sys_readv
3	common	getpmsg
END
}
mkbuild "$dir/build-a" "$dir/a.config"
mkbuild "$dir/build-b" "$dir/b.config"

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
board${tab}options_on${tab}text${tab}rodata${tab}data${tab}bss${tab}syscalls${tab}functions
alpha${tab}1${tab}1000${tab}200${tab}30${tab}4${tab}1${tab}2
zeta${tab}3${tab}1000${tab}200${tab}30${tab}4${tab}1${tab}2"
run_expect 0 '' 'write: two Boards' "$metrics" write "$dir/metrics.txt" \
	zeta "$dir/a.config" "$dir/build-a" alpha "$dir/b.config" "$dir/build-b"
same 'write: the file' "$want" "$(cat "$dir/metrics.txt")"
[ ! -e "$dir/metrics.txt.tmp" ] || { echo "FAIL: write: metrics.txt.tmp was left behind" >&2; failed=1; }
run_expect 2 'usage:' 'write: a Board with no build' "$metrics" write "$dir/odd.txt" zeta "$dir/a.config"
run_expect 2 'usage:' 'write: a Board with no config' "$metrics" write "$dir/odd.txt" \
	zeta "$dir/a.config" "$dir/build-a" alpha
run_expect 2 'usage:' 'write: no Board' "$metrics" write "$dir/odd.txt"

# write_fails WANT_EXIT WANT_TEXT NAME BOARD CONFIG BUILD: write with a good
# Board and then a bad one must fail, and must leave the file as it was.
write_fails() {
	echo old >"$dir/kept.txt"
	run_expect "$1" "$2" "$3" "$metrics" write "$dir/kept.txt" \
		zeta "$dir/a.config" "$dir/build-a" "$4" "$5" "$6"
	if [ "$(cat "$dir/kept.txt")" != old ] || [ -e "$dir/kept.txt.tmp" ]; then
		echo "FAIL: $3: the file was written" >&2
		failed=1
	fi
}
write_fails 2 "$dir/missing.config: no such file" 'write: a missing config' \
	alpha "$dir/missing.config" "$dir/build-b"
# A build that is missing, or that is not of the config: make os was not
# run since the config changed.
mkdir "$dir/empty"
write_fails 2 "$dir/empty/.config: no such file: run make os BOARD=alpha first" 'write: no build' \
	alpha "$dir/b.config" "$dir/empty"
mkbuild "$dir/no-vmlinux" "$dir/b.config"
rm "$dir/no-vmlinux/vmlinux"
write_fails 2 "$dir/no-vmlinux/vmlinux: no such file: run make os BOARD=alpha first" 'write: no vmlinux' \
	alpha "$dir/b.config" "$dir/no-vmlinux"
mkbuild "$dir/no-map" "$dir/b.config"
rm "$dir/no-map/System.map"
write_fails 2 "$dir/no-map/System.map: no such file: run make os BOARD=alpha first" 'write: no System.map' \
	alpha "$dir/b.config" "$dir/no-map"
write_fails 1 "the build's .config and the config $dir/b.config differ in 2 options: run make os BOARD=alpha first" \
	'write: a build of another config' alpha "$dir/b.config" "$dir/build-a"
# The same number of options on, but one turned off and another on. The
# toolchain option that only the build has does not count.
cat >"$dir/swapped.config" <<'END'
CONFIG_EFI=y
CONFIG_EFI_STUB=y
CONFIG_KEXEC=y
CONFIG_CC_HAS_COUNTED_BY=y
END
mkbuild "$dir/swapped" "$dir/swapped.config"
write_fails 1 "differ in 2 options: run make os BOARD=alpha first" 'write: a build with one option swapped' \
	alpha "$dir/a.config" "$dir/swapped"
write_fails 1 'CONFIG_64BIT only in the config' 'write: a swapped option names the one only in the config' \
	alpha "$dir/a.config" "$dir/swapped"
write_fails 1 'CONFIG_KEXEC only in the build' 'write: a swapped option names the one only in the build' \
	alpha "$dir/a.config" "$dir/swapped"
# Many options that differ: only the first 5 are named.
for n in 1 2 3 4 5 6 7; do echo "CONFIG_MANY_$n=y"; done >"$dir/many.config"
mkbuild "$dir/many" "$dir/many.config"
write_fails 1 'CONFIG_MANY_5 only in the build' 'write: five differing options are named' \
	alpha "$dir/none.config" "$dir/many"
out=$("$metrics" write "$dir/kept.txt" alpha "$dir/none.config" "$dir/many" 2>&1)
if printf '%s\n' "$out" | grep -q CONFIG_MANY_6; then
	echo "FAIL: write: more than five differing options are named" >&2
	printf '%s\n' "$out" | sed 's/^/  /' >&2
	failed=1
fi
# A table entry with no symbol: the table is not the build's.
mkbuild "$dir/no-symbol" "$dir/b.config"
printf '4\t64\tvanish\t\t\tsys_vanish\n' >>"$dir/no-symbol/arch/x86/entry/syscalls/syscall_64.tbl"
write_fails 2 'sys_vanish' 'write: a table entry with no symbol' alpha "$dir/b.config" "$dir/no-symbol"
write_fails 2 "have no __x64_ symbol in $dir/no-symbol/System.map" 'write: a table entry with no symbol says why' \
	alpha "$dir/b.config" "$dir/no-symbol"
mkbuild "$dir/no-table" "$dir/b.config"
rm "$dir/no-table/arch/x86/entry/syscalls/syscall_64.tbl"
write_fails 2 "$dir/no-table/arch/x86/entry/syscalls/syscall_64.tbl: no such file: run make os BOARD=alpha first" \
	'write: no system call table' alpha "$dir/b.config" "$dir/no-table"

# A size or an nm that fails, or that does not give the numbers. These
# fake programs replace the good ones for one case each, so the first
# Board, zeta, already fails.
cat >"$dir/bin/size-short" <<'END'
#!/bin/sh
printf '%s  :\nsection size addr\n.text 1000 0\n.rodata 200 0\n.data 30 0\nTotal 1230\n' "$2"
END
# The failing programs print good output first, so only their exit status
# shows the failure.
cat >"$dir/bin/size-fail" <<'END'
#!/bin/sh
"${0%-fail}" "$@"
echo "fake size: cannot read $2" >&2
exit 1
END
cat >"$dir/bin/nm-none" <<'END'
#!/bin/sh
echo 'ffffffff82000000 D some_data'
echo 'ffffffff81332280 W __x64_sys_write'
END
cat >"$dir/bin/nm-fail" <<'END'
#!/bin/sh
"${0%-fail}" "$@"
echo "fake nm: cannot read $1" >&2
exit 1
END
chmod +x "$dir/bin/size-short" "$dir/bin/size-fail" "$dir/bin/nm-none" "$dir/bin/nm-fail"
SIZE=$dir/bin/size-short
write_fails 2 'does not list .text, .rodata, .data and .bss' 'write: size -A lists no .bss' \
	alpha "$dir/b.config" "$dir/build-b"
SIZE=$dir/bin/size-fail
write_fails 2 'fake size: cannot read' 'write: size fails' alpha "$dir/b.config" "$dir/build-b"
SIZE=$dir/bin/size
NM=$dir/bin/nm-none
write_fails 2 'lists no functions' 'write: nm lists no functions' alpha "$dir/b.config" "$dir/build-b"
NM=$dir/bin/nm-fail
write_fails 2 'fake nm: cannot read' 'write: nm fails' alpha "$dir/b.config" "$dir/build-b"
NM=$dir/bin/nm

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

# compare: the builds against the file written above. Each column that
# differs is a ::warning:: line, and a difference is never a failure.
same 'compare: a match prints nothing' '' "$("$metrics" compare zeta "$dir/build-a" "$dir/metrics.txt" 2>&1)"
sed "s/^alpha${tab}1${tab}1000/alpha${tab}2${tab}1001/" "$dir/metrics.txt" >"$dir/other.txt"
same 'compare: two columns differ' "::warning::kernel-metrics: alpha: options_on is 2 in $dir/other.txt, 1 in the build
::warning::kernel-metrics: alpha: text is 1001 in $dir/other.txt, 1000 in the build" \
	"$("$metrics" compare alpha "$dir/build-b" "$dir/other.txt" 2>&1)"
run_expect 0 '' 'compare: a difference is not a failure' "$metrics" compare alpha "$dir/build-b" "$dir/other.txt"
run_expect 0 "::warning::kernel-metrics: $dir/metrics.txt has no line for beta" 'compare: a Board missing from the file' \
	"$metrics" compare beta "$dir/build-b" "$dir/metrics.txt"
run_expect 2 "$dir/empty/.config: no such file: run make os BOARD=alpha first" 'compare: no .config' \
	"$metrics" compare alpha "$dir/empty" "$dir/metrics.txt"
run_expect 2 "$dir/no-vmlinux/vmlinux: no such file: run make os BOARD=alpha first" 'compare: no vmlinux' \
	"$metrics" compare alpha "$dir/no-vmlinux" "$dir/metrics.txt"
run_expect 2 'usage:' 'compare: no file' "$metrics" compare alpha "$dir/build-b"

if [ "$failed" -ne 0 ]; then
	exit 1
fi
echo "kernel-metrics: all cases pass"
