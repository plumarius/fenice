#!/bin/sh
# Tests scripts/check-kernel-config on a small fake os/ tree, and on the
# guest kernel's real files in guest/kernel. Also the usage errors of
# scripts/resolve-kernel-config, which come before it needs a kernel tree.
# Usage: tests/kernel-config/run.sh (from the repository root)
set -u

check="$PWD/scripts/check-kernel-config"
resolve="$PWD/scripts/resolve-kernel-config"
guest="$PWD/guest/kernel"
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
mkdir -p "$dir/os/configs" "$dir/os/kernel"
defconfig="$dir/os/configs/test_defconfig"
failed=0

# The fake board: one fragment, and a rules file next to it.
cat >"$defconfig" <<'END'
BR2_x86_64=y
BR2_LINUX_KERNEL_CONFIG_FRAGMENT_FILES="$(BR2_EXTERNAL_FENICE_PATH)/kernel/efi.config"
END
cat >"$dir/os/kernel/efi.config" <<'END'
# A comment.
CONFIG_EFI=y
CONFIG_CMDLINE="console=ttyS0"
# CONFIG_KEXEC is not set
END
cat >"$dir/os/kernel/rules.txt" <<'END'
# Required.
CONFIG_EFI_STUB=y
# Forbidden.
# CONFIG_DEVMEM is not set
END

good='CONFIG_EFI=y
CONFIG_EFI_STUB=y
CONFIG_CMDLINE="console=ttyS0"
# CONFIG_KEXEC is not set
CONFIG_MODULES=y'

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

# expect WANT_EXIT WANT_TEXT NAME CONFIG_TEXT: runs the check and compares.
expect() {
	printf '%s\n' "$4" >"$dir/.config"
	run_expect "$1" "$2" "$3" "$check" "$defconfig" "$dir/.config"
}

expect 0 '' 'a config that meets every rule' "$good"
expect 0 '' 'a forbidden option that is absent' "$(printf '%s\n' "$good" | grep -v KEXEC)"
expect 1 'CONFIG_EFI: want CONFIG_EFI=y, the config has "# CONFIG_EFI is not set"' 'a fragment option that was dropped' "$(printf '%s\n' "$good" | grep -v '^CONFIG_EFI=')"
expect 1 'CONFIG_EFI' 'a fragment option with another value' "$(printf '%s\n' "$good" | sed 's/^CONFIG_EFI=y/CONFIG_EFI=m/')"
expect 1 'CONFIG_CMDLINE' 'a string option with another value' "$(printf '%s\n' "$good" | sed 's/ttyS0/tty0/')"
expect 1 'CONFIG_KEXEC' 'a fragment option that must be off but is set' "$(printf '%s\n' "$good" | sed 's/^# CONFIG_KEXEC is not set/CONFIG_KEXEC=y/')"
expect 1 'CONFIG_EFI_STUB' 'a required rule that is missing' "$(printf '%s\n' "$good" | grep -v EFI_STUB)"
expect 1 'CONFIG_DEVMEM' 'a forbidden rule that is set' "$good
CONFIG_DEVMEM=y"
expect 1 'CONFIG_DEVMEM' 'a forbidden rule that is a module' "$good
CONFIG_DEVMEM=m"

# Every problem is reported, not only the first one.
expect 1 'CONFIG_DEVMEM' 'two problems: the second is named' "$(printf '%s\n' "$good" | grep -v EFI_STUB)
CONFIG_DEVMEM=y"

# A rules line that disagrees with a fragment: both are checked, so one fails.
echo 'CONFIG_EFI=m' >>"$dir/os/kernel/rules.txt"
expect 1 'CONFIG_EFI' 'a rule that disagrees with a fragment' "$good"
sed -i.bak '/^CONFIG_EFI=m$/d' "$dir/os/kernel/rules.txt" && rm "$dir/os/kernel/rules.txt.bak"

# A rule line the script does not understand is an error in the rules.
cp "$dir/os/kernel/rules.txt" "$dir/rules.bak"
echo 'CONFIG_EFI_STUB = y' >>"$dir/os/kernel/rules.txt"
expect 2 'CONFIG_EFI_STUB = y' 'a bad rule line' "$good"
rm "$dir/os/kernel/rules.txt"
expect 2 'rules.txt' 'a missing rules file' "$good"
mv "$dir/rules.bak" "$dir/os/kernel/rules.txt"

# A line that is almost a "not set" rule is an error, not a comment. The
# config sets CONFIG_DEVMEM, so a rule read as a comment would let it pass.
near_miss() {
	cp "$dir/os/kernel/$1" "$dir/rule.bak"
	printf '%s\n' "$2" >>"$dir/os/kernel/$1"
	expect 2 "$3" "$4" "$good
CONFIG_DEVMEM=y"
	mv "$dir/rule.bak" "$dir/os/kernel/$1"
}
near_miss rules.txt '#CONFIG_DEVMEM is not set' '#CONFIG_DEVMEM is not set' 'a not-set rule with no space after #'
near_miss rules.txt '# CONFIG_DEVMEM is not set ' 'rules.txt' 'a not-set rule with a space at the end'
near_miss rules.txt '# CONFIG_DEVMEM is not set.' 'rules.txt' 'a not-set rule with a period at the end'
near_miss rules.txt '  # CONFIG_DEVMEM is not set' 'rules.txt' 'a not-set rule with a space in front'
near_miss efi.config '#CONFIG_DEVMEM is not set' 'efi.config' 'a not-set rule in a fragment with no space after #'

# A fragment or rules file without a final newline is bad input. Buildroot's
# merge_config.sh glues the next fragment onto its last line, so the real
# build would lose that option.
no_newline() {
	cp "$dir/os/kernel/$1" "$dir/file.bak"
	printf '%s' "$(cat "$dir/file.bak")" >"$dir/os/kernel/$1"
	expect 2 "$1: no final newline" "$2" "$good"
	mv "$dir/file.bak" "$dir/os/kernel/$1"
}
no_newline efi.config 'a fragment without a final newline'
no_newline rules.txt 'a rules file without a final newline'

# An empty fragment has no last line to lose.
cp "$defconfig" "$dir/defconfig.bak"
cat >"$defconfig" <<'END'
BR2_x86_64=y
BR2_LINUX_KERNEL_CONFIG_FRAGMENT_FILES="$(BR2_EXTERNAL_FENICE_PATH)/kernel/efi.config $(BR2_EXTERNAL_FENICE_PATH)/kernel/empty.config"
END
: >"$dir/os/kernel/empty.config"
expect 0 '' 'an empty fragment' "$good"
mv "$dir/defconfig.bak" "$defconfig"
rm "$dir/os/kernel/empty.config"

# The example line in the header of os/kernel/rules.txt stays a comment.
cp "$dir/os/kernel/rules.txt" "$dir/rules.bak"
echo '#   # CONFIG_X is not set     the config must not set CONFIG_X' >>"$dir/os/kernel/rules.txt"
expect 0 '' 'the example line of the rules header' "$good"
mv "$dir/rules.bak" "$dir/os/kernel/rules.txt"

# A defconfig must name its fragments: without them only the rules are checked.
cp "$defconfig" "$dir/defconfig.bak"
grep -v FRAGMENT "$dir/defconfig.bak" >"$defconfig"
expect 2 'FRAGMENT' 'a defconfig with no fragment line' "$good"
sed 's/FRAGMENT_FILES=".*"/FRAGMENT_FILES=""/' "$dir/defconfig.bak" >"$defconfig"
expect 2 'FRAGMENT' 'a defconfig with an empty fragment list' "$good"
sed 's/FRAGMENT_FILES=".*"/FRAGMENT_FILES=" "/' "$dir/defconfig.bak" >"$defconfig"
expect 2 'FRAGMENT' 'a defconfig with a fragment list of only a space' "$good"
mv "$dir/defconfig.bak" "$defconfig"

# The second form takes the rules file and the fragments by name. Its rules
# are only the named file: os/kernel/rules.txt is not read.
mkdir -p "$dir/guest"
cat >"$dir/guest/fenice.config" <<'END'
CONFIG_SERIO=y
# CONFIG_MODULES is not set
END
cat >"$dir/guest/rules.txt" <<'END'
CONFIG_IP_PNP=y
END
guest_good='CONFIG_SERIO=y
CONFIG_IP_PNP=y
CONFIG_DEVMEM=y'
# expect_rules WANT_EXIT WANT_TEXT NAME CONFIG_TEXT: runs the second form.
expect_rules() {
	printf '%s\n' "$4" >"$dir/.config"
	run_expect "$1" "$2" "$3" "$check" --rules "$dir/guest/rules.txt" "$dir/.config" "$dir/guest/fenice.config"
}
expect_rules 0 '' 'rules form: a config that meets every rule' "$guest_good"
expect_rules 1 'CONFIG_IP_PNP: want CONFIG_IP_PNP=y' 'rules form: a rule that is missing' "$(printf '%s\n' "$guest_good" | grep -v IP_PNP)"
expect_rules 1 'CONFIG_SERIO: want CONFIG_SERIO=y' 'rules form: a fragment option that was dropped' "$(printf '%s\n' "$guest_good" | grep -v SERIO)"
expect_rules 1 'CONFIG_MODULES must not be set' 'rules form: a fragment option that must be off but is set' "$guest_good
CONFIG_MODULES=y"
printf '%s\nCONFIG_EFI=y\nCONFIG_CMDLINE="console=ttyS0"\n' "$guest_good" >"$dir/.config"
run_expect 0 '' 'rules form: two fragments' \
	"$check" --rules "$dir/guest/rules.txt" "$dir/.config" "$dir/guest/fenice.config" "$dir/os/kernel/efi.config"
# A relative path that looks like an awk assignment is still read as a file.
# Run from $dir, so every path is relative.
printf 'CONFIG_EFI=y\n' >"$dir/X=1.config"
printf '%s\n' "$guest_good" >"$dir/.config"
# shellcheck disable=SC2016 # the inner sh expands $1 and $@, not this one
run_expect 1 'CONFIG_EFI: want CONFIG_EFI=y' 'rules form: a fragment named like an awk assignment' \
	sh -c 'cd "$1" && shift && exec "$@"' sh "$dir" "$check" --rules guest/rules.txt .config X=1.config
printf '%s\nCONFIG_CMDLINE="console=ttyS0"\n' "$guest_good" >"$dir/.config"
run_expect 1 'CONFIG_EFI: want CONFIG_EFI=y' 'rules form: the second fragment is checked too' \
	"$check" --rules "$dir/guest/rules.txt" "$dir/.config" "$dir/guest/fenice.config" "$dir/os/kernel/efi.config"
printf 'CONFIG_EFI=y' >"$dir/nonl.config"
printf '%s\nCONFIG_EFI=y\n' "$guest_good" >"$dir/.config"
run_expect 2 'nonl.config: no final newline' 'rules form: a fragment without a final newline' \
	"$check" --rules "$dir/guest/rules.txt" "$dir/.config" "$dir/guest/fenice.config" "$dir/nonl.config"

# Bad usage of the second form. Without a fragment the check would pass on
# the rules alone.
run_expect 2 'usage:' 'rules form: no fragment' "$check" --rules "$dir/guest/rules.txt" "$dir/.config"
run_expect 2 'usage:' 'rules form: no arguments' "$check" --rules
run_expect 2 "$dir/guest/none.config: no such file" 'rules form: a missing fragment' \
	"$check" --rules "$dir/guest/rules.txt" "$dir/.config" "$dir/guest/none.config"
run_expect 2 "$dir/guest/none.txt: no such file" 'rules form: a missing rules file' \
	"$check" --rules "$dir/guest/none.txt" "$dir/.config" "$dir/guest/fenice.config"
run_expect 2 "$dir/none: no such file" 'rules form: a missing config' \
	"$check" --rules "$dir/guest/rules.txt" "$dir/none" "$dir/guest/fenice.config"
run_expect 2 'usage:' 'three arguments, no --rules' "$check" "$defconfig" "$dir/.config" "$dir/guest/fenice.config"

# The guest kernel's real files. merge FRAGMENT: prints the base config with
# the fragment's lines in place of the base lines for the same options, as
# merge_config.sh does before olddefconfig. olddefconfig needs a kernel tree;
# CI runs it in make guest-kernel-config.
merge() {
	awk '
	FNR == 1 { n++ }
	{
		name = ""
		if ($0 ~ /^CONFIG_[A-Za-z0-9_]+=/) name = substr($0, 1, index($0, "=") - 1)
		else if ($0 ~ /^# CONFIG_[A-Za-z0-9_]+ is not set$/) name = $2
	}
	n == 1 { if (name != "") frag[name] = 1; lines = lines $0 "\n"; next }
	!(name in frag) { print }
	END { printf "%s", lines }
	' "$1" "$guest/microvm-kernel-ci-x86_64-6.18.config" >"$dir/.config"
}
merge "$guest/fenice.config"
run_expect 0 '' 'guest: the base config with fenice.config' \
	"$check" --rules "$guest/rules.txt" "$dir/.config" "$guest/fenice.config"
# Without fenice.config's lines, the rules alone must catch the missing
# keyboard and the module loader.
grep '^#' "$guest/fenice.config" | grep -v 'is not set$' >"$dir/empty.config"
merge "$dir/empty.config"
run_expect 1 'CONFIG_SERIO_I8042: want CONFIG_SERIO_I8042=y' 'guest: the base config without fenice.config (keyboard)' \
	"$check" --rules "$guest/rules.txt" "$dir/.config" "$dir/empty.config"
run_expect 1 'CONFIG_MODULES must not be set' 'guest: the base config without fenice.config (modules)' \
	"$check" --rules "$guest/rules.txt" "$dir/.config" "$dir/empty.config"

# resolve-kernel-config refuses bad usage before it downloads anything.
run_expect 2 'usage:' 'resolve: too few arguments' "$resolve" "$defconfig" "$dir"
run_expect 2 'usage:' 'resolve: base form with no fragment' \
	"$resolve" --base "$guest/microvm-kernel-ci-x86_64-6.18.config" "$defconfig" "$dir" "$dir/out.config"
run_expect 2 "$dir/none.config: no such file" 'resolve: a missing base config' \
	"$resolve" --base "$dir/none.config" "$defconfig" "$dir" "$dir/out.config" "$guest/fenice.config"
run_expect 2 "$dir/none_defconfig: no such file" 'resolve: base form with a missing defconfig' \
	"$resolve" --base "$guest/microvm-kernel-ci-x86_64-6.18.config" "$dir/none_defconfig" "$dir" "$dir/out.config" "$guest/fenice.config"
run_expect 2 "$dir/none.config: no such file" 'resolve: a missing fragment' \
	"$resolve" --base "$guest/microvm-kernel-ci-x86_64-6.18.config" "$defconfig" "$dir" "$dir/out.config" "$dir/none.config"

if [ "$failed" -ne 0 ]; then
	exit 1
fi
echo "check-kernel-config: all cases pass"
