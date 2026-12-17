#!/bin/sh
# Tests scripts/check-kernel-config on a small fake os/ tree.
# Usage: tests/kernel-config/run.sh (from the repository root)
set -u

check="$PWD/scripts/check-kernel-config"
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

# expect WANT_EXIT WANT_TEXT NAME CONFIG_TEXT: runs the check and compares.
expect() {
	printf '%s\n' "$4" >"$dir/.config"
	out=$("$check" "$defconfig" "$dir/.config" 2>&1)
	got=$?
	if [ "$got" -ne "$1" ]; then
		echo "FAIL: $3: exit $got, want $1" >&2
		printf '%s\n' "$out" | sed 's/^/  /' >&2
		failed=1
	elif [ -n "$2" ] && ! printf '%s\n' "$out" | grep -qF -- "$2"; then
		echo "FAIL: $3: output does not name $2" >&2
		printf '%s\n' "$out" | sed 's/^/  /' >&2
		failed=1
	fi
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

if [ "$failed" -ne 0 ]; then
	exit 1
fi
echo "check-kernel-config: all cases pass"
