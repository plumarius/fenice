#!/bin/sh
# Tests scripts/check-rootfs on small cpio archives that it writes itself, so
# no root is needed for the dev/console device node. GNU cpio (Linux, CI)
# and bsdcpio (the Mac) both read them.
# Usage: tests/rootfs/run.sh (from the repository root)
set -u

check="$PWD/scripts/check-rootfs"
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
failed=0
ino=0

# pad N: the NUL bytes that bring N up to a multiple of 4.
pad() {
	n=$(((4 - $1 % 4) % 4))
	while [ "$n" -gt 0 ]; do
		printf '\000'
		n=$((n - 1))
	done
}

# entry NAME MODE [DATA [RDEV_MAJOR RDEV_MINOR]]: one entry in the newc
# format, the one Buildroot writes. MODE has the file type, in octal. DATA is
# ASCII.
entry() {
	ino=$((ino + 1))
	size=${#3}
	namesize=$((${#1} + 1))
	printf '070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X' \
		"$ino" "$(($2))" 0 0 1 0 "$size" 0 0 "${4:-0}" "${5:-0}" "$namesize" 0
	printf '%s\000' "$1"
	pad $((110 + namesize))
	printf '%s' "$3"
	pad "$size"
}

# image [NAME MODE [DATA]]: the good image, with names as Buildroot writes
# them ("./" first), and the one extra entry, if given. $console is the mode
# of dev/console, $shadow the text of etc/shadow, and $firecracker and
# $jailer the modes of usr/bin/firecracker and usr/bin/jailer; when one is
# empty, the file is left out.
image() {
	entry . 040755 ''
	entry ./dev 040755 ''
	if [ -n "$console" ]; then
		entry ./dev/console "$console" '' 5 1
	fi
	entry ./etc 040755 ''
	if [ -n "$shadow" ]; then
		entry ./etc/shadow 0100600 "$shadow"
	fi
	entry ./etc/shells 0100644 ''
	entry ./init 0100755 'not really a program'
	entry ./usr 040755 ''
	entry ./usr/share 040755 ''
	entry ./usr/bin 040755 ''
	entry ./usr/bin/shred 0100755 ''
	if [ -n "$firecracker" ]; then
		entry ./usr/bin/firecracker "$firecracker" 'not really a program'
	fi
	if [ -n "$jailer" ]; then
		entry ./usr/bin/jailer "$jailer" 'not really a program'
	fi
	if [ "$#" -ge 2 ]; then
		entry "$1" "$2" "${3:-}"
	fi
	entry TRAILER!!! 0 ''
}

good_shadow='root:*:10933:0:99999:7:::
daemon:*:10933:0:99999:7:::'

# expect WANT_EXIT WANT_TEXT NAME: runs the check on $dir/rootfs.cpio.
expect() {
	out=$("$check" "$dir/rootfs.cpio" 2>&1)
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

console=020622
shadow=$good_shadow
firecracker=0100755
jailer=0100755
image >"$dir/rootfs.cpio"
expect 0 '' 'a normal image'

for name in ./bin/sh ./sbin/getty usr/bin/dash; do
	image "$name" 0100755 >"$dir/rootfs.cpio"
	expect 1 "${name#./}" "a program that must not be there: $name"
done
image ./bin/sh 0120777 busybox >"$dir/rootfs.cpio"
expect 1 'bin/sh' 'a shell that is a symlink'

# The Host kernel has no module loader (#58), so a module in the image is a
# leftover, such as one from an earlier build in the same output folder.
for name in ./lib/modules/6.18.67/kernel/fs/efivarfs/efivarfs.ko ./lib/modules/6.18.67/extra/x.ko.xz; do
	image "$name" 0100644 >"$dir/rootfs.cpio"
	expect 1 "${name#./}" "a kernel module: $name"
done

# A script, such as glibc's ldd, which Buildroot's external toolchain
# support copies in. Only the first two bytes count.
image ./usr/bin/ldd 0100755 '#!/bin/sh
echo hi' >"$dir/rootfs.cpio"
expect 1 'usr/bin/ldd: a script' 'ldd, a shell script'
image ./etc/fenice/hook 0100644 '#!/usr/bin/env python3' >"$dir/rootfs.cpio"
expect 1 'etc/fenice/hook: a script' 'a script that is not executable'
image ./etc/motd 0100644 'not a script: #!/bin/sh' >"$dir/rootfs.cpio"
expect 0 '' 'a file with #! after the start'

shadow='root::10933:0:99999:7:::'
image >"$dir/rootfs.cpio"
expect 1 '"root" has an empty password' 'root with an empty password'
shadow='root:*:10933:0:99999:7:::
dev::10933:0:99999:7:::'
image >"$dir/rootfs.cpio"
expect 1 '"dev" has an empty password' 'another account with an empty password'
shadow=
image >"$dir/rootfs.cpio"
expect 1 'etc/shadow: missing' 'no etc/shadow'
shadow=$good_shadow

console=
image ./bin/sh 0100755 >"$dir/rootfs.cpio"
expect 1 'dev/console' 'no dev/console'
expect 1 'bin/sh' 'two problems: both are named'
console=0100644
image >"$dir/rootfs.cpio"
expect 1 'dev/console' 'dev/console that is a plain file'
console=020622

# The Host runs every VM with Firecracker and the jailer.
firecracker=
image >"$dir/rootfs.cpio"
expect 1 'usr/bin/firecracker: missing' 'no firecracker'
firecracker=0120777
image >"$dir/rootfs.cpio"
expect 1 'usr/bin/firecracker: missing, or not a regular file' 'firecracker that is a symlink'
firecracker=0100755
jailer=
image >"$dir/rootfs.cpio"
expect 1 'usr/bin/jailer: missing' 'no jailer'
jailer=040755
image >"$dir/rootfs.cpio"
expect 1 'usr/bin/jailer: missing, or not a regular file' 'jailer that is a folder'
jailer=0100755

printf 'this is not a cpio archive\n' >"$dir/rootfs.cpio"
expect 2 'rootfs.cpio' 'a file that is not a cpio archive'
rm "$dir/rootfs.cpio"
expect 2 'rootfs.cpio' 'a missing archive'

if [ "$failed" -ne 0 ]; then
	exit 1
fi
echo "check-rootfs: all cases pass"
