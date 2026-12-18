#!/bin/sh
# Tests guest/rootfs/debian/check-sshd on sshd -T output: a good sample, and
# for each setting a sample with the value wrong and one with the line
# missing. Then guest/rootfs/debian/check-tarball on small tarballs that it
# writes itself: a good one, and one for each rule. GNU tar (Linux, CI) and
# bsdtar (the Mac) both work. Then guest/rootfs/debian/check-image on small
# ext4 images built with mke2fs -d as a normal user (runs on Linux: the
# build machine and CI; skipped on macOS when mke2fs/debugfs are absent).
# Usage: tests/guest-image/run.sh (from the repository root)
set -u

check="$PWD/guest/rootfs/debian/check-sshd"
check_tarball="$PWD/guest/rootfs/debian/check-tarball"
check_image="$PWD/guest/rootfs/debian/check-image"
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
failed=0

# The real output of sshd -T in the Base image: OpenSSH 10.0p1-7+deb13u4,
# Debian 13 (guest/rootfs/debian/customize.sh runs it the same way).
good=$(cat tests/guest-image/sshd-T.txt)

settings='passwordauthentication kbdinteractiveauthentication authenticationmethods
pubkeyacceptedalgorithms hostkey allowagentforwarding allowtcpforwarding
allowstreamlocalforwarding x11forwarding permittunnel permituserenvironment
maxauthtries logingracetime usedns authorizedkeysfile disableforwarding'

# expect WANT_EXIT WANT_TEXT NAME: runs the check on $dir/sshd-T.txt.
expect() {
	out=$("$check" "$dir/sshd-T.txt" 2>&1)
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

printf '%s\n' "$good" >"$dir/sshd-T.txt"
expect 0 '' 'the good sample'

for key in $settings; do
	printf '%s\n' "$good" | sed "s|^$key .*|$key yes-or-other|" >"$dir/sshd-T.txt"
	expect 1 "$key:" "$key with a wrong value"
	printf '%s\n' "$good" | grep -v "^$key " >"$dir/sshd-T.txt"
	expect 1 "$key:" "$key missing"
done

# sshd offers every HostKey line, so a second one is a second host key.
printf '%s\nhostkey /etc/ssh/ssh_host_rsa_key\n' "$good" >"$dir/sshd-T.txt"
expect 1 'hostkey:' 'a second hostkey'
# A value that only starts with the wanted one.
printf '%s\n' "$good" | sed 's|^pubkeyacceptedalgorithms .*|pubkeyacceptedalgorithms ssh-ed25519,rsa-sha2-512|' >"$dir/sshd-T.txt"
expect 1 'pubkeyacceptedalgorithms:' 'a second key algorithm'
# sshd's default: the old second key file too.
printf '%s\n' "$good" | sed 's|^authorizedkeysfile .*|authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2|' >"$dir/sshd-T.txt"
expect 1 'authorizedkeysfile:' 'the second key file'

: >"$dir/sshd-T.txt"
expect 1 'usedns:' 'empty output'
rm "$dir/sshd-T.txt"
expect 2 'sshd-T.txt' 'a missing file'

# tree: a small good root in $dir/root, with the files the rules look at.
tree() {
	rm -rf "${dir:?}/root"
	r=$dir/root
	mkdir -p "$r/etc/ssh/sshd_config.d" "$r/etc/systemd/system/multi-user.target.wants" \
		"$r/etc/apt/apt.conf.d" "$r/usr/lib/systemd/system"
	echo 'PasswordAuthentication no' >"$r/etc/ssh/sshd_config.d/00-fenice.conf"
	echo 'Include /etc/ssh/sshd_config.d/*.conf' >"$r/etc/ssh/sshd_config"
	echo '[Service]' >"$r/usr/lib/systemd/system/ssh.service"
	ln -s /usr/lib/systemd/system/ssh.service "$r/etc/systemd/system/multi-user.target.wants/ssh.service"
	ln -s /proc/net/pnp "$r/etc/resolv.conf"
	echo 'APT::Periodic::Update-Package-Lists "1";' >"$r/etc/apt/apt.conf.d/20auto-upgrades"
}

# expect_tar WANT_EXIT WANT_TEXT NAME: packs $dir/root with ./ names, as
# mmdebstrap does, and runs the check on it. COPYFILE_DISABLE keeps the
# Mac's tar from adding ._ files.
expect_tar() {
	(cd "$dir/root" && COPYFILE_DISABLE=1 tar -cf "$dir/base.tar" .)
	out=$("$check_tarball" "$dir/base.tar" 2>&1)
	got=$?
	if [ "$got" -ne "$1" ]; then
		echo "FAIL: tarball: $3: exit $got, want $1" >&2
		printf '%s\n' "$out" | sed 's/^/  /' >&2
		failed=1
	elif [ -n "$2" ] && ! printf '%s\n' "$out" | grep -qF -- "$2"; then
		echo "FAIL: tarball: $3: output does not name $2" >&2
		printf '%s\n' "$out" | sed 's/^/  /' >&2
		failed=1
	fi
}

tree
expect_tar 0 '' 'a good tarball'

tree
touch "$r/etc/ssh/ssh_host_ed25519_key"
expect_tar 1 'SSH host keys' 'a host key'
tree
echo fowl >"$r/etc/hostname"
expect_tar 1 '/etc/hostname' '/etc/hostname'
tree
rm "$r/etc/resolv.conf"
echo 'nameserver 10.0.0.1' >"$r/etc/resolv.conf"
expect_tar 1 '/etc/resolv.conf' 'resolv.conf a regular file'
tree
rm "$r/etc/resolv.conf"
ln -s ../run/systemd/resolve/stub-resolv.conf "$r/etc/resolv.conf"
expect_tar 1 '/etc/resolv.conf' 'resolv.conf a link elsewhere'
tree
rm "$r/etc/systemd/system/multi-user.target.wants/ssh.service"
expect_tar 1 'ssh.service is not enabled' 'ssh.service not enabled'
tree
ln -s /dev/null "$r/etc/systemd/system/ssh.service"
expect_tar 1 'masked or replaced' 'ssh.service masked'
tree
rm "$r/etc/ssh/sshd_config.d/00-fenice.conf"
expect_tar 1 '00-fenice.conf' '00-fenice.conf missing'
tree
echo 'usedns no' >"$r/fenice-sshd-T.txt"
expect_tar 1 '/fenice-sshd-T.txt' 'the sshd -T output left in'
tree
echo 'Acquire::Check-Valid-Until "false";' >"$r/etc/apt/apt.conf.d/99mmdebstrap"
expect_tar 1 '99mmdebstrap is there' '99mmdebstrap'
tree
echo 'acquire::check-valid-until "false";' >"$r/etc/apt/apt.conf.d/50local"
expect_tar 1 '/etc/apt/apt.conf.d/50local sets Check-Valid-Until' 'Check-Valid-Until in another file'

printf 'this is not a tarball\n' >"$dir/bad.tar"
out=$("$check_tarball" "$dir/bad.tar" 2>&1)
got=$?
if [ "$got" -ne 2 ]; then
	echo "FAIL: tarball: a file that is not a tarball: exit $got, want 2" >&2
	failed=1
fi

find_e2tool() {
	if command -v "$1" >/dev/null 2>&1; then
		command -v "$1"
	elif [ -x "/usr/sbin/$1" ]; then
		echo "/usr/sbin/$1"
	elif [ -x "/sbin/$1" ]; then
		echo "/sbin/$1"
	else
		return 1
	fi
}

mke2fs_bin=$(find_e2tool mke2fs || true)
debugfs_bin=$(find_e2tool debugfs || true)
image_ran=0

if [ -z "$mke2fs_bin" ] || [ -z "$debugfs_bin" ]; then
	if [ "$(uname -s)" = Linux ]; then
		echo "FAIL: image: mke2fs and debugfs (package e2fsprogs) are required on Linux" >&2
		failed=1
	else
		echo "check-image: skipped (no mke2fs/debugfs on $(uname -s); runs on Linux and in CI)"
	fi
else
	image_ran=1

	# img_tree: a small good root in $dir/imgroot, with every file check-image
	# inspects, one allowed setuid binary, one allowed setgid binary, one
	# setgid directory, and a non-setuid ssh-keysign.
	img_tree() {
		rm -rf "${dir:?}/imgroot"
		ir=$dir/imgroot
		mkdir -p "$ir/etc/ssh" "$ir/root/.ssh" "$ir/usr/bin" "$ir/usr/local/bin" \
			"$ir/usr/lib/openssh" "$ir/var/log/journal"
		chmod 0700 "$ir/root/.ssh"
		chmod 2755 "$ir/var/log/journal"
		: >"$ir/etc/machine-id"
		ln -s /proc/net/pnp "$ir/etc/resolv.conf"
		cat >"$ir/etc/shadow" <<'EOF'
root:*:20802:0:99999:7:::
daemon:*:20802:0:99999:7:::
EOF
		cat >"$ir/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
EOF
		echo 'Include /etc/ssh/sshd_config.d/*.conf' >"$ir/etc/ssh/sshd_config"
		: >"$ir/usr/bin/su"
		chmod 4755 "$ir/usr/bin/su"
		: >"$ir/usr/bin/ssh-agent"
		chmod 2755 "$ir/usr/bin/ssh-agent"
		: >"$ir/usr/lib/openssh/ssh-keysign"
		chmod 0755 "$ir/usr/lib/openssh/ssh-keysign"
	}

	# expect_img WANT_EXIT WANT_TEXT NAME: builds an ext4 image from $dir/imgroot
	# without root and runs check-image on it.
	expect_img() {
		rm -f "$dir/test.ext4"
		truncate -s 2M "$dir/test.ext4"
		"$mke2fs_bin" -q -t ext4 -F -d "$dir/imgroot" "$dir/test.ext4"
		out=$("$check_image" "$dir/test.ext4" 2>&1)
		got=$?
		if [ "$got" -ne "$1" ]; then
			echo "FAIL: image: $3: exit $got, want $1" >&2
			printf '%s\n' "$out" | sed 's/^/  /' >&2
			failed=1
		elif [ -n "$2" ] && ! printf '%s\n' "$out" | grep -qF -- "$2"; then
			echo "FAIL: image: $3: output does not name $2" >&2
			printf '%s\n' "$out" | sed 's/^/  /' >&2
			failed=1
		fi
	}

	img_tree
	expect_img 0 '' 'a good image'

	# /etc/ssh/ssh_host_*
	img_tree
	: >"$ir/etc/ssh/ssh_host_ed25519_key"
	expect_img 1 '/etc/ssh/ssh_host_ed25519_key' 'an SSH host private key'
	img_tree
	: >"$ir/etc/ssh/ssh_host_rsa_key.pub"
	expect_img 1 '/etc/ssh/ssh_host_rsa_key.pub' 'an SSH host public key'

	# /etc/machine-id
	img_tree
	echo '0123456789abcdef0123456789abcdef' >"$ir/etc/machine-id"
	expect_img 1 '/etc/machine-id: not empty' 'non-empty /etc/machine-id'
	img_tree
	rm "$ir/etc/machine-id"
	expect_img 1 '/etc/machine-id: missing' 'missing /etc/machine-id'
	img_tree
	rm "$ir/etc/machine-id"
	ln -s /run/machine-id "$ir/etc/machine-id"
	expect_img 1 '/etc/machine-id: type is "symlink"' '/etc/machine-id is a symlink'

	# /etc/hostname
	img_tree
	echo 'fenice-vm' >"$ir/etc/hostname"
	expect_img 1 '/etc/hostname: exists' '/etc/hostname present'

	# /etc/resolv.conf
	img_tree
	rm "$ir/etc/resolv.conf"
	echo 'nameserver 10.0.0.1' >"$ir/etc/resolv.conf"
	expect_img 1 '/etc/resolv.conf: type is "regular"' 'resolv.conf a regular file'
	img_tree
	rm "$ir/etc/resolv.conf"
	expect_img 1 '/etc/resolv.conf: missing' 'resolv.conf missing'
	img_tree
	rm "$ir/etc/resolv.conf"
	ln -s ../run/systemd/resolve/stub-resolv.conf "$ir/etc/resolv.conf"
	expect_img 1 '/etc/resolv.conf: links to' 'resolv.conf fast symlink elsewhere'
	img_tree
	rm "$ir/etc/resolv.conf"
	ln -s /a/very/long/symlink/target/that/exceeds/sixty/bytes/for/ext4/slow/symlink "$ir/etc/resolv.conf"
	expect_img 1 '/etc/resolv.conf: links to' 'resolv.conf slow symlink elsewhere'

	# /root/.ssh/authorized_keys
	img_tree
	echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA test@host' >"$ir/root/.ssh/authorized_keys"
	expect_img 1 '/root/.ssh/authorized_keys: exists' 'authorized_keys present'

	# Empty passwords in /etc/shadow and /etc/passwd
	img_tree
	cat >"$ir/etc/shadow" <<'EOF'
root::20802:0:99999:7:::
daemon:*:20802:0:99999:7:::
EOF
	expect_img 1 '"root" has an empty password' 'root empty password in /etc/shadow'
	img_tree
	cat >"$ir/etc/shadow" <<'EOF'
root:*:20802:0:99999:7:::
dev::20802:0:99999:7:::
EOF
	expect_img 1 '"dev" has an empty password' 'dev empty password in /etc/shadow'
	img_tree
	rm "$ir/etc/shadow"
	expect_img 1 '/etc/shadow: missing' 'missing /etc/shadow'
	img_tree
	cat >"$ir/etc/passwd" <<'EOF'
root::0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
EOF
	expect_img 1 '/etc/passwd: the account "root" has an empty password' 'root empty password in /etc/passwd'
	img_tree
	rm "$ir/etc/passwd"
	expect_img 1 '/etc/passwd: missing' 'missing /etc/passwd'

	# Setuid and setgid files outside the allowlist
	img_tree
	chmod 4755 "$ir/usr/lib/openssh/ssh-keysign"
	expect_img 1 '/usr/lib/openssh/ssh-keysign: unexpected setuid' 'setuid ssh-keysign'
	img_tree
	: >"$ir/usr/local/bin/helper"
	chmod 4755 "$ir/usr/local/bin/helper"
	expect_img 1 '/usr/local/bin/helper: unexpected setuid' 'unexpected setuid file'
	img_tree
	: >"$ir/usr/bin/wall"
	chmod 2755 "$ir/usr/bin/wall"
	expect_img 1 '/usr/bin/wall: unexpected setgid' 'unexpected setgid file'
	img_tree
	chmod 4755 "$ir/usr/bin/ssh-agent"
	expect_img 1 '/usr/bin/ssh-agent: unexpected setuid' 'allowed setgid file elevated to setuid'

	# Multiple faults: all are reported in one run
	img_tree
	echo 'fenice-vm' >"$ir/etc/hostname"
	: >"$ir/root/.ssh/authorized_keys"
	rm -f "$dir/test.ext4"
	truncate -s 2M "$dir/test.ext4"
	"$mke2fs_bin" -q -t ext4 -F -d "$dir/imgroot" "$dir/test.ext4"
	out=$("$check_image" "$dir/test.ext4" 2>&1)
	got=$?
	if [ "$got" -ne 1 ] ||
		! printf '%s\n' "$out" | grep -qF -- '/etc/hostname: exists' ||
		! printf '%s\n' "$out" | grep -qF -- '/root/.ssh/authorized_keys: exists'; then
		echo "FAIL: image: multiple faults: exit $got, output did not name both" >&2
		printf '%s\n' "$out" | sed 's/^/  /' >&2
		failed=1
	fi

	# Unreadable or non-ext4 image (exit 2)
	printf 'this is not an ext4 image\n' >"$dir/bad.ext4"
	out=$("$check_image" "$dir/bad.ext4" 2>&1)
	got=$?
	if [ "$got" -ne 2 ]; then
		echo "FAIL: image: a file that is not an ext4 image: exit $got, want 2" >&2
		printf '%s\n' "$out" | sed 's/^/  /' >&2
		failed=1
	fi
	out=$("$check_image" "$dir/missing.ext4" 2>&1)
	got=$?
	if [ "$got" -ne 2 ]; then
		echo "FAIL: image: a missing image: exit $got, want 2" >&2
		printf '%s\n' "$out" | sed 's/^/  /' >&2
		failed=1
	fi
fi

if [ "$failed" -ne 0 ]; then
	exit 1
fi
if [ "$image_ran" -eq 1 ]; then
	echo "check-sshd, check-tarball, check-image: all cases pass"
else
	echo "check-sshd, check-tarball: all cases pass"
fi
