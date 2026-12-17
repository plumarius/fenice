#!/bin/sh
# Tests guest/rootfs/debian/check-sshd on sshd -T output: a good sample, and
# for each setting a sample with the value wrong and one with the line
# missing. Then guest/rootfs/debian/check-tarball on small tarballs that it
# writes itself: a good one, and one for each rule. GNU tar (Linux, CI) and
# bsdtar (the Mac) both work.
# Usage: tests/guest-image/run.sh (from the repository root)
set -u

check="$PWD/guest/rootfs/debian/check-sshd"
check_tarball="$PWD/guest/rootfs/debian/check-tarball"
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

if [ "$failed" -ne 0 ]; then
	exit 1
fi
echo "check-sshd, check-tarball: all cases pass"
