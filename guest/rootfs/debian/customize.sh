#!/bin/sh
# The mmdebstrap customize hook of the Debian 13 Base image. It runs as the
# mapped root of mmdebstrap's user namespace, a subuid, so build copies it
# and check-sshd into a folder that any uid can read, and runs it from there.
# Usage: customize.sh ROOT (mmdebstrap passes the root folder as $1)
set -eu

root=$1
here=$(dirname "$0")

# The packages come from a pinned snapshot, but the image gets the normal
# mirrors, so unattended-upgrades sees new security fixes. This is the
# deb822 file and the plain http that a Debian 13 install writes: apt checks
# the signatures, and the Valid-Until date stops an old Release file.
# mmdebstrap keeps its --aptopt lines in 99mmdebstrap, and for the snapshot
# they turn the Valid-Until check off, so remove that file. This hook runs
# after mmdebstrap's last use of apt.
rm -f "$root/etc/apt/sources.list" "$root/etc/apt/sources.list.d/"*
rm -f "$root/etc/apt/apt.conf.d/99mmdebstrap"
cat >"$root/etc/apt/sources.list.d/debian.sources" <<'EOF'
Types: deb
URIs: http://deb.debian.org/debian
Suites: trixie trixie-updates
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb
URIs: http://security.debian.org/debian-security
Suites: trixie-security
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
EOF

# The hostname comes from ip= on the kernel command line, and the DNS
# server from the same line, which the kernel shows in /proc/net/pnp.
rm -f "$root/etc/hostname"
ln -sf /proc/net/pnp "$root/etc/resolv.conf"

# sshd keeps the first value it reads for a setting, and reads the drop-ins
# in name order, before the rest of sshd_config. A name that starts with
# 00- comes before any package drop-in with a number, so these values win.
# AuthorizedKeysFile: one key file, the one the pre-boot step writes; by
# default sshd also reads the old .ssh/authorized_keys2. DisableForwarding
# turns off every kind of forwarding at once, also kinds added later.
cat >"$root/etc/ssh/sshd_config.d/00-fenice.conf" <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
PubkeyAcceptedAlgorithms ssh-ed25519
HostKey /etc/ssh/ssh_host_ed25519_key
AllowAgentForwarding no
AllowTcpForwarding no
AllowStreamLocalForwarding no
X11Forwarding no
PermitTunnel no
PermitUserEnvironment no
MaxAuthTries 3
LoginGraceTime 15
UseDNS no
AuthorizedKeysFile .ssh/authorized_keys
DisableForwarding yes
EOF

# Check the settings sshd really uses. sshd -T needs a host key and its
# privilege separation folder, so make both for the check only. A failed
# check fails the hook, and so the build.
made_run_sshd=
if [ ! -d "$root/run/sshd" ]; then
	mkdir -p "$root/run/sshd"
	made_run_sshd=1
fi
rm -f "$root"/etc/ssh/ssh_host_*
chroot "$root" ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key
chroot "$root" /usr/sbin/sshd -T >"$root/fenice-sshd-T.txt"
"$here/check-sshd" "$root/fenice-sshd-T.txt"
# Every VM gets its own host key before its first boot. The keys that
# openssh-server's postinst made are also the only difference between two
# builds.
rm -f "$root/fenice-sshd-T.txt" "$root"/etc/ssh/ssh_host_*
if [ -n "$made_run_sshd" ]; then
	rmdir "$root/run/sshd"
fi
# openssh-server in Debian 13 has sshd-keygen.service, which runs
# ssh-keygen -A on a first boot and so makes the RSA and ECDSA keys too.
# The one Ed25519 key comes from the pre-boot step (#170), so mask it.
ln -sf /dev/null "$root/etc/systemd/system/sshd-keygen.service"

# ssh-keysign is only needed for HostbasedAuthentication (which is off), so
# drop its setuid bit. dpkg-statoverride keeps it off across package updates.
chroot "$root" dpkg-statoverride --update --add root root 0755 /usr/lib/openssh/ssh-keysign

# Keep the kernel's name eth0 for the network card.
mkdir -p "$root/etc/systemd/network"
ln -sf /dev/null "$root/etc/systemd/network/99-default.link"

# The only time source is the KVM clock of the Host, through the PTP device.
# There is no NTP fallback: it would need network egress from every guest.
# The package's /etc/chrony/chrony.conf (with its NTP pool) and
# /etc/default/chrony stay as they are, so a chrony update never stops at a
# changed config file. chronyd reads fenice's own file instead, a file no
# package owns, through -f in the drop-in below. cmdport 0: no UDP command
# port; chronyc still works through the Unix socket.
cat >"$root/etc/chrony/fenice.conf" <<'EOF'
refclock PHC /dev/ptp0 poll 3 dpoll -2 offset 0
makestep 1 -1
cmdport 0
EOF
# The guest kernel has the KVM PTP clock built in, so a missing /dev/ptp0
# means a wrong guest kernel. chrony is then skipped instead of failed, and
# the guest clock still runs from kvm-clock. The first boot test (#225)
# checks for /dev/ptp0, so a wrong kernel fails that test.
# ExecStart is the line of Debian 13's chrony.service with -f added: "!"
# starts chronyd as root (it drops to _chrony itself), and $DAEMON_OPTS
# keeps the -F 1 (seccomp filter) of /etc/default/chrony.
mkdir -p "$root/etc/systemd/system/chrony.service.d"
cat >"$root/etc/systemd/system/chrony.service.d/fenice.conf" <<'EOF'
[Unit]
ConditionPathExists=/dev/ptp0

[Service]
ExecStart=
ExecStart=!/usr/sbin/chronyd $DAEMON_OPTS -f /etc/chrony/fenice.conf
EOF

cat >"$root/etc/sysctl.d/90-fenice-ipv6.conf" <<'EOF'
net.ipv6.conf.all.disable_ipv6=1
net.ipv6.conf.default.disable_ipv6=1
EOF
