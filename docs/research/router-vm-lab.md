# Lab run of the router VM (layout B)

Date: 2026-12-17. This note builds a throwaway prototype of layout B of
`router-vm.md` on a Proxmox lab VM and records, for each claim, the
command, the real output and a verdict. `router-vm.md` was written on
paper only. This note does not change it; the last section lists what the
lab confirms or contradicts there, by section number.

## Summary

| # | Claim | Verdict |
|---|---|---|
| 1 | Layout B works end to end on Firecracker 1.18 with MMIO only: the router VM has its own MAC and DHCP lease, guests reach the internet through its NAT, its conntrack shows the flows, and no guest packet reaches the Host's IP stack or conntrack | **Confirmed.** Even with `nf_conntrack` loaded on the Host, guest flows made no Host entry |
| 2 | About 15 guest links on MMIO | **Confirmed: 17 virtio devices in total.** Disk + vsock + 15 network interfaces boots; 16 fails with `VMClock: Could not allocate GSI`. With a disk the router has 1 uplink + 14 guest slots; 16 interfaces boot when there is no vsock |
| 3 | A guest that starts later gets a free slot with no router restart | **Confirmed.** 3.2 s from start to joined, with no packet lost by a running guest. But see 4: a slot is lost for good if its TAP is destroyed |
| 4 | Firecracker keeps working when its TAP is moved to another namespace | **Confirmed** for the router's TAP and for a guest's TAP. **New:** deleting a namespace destroys the TAPs inside it (they do not go back to the root namespace), and moving a device drops its tc rules |
| 5 | GSO frames cross `mirred` with no segmentation and right checksums; cost against the ADR 0013 path | **Confirmed** for GSO: 65160-byte frames go from the guest to the uplink with no segmentation on the Host, and TCP has 0 retransmits. Cost (nested lab): TCP 6.4 against 12.3 Gbit/s, about 2.5 to 3.6 times the CPU per bit, and +1.1 ms round trip to the gateway |
| 6 | One router TAP for many guests with a VLAN tag per guest, and no `8021q` on the Host | **Confirmed.** Works with `8021q` blocked on the Host. A guest's own tag becomes an inner tag and the router drops it. 4094 `flower` rules on one TAP load in 0.19 s. **New:** all guest TAPs must then share the trunk TAP's namespace |
| 7 | "If it restarts, all connections drop" | **Partly wrong.** Guests whose TAPs live in the router's namespace got their network back about 4 to 6 s after a crash, with no Host change, and a running TCP stream survived. Guests whose router TAP had been moved into the guest's namespace lost their network until the Host repairs it |
| 8 | The router VM drops a guest that spoofs another guest's address or MAC | **Confirmed.** 9 of 9 spoofed packets counted and dropped; the other guest saw nothing; no conntrack entry |
| 9 | Host kernel parts layout B needs | `sch_ingress` (clsact), `cls_matchall`, `cls_flower`, `act_mirred`, **`act_gact`** (missing from `router-vm.md` section 7.1), and `act_vlan` for experiment 6. No `nf_conntrack`, no `nf_tables`, no `8021q` |

The most important new results:

- Put every TAP in the router's namespace, not the router's TAPs in each
  guest's namespace. Firecracker opens a TAP by name in its own namespace,
  so a router restart finds its TAPs only if they are still there.
- Never delete a namespace that holds a router TAP: the TAP is destroyed,
  and that router slot is dead until the router VM restarts.
- The router VM and the Host cannot reach each other over the LAN. The
  LAN switch does not send a frame back out of the port it came from.

## Lab setup

- LAN addresses in this note are rewritten from the real home subnet to
  192.168.0.0/24. Everything else in the outputs is as it was printed.
- Proxmox VM 105, `fenice-lab-router`, from the Ubuntu 24.04 cloud image
  (`noble-server-cloudimg-amd64.img`), 4 cores, 4096 MB, `cpu host`, nested
  KVM on (`/sys/module/kvm_intel/parameters/nested` = `Y`), a 40 GB disk,
  `net0` on `vmbr0` with no Proxmox firewall. LAN address 192.168.0.245.
  `free -g` on the Proxmox host before: 17 GB free.
- Host kernel: Ubuntu mainline `6.18.67-061867-generic`. Its `CHECKSUMS`
  file matched both `.deb` files. As in `lab-verification.md`, the
  package's maintainer scripts failed (`run-parts: missing operand`), so
  the two packages were unpacked with `dpkg -x`, then `depmod`,
  `update-initramfs -c` and `update-grub` by hand.
- Firecracker v1.18.0: `firecracker-v1.18.0-x86_64.tgz`, SHA-256
  `1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd`,
  equal to the release's `.sha256.txt` and to `lab-verification.md`.
  `sha256sum -c SHA256SUMS` inside it: every file OK.
- Guest kernel (the router VM and every guest): Linux 6.18.67 from
  cdn.kernel.org (SHA-256 `5101aecb...`, equal to
  `os/patches/linux/6.18.67/linux.hash`), Firecracker's
  `microvm-kernel-ci-x86_64-6.18.config` plus the fragment below, built
  with the lab's gcc 13.3. `CONFIG_NFT_FIB_INET=y` did not stick (it
  needs IPv6 FIB too); nothing used it.

```
# Router VM and guest kernel for the lab: the Firecracker 6.18 CI config plus these lines.
CONFIG_NF_TABLES_INET=y
CONFIG_NFT_MASQ=y
CONFIG_NFT_REJECT=y
CONFIG_NFT_LOG=y
CONFIG_NFT_LIMIT=y
CONFIG_NFT_FIB_INET=y
CONFIG_NFT_FIB_IPV4=y
CONFIG_NF_CT_NETLINK=y
CONFIG_NETFILTER_NETLINK_LOG=y
CONFIG_VLAN_8021Q=y
CONFIG_SERIO=y
CONFIG_SERIO_I8042=y
CONFIG_SERIO_LIBPS2=y
CONFIG_INPUT_KEYBOARD=y
CONFIG_KEYBOARD_ATKBD=y
CONFIG_PACKET=y
```

- Guest disk: Debian 13.8 (trixie) `minbase` from `mmdebstrap --mode=root`
  with `iproute2 nftables conntrack iperf3 socat tcpdump iputils-ping curl
  ca-certificates busybox procps netcat-openbsd ethtool iputils-arping`,
  a 1 GB ext4 image made with `mke2fs -d`. Each VM gets its own sparse
  copy. No systemd: PID 1 is the script `labinit` below. nftables 1.1.3,
  conntrack-tools 1.4.8.
- Every VM is managed through vsock, the way `feniced` would talk to an
  agent in the router VM (`router-vm.md` section 6). The "agent" is a
  shell behind `socat` on guest port 5000.
- An iperf3 3.18 server ran for the tests on the Proxmox host
  (192.168.0.254), from `/tmp`, with the Debian binary and its two
  libraries, and was removed after the tests. Nothing else on the Proxmox
  host was changed.

Differences from fenice, which the reader should keep in mind:

- Firecracker runs as root and without the jailer. TAPs have no owner.
  With the jailer, a TAP needs the VM's uid (`lab-verification.md`
  section 3), and Firecracker cannot create a missing TAP.
- Nested KVM on a laptop CPU (i7-9850H). Latency and CPU numbers are
  higher than they will be on bare metal.
- The Host kernel has modules; fenice's has everything built in. Ubuntu's
  own user space loaded `nfnetlink`, `x_tables` and `ip_tables` 4 s after
  boot (`/sys/module/*` times equal the boot time + 4 s); no rule was ever
  loaded into them.
- The Host blocks two modules with `/etc/modprobe.d/lab-block.conf`, to
  show that layout B does not need them:

```
install nf_conntrack /bin/false
install 8021q /bin/false
```

```
$ sudo modprobe nf_conntrack; echo $?
modprobe: ERROR: ../libkmod/libkmod-module.c:1084 command_do() Error running install command '/bin/false' for module nf_conntrack: retcode 1
modprobe: ERROR: could not insert 'nf_conntrack': Invalid argument
1
```

  One lab detail: `modprobe` still inserts the blocked module's
  dependencies first (`modprobe --show-depends nf_conntrack` lists
  `nf_defrag_ipv4` and `nf_defrag_ipv6`, then `install /bin/false`). So
  this test command loaded the two `nf_defrag` modules, with 0 users. They
  were removed with `rmmod` before the counts in experiment 9.
  The `nf_conntrack` line was removed for experiment 5's baseline only.

### Scripts

All installed in `/usr/local/bin` on the lab VM and run as root.

```
#!/bin/sh
# /sbin/labinit: PID 1 of every lab VM (router and guests). No systemd.
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev 2>/dev/null
mount -t tmpfs tmp /run; mount -t tmpfs tmp /tmp
ip link set lo up
hostname "$(sed -n "s/.*lab.name=\([^ ]*\).*/\1/p" /proc/cmdline)"
# The agent: a shell on vsock port 5000. The Host connects through
# Firecracker's Unix socket with "CONNECT 5000".
while true; do socat VSOCK-LISTEN:5000,reuseaddr,fork EXEC:/bin/sh,stderr; sleep 1; done
```

```
#!/bin/bash
# fcvm.sh NAME NETNS VCPUS MEM_MIB "BOOT_ARGS" TAP:MAC [TAP:MAC ...]
# Writes /run/lab/NAME.json and starts Firecracker for it, in netns NETNS
# ("-" = root namespace). Each VM gets its own copy of the rootfs and a
# vsock device whose Host side is /run/lab/NAME.vsock. Firecracker runs as
# root without the jailer (lab only). Serial console -> /run/lab/NAME.log.
set -eu
name=$1 ns=$2 vcpus=$3 mem=$4 args=$5; shift 5
mkdir -p /run/lab /var/lib/lab
[ -f /var/lib/lab/$name.ext4 ] || cp --sparse=always /home/ubuntu/lab/rootfs.ext4 /var/lib/lab/$name.ext4
nets=$(i=0; for t in "$@"; do tap=${t%%:*}; mac=${t#*:}
  printf '{"iface_id":"eth%d","host_dev_name":"%s","guest_mac":"%s"}\n' $i $tap $mac; i=$((i+1)); done | jq -s .)
jq -n --arg k /home/ubuntu/lab/vmlinux --arg a "console=ttyS0 reboot=k panic=1 init=/sbin/labinit lab.name=$name $args" \
  --arg d /var/lib/lab/$name.ext4 --arg v /run/lab/$name.vsock --argjson n "$nets" --argjson c $vcpus --argjson m $mem '{
  "boot-source": {"kernel_image_path": $k, "boot_args": $a},
  "drives": [{"drive_id":"rootfs","path_on_host":$d,"is_root_device":true,"is_read_only":false}],
  "machine-config": {"vcpu_count": $c, "mem_size_mib": $m},
  "network-interfaces": $n,
  "vsock": {"guest_cid": 3, "uds_path": $v}}' > /run/lab/$name.json
rm -f /run/lab/$name.sock /run/lab/$name.vsock
if [ "$ns" = - ]; then pre=""; else pre="ip netns exec $ns"; fi
setsid $pre firecracker --api-sock /run/lab/$name.sock --config-file /run/lab/$name.json </dev/null >/run/lab/$name.log 2>&1 &
echo $! > /run/lab/$name.pid
for i in $(seq 1 300); do [ "$(vx.sh $name "echo ready" 2>/dev/null)" = ready ] && { echo "$name up, pid $(cat /run/lab/$name.pid)"; exit 0; }; sleep 0.1; done
echo "$name: agent not reachable"; tail -5 /run/lab/$name.log; exit 1
```

```
#!/usr/bin/python3
# vx.sh NAME 'shell command': runs the command in VM NAME through its vsock
# agent (socat on guest port 5000, behind Firecracker's Unix socket) and
# prints the output. The socket stays open until the guest's shell exits:
# Firecracker resets the connection when the Host side half-closes it.
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(900)
s.connect(f"/run/lab/{sys.argv[1]}.vsock")
s.sendall(b"CONNECT 5000\n")
line = b""
while not line.endswith(b"\n"):
    c = s.recv(1)
    if not c:
        sys.exit("no answer to CONNECT")
    line += c
if not line.startswith(b"OK "):
    sys.exit("CONNECT: " + line.decode())
s.sendall((sys.argv[2] + "\nexit\n").encode())
while True:
    d = s.recv(65536)
    if not d:
        break
    sys.stdout.buffer.write(d)
    sys.stdout.flush()
```

The first version of `vx.sh` used `socat` on the Host, which half-closes
the socket when its input ends. The guest's `socat` then failed with
`write(6, ..., 6): Broken pipe` and no output came back. Keeping the Host
side open until the guest closes fixed it. The agent protocol in
`router-vm.md` section 6 should not rely on a half-close. I saw this
behaviour and did not read Firecracker's code for its cause.

```
#!/bin/bash
# fcstop.sh NAME: kills the VM's Firecracker.
p=$(cat /run/lab/$1.pid 2>/dev/null) && kill -9 $p 2>/dev/null; sleep 0.2; echo "$1 stopped"
```

```
#!/bin/bash
# join.sh NS TAP_A TAP_B: the two matchall + mirred rules of router-vm.md
# section 5.1, in namespace NS ("-" = root).
set -eu
if [ "$1" = - ]; then t="tc"; else t="tc -n $1"; fi
for p in "$2 $3" "$3 $2"; do set -- $p
  $t qdisc replace dev $1 clsact
  $t filter replace dev $1 ingress pref 10 matchall action mirred egress redirect dev $2
done
```

```
#!/bin/bash
# unjoin.sh NS TAP_A TAP_B: removes the rules of join.sh.
if [ "$1" = - ]; then t="tc"; else t="tc -n $1"; fi
$t qdisc del dev $2 clsact; $t qdisc del dev $3 clsact
```

The router VM, its TAPs and the uplink steering of `router-vm.md`
section 4.2. The uplink of the lab VM is `eth0`, so it ran as
`UP=eth0 router-up.sh`.

```
#!/bin/bash
# router-up.sh: layout B on the lab host. Starts the router VM in the root
# namespace with tap-rup (uplink) and tap-r1..tap-r14 (guest slots), then
# steers the router's MAC on the uplink with tc. Run as root.
set -eu
UP=${UP:-ens18}; RMAC=02:fe:00:00:00:01
sysctl -qw net.ipv6.conf.default.disable_ipv6=1   # new TAPs get no IPv6
for t in tap-rup $(seq -f tap-r%g 1 14); do
  ip link show $t >/dev/null 2>&1 || ip tuntap add dev $t mode tap
  sysctl -qw net.ipv6.conf.$t.disable_ipv6=1
done
nets="tap-rup:$RMAC $(for n in $(seq 1 14); do printf 'tap-r%d:06:00:0a:c8:%02x:01 ' $n $n; done)"
fcvm.sh router - 2 512 "" $nets
for t in tap-rup $(seq -f tap-r%g 1 14); do ip link set $t up; done
# Uplink: frames for the router's MAC go to the router only; broadcast and
# multicast go to the router and also to the Host.
ip link set $UP promisc on
tc qdisc replace dev $UP clsact
tc filter replace dev $UP ingress pref 10 protocol all flower dst_mac $RMAC action mirred egress redirect dev tap-rup
tc filter replace dev $UP ingress pref 20 protocol all flower dst_mac 01:00:00:00:00:00/01:00:00:00:00:00 action mirred egress mirror dev tap-rup
# The router may send to the LAN only with its own MAC.
tc qdisc replace dev tap-rup clsact
tc filter replace dev tap-rup ingress pref 10 protocol all flower src_mac $RMAC action mirred egress redirect dev $UP
tc filter replace dev tap-rup ingress pref 20 protocol all matchall action drop
```

The configuration the "agent" applies inside the router VM. It is printed
on the Host and run in the router with
`vx.sh router "$(router-conf.sh "$(seq -s ' ' 1 14)" 192.168.0.254)"`.
The second argument is a lab exception: the iperf3 server on the LAN may
be reached, although the private-address drop of ADR 0013 would drop it.

```
#!/bin/bash
# router-conf.sh "SLOTS" [IPERF_SERVER]: prints a shell script that configures
# the router VM. SLOTS lists the guest slots, such as "1 2 3"; slot N is
# the router's ethN, 10.200.N.1/30, and the guest 10.200.N.2 with MAC
# 06:00:0a:c8:0N:02. eth0 is the uplink and gets a DHCP lease.
slots=$1; iperf=${2:-}
cat <<X
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.disable_ipv6=1 net.ipv4.conf.all.rp_filter=1
ip link set eth0 up
pgrep -f "udhcpc -i eth0" >/dev/null || busybox udhcpc -i eth0 -b -s /usr/local/bin/udhcpc.sh >/run/udhcpc.log 2>&1
X
for n in $slots; do echo "ip addr replace 10.200.$n.1/30 dev eth$n; ip link set eth$n up"; done
echo "cat > /run/fenice.nft <<'NFT'"
echo "flush ruleset"
echo "table inet fenice {"
echo "  map vm_src { type ifname . ether_addr . ipv4_addr : verdict; elements = {"
for n in $slots; do printf '      "eth%d" . 06:00:0a:c8:%02x:02 . 10.200.%d.2 : accept,\n' $n $n $n; done
echo "  } }"
cat <<'X'
  chain antispoof {
    type filter hook prerouting priority -450; policy accept;
    iifname { "lo", "eth0" } accept
    meta protocol arp accept
    meta protocol ip iifname . ether saddr . ip saddr vmap @vm_src
    counter name spoof drop
  }
  counter spoof { }
  chain input {
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    ct state established,related accept
    iifname "eth0" udp sport 67 udp dport 68 accept
    iifname != "eth0" icmp type echo-request accept
    iifname != "eth0" tcp dport 5201 accept
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
X
[ -n "$iperf" ] && echo "    iifname != \"eth0\" oifname \"eth0\" ip daddr $iperf accept"
cat <<'X'
    iifname != "eth0" oifname "eth0" ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16 } counter drop
    iifname != "eth0" oifname "eth0" accept
  }
  chain postrouting {
    type nat hook postrouting priority srcnat;
    oifname "eth0" masquerade
  }
}
NFT
nft -f /run/fenice.nft && echo nft-loaded
X
```

```
#!/bin/sh
# udhcpc.sh: busybox udhcpc script for the router VM's uplink (in the disk image).
case "$1" in
deconfig) ip addr flush dev "$interface"; ip link set "$interface" up ;;
bound|renew)
  ip addr replace "$ip/${mask:-24}" dev "$interface"
  for r in $router; do ip route replace default via "$r" dev "$interface"; break; done
  echo "$1 $ip/$mask router $router dns $dns" ;;
esac
```

A guest, in its own namespace, as `router-vm.md` section 5.1 proposes:

```
#!/bin/bash
# guest-up.sh N: starts guest gN in its own namespace vm-N with tap-gN, moves
# the router's slot TAP tap-rN (already open by the router's Firecracker)
# from the root namespace into vm-N, and joins the two with join.sh.
# With MOVE_GUEST=1 the guest's Firecracker starts in the root namespace
# and tap-gN is moved into vm-N after Firecracker opened it.
set -eu
n=$1; ns=vm-$n; mac=$(printf '06:00:0a:c8:%02x:02' $n)
ip netns list | grep -qw $ns || { ip netns add $ns; ip netns exec $ns sysctl -qw net.ipv6.conf.default.disable_ipv6=1 net.ipv6.conf.all.disable_ipv6=1; ip -n $ns link set lo up; }
args="ip=10.200.$n.2::10.200.$n.1:255.255.255.252:g$n:eth0:off:1.1.1.1"
if [ "${MOVE_GUEST:-0}" = 1 ]; then
  ip tuntap add dev tap-g$n mode tap; sysctl -qw net.ipv6.conf.tap-g$n.disable_ipv6=1
  fcvm.sh g$n - 1 256 "$args" tap-g$n:$mac
  ip link set tap-g$n netns $ns
else
  ip -n $ns tuntap add dev tap-g$n mode tap
  fcvm.sh g$n $ns 1 256 "$args" tap-g$n:$mac
fi
ip link show tap-r$n >/dev/null 2>&1 && ip link set tap-r$n netns $ns
ip -n $ns link set tap-g$n up; ip -n $ns link set tap-r$n up
join.sh $ns tap-g$n tap-r$n
echo "g$n joined to router slot $n in $ns"
```

And the other direction, which experiment 7 shows is the better one:

```
#!/bin/bash
# guest-up-fabric.sh N: the other direction of guest-up.sh. Guest gN's
# Firecracker runs in its own namespace vm-N and opens tap-gN there; then
# the Host moves tap-gN into the root namespace, where the router's
# Firecracker and all its TAPs stay, and joins tap-gN to tap-rN.
set -eu
n=$1; ns=vm-$n; mac=$(printf '06:00:0a:c8:%02x:02' $n)
ip netns list | grep -qw $ns || { ip netns add $ns; ip netns exec $ns sysctl -qw net.ipv6.conf.default.disable_ipv6=1 net.ipv6.conf.all.disable_ipv6=1; }
ip -n $ns tuntap add dev tap-g$n mode tap
fcvm.sh g$n $ns 1 256 "ip=10.200.$n.2::10.200.$n.1:255.255.255.252:g$n:eth0:off:1.1.1.1" tap-g$n:$mac
ip -n $ns link set tap-g$n netns 1
sysctl -qw net.ipv6.conf.tap-g$n.disable_ipv6=1
ip link set tap-g$n up; ip link set tap-r$n up
join.sh - tap-g$n tap-r$n
echo "g$n (Firecracker in $ns) joined to router slot $n in the root namespace"
```

Addresses: guest slot N is `10.200.N.2/30` with MAC `06:00:0a:c8:NN:02`
(NN is N in hex); the router's side is `10.200.N.1` on its `ethN`. The
router's uplink MAC is `02:fe:00:00:00:01`.

## 1. Layout B end to end

```
# UP=eth0 router-up.sh
router up, pid 5359
# vx.sh router "$(router-conf.sh "$(seq -s ' ' 1 14)" 192.168.0.254)"; sleep 4
nft-loaded
# vx.sh router "cat /run/udhcpc.log; ip -br addr; ip route; ping -c2 -W2 1.1.1.1"
udhcpc: started, v1.37.0
udhcpc: broadcasting discover
udhcpc: broadcasting discover
udhcpc: broadcasting select for 192.168.0.246, server 192.168.0.1
udhcpc: lease of 192.168.0.246 obtained from 192.168.0.1, lease time 86400
bound 192.168.0.246/24 router 192.168.0.1 dns 192.168.0.1
lo               UNKNOWN        127.0.0.1/8
eth0             UP             192.168.0.246/24
eth1             UP             10.200.1.1/30
eth2             UP             10.200.2.1/30
...
eth14            UP             10.200.14.1/30
default via 192.168.0.1 dev eth0
...
64 bytes from 1.1.1.1: icmp_seq=1 ttl=55 time=21.9 ms
64 bytes from 1.1.1.1: icmp_seq=2 ttl=55 time=21.8 ms
```

The home router gave the router VM's own MAC its own lease. The Proxmox
bridge passed the second MAC with no change on the Proxmox side.

Two guests, each in its own namespace, each joined to one router slot:

```
# guest-up.sh 1 && guest-up.sh 2
g1 up, pid 5448
g1 joined to router slot 1 in vm-1
g2 up, pid 5500
g2 joined to router slot 2 in vm-2
# ip -n vm-1 -br link
lo               UNKNOWN        00:00:00:00:00:00 <LOOPBACK,UP,LOWER_UP>
tap-g1           UP             32:4f:80:13:21:fc <BROADCAST,MULTICAST,UP,LOWER_UP>
tap-r1           UP             c6:db:dc:ec:96:be <BROADCAST,MULTICAST,UP,LOWER_UP>
# vx.sh g1 "ip -br addr; cat /etc/resolv.conf; ping -c3 -W2 10.200.1.1; ping -c3 -W2 1.1.1.1; curl ... https://example.com"
eth0             UP             10.200.1.2/30 fe80::400:aff:fec8:102/64
#MANUAL
nameserver 1.1.1.1
rtt min/avg/max/mdev = 1.264/1.845/2.203/0.414 ms         (10.200.1.1, the router)
rtt min/avg/max/mdev = 22.429/23.514/24.102/0.768 ms      (1.1.1.1)
curl https://example.com -> 200 from 104.20.23.154
# vx.sh g2 "ping -c2 -W2 1.1.1.1 | tail -2; curl ... https://www.debian.org"
rtt min/avg/max/mdev = 22.277/22.773/23.270/0.496 ms
curl https://www.debian.org -> 200
```

The router VM's conntrack holds the guests' flows, NATed to its own LAN
address:

```
# vx.sh router "conntrack -L"
tcp      6 110 TIME_WAIT src=10.200.1.2 dst=104.20.23.154 sport=56284 dport=443 src=104.20.23.154 dst=192.168.0.246 sport=443 dport=56284 [ASSURED] mark=0 use=1
icmp     1 5 src=10.200.2.2 dst=1.1.1.1 type=8 code=0 id=586 src=1.1.1.1 dst=192.168.0.246 type=0 code=0 id=586 mark=0 use=1
udp      17 20 src=10.200.1.2 dst=1.1.1.1 sport=51207 dport=53 src=1.1.1.1 dst=192.168.0.246 sport=53 dport=51207 mark=0 use=1
...
conntrack v1.4.8 (conntrack-tools): 10 flow entries have been shown.
```

The Host, at the same time:

```
# cat /proc/sys/net/netfilter/nf_conntrack_count
cat: /proc/sys/net/netfilter/nf_conntrack_count: No such file or directory
# ip -n vm-1 addr show | grep inet
    inet 127.0.0.1/8 scope host lo
```

No guest packet reaches an IP stack in the guests' namespaces. `nstat`
was reset in `vm-1` and `vm-2`, the guest made traffic, and the counters
stayed at zero; the tc counters show where the frames went:

```
# for ns in vm-1 vm-2; do ip netns exec $ns nstat -n; done
# vx.sh g1 "curl https://example.com; ping 192.168.0.245; ping 192.168.0.254; ping 10.200.2.2; ping 10.200.2.1"
200
2 packets transmitted, 0 received, 100% packet loss      (192.168.0.245, the lab Host)
2 packets transmitted, 2 received, 0% packet loss        (192.168.0.254, the iperf3 exception)
2 packets transmitted, 0 received, 100% packet loss      (10.200.2.2, the other guest)
2 packets transmitted, 2 received, 0% packet loss        (10.200.2.1, the router's slot 2)
# vx.sh g2 "ping -c2 -W1 10.200.1.2"
2 packets transmitted, 0 received, 100% packet loss
# ip netns exec vm-1 nstat -a | grep -v " 0 "
#kernel
# ip netns exec vm-2 nstat -a | grep -v " 0 "
#kernel
# tc -n vm-1 -s filter show dev tap-g1 ingress
	action order 1: mirred (Egress Redirect to device tap-r1) stolen
	Sent 6978 bytes 50 pkt (dropped 0, overlimits 0 requeues 0)
# tc -n vm-1 -s filter show dev tap-r1 ingress
	action order 1: mirred (Egress Redirect to device tap-g1) stolen
	Sent 15439 bytes 36 pkt (dropped 0, overlimits 0 requeues 0)
```

Later, during experiment 5, `nf_conntrack` was loaded on the Host for the
baseline guest. Even then, the guests behind the router VM made no Host
entry:

```
# conntrack -F; cat /proc/sys/net/netfilter/nf_conntrack_count
2
# vx.sh g5 "curl https://example.com; ping -c3 1.1.1.1; iperf3 -c 192.168.0.254 -t 2"
g5 curl 200
[  5]   0.00-2.00   sec  1.54 GBytes  6.62 Gbits/sec                  receiver
# vx.sh g21 "curl https://example.com"
g21 curl 200
# cat /proc/sys/net/netfilter/nf_conntrack_count
4
# conntrack -L | grep -E "10\.200\.|192\.168\.86\.246" || echo "no host entry for 10.200.x or the router 192.168.0.246"
no host entry for 10.200.x or the router 192.168.0.246
# conntrack -L | awk '{print $1, $4, $5, $6}'
udp src=192.168.0.237 dst=192.168.0.255 sport=34862
udp src=192.168.0.237 dst=192.168.0.255 sport=48403
tcp ESTABLISHED src=192.168.0.245 dst=192.168.0.199
udp src=0.0.0.0 dst=255.255.255.255 sport=68
# vx.sh router "conntrack -L | grep -cE 'src=10.200.(5|21).2'"
9
```

The four Host entries are LAN broadcasts from other devices (which the
uplink rule copies to the router and also passes to the Host), and the
lab's own SSH session.

The router VM and the lab Host cannot reach each other over the LAN:

```
# vx.sh router "ping -c2 -W1 192.168.0.245; ping -c2 -W1 192.168.0.254; arping -c2 -w2 -I eth0 192.168.0.245"
2 packets transmitted, 0 received, 100% packet loss      (the lab Host)
2 packets transmitted, 2 received, 0% packet loss        (the Proxmox host)
Sent 2 probes (2 broadcast(s))
Received 0 response(s)
# ping -c2 -W1 192.168.0.246      (on the lab Host)
2 packets transmitted, 0 received, 100% packet loss
```

The router's frames leave through the Host's uplink, and the Proxmox
bridge does not send a frame back out of the port it came in on. On
fenice's Board the home switch behaves the same way. So the Host and
the router VM can only talk over vsock.

**Verdict: confirmed.** Layout B works on Firecracker 1.18 with MMIO
only. The router VM gets its own MAC and its own DHCP lease, NATs the
guests, and holds their conntrack entries. The Host needs no
`nf_conntrack`, has no address in the guests' namespaces, and creates no
conntrack entry for guest traffic even when the module is loaded. New:
the router VM cannot reach the Host's LAN address, and the reverse. Also
new, and a point for the ruleset: the router's `input` chain above lets
a guest ping the router's address of another slot (10.200.2.1). The real
ruleset should accept only the guest's own gateway address on each link.

## 2. The device limit

```
#!/bin/bash
# devlimit.sh N: starts a throwaway VM "dl" with a block disk, vsock and N
# network interfaces (TAPs dl0..dlN-1, root namespace) and reports what the
# guest sees.
n=$1
for i in $(seq 0 $((n-1))); do ip link show dl$i >/dev/null 2>&1 || ip tuntap add dev dl$i mode tap; done
nets=$(for i in $(seq 0 $((n-1))); do printf 'dl%d:06:00:00:00:00:%02x ' $i $i; done)
fcstop.sh dl >/dev/null; rm -f /var/lib/lab/dl.ext4
if fcvm.sh dl - 1 256 "" $nets >/tmp/dl.out 2>&1; then
  echo "N=$n: started; guest sees $(vx.sh dl 'ls /sys/class/net | grep -c eth') eth devices, $(vx.sh dl 'ls /dev/vsock >/dev/null && echo vsock'), $(vx.sh dl 'ls /sys/block | grep vd')"
else
  echo "N=$n: failed"; grep -iE "error|fail" /run/lab/dl.log | head -3
fi
fcstop.sh dl >/dev/null
```

```
# for n in 1 14 15 16 17; do devlimit.sh $n; done
N=1: started; guest sees 1 eth devices, vsock, vda
N=14: started; guest sees 14 eth devices, vsock, vda
N=15: started; guest sees 15 eth devices, vsock, vda
N=16: failed
... RunWithApiError error: Failed to build MicroVM from Json: Could not Start MicroVM from one single json: Could not attach device: Error while registering ACPI with KVM: VMClock: Could not allocate GSI: The requested resource is not available.
N=17: failed
... Could not attach device: Error while registering ACPI with KVM: VMGenID: Could not allocate GSI: The requested resource is not available.
```

The same JSON as `N=16` without the vsock device (disk + 16 network
interfaces) booted, and the guest reached `labinit`:

```
# jq -c '[(."network-interfaces"|length), has("vsock"), (.drives|length)]' dl16.json
[16,false,1]
# timeout 6 firecracker --api-sock dl16.sock --config-file dl16.json > dl16.log; grep -E "GSI|exiting|Run /sbin" dl16.log
[    0.039328] IOAPIC[0]: apic_id 0, version 17, address 0xfec00000, GSI 0-23
[    2.056148] Run /sbin/labinit as init process
```

**Verdict: confirmed.** A VM on Firecracker 1.18 with MMIO gets 17
virtio devices in total, of any type. The failure comes when the next ACPI
device (VMClock, then VMGenID) cannot get an interrupt line, so it is
reported at boot, not at `PUT /network-interfaces`. For the router VM:

| Router root file system | Devices left for network | Guest slots |
|---|---|---|
| block disk + vsock | 15 | 14 (one is the uplink) |
| initrd + vsock | 16 | 15 |

The lab used a disk, so it had 14 slots.

## 3. Late attach

The router had run for two minutes with slot 3 open and unused. Guest
`g1` pinged 1.1.1.1 five times a second while `g3` was started and joined:

```
# vx.sh router "cat /proc/uptime; ip -s -br link show eth3"
117.94 233.64
eth3             UP             06:00:0a:c8:03:01 <BROADCAST,MULTICAST,UP,LOWER_UP>
# vx.sh g1 "nohup ping -i 0.2 -c 150 1.1.1.1 > /tmp/ping.log 2>&1 &"
# t0=$(date +%s.%N); guest-up.sh 3; t1=$(date +%s.%N)
g3 up, pid 5624
g3 joined to router slot 3 in vm-3
# vx.sh g3 "ping -c3 -W2 1.1.1.1 | tail -2; curl ... https://example.com"
3 packets transmitted, 3 received, 0% packet loss, time 2004ms
curl https://example.com -> 200
guest-up.sh 3 took 3.223636579 s
# vx.sh g1 "tail -3 /tmp/ping.log"
150 packets transmitted, 150 received, 0% packet loss, time 29986ms
# vx.sh router "cat /proc/uptime; conntrack -L | grep 10.200.3.2"
150.64 298.61
icmp     1 3 src=10.200.3.2 dst=1.1.1.1 type=8 code=0 id=587 src=1.1.1.1 dst=192.168.0.246 ...
tcp      6 93 TIME_WAIT src=10.200.3.2 dst=172.66.147.243 sport=37080 dport=443 ...
# ps -o pid,etime,cmd -p 5359
   5359       02:32 firecracker --api-sock /run/lab/router.sock --config-file /run/lab/router.json
```

**Verdict: confirmed.** The new guest reached the internet 3.2 s after
the start (most of it is the guest's boot). The router's Firecracker kept
its pid and its uptime, and the running guest lost no packet. The router
side needs no change: the slot's address and the anti-spoof element were
loaded at the router's start. A slot can also be used again after its
guest is deleted, if the Host first moves the router's TAP back out of
the guest's namespace:

```
# fcstop.sh g3; unjoin.sh vm-3 tap-g3 tap-r3; ip -n vm-3 link set tap-r3 netns 1; ip netns del vm-3
# guest-up.sh 3; vx.sh g3 "ping -c2 -W2 1.1.1.1 | tail -2"
g3 joined to router slot 3 in vm-3
2 packets transmitted, 2 received, 0% packet loss, time 1001ms
```

## 4. A TAP moved to another namespace after Firecracker opened it

The router's TAPs: the router's Firecracker runs in the root namespace
and opened `tap-r1` there. `guest-up.sh` then moved `tap-r1` into `vm-1`.
Experiment 1 already ran over the moved TAP:

```
# readlink /proc/5359/ns/net /proc/1/ns/net
net:[4026531833]
net:[4026531833]
# ip -br link show tap-r1
Device "tap-r1" does not exist.
# ip -n vm-1 -br link show tap-r1
tap-r1           UP             c6:db:dc:ec:96:be <BROADCAST,MULTICAST,UP,LOWER_UP>
# ls -l /proc/5359/fd | grep -c tun
15
```

A guest's TAP: `g4`'s Firecracker runs in the root namespace and opened
`tap-g4` there; then the Host moved `tap-g4` into `vm-4`:

```
# MOVE_GUEST=1 guest-up.sh 4
g4 up, pid 5706
g4 joined to router slot 4 in vm-4
# readlink /proc/5706/ns/net; ip -br link show tap-g4; ip -n vm-4 -br link
net:[4026531833]
Device "tap-g4" does not exist.
lo               UNKNOWN        00:00:00:00:00:00 <LOOPBACK,UP,LOWER_UP>
tap-r4           UP             7e:7d:7c:ef:48:5e <BROADCAST,MULTICAST,UP,LOWER_UP>
tap-g4           UP             46:10:02:b5:ec:fe <BROADCAST,MULTICAST,UP,LOWER_UP>
# vx.sh g4 "ping -c3 -W2 1.1.1.1 | tail -2; curl ... https://example.com"
3 packets transmitted, 3 received, 0% packet loss, time 2004ms
curl https://example.com -> 200
# grep "Failed to write" /run/lab/g4.log      (the first three lines)
2026-12-17T21:43:57.007379538 [anonymous-instance:main] Failed to write to tap: Os { code: 5, kind: Uncategorized, message: "I/O error" }
2026-12-17T21:43:57.339812638 [anonymous-instance:main] Failed to write to tap: Os { code: 5, kind: Uncategorized, message: "I/O error" }
2026-12-17T21:43:57.500046534 [anonymous-instance:main] Failed to write to tap: Os { code: 5, kind: Uncategorized, message: "I/O error" }
```

A moved device is set down, so it must be set up again in its new
namespace. Until then Firecracker's writes fail with `EIO`; Firecracker
logs them, drops the frames and goes on. The three `EIO` lines are from
the second in which `guest-up.sh` moved the TAP and set it up again. The
router's log has no `Failed to write` line at all.

Deleting a namespace that holds TAPs:

```
# ip netns del vm-4; sleep 1
# ip -br link | grep -E "tap-.4|dev[0-9]"
(nothing)
# vx.sh g4 "ping -c2 -W1 1.1.1.1 | tail -2"
2 packets transmitted, 0 received, 100% packet loss, time 1007ms
# ls -l /proc/5706/fd | grep tun
lrwx------ 1 root root 64 Dec 17 21:44 18 -> /dev/net/tun
# ls -l /proc/5359/fd | grep -c tun          (the router)
15
# vx.sh router "ip -br link show eth4"
eth4             UP             06:00:0a:c8:04:01 <BROADCAST,MULTICAST,UP,LOWER_UP>
```

Both TAPs are gone, not moved back to the root namespace. Linux 6.18.67
`net/core/dev.c` lines 13082 to 13084, in the code that pushes devices
to the root namespace when a namespace dies:

```
		/* Leave virtual devices for the generic cleanup */
		if (dev->rtnl_link_ops && !dev->rtnl_link_ops->netns_refund)
			continue;
```

A TUN device has `rtnl_link_ops` and no `netns_refund`, so it is left
for the generic cleanup, which deletes it. Both Firecrackers still hold
an open `/dev/net/tun` that is attached to nothing; `g4`'s later writes
fail with `EBADFD`:

```
2026-12-17T21:44:07.692988460 [anonymous-instance:main] Failed to write to tap: Os { code: 77, kind: Uncategorized, message: "File descriptor in bad state" }
(5 such lines until 21:45:08)
```

The router's `eth4` still looks up from inside. Router slot 4 cannot be
used again until the router VM restarts.

tc rules and namespaces:

```
# ip -n vm-5 tuntap add dev tapx mode tap; tc -n vm-5 qdisc add dev tapx clsact
# tc -n vm-5 filter add dev tapx ingress matchall action mirred egress redirect dev tap-r14; echo exit=$?
Cannot find device "tap-r14"
bad action parsing
parse_action: bad value (5:mirred)!
Illegal "action"
exit=1
# ip -n vm-5 link set dev tapx netns 1; tc qdisc replace dev tapx clsact
# tc filter add dev tapx ingress matchall action mirred egress redirect dev tap-r13
# tc filter show dev tapx ingress | grep mirred
	action order 1: mirred (Egress Redirect to device tap-r13) stolen
# ip link set dev tapx netns vm-5; tc -n vm-5 qdisc show dev tapx; tc -n vm-5 filter show dev tapx ingress
(nothing)
```

**Verdict: confirmed, with three new rules.** Firecracker keeps working
when its TAP moves to another namespace after it opened it, for the
router's TAP and for a guest's TAP. The rules for `feniced`:

1. Set the TAP up again after the move.
2. Add the `mirred` rules after the move. Both TAPs must be in the same
   namespace when the rule is added, and moving a device drops its
   `clsact` qdisc and every filter on it.
3. Never delete a namespace while a router TAP is inside it. The TAP is
   destroyed, and the router slot is dead until the router VM restarts.
   Move the router's TAP out first (section 3 shows this works).

## 5. GSO, checksums and cost

Offloads, as Firecracker 1.18 negotiates them:

```
# vx.sh g5 "ethtool -k eth0"                 (guest)
tx-checksumming: on
tcp-segmentation-offload: on
generic-segmentation-offload: on
tx-udp-segmentation: off [fixed]
# vx.sh router "ethtool -k eth5"             (router, guest slot 5)
rx-checksumming: on [fixed]
tx-checksumming: on
tcp-segmentation-offload: on
generic-receive-offload: on
# ethtool -k tap-g5; ethtool -k tap-r5       (Host, both the same)
tx-checksumming: on
tcp-segmentation-offload: on
generic-segmentation-offload: on
```

Frame sizes (the last field of `tcpdump`, count first) during an iperf3
TCP upload from `g5` to the LAN server, at three points of the path:

```
# timeout 2 tcpdump -ni tap-g5 -c 2000 tcp and dst port 5201      (Host: the guest's TAP)
   1920 65160
     21 10528
     10 5792
      9 4736
      8 1448
# vx.sh router "tcpdump -ni eth5 ..."                             (router: guest slot 5)
   1891 65160
     10 10528
      7 4344
      7 1448
# timeout 3 tcpdump -ni eth0 ether src 02:fe:00:00:00:01 and ...  (Host: the uplink, after the router's NAT)
   2840 65160
     30 10528
     15 5792
     14 1448
```

The baseline guest `gb` uses today's ADR 0013 path:

```
#!/bin/bash
# baseline-up.sh: guest "gb" on today's ADR 0013 path. tap0 in namespace
# vm-b with the gateway address, a veth to the root namespace, and the
# root namespace routes, filters and NATs with nftables and conntrack.
set -eu
ip netns add vm-b; ip netns exec vm-b sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1 net.ipv4.ip_forward=1
ip -n vm-b link set lo up
ip -n vm-b tuntap add dev tap0 mode tap
ip -n vm-b addr add 10.210.0.1/30 dev tap0; ip -n vm-b link set tap0 up
ip link add vf-b type veth peer name up0 netns vm-b
ip addr add 10.211.0.0/31 dev vf-b; ip link set vf-b up
ip -n vm-b addr add 10.211.0.1/31 dev up0; ip -n vm-b link set up0 up
ip -n vm-b route add default via 10.211.0.0
ip route add 10.210.0.0/30 via 10.211.0.1
sysctl -qw net.ipv4.ip_forward=1
nft -f - <<'NFT'
table inet fenice {
  chain antispoof {
    type filter hook prerouting priority -450; policy accept;
    iifname "vf-b" ip saddr != 10.210.0.2 counter drop
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
    iifname "vf-b" oifname "eth0" ip daddr 192.168.0.254 accept
    iifname "vf-b" oifname "eth0" ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16 } drop
    iifname "vf-b" oifname "eth0" accept
  }
  chain postrouting {
    type nat hook postrouting priority srcnat;
    oifname "eth0" ip saddr 10.210.0.0/30 masquerade
  }
}
NFT
fcvm.sh gb vm-b 1 256 "ip=10.210.0.2::10.210.0.1:255.255.255.252:gb:eth0:off:1.1.1.1" tap0:06:00:0a:d2:00:02
```

```
#!/bin/bash
# perf.sh GUEST GATEWAY "PIDS": latency and throughput from GUEST to the
# iperf3 server 192.168.0.254, with the CPU time of the given Firecracker
# pids and of the whole lab host.
g=$1 gw=$2 pids=$3 srv=192.168.0.254
cpu() { for p in $pids; do awk '{print $14+$15}' /proc/$p/stat; done | paste -sd' '; }
host() { awk '/^cpu /{print $2+$3+$4+$6+$7+$8}' /proc/stat; }
echo "ping gateway: $(vx.sh $g "ping -c 200 -i 0.02 -q $gw" | tail -1)"
echo "ping server:  $(vx.sh $g "ping -c 200 -i 0.02 -q $srv" | tail -1)"
for t in "-t 15" "-t 15 -R" "-t 10 -u -b 1G -l 1400" "-t 10 -u -b 1G -l 1400 -R"; do
  a=$(cpu); h=$(host)
  r=$(vx.sh $g "iperf3 -c $srv $t -J" | jq -r '.end | if .sum_sent then "\(.sum_sent.bits_per_second/1e6|floor) Mbit/s sent, \(.sum_received.bits_per_second/1e6|floor) Mbit/s received, retr \(.sum_sent.retransmits)" else "\(.sum.bits_per_second/1e6|floor) Mbit/s, lost \(.sum.lost_percent|.*100|floor/100) %" end')
  b=$(cpu); h2=$(host)
  echo "iperf3 $t: $r | Firecracker CPU s: [$a] -> [$b] | host CPU s: $(( (h2-h)/100 ))"
done
```

A mistake in the script's label: the "Firecracker CPU s" values are
`utime + stime` from `/proc/<pid>/stat`, in clock ticks of 1/100 s, not
seconds. The "host CPU s" value is in seconds (all four CPUs together).

`g5` is behind the router VM (its TAP is in the root namespace with the
router's TAPs, see experiment 7); `gb` is on the ADR 0013 path. Both have
1 vCPU and 256 MB. The router VM has 2 vCPUs and 512 MB. Two rounds,
`g5` then `gb`, one after the other:

```
=== round 1: g5 through the router VM (pids g5, router)
ping gateway: rtt min/avg/max/mdev = 0.825/2.174/2.683/0.261 ms
ping server:  rtt min/avg/max/mdev = 1.385/3.442/4.595/0.423 ms
iperf3 -t 15: 6398 Mbit/s sent, 6398 Mbit/s received, retr 0 | Firecracker CPU s: [1757 2652] -> [3041 4902] | host CPU s: 37
iperf3 -t 15 -R: 4186 Mbit/s sent, 4185 Mbit/s received, retr 0 | Firecracker CPU s: [3041 4902] -> [4259 6958] | host CPU s: 35
iperf3 -t 10 -u -b 1G -l 1400: 999 Mbit/s sent, 937 Mbit/s received, retr null | Firecracker CPU s: [4259 6958] -> [5522 8667] | host CPU s: 30
iperf3 -t 10 -u -b 1G -l 1400 -R: 999 Mbit/s sent, 424 Mbit/s received, retr null | Firecracker CPU s: [5522 8667] -> [6657 10294] | host CPU s: 28
=== round 1: gb on the ADR 0013 path (pid gb)
ping gateway: rtt min/avg/max/mdev = 0.302/0.993/1.527/0.173 ms
ping server:  rtt min/avg/max/mdev = 0.632/1.423/1.917/0.172 ms
iperf3 -t 15: 12499 Mbit/s sent, 12499 Mbit/s received, retr 0 | Firecracker CPU s: [352] -> [2360] | host CPU s: 21
iperf3 -t 15 -R: 7535 Mbit/s sent, 7533 Mbit/s received, retr 0 | Firecracker CPU s: [2360] -> [4232] | host CPU s: 21
iperf3 -t 10 -u -b 1G -l 1400: 999 Mbit/s sent, 999 Mbit/s received, retr null | Firecracker CPU s: [4232] -> [5475] | host CPU s: 12
iperf3 -t 10 -u -b 1G -l 1400 -R: 999 Mbit/s sent, 348 Mbit/s received, retr null | Firecracker CPU s: [5475] -> [6766] | host CPU s: 13
=== round 2: g5 through the router VM (pids g5, router)
ping gateway: rtt min/avg/max/mdev = 0.730/2.057/3.067/0.291 ms
ping server:  rtt min/avg/max/mdev = 1.100/3.164/4.175/0.879 ms
iperf3 -t 15: 6418 Mbit/s sent, 6418 Mbit/s received, retr 0 | Firecracker CPU s: [6767 10408] -> [8063 12661] | host CPU s: 37
iperf3 -t 15 -R: 4385 Mbit/s sent, 4383 Mbit/s received, retr 0 | Firecracker CPU s: [8063 12661] -> [9316 14747] | host CPU s: 35
iperf3 -t 10 -u -b 1G -l 1400: 999 Mbit/s sent, 981 Mbit/s received, retr null | Firecracker CPU s: [9316 14747] -> [10596 16485] | host CPU s: 30
iperf3 -t 10 -u -b 1G -l 1400 -R: 999 Mbit/s sent, 702 Mbit/s received, retr null | Firecracker CPU s: [10596 16485] -> [11785 18434] | host CPU s: 31
=== round 2: gb on the ADR 0013 path (pid gb)
ping gateway: rtt min/avg/max/mdev = 0.350/1.010/1.636/0.184 ms
ping server:  rtt min/avg/max/mdev = 0.513/1.458/2.053/0.214 ms
iperf3 -t 15: 12113 Mbit/s sent, 12113 Mbit/s received, retr 0 | Firecracker CPU s: [6863] -> [8761] | host CPU s: 19
iperf3 -t 15 -R: 7452 Mbit/s sent, 7451 Mbit/s received, retr 0 | Firecracker CPU s: [8761] -> [10704] | host CPU s: 21
iperf3 -t 10 -u -b 1G -l 1400: 812 Mbit/s sent, 812 Mbit/s received, retr null | Firecracker CPU s: [10704] -> [11981] | host CPU s: 12
iperf3 -t 10 -u -b 1G -l 1400 -R: 999 Mbit/s sent, 255 Mbit/s received, retr null | Firecracker CPU s: [11981] -> [13275] | host CPU s: 12
```

The same numbers, in seconds of CPU (ticks / 100), averaged over the two
rounds:

| Test | Router VM path | ADR 0013 path | Ratio |
|---|---|---|---|
| ping to the gateway, average | 2.12 ms | 1.00 ms | +1.1 ms |
| ping to the LAN server, average | 3.30 ms | 1.44 ms | +1.9 ms |
| TCP upload, 15 s | 6.41 Gbit/s; guest 12.9 s + router 22.5 s; host 37 s | 12.31 Gbit/s; guest 19.5 s; host 20 s | half the speed, 1.85 times the host CPU: about 3.6 times the CPU per bit |
| TCP download, 15 s | 4.29 Gbit/s; guest 12.4 s + router 20.7 s; host 35 s | 7.49 Gbit/s; guest 19.1 s; host 21 s | about 2.9 times the CPU per bit |
| UDP upload, 1 Gbit/s offered, 10 s | 937 and 981 Mbit/s received; host 30 s | 999 and 812 Mbit/s received (812 was sent: the guest's limit in that round); host 12 s | 2.5 times the host CPU at the same rate |
| UDP download, 1 Gbit/s offered | 424 and 702 Mbit/s received | 348 and 255 Mbit/s received | both lose most packets; the loss is between the Proxmox host and the lab VM, not in the path under test |

**Verdict: confirmed for GSO and checksums, and the cost is now
measured.** A 65160-byte TCP frame from the guest stays one frame across
`tap-g5` -> `mirred` -> `tap-r5` -> the router's forward and NAT ->
`tap-rup` -> `mirred` -> the uplink. The Host segments nothing in this
path; the uplink's own driver does it at the end, as on the ADR 0013 path.
TCP had 0 retransmits in every run, so the checksums stayed right
through the NAT. The cost: in this nested lab, the router VM path gives
about half the TCP throughput and needs 2.5 to 3.6 times the CPU per bit,
and adds about 1.1 ms to a round trip to the gateway and 1.9 ms to a LAN
host. The router's own CPU (17 to 22 s per 15 s test) is about two cores
busy at full speed. Bare metal will be faster for both paths; how much
the ratio changes is not measured. At fenice's uplink speed (1 Gbit/s at
best), 6.4 Gbit/s leaves room, so throughput to the internet does not
change; the CPU and latency costs stay.

## 6. One router TAP for many guests, with a VLAN tag per guest

```
#!/bin/bash
# vlan-guest.sh N [TRUNK]: router-vm.md section 5.2. Starts guest gN (root
# namespace, tap-gN) and joins it to the router's trunk TAP (default
# tap-r14 = the router's eth14) with VLAN id N: the Host pushes the tag on
# the way in and pops it on the way out. The Host needs no 8021q module.
set -eu
n=$1; tr=${2:-tap-r14}; mac=$(printf '06:00:0a:c8:%02x:02' $n)
ip tuntap add dev tap-g$n mode tap; sysctl -qw net.ipv6.conf.tap-g$n.disable_ipv6=1
fcvm.sh g$n - 1 256 "ip=10.200.$n.2::10.200.$n.1:255.255.255.252:g$n:eth0:off:1.1.1.1" tap-g$n:$mac
ip link set tap-g$n up; ip link set $tr up
tc qdisc replace dev tap-g$n clsact
tc filter replace dev tap-g$n ingress pref 10 matchall action vlan push id $n action mirred egress redirect dev $tr
tc qdisc replace dev $tr clsact
tc filter show dev $tr ingress pref 99 | grep -q . || tc filter add dev $tr ingress pref 99 matchall action drop
tc filter add dev $tr ingress pref 10 handle $n protocol 802.1Q flower vlan_id $n action vlan pop action mirred egress redirect dev tap-g$n
# In the router VM: a VLAN device for the guest, and its anti-spoof element.
r=${tr#tap-r}
vx.sh router "ip link add link eth$r name eth$r.$n type vlan id $n 2>/dev/null; ip addr replace 10.200.$n.1/30 dev eth$r.$n; ip link set eth$r up; ip link set eth$r.$n up; nft add element inet fenice vm_src '{ \"eth$r.$n\" . $mac . 10.200.$n.2 : accept }'"
echo "g$n joined to $tr with VLAN $n"
```

The Host first, then two guests on the router's `eth14`:

```
# lsmod | grep -c 8021q; cat /etc/modprobe.d/lab-block.conf; ls /proc/net/vlan
0
install nf_conntrack /bin/false
install 8021q /bin/false
ls: cannot access '/proc/net/vlan': No such file or directory
# vlan-guest.sh 21 && vlan-guest.sh 22
g21 up, pid 5874
g21 joined to tap-r14 with VLAN 21
g22 up, pid 5996
g22 joined to tap-r14 with VLAN 22
# lsmod | grep -E "^(8021q|act_vlan)"
act_vlan               16384  3
# vx.sh g21 "ping -c2 -W2 10.200.21.1; ping -c2 -W2 1.1.1.1; curl ... https://example.com"
2 packets transmitted, 2 received, 0% packet loss, time 1002ms
2 packets transmitted, 2 received, 0% packet loss, time 1002ms
curl https://example.com -> 200
# vx.sh g22 "ping -c2 -W2 1.1.1.1; ping -c2 -W1 10.200.21.2"
2 packets transmitted, 2 received, 0% packet loss, time 1002ms
2 packets transmitted, 0 received, 100% packet loss, time 1006ms
# vx.sh router "ip -br link | grep eth14; conntrack -L | grep 10.200.21"
eth14            UP             06:00:0a:c8:0e:01 <BROADCAST,MULTICAST,UP,LOWER_UP>
eth14.21@eth14   UP             06:00:0a:c8:0e:01 <BROADCAST,MULTICAST,UP,LOWER_UP>
eth14.22@eth14   UP             06:00:0a:c8:0e:01 <BROADCAST,MULTICAST,UP,LOWER_UP>
tcp      6 113 TIME_WAIT src=10.200.21.2 dst=104.20.23.154 sport=39052 dport=443 src=104.20.23.154 dst=192.168.0.246 ...
# tc -s filter show dev tap-r14 ingress
filter protocol 802.1Q pref 10 flower chain 0 handle 0x15
  vlan_id 21
	Sent 7714 bytes 19 pkt (dropped 0, overlimits 0 requeues 0)
filter protocol 802.1Q pref 10 flower chain 0 handle 0x16
  vlan_id 22
	Sent 196 bytes 3 pkt (dropped 0, overlimits 0 requeues 0)
filter protocol all pref 99 matchall chain 0 handle 0x1
	Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0)
```

(The first version of the script added the `pref 99` drop rule with
`replace` every time; the second call failed with `RTNETLINK answers: File
exists`. The script above is the fixed one; `g22` was started again with
it.)

A guest that tags its own frames. `g21` makes a VLAN 22 device, takes
`g22`'s MAC and address, and tries to reach the router's VLAN 22 address;
then it tries an 802.1ad (QinQ) tag:

```
# vx.sh router "nohup timeout 25 tcpdump -nei eth14 -c 40 > /tmp/td.log 2>&1 &"
# vx.sh g21 "ip link add link eth0 name eth0.22 type vlan id 22; ip addr add 10.200.22.2/30 dev eth0.22;
             ip link set eth0.22 address 06:00:0a:c8:16:02; ip link set eth0.22 up;
             ping -c3 -W1 -I eth0.22 10.200.22.1; arping -c2 -w2 -I eth0.22 10.200.22.1
             ip link add link eth0 name eth0.ad type vlan proto 802.1ad id 22; ...; ping -c2 -W1 -I eth0.ad 10.200.23.1"
3 packets transmitted, 0 received, 100% packet loss, time 2036ms
Received 0 response(s)
2 packets transmitted, 0 received, 100% packet loss, time 1010ms
# vx.sh router "cat /tmp/td.log"        (a selection)
21:46:02.123893 06:00:0a:c8:16:02 > ff:ff:ff:ff:ff:ff, ethertype 802.1Q (0x8100), length 50: vlan 21, p 0, ethertype 802.1Q (0x8100), vlan 22, p 0, ethertype ARP (0x0806), Request who-has 10.200.22.1 tell 10.200.22.2, length 28
21:46:07.182892 06:00:0a:c8:15:02 > ff:ff:ff:ff:ff:ff, ethertype 802.1Q (0x8100), length 50: vlan 21, p 0, ethertype 802.1Q-QinQ (0x88a8), vlan 22, p 0, ethertype ARP (0x0806), Request who-has 10.200.23.1 tell 10.200.23.2, length 28
# vx.sh router "ip -s -s link show eth14.21"
    RX errors:  length    crc   frame    fifo overrun otherhost
                     0      0       0       0       0        13
```

How many guests one TAP can carry. 4094 `flower` rules on the trunk, all
at one priority (so `flower` keeps them in one hash table), then pings
from the two real VLAN guests:

```
# vx.sh g21 "ping -c 20 -i 0.2 -q 10.200.21.1 | tail -1"          (2 rules)
rtt min/avg/max/mdev = 0.869/2.384/2.788/0.408 ms
# for v in $(seq 1 4094); do [ $v = 21 ] || [ $v = 22 ] || echo "filter add dev tap-r14 ingress pref 10 handle $v protocol 802.1Q flower vlan_id $v action vlan pop action mirred egress redirect dev tap-g21"; done > /tmp/vlan.batch
# time tc -batch /tmp/vlan.batch
real	0m0.185s
# tc filter show dev tap-r14 ingress | grep -c vlan_id
4094
# vx.sh g21 "ping -c 20 -i 0.2 -q 10.200.21.1 | tail -1"          (4094 rules)
rtt min/avg/max/mdev = 0.913/2.258/2.889/0.467 ms
# vx.sh g22 "ping -c 20 -i 0.2 -q 10.200.22.1 | tail -1"
rtt min/avg/max/mdev = 0.879/2.307/2.761/0.368 ms
```

The router VM's side, 4094 VLAN devices on one interface:

```
# vx.sh router "free -m; ip -batch /tmp/v.batch (4094 x 'link add link eth13 name vN type vlan id N'); ip -br link | grep -c @eth13; free -m"
Mem:             480          37         435           0          18         443
created in 2.721155558
4094
Mem:             480         222         249           0          21         258
```

TCP from a VLAN guest, for comparison with `g5` in experiment 5:

```
# vx.sh g21 "ping -c 200 -i 0.02 -q 192.168.0.254; iperf3 -c 192.168.0.254 -t 10; iperf3 ... -R"
rtt min/avg/max/mdev = 1.205/3.428/4.040/0.409 ms
[  5]   0.00-10.00  sec  7.83 GBytes  6.72 Gbits/sec                  receiver
[  5]   0.00-10.00  sec  5.12 GBytes  4.40 Gbits/sec                  receiver
# lsmod | grep -c ^8021q
0
```

**Verdict: confirmed.**

- It works on 6.18.67 with `8021q` not loaded and blocked on the Host.
  The Host needs only `act_vlan` and `cls_flower`. The kernel core moves
  the tag of an incoming tagged frame out of the packet before tc runs,
  with no VLAN driver.
- A guest's own tag stays inside its VLAN. The Host pushes the outer tag
  21, so `g21`'s tag 22 (or 802.1ad tag) becomes an inner tag. The router
  receives the frame on `eth14.21`, has no device for the inner tag, and
  drops it (the `otherhost` counter of `eth14.21` grew to 13). `g22` saw
  nothing.
- One TAP can carry up to 4094 guests (every VLAN id but 0 and 4095).
  4094 rules load in 0.19 s and do not change the latency. In the router
  VM, 4094 VLAN devices cost about 185 MB of memory (37 -> 222 MB used),
  about 45 KB each. Not tested: 4094 running guests.
- Throughput is the same as the one-TAP-per-guest path (6.72 against
  6.4 Gbit/s TCP upload).
- **New:** every guest TAP must be in the trunk TAP's namespace, because
  a `mirred` rule can only be added between two devices of one namespace
  (experiment 4). So with VLANs, all guest TAPs live in one namespace,
  which experiment 7 also recommends.
- Note: `tc` accepted `vlan_id 4095`, a reserved value. `feniced` must
  check the id itself.

## 7. Router VM restart

```
#!/bin/bash
# router-restart.sh: kills the router VM's Firecracker (a crash), starts it
# again from the same /run/lab/router.json, and pushes its configuration
# again through the vsock agent. No tc rule, TAP or namespace is changed.
set -u
kill -9 $(cat /run/lab/router.pid); t0=$(date +%s.%N); sleep 0.3
rm -f /run/lab/router.sock /run/lab/router.vsock
setsid firecracker --api-sock /run/lab/router.sock --config-file /run/lab/router.json </dev/null >/run/lab/router.log 2>&1 &
echo $! > /run/lab/router.pid
until [ "$(vx.sh router 'echo ready' 2>/dev/null)" = ready ]; do sleep 0.1; done
t1=$(date +%s.%N)
vx.sh router "$(router-conf.sh "$(seq -s ' ' 1 14)" 192.168.0.254)"
for n in 21 22; do mac=$(printf '06:00:0a:c8:%02x:02' $n)
  vx.sh router "ip link add link eth14 name eth14.$n type vlan id $n; ip addr replace 10.200.$n.1/30 dev eth14.$n; ip link set eth14.$n up; nft add element inet fenice vm_src '{ \"eth14.$n\" . $mac . 10.200.$n.2 : accept }'"
done
until vx.sh router 'ip -4 addr show eth0' | grep -q inet; do sleep 0.2; done
t2=$(date +%s.%N)
echo "kill -> agent up: $(echo "$t1 - $t0" | bc) s; kill -> configured with lease: $(echo "$t2 - $t0" | bc) s"
```

First run. At that time `g1`, `g2` and `g3` used router TAPs that had
been moved into their namespaces (`guest-up.sh`), and `g21` and `g22`
used the trunk TAP, which stayed in the root namespace with the router.
Every guest pinged 1.1.1.1 five times a second; `g21` ran a 45 s iperf3
TCP stream at 20 Mbit/s:

```
# for g in g1 g2 g3 g21 g22; do vx.sh $g "nohup ping -D -i 0.2 -c 300 -W1 1.1.1.1 > /tmp/ping-r.log 2>&1 &"; done
# vx.sh g21 "nohup iperf3 -c 192.168.0.254 -t 45 -b 20M -i 5 > /tmp/iperf-r.log 2>&1 &"
# sleep 8; router-restart.sh; sleep 50
nft-loaded
kill -> agent up: 3.506892219 s; kill -> configured with lease: 6.010237906 s
## g1
300 packets transmitted, 59 received, +48 errors, 80.3333% packet loss, time 64050ms
2 packets transmitted, 0 received, 100% packet loss, time 1022ms
## g2
300 packets transmitted, 57 received, +84 errors, 81% packet loss, time 65866ms
2 packets transmitted, 0 received, 100% packet loss, time 1013ms
## g3
300 packets transmitted, 54 received, +84 errors, 82% packet loss, time 66280ms
2 packets transmitted, 0 received, 100% packet loss, time 1020ms
## g21
300 packets transmitted, 278 received, 7.33333% packet loss, time 60231ms
2 packets transmitted, 2 received, 0% packet loss, time 1002ms
## g22
300 packets transmitted, 275 received, 8.33333% packet loss, time 60236ms
2 packets transmitted, 2 received, 0% packet loss, time 1002ms
## g21 iperf3
[  5]   5.01-10.01  sec  10.4 MBytes  17.4 Mbits/sec    3   1.41 KBytes
[  5]  10.01-15.01  sec  0.00 Bytes  0.00 bits/sec    2   1.41 KBytes
[  5]  15.01-20.01  sec  25.4 MBytes  42.6 Mbits/sec  146    981 KBytes
[  5]  20.01-25.01  sec  11.9 MBytes  19.9 Mbits/sec    0    981 KBytes
...
[  5]   0.00-45.01  sec   107 MBytes  20.0 Mbits/sec  151            sender
[  5]   0.00-45.01  sec   107 MBytes  20.0 Mbits/sec                  receiver
# ip -br link | grep tap-r
tap-rup          UP             ...
tap-r5 ... tap-r14  UP          ...
tap-r1           DOWN           c6:db:dc:ec:96:be <BROADCAST,MULTICAST>
tap-r2           DOWN           5a:b7:51:32:68:84 <BROADCAST,MULTICAST>
tap-r3           DOWN           e6:73:26:b0:78:e6 <BROADCAST,MULTICAST>
tap-r4           DOWN           7e:7d:7c:ef:48:5e <BROADCAST,MULTICAST>
# for n in 1 2 3; do ip -n vm-$n -br link | grep tap-r; done
tap-r1           DOWN           c6:db:dc:ec:96:be <NO-CARRIER,BROADCAST,MULTICAST,UP>
tap-r2           DOWN           5a:b7:51:32:68:84 <NO-CARRIER,BROADCAST,MULTICAST,UP>
tap-r3           DOWN           e6:73:26:b0:78:e6 <NO-CARRIER,BROADCAST,MULTICAST,UP>
```

(A second iperf3 client in `g1` was refused, `the server is busy`;
iperf3 serves one test at a time.)

The new Firecracker opened its TAPs by name in its own (root) namespace.
`tap-r1` to `tap-r3` were in `vm-1` to `vm-3`, so it did not find them,
and, running as root, it made new, empty TAPs with the same names
(`tap-r4` too, which experiment 4 had destroyed). The old TAPs in the
guests' namespaces have no reader (`NO-CARRIER`). Under the jailer, with
no `CAP_NET_ADMIN`, Firecracker would fail instead (not run). Either
way, `g1` to `g3` stay cut off until the Host moves TAPs and adds rules
again.

Second run, with a guest whose TAP was moved into the router's namespace
(`guest-up-fabric.sh`; its Firecracker still runs in its own `vm-5`):

```
# guest-up-fabric.sh 5; ip netns identify $(cat /run/lab/g5.pid); ip -n vm-5 -br link
g5 up, pid 6210
g5 (Firecracker in vm-5) joined to router slot 5 in the root namespace
vm-5
lo               DOWN           00:00:00:00:00:00 <LOOPBACK>
# vx.sh g5 "ping -c2 -W2 1.1.1.1 | grep transmitted"
2 packets transmitted, 2 received, 0% packet loss, time 1002ms
# for g in g5 g21; do vx.sh $g "nohup ping -D -i 0.2 -c 150 -W1 1.1.1.1 > /tmp/ping-r2.log 2>&1 &"; done
# vx.sh g5 "nohup iperf3 -c 192.168.0.254 -t 30 -b 20M -i 5 > /tmp/iperf-r2.log 2>&1 &"
# sleep 6; router-restart.sh; sleep 32
nft-loaded
kill -> agent up: 3.634670050 s; kill -> configured with lease: 6.127984461 s
## g5
150 packets transmitted, 130 received, 13.3333% packet loss, time 30035ms
## g21
150 packets transmitted, 128 received, 14.6667% packet loss, time 30043ms
# vx.sh g5 "tail -10 /tmp/iperf-r2.log"
[  5]  10.00-15.01  sec  19.8 MBytes  33.1 Mbits/sec  147    259 KBytes
[  5]  15.01-20.01  sec  11.9 MBytes  19.9 Mbits/sec    0    259 KBytes
...
[  5]   0.00-30.01  sec  71.6 MBytes  20.0 Mbits/sec  152            sender
[  5]   0.00-30.02  sec  71.6 MBytes  20.0 Mbits/sec                  receiver
# (largest gap between two ping replies in g5's log)
gap 4.3 s
```

**Verdict: the claim "all connections drop" is partly wrong, and the
namespace layout decides whether the guests come back.**

- A crash and restart of the router VM took 3.5 s to a working agent and
  6.0 s to a configured router with its DHCP lease. The longest gap in a
  guest's pings was 4.3 s.
- Guests whose TAPs stay in the router's namespace (the VLAN guests, and
  `g5`) got their network back with no Host change: the TAPs are
  persistent, so they and their tc rules outlive the router's Firecracker,
  and the new Firecracker opens them again by name.
- A running TCP stream survived, twice (`g21` and `g5`). The router lost
  its conntrack table, but conntrack picks up a running TCP connection
  from the middle (`nf_conntrack_tcp_loose`, on by default), the router
  got the same lease (same MAC), and `masquerade` kept the source port.
  This is a lab observation for one stream each time, not a promise: a
  port clash after the restart would break a connection.
- Guests whose router TAP had been moved into their own namespace lost
  their network for good. To repair it, the Host must stop the router,
  move each router TAP back, start the router, move the TAPs out again
  and add the rules again.
- So the recommended layout is the reverse of `router-vm.md` section 5.1:
  every TAP lives in one namespace with the router (here the root
  namespace; in fenice it could be a dedicated one); each guest's
  Firecracker runs in its own namespace and opens its TAP there, and the
  Host then moves that TAP into the router's namespace. A guest restart
  makes a new TAP, so no TAP ever has to move back.

## 8. Anti-spoof in the router VM

`g1` (slot 1, `10.200.1.2`, MAC `06:00:0a:c8:01:02`) tries three spoofs,
then returns to normal:

```
# ip netns exec vm-1 nstat -n
# vx.sh router "nft list counter inet fenice spoof | grep packets; conntrack -F"
		packets 0 bytes 0
# vx.sh g2 "ip -s link show eth0 | sed -n 3,4p"
         24761      28      0       0       0       0
## (a) g1 sends with g2 source address
# vx.sh g1 "ip addr add 10.200.2.2/32 dev eth0; ping -c3 -W1 -I 10.200.2.2 1.1.1.1; ip addr del 10.200.2.2/32 dev eth0"
3 packets transmitted, 0 received, 100% packet loss, time 2045ms
		packets 3 bytes 252
## (b) g1 sends with g2 MAC
# vx.sh g1 "ip link set eth0 down; ip link set eth0 address 06:00:0a:c8:02:02; ip link set eth0 up; ip route replace default via 10.200.1.1; ping -c3 -W1 1.1.1.1"
3 packets transmitted, 0 received, 100% packet loss, time 2028ms
		packets 6 bytes 504
## (c) g1 sends with a random MAC
# vx.sh g1 "... address 0a:11:22:33:44:55 ...; ping -c3 -W1 1.1.1.1"
3 packets transmitted, 0 received, 100% packet loss, time 2034ms
		packets 9 bytes 756
## (d) back to its own MAC and address
3 packets transmitted, 3 received, 0% packet loss, time 2004ms
		packets 9 bytes 756
# vx.sh router "conntrack -L | grep -E 'src=10.200.2.2 ' || echo no entry with src 10.200.2.2"
no entry with src 10.200.2.2
# vx.sh g2 "ip -s link show eth0 | sed -n 3,4p"
         24761      28      0       0       0       0
## host: nstat in vm-1 since reset
#kernel
# tc -n vm-1 -s filter show dev tap-g1 ingress | grep Sent
	Sent 22310 bytes 238 pkt (dropped 0, overlimits 0 requeues 0)
```

**Verdict: confirmed.** All 9 spoofed packets hit the router's
anti-spoof rule (priority -450, before conntrack) and were dropped; no
conntrack entry was made; `g2`'s receive counter did not move. On the
Host, `tap-g1` has one rule, which sends everything to `tap-r1`, and the
Host's IP stack in `vm-1` counted nothing. So the Host forwards a
spoofed frame only to the guest's own router link, where the router VM
knows which guest it came from by the interface. Two details for the
real ruleset: ARP passes the anti-spoof chain from any MAC (it can only
poison the router's neighbour entry on that guest's own link), and the
anti-spoof rule must also hold for the VLAN devices of experiment 6
(`vlan-guest.sh` adds their elements).

## 9. Host kernel parts the layout needed

Taken after experiments 1 to 4 and 6 to 8, before the baseline of
experiment 5 loaded netfilter (the `nf_defrag` modules of the lab setup
note had been removed):

```
# lsmod | grep -E "^(nf|nft|x_tables|ip_tables|8021q|sch_|cls_|act_|tun|veth|bridge|macvlan|ipvlan|vhost)"
act_vlan               16384  4096
act_gact               12288  2
cls_matchall           20480  12
act_mirred             20480  4107
cls_flower             77824  4
sch_ingress            20480  13
sch_fq_codel           24576  22
nfnetlink              20480  2
ip_tables              32768  0
x_tables               65536  1 ip_tables
# cat /proc/sys/net/netfilter/nf_conntrack_count
cat: /proc/sys/net/netfilter/nf_conntrack_count: No such file or directory
# ls -ld --time-style=+%T /sys/module/{ip_tables,x_tables,nfnetlink,sch_ingress,act_mirred}; uptime -s
drwxr-xr-x 5 root root 0 21:41:15 /sys/module/act_mirred/
drwxr-xr-x 5 root root 0 21:35:37 /sys/module/ip_tables/
drwxr-xr-x 5 root root 0 21:35:37 /sys/module/nfnetlink/
drwxr-xr-x 5 root root 0 21:41:15 /sys/module/sch_ingress/
drwxr-xr-x 5 root root 0 21:35:37 /sys/module/x_tables/
2026-12-17 21:35:33
```

`nfnetlink`, `x_tables` and `ip_tables` were loaded by Ubuntu's own
user space 4 s after boot, before any lab step, and hold no table. `tun`
is built into the Ubuntu kernel. `sch_fq_codel` is Ubuntu's default qdisc.

The tc objects (root namespace at that time; `vm-1` to `vm-3` hold the
same `clsact` + `matchall` + `mirred` pair per guest as `tap-g5` and
`tap-r5`):

```
# tc qdisc show | grep clsact
qdisc clsact ffff: dev eth0 parent ffff:fff1
qdisc clsact ffff: dev tap-rup parent ffff:fff1
qdisc clsact ffff: dev tap-r5 parent ffff:fff1
qdisc clsact ffff: dev tap-r14 parent ffff:fff1
qdisc clsact ffff: dev tap-g21 parent ffff:fff1
qdisc clsact ffff: dev tap-g22 parent ffff:fff1
qdisc clsact ffff: dev tap-g5 parent ffff:fff1
# tc filter show dev eth0 ingress
filter protocol all pref 10 flower chain 0 handle 0x1
  dst_mac 02:fe:00:00:00:01
	action order 1: mirred (Egress Redirect to device tap-rup) stolen
filter protocol all pref 20 flower chain 0 handle 0x1
  dst_mac 01:00:00:00:00:00/01:00:00:00:00:00
	action order 1: mirred (Egress Mirror to device tap-rup) pipe
# tc filter show dev tap-rup ingress
filter protocol all pref 10 flower chain 0 handle 0x1
  src_mac 02:fe:00:00:00:01
	action order 1: mirred (Egress Redirect to device eth0) stolen
filter protocol all pref 20 matchall chain 0 handle 0x1
	action order 1: gact action drop
# tc filter show dev tap-g5 ingress; tc filter show dev tap-r5 ingress
filter protocol all pref 10 matchall chain 0 handle 0x1
	action order 1: mirred (Egress Redirect to device tap-r5) stolen
filter protocol all pref 10 matchall chain 0 handle 0x1
	action order 1: mirred (Egress Redirect to device tap-g5) stolen
```

`/proc/sys/net/netfilter` itself exists on this kernel because Ubuntu
builds the netfilter core in; fenice's Host today has no netfilter.

**Verdict:** the Host parts layout B used, as candidate ADR 0011 items
(Linux 6.18.67 `net/sched/Kconfig`: `NET_SCH_INGRESS`, `NET_ACT_MIRRED`,
`NET_ACT_GACT` and `NET_ACT_VLAN` depend on `NET_CLS_ACT`;
`NET_CLS_FLOWER` and `NET_CLS_MATCHALL` select `NET_CLS`):

| Option | Used for | Needed for |
|---|---|---|
| `CONFIG_NET_SCHED=y`, `CONFIG_NET_CLS_ACT=y` | everything below | layout B |
| `CONFIG_NET_SCH_INGRESS=y` (gives `clsact`) | the qdisc on the uplink and on every TAP | layout B |
| `CONFIG_NET_CLS_MATCHALL=y` | guest TAP <-> router TAP; the drop on `tap-rup` | layout B |
| `CONFIG_NET_ACT_MIRRED=y` | every join | layout B |
| `CONFIG_NET_CLS_FLOWER=y` | the uplink: steer the router's MAC, copy broadcast and multicast; `tap-rup`: only the router's MAC may leave; the VLAN trunk | layout B |
| `CONFIG_NET_ACT_GACT=y` | `action drop` on `tap-rup` and on the trunk | layout B (**not in `router-vm.md` section 7.1**) |
| `CONFIG_NET_ACT_VLAN=y` | push and pop the per-guest tag | section 5.2 only |
| `CONFIG_TUN=y` | already in fenice | |
| not needed: `NF_CONNTRACK`, `NF_TABLES`, `NF_DEFRAG_*`, `VLAN_8021Q`, `BRIDGE`, `VETH` | `nf_conntrack` and `8021q` were blocked and the layout still worked | |

Also needed at run time: the uplink in promiscuous mode
(`ip link set eth0 promisc on`; the kernel logged `virtio_net virtio1
eth0: entered promiscuous mode`).

Not tested here: the Host's own input filter (the Mac's address to
`feniced`'s port). The lab Host had no firewall.

## What this changes in router-vm.md

Confirmed:

- **Result 1 and section 4.2, "works on Firecracker 1.18 with MMIO only"**:
  confirmed (experiment 1).
- **Section 2 table and section 4.2, "17 MMIO devices", "vsock (1), the
  uplink link (1) and 15 guest links" with an initrd**: confirmed; with a
  block disk it is 14 guest links (experiment 2). The error comes at boot
  (`VMClock: Could not allocate GSI`).
- **Section 4.2, "A guest that starts later gets a free slot ... the Host
  adds the two `mirred` rules"**: confirmed, 3.2 s, no router restart
  (experiment 3).
- **Section 4.2, the uplink in promiscuous mode with a MAC classifier
  such as flower, and its own DHCP lease**: confirmed on the lab LAN
  (experiment 1). Add a second rule set on `tap-rup` so that the router
  may send only with its own MAC (`flower src_mac` + `matchall drop`).
- **Section 4.2, "Guest packets never reach the Host's IP stack or
  netfilter"**: confirmed, even with `nf_conntrack` loaded (experiment 1).
- **Section 5.1, "both TAPs must be in one namespace when the rule is
  added"**: confirmed (experiment 4).
- **Section 5.1, "the Host can move the router's TAP into the guest's VM
  namespace [unverified]"**: Firecracker keeps working, so the
  `[unverified]` can go (experiment 4). But see the contradictions below
  for why it is the wrong direction.
- **Section 5.1, "the router VM knows a packet's guest by its
  interface, so a guest cannot pretend to be another guest"**: confirmed
  (experiment 8).
- **Section 5.2, the VLAN idea [unverified]**: works on 6.18.67 with no
  `8021q` on the Host; a guest's own tag becomes an inner tag and the
  router drops it; one TAP carries up to 4094 guests (experiment 6). The
  `[unverified]` can go.
- **Section 5.3, "GSO segmentation ... may never happen"**: confirmed: no
  segmentation on the Host between the guest and the uplink, checksums
  right through the NAT (experiment 5).
- **Section 7.1, `NET_CLS_FLOWER` is needed for the uplink and not only
  for section 5.2**: confirmed (experiment 9).
- **Section 7.3, "throughput to the internet should not change"** at
  1 Gbit/s: confirmed; the path carried 6.4 Gbit/s TCP in the nested
  lab (experiment 5).
- **Section 9, open questions**: the first (TAP moved after open: yes),
  the second (GSO across `mirred`: yes, no segmentation) and the fourth
  (`act_vlan` with `flower` on 6.18.67: yes, and a guest's own tag is
  harmless) are answered.

Contradicted or changed:

- **Section 4.2 Limits, "If it restarts, all connections drop"**: not in
  the lab. With the TAPs in the router's namespace, the guests were back
  after about 4 to 6 s with no Host change, and a running TCP stream
  survived (experiment 7).
- **Section 5.1, moving the router's TAP into the guest's namespace**:
  this works for traffic but breaks two other things. A restarted router
  cannot open TAPs that are in other namespaces, so those guests stay cut
  off (experiment 7). And deleting the guest's namespace destroys the
  router's TAP, so the slot is dead until the router restarts (experiment
  4). Move the guest's TAP into the router's namespace instead.
- **Section 5.2 does not say where the guest TAPs live**: with one trunk
  TAP, all guest TAPs must be in the trunk's namespace (experiments 4 and
  6).
- **Section 7.1 table**: add `CONFIG_NET_ACT_GACT=y` (the `drop` action);
  layout B needs it for the uplink anti-spoof rule (experiment 9).
- **Section 7.3, "A rough guess is 0.1 to 0.2 ms more latency"**: the
  nested lab measured about +1.1 ms per round trip to the gateway and
  +1.9 ms to a LAN host, and 2.5 to 3.6 times the CPU per bit (experiment
  5). Nested KVM inflates both paths, so this does not prove the bare
  metal number, but the guess should be marked as low until measured on
  the Board.
- **Section 6**: two facts for the agent design. The Host and the router
  VM cannot reach each other over the LAN (experiment 1), so vsock is the
  only channel. And a Host-side half-close of a vsock connection made the
  guest's write fail with `Broken pipe` (lab setup); the protocol should
  not depend on a half-close.
- **Section 8, "on test VM 102"**: the experiment ran on a new lab VM,
  105, so VM 102 stayed untouched.

## Not run

- Anything under the jailer: TAP ownership by the router's uid and the
  guests' uids, and what a restarted router does under the jailer when a
  TAP is missing (it cannot create one without `CAP_NET_ADMIN`; expected
  to fail, not run).
- An initrd router (15 guest slots); only the device count was tested.
- The Host's own input filter in Go or nftables for `feniced`.
- Bare metal numbers, and the USB uplink (`r8152`) of the Board, in
  particular whether it accepts promiscuous mode and keeps the tc rules
  across an unplug.
- The `feniced` agent, NFLOG logs from the router, and ADR 0014's
  conntrack deletion inside the router VM.
- 4094 running guests on one VLAN trunk.

## The lab VM

Proxmox VM 105, `fenice-lab-router`, is left running for the maintainer
to remove. At the end of this run it holds: the router VM (pid 6287,
LAN lease 192.168.0.246 from the home router), guests `g1`, `g2`, `g3`
(cut off since the first restart in experiment 7), `g5`, `g21`, `g22`,
and the baseline `gb` with an nftables table in the Host's root
namespace. `/etc/modprobe.d/lab-block.conf` still blocks `8021q`. The
scripts are in `/usr/local/bin`, the guest kernel and image in
`/home/ubuntu/lab`. The temporary iperf3 server on the Proxmox host was
stopped and its folder in `/tmp` deleted.
