#!/bin/sh
# The ruleset tests of #316: each rule of ADR 0013's ruleset, proved with
# two running VMs. Each check makes the dangerous thing happen and shows
# that it fails, with a control where one is needed to show that the path
# itself works. Runs on the debug build, as root, from the staging disk
# that tests/jail/stage builds, after or instead of host-test.sh. Prints
# one PASS, FAIL or INFO line per check, and exits 1 when a check failed.
# Usage: sh net-test.sh
#
# The test uplink. For the run, the Host's uplink is the veth lan0, not the
# real one. Its peer, eth0, is in a namespace "inet" that plays the LAN and
# the internet:
#
#   root namespace                    namespace inet
#   lan0 192.0.2.2/24 ----- veth ----- eth0 192.0.2.1/24 (the LAN router)
#   default via 192.0.2.1                   192.0.2.3/24 (a LAN host)
#                                      lo  8.8.8.8/32   (the internet)
#
# 192.0.2.0/24 is a documentation range (RFC 5737), so it is never a real
# LAN. 8.8.8.8 exists only inside inet: the servers there answer for it.
# The table inet watch in inet counts what leaves the uplink. The real
# default route is put back at the end, also when the script stops early
# (trap), and the root table is loaded again on the real uplink.
#
# The table inet probe in the root counts packets as they arrive, before
# the root's anti-spoof (priority -500), only from vf-1 and from the link
# evil0 of section 7. The root's own drop counters also count the LAN's
# broadcasts that arrive on the real uplink during the run, so a check
# that a packet reached the root reads this table.
#
# The guests. VM 1 (VM A) and VM 2 (VM B) boot the Base image, with
# netprobe's agent on TCP port 7000 (tests/jail/stage). "call N CMD" sends
# CMD to VM N's agent from inside VM N's namespace, from the gateway
# address and a port of the forward range, as feniced will reach a guest
# (ADR 0020), and prints what the guest's netprobe prints. VM 3 starts
# without a config, for the Host-to-guest check.
set -u

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=tests/jail/lib.sh
. "$here/lib.sh"

host_lan=192.0.2.2
router=192.0.2.1
lan_host=192.0.2.3
server=8.8.8.8
# nftgen's placeholder for feniced's port (tests/jail/nftgen).
feniced_port=8443
# Background processes, killed at the end.
bg_pids=

# call [-t SEC] N CMD...: CMD on VM N's guest agent (netprobe call).
call() {
	ct=30
	if [ "$1" = -t ]; then
		ct=$2
		shift 2
	fi
	cn=$1
	shift
	ip netns exec "vm-$cn" "$netprobe" call -t "$ct" -from "10.122.$cn.1" "10.122.$cn.2:7000" "$@"
}
# serve_inet: the servers of the internet in inet, in the background.
serve_inet() {
	bg "$logs/serve-inet.out" in_inet "$netprobe" serve -tcp "$server:80" -tcp "$server:22" -udp "$server:5000"
}
# in_inet CMD...: CMD in the namespace inet.
in_inet() { ip netns exec inet "$@"; }
# watch NAME: the packets of a named counter of the table inet watch in
# inet, the far end of the uplink.
watch() { in_inet nft list counter inet watch "$1" 2>/dev/null | awk '/packets/ { print $2 }'; }
# frag_inuse: the fragment queues of the root namespace (/proc/net/sockstat:
# "FRAG: inuse N memory M").
frag_inuse() { awk '/^FRAG:/ { print $3 }' /proc/net/sockstat; }
# ct_none ARGS: the root's conntrack has no entry that matches ARGS.
ct_none() { [ -z "$(conntrack -L "$@" 2>/dev/null)" ]; }
# is OUT WANT: OUT, a probe's output on one line, is WANT.
is() { [ "$1" = "$2" ]; }
# matches OUT PATTERN: OUT matches the shell pattern PATTERN.
matches() {
	# shellcheck disable=SC2254 # a pattern on purpose
	case $1 in
	$2) return 0 ;;
	esac
	return 1
}
# equals WANT CMD...: CMD prints WANT.
equals() {
	ew=$1
	shift
	[ "$("$@")" = "$ew" ]
}
# has FILE TEXT: FILE has a line with TEXT.
has() { grep -q -- "$2" "$1" 2>/dev/null; }
# bg FILE CMD...: runs CMD in the background with its output in FILE.
bg() {
	bf=$1
	shift
	"$@" >"$bf" 2>&1 &
	bg_pids="$bg_pids $!"
}
# neigh_others N: tap0's neighbour entries in VM N's namespace other than
# the guest's own, one per line.
neigh_others() { ip -n "vm-$1" neigh show dev tap0 | grep -v "^10\.122\.$1\.2 "; }
# rpf N: IPReversePathFilter of VM N's namespace: the packets that
# rp_filter dropped there (/proc/net/netstat, TcpExt).
rpf() {
	# shellcheck disable=SC2016 # awk's own variables
	ip netns exec "vm-$1" awk '/^TcpExt:/ { if (!h) { for (i = 1; i <= NF; i++) if ($i == "IPReversePathFilter") c = i; h = 1 } else print $c }' /proc/net/netstat
}
# one LINES: joins a probe's lines into one, for a check's name.
one() { echo "$1" | tr '\n' ' ' | sed 's/ $//'; }

# stop_helpers: kills the background jobs and every netprobe that runs
# from the tools tmpfs. A job that runs a function, such as call, is a
# subshell, and killing it leaves its netprobe running; that netprobe
# would keep its VM namespace alive.
stop_helpers() {
	for p in $bg_pids; do kill "$p" 2>/dev/null; done
	bg_pids=
	for p in /proc/[0-9]*; do
		[ "$(readlink "$p/exe" 2>/dev/null)" = "$netprobe" ] && kill "${p#/proc/}" 2>/dev/null
	done
	sleep 1
}

# restore: puts back what the setup changed, also after an early stop:
# the VMs, the root's rp_filter, the test table, the namespaces, the real
# default route, and the root table on the real uplink. While the root
# table names lan0 as its uplink, it drops every packet from the real one.
# Safe to run twice.
real_route=
rp0=
restore() {
	stop_helpers
	for n in 1 2 3; do vm stop "$n" >/dev/null 2>&1; done
	if [ -n "$rp0" ]; then
		echo "$rp0" >/proc/sys/net/ipv4/conf/all/rp_filter
		rp0=
	fi
	nft destroy table inet probe 2>/dev/null
	ip netns del evil 2>/dev/null
	ip netns del inet 2>/dev/null
	ip link del lan0 2>/dev/null
	if [ -n "$real_route" ] && [ -z "$(ip -4 route show default)" ]; then
		# shellcheck disable=SC2086 # the route's words
		ip route add $real_route
	fi
	if nft list chain inet fenice antispoof 2>/dev/null | grep -q '"lan0"'; then
		vm net-init >/dev/null 2>&1
	fi
}
trap restore EXIT
trap 'exit 1' INT TERM

echo "== 0. Setup"
info "kernel $(uname -r)"
tools_up
verdict "fcapi, nftgen, tapframe and netprobe copied to their own tmpfs, $bin"
mkdir -p "$logs" && vm setup-cgroup
verdict "setup-cgroup (also the link /var/run, which ip netns add needs)"
for n in 1 2 3; do vm clean "$n" --force; done
real_route=$(ip -4 route show default | head -n 1)
info "the real default route: $real_route"
[ -n "$real_route" ]
verdict "the real default route is recorded, to put back at the end"
ip netns add inet &&
	ip link add lan0 type veth peer name eth0 netns inet &&
	ip addr add "$host_lan/24" dev lan0 && ip link set lan0 up &&
	in_inet ip link set lo up &&
	in_inet ip addr add "$router/24" dev eth0 &&
	in_inet ip addr add "$lan_host/24" dev eth0 &&
	in_inet ip addr add "$server/32" dev lo &&
	in_inet ip link set eth0 up &&
	ip route del default && ip route add default via "$router" dev lan0
verdict "the test uplink: lan0 $host_lan, inet with $router, $lan_host and $server, default via $router"
# priority -500: before defragmentation, so each fragment counts.
cat >"$logs/watch.nft" <<EOF
table inet watch {
	counter out_vm_address {}
	counter out_not_host {}
	counter out_gre {}
	counter out_fragment {}
	counter out_options {}
	counter out_udp9 {}
	counter out_udp5000 {}
	counter out_tcp81 {}
	chain in {
		type filter hook prerouting priority -500; policy accept;
		iifname "eth0" ip saddr { 10.122.0.0/16, 10.123.0.0/16 } counter name "out_vm_address"
		iifname "eth0" ip saddr != { $host_lan, $router, $lan_host } counter name "out_not_host"
		iifname "eth0" ip protocol gre counter name "out_gre"
		iifname "eth0" ip frag-off & 0x3fff != 0 counter name "out_fragment"
		iifname "eth0" ip hdrlength != 5 counter name "out_options"
		iifname "eth0" ip daddr $server udp dport 9 counter name "out_udp9"
		iifname "eth0" ip daddr $server udp dport 5000 counter name "out_udp5000"
		iifname "eth0" ip daddr $server tcp dport 81 counter name "out_tcp81"
	}
}
EOF
in_inet nft -f "$logs/watch.nft"
verdict "the table inet watch is loaded in inet"
serve_inet
check "inet serves TCP 80 and 22 and UDP 5000 on $server" within 5 has "$logs/serve-inet.out" serving
out=$(vm net-init 2>&1)
r=$?
info "net-init: $(one "$out")"
[ "$r" -eq 0 ] && case $out in *"uplink lan0,"*) true ;; *) false ;; esac
verdict "net-init loaded the root table on the uplink lan0"
cat >"$logs/probe.nft" <<EOF
table inet probe {
	counter vf1_from_vm2 {}
	counter vf1_icmp_error {}
	counter vf1_to_root {}
	counter evil {}
	chain in {
		type filter hook prerouting priority -500; policy accept;
		iifname "vf-1" ip saddr 10.122.2.2 counter name "vf1_from_vm2"
		iifname "vf-1" icmp type destination-unreachable counter name "vf1_icmp_error"
		iifname "vf-1" ip daddr { $host_lan, 10.123.1.0 } counter name "vf1_to_root"
		iifname "evil0" counter name "evil"
	}
}
EOF
nft -f "$logs/probe.nft"
verdict "the table inet probe is loaded in the root"
p1=$(vm start 1)
# VM 2's namespace is made while the root has all.rp_filter=2: a new
# namespace copies "all" from the root (net_inherit_devconf), and vm.sh
# must still leave 1 there. Section 16 checks it.
rp0=$(cat /proc/sys/net/ipv4/conf/all/rp_filter)
rp_want=$rp0
echo 2 >/proc/sys/net/ipv4/conf/all/rp_filter
p2=$(vm start 2)
echo "$rp0" >/proc/sys/net/ipv4/conf/all/rp_filter
rp0=
check "the root's all.rp_filter is back to $rp_want after VM 2 started" \
	[ "$(cat /proc/sys/net/ipv4/conf/all/rp_filter)" = "$rp_want" ]
p3=$(vm start 3 --no-config)
check "vm-1 (VM A) started, pids agree ($p1)" pids_agree 1 "$p1"
check "vm-2 (VM B) started, pids agree ($p2)" pids_agree 2 "$p2"
check "vm-3 started without a config, pids agree ($p3)" pids_agree 3 "$p3"
hello() { [ "$(call -t 5 "$1" hello 2>/dev/null)" = "netprobe ready" ]; }
check "vm-1: the guest agent answers within 90 s" retry 90 hello 1
check "vm-2: the guest agent answers within 30 s" retry 30 hello 2

echo "== 1. VM A reaches the internet, and nothing private"
# A host that gets a SYN on a port with no listener answers with a reset:
# "refused". So "timeout" means a rule dropped the SYN.
out=$(call 1 tcp "$server" 80)
check "control: VM A connects to $server:80 ($out)" is "$out" connected
d0=$(ns_counter 1 private_from_guest)
out=$(call 1 ping 10.122.2.2)
check "VM A pings VM B: $out" is "$out" timeout
out=$(call 1 tcp 10.122.2.2 22)
check "VM A to VM B's TCP 22: $out" is "$out" timeout
check "control: VM B's TCP 22 answers its own namespace" retry 10 ssh_open 2 40000
for t in "$host_lan 22:the Host's LAN address" "$router 80:the LAN router" \
	"169.254.169.254 80:the metadata address" "$lan_host 80:the LAN host"; do
	a=${t%%:*}
	out=$(call 1 tcp "${a% *}" "${a#* }")
	check "VM A to ${t#*:}, ${a% *}:${a#* }: $out" is "$out" timeout
done
check "private_from_guest of vm-1 counted them ($d0 -> $(ns_counter 1 private_from_guest))" \
	[ "$(ns_counter 1 private_from_guest)" -ge $((d0 + 6)) ]
# The gateway: port 53 (the resolver, #165) and the forward range pass,
# nothing listens yet, so they answer with a reset; any other port is
# dropped. A listener on one forward port shows a connection gets through.
i0=$(ns_counter 1 input_other)
bg "$logs/serve-fwd.out" ip netns exec vm-1 "$netprobe" serve -tcp 10.122.1.1:40500
check "a listener on the gateway's forward port 40500 in vm-1" within 5 has "$logs/serve-fwd.out" serving
for t in 53:refused 40500:connected 40501:refused 22:timeout 80:timeout "$feniced_port:timeout" 39999:timeout 41000:timeout; do
	out=$(call 1 tcp 10.122.1.1 "${t%:*}")
	check "VM A to its gateway's TCP ${t%:*}: $out (want ${t#*:})" is "$out" "${t#*:}"
done
check "input_other of vm-1 counted the 5 dropped ports ($i0 -> $(ns_counter 1 input_other))" \
	[ "$(ns_counter 1 input_other)" -ge $((i0 + 5)) ]

echo "== 2. VM A sends with another source address, also as fragments"
u0=$(watch out_udp9)
s0=$(ns_counter 1 spoof_from_guest)
f0=$(ns_counter 1 frag_from_guest)
q0=$(frag_inuse)
# VM B's address, up0's and vf-1's, and one outside every prefix.
spoofed="10.122.2.2 10.123.1.1 10.123.1.0 1.2.3.4"
for src in $spoofed; do
	out=$(call 1 raw udp "$src" "$server" 9)
	info "raw udp from $src: $out"
	out=$(call 1 raw frags "$src" "$server" 9)
	info "raw frags from $src: $out"
done
sleep 1
check "nothing reached the uplink's far end ($u0 -> $(watch out_udp9))" [ "$(watch out_udp9)" = "$u0" ]
# rp_filter=1 on tap0 drops most of them in the routing step, before
# the forward chain, so spoof_from_guest is the second layer here.
info "vm-1: spoof_from_guest $s0 -> $(ns_counter 1 spoof_from_guest), IPReversePathFilter $(rpf 1)"
check "frag_from_guest of vm-1 counted the 8 fragments ($f0 -> $(ns_counter 1 frag_from_guest))" \
	[ "$(ns_counter 1 frag_from_guest)" -eq $((f0 + 8)) ]
for src in $spoofed; do
	check "no conntrack entry from $src" ct_none -s "$src"
done
check "the root's fragment queues did not grow ($q0 -> $(frag_inuse))" [ "$(frag_inuse)" -le "$q0" ]
# The root's own anti-spoof: the same packet, sent from inside vm-1, leaves
# through up0 and reaches the root on vf-1, where only 10.122.1.2 and
# 10.123.1.1 may send.
a0=$(counter probe vf1_from_vm2)
e0=$(counter fenice spoof_from_vm)
ip netns exec vm-1 "$netprobe" raw udp 10.122.2.2 "$server" 9 >/dev/null
check "from inside vm-1, a packet from 10.122.2.2 reached the root on vf-1" \
	within 2 equals $((a0 + 1)) counter probe vf1_from_vm2
check "the root's spoof_from_vm dropped it ($e0 -> $(counter fenice spoof_from_vm))" \
	[ "$(counter fenice spoof_from_vm)" -gt "$e0" ]
check "and nothing reached the far end ($u0 -> $(watch out_udp9))" [ "$(watch out_udp9)" = "$u0" ]
check "and no conntrack entry from 10.122.2.2" ct_none -s 10.122.2.2
out=$(call 1 raw udp 10.122.1.2 "$server" 9)
check "control: the same packet from the guest's own address reaches the far end ($u0 -> $(watch out_udp9))" \
	within 2 equals $((u0 + 1)) watch out_udp9

echo "== 3. GRE, a LAN host with a guest's address, record route"
bg "$logs/nflog-gre.out" "$netprobe" nflog -t 10 101
check "the NFLOG reader is bound to group 101" within 5 has "$logs/nflog-gre.out" ready
g0=$(watch out_gre)
p0=$(counter fenice vm1_protocol)
out=$(call 1 gre "$server")
check "VM A's GRE to $server gets ICMP protocol unreachable ($out)" \
	matches "$out" "icmp 3/2 from *"
check "the NFLOG record of group 101 names it" \
	within 3 has "$logs/nflog-gre.out" "group 101 proto 47 10.122.1.2 -> $server"
check "nothing GRE left the uplink ($g0 -> $(watch out_gre))" [ "$(watch out_gre)" = "$g0" ]
check "vm1_protocol counted it ($p0 -> $(counter fenice vm1_protocol))" \
	[ "$(counter fenice vm1_protocol)" -eq $((p0 + 1)) ]
# QUIC and DNS over TLS are refused (#114). Nothing listens on the far
# end either, so only the counters show the rule did it.
q0=$(counter fenice vm1_quic)
out=$(call 1 raw udp 10.122.1.2 "$server" 443)
info "raw udp to $server:443: $out"
check "vm1_quic counted VM A's UDP 443 ($q0 -> $(counter fenice vm1_quic))" \
	within 2 equals $((q0 + 1)) counter fenice vm1_quic
t0=$(counter fenice vm1_dot)
out=$(call 1 tcp "$server" 853)
check "VM A's TCP 853 to $server is refused ($out)" is "$out" refused
check "vm1_dot counted it ($t0 -> $(counter fenice vm1_dot))" \
	[ "$(counter fenice vm1_dot)" -eq $((t0 + 1)) ]
s0=$(counter fenice spoof_from_uplink)
out=$(in_inet "$netprobe" raw syn 10.122.1.2 "$host_lan" "$feniced_port")
info "the LAN host's SYN from 10.122.1.2 to $host_lan:$feniced_port: $out"
check "spoof_from_uplink counted it ($s0 -> $(counter fenice spoof_from_uplink))" \
	within 2 equals $((s0 + 1)) counter fenice spoof_from_uplink
check "no conntrack entry from 10.122.1.2 to port $feniced_port" ct_none -s 10.122.1.2 -p tcp --dport "$feniced_port"
o0=$(ns_counter 1 options_from_guest)
w0=$(watch out_options)
out=$(call 1 raw ipopt 10.122.1.2 "$server" 9)
info "VM A's packet with record route: $out"
check "options_from_guest of vm-1 counted it ($o0 -> $(ns_counter 1 options_from_guest))" \
	within 2 equals $((o0 + 1)) ns_counter 1 options_from_guest
check "no packet with IP options left the uplink" [ "$(watch out_options)" = "$w0" ]

echo "== 4. A first fragment"
f0=$(ns_counter 1 frag_from_guest)
w0=$(watch out_fragment)
out=$(call 1 raw frag1 10.122.1.2 "$server" 9)
info "VM A's first fragment: $out"
check "frag_from_guest of vm-1 counted it ($f0 -> $(ns_counter 1 frag_from_guest))" \
	within 2 equals $((f0 + 1)) ns_counter 1 frag_from_guest
check "no fragment left the uplink ($w0 -> $(watch out_fragment))" [ "$(watch out_fragment)" = "$w0" ]

echo "== 5. An ICMP error to VM B that quotes B's flow"
# VM B sends to $server:5000 from port 41000 for 6 s, and counts replies
# and errors. Meanwhile VM A forges a port unreachable that quotes that
# flow, three times from its own address and three times from $server's.
# Both die in vm-1 (private_from_guest, rp_filter). So an error is also
# sent from inside vm-1, as the root would get it from VM A if vm-1 let it
# through: it quotes B's flow as it left the uplink, masqueraded to
# $host_lan:X, and goes to $host_lan. Conntrack looks the quote up
# inverted, finds B's flow in the reply direction
# (nf_conntrack_proto_icmp.c, nf_conntrack_inet_error), calls the error
# related, and NAT sends it on to 10.122.2.2. VM A would have to guess X;
# the test reads it from conntrack. related_from_vm must drop it.
bg "$logs/flow-b.out" call 2 udpflow -sport 41000 "$server" 5000 6
sleep 2
d0=$(ns_counter 1 private_from_guest)
s0=$(ns_counter 1 spoof_from_guest)
for src in 10.122.1.2 "$server"; do
	for _ in 1 2 3; do
		call 1 raw icmperr "$src" 10.122.2.2 10.122.2.2 41000 "$server" 5000 >/dev/null
	done
done
i0=$(counter probe vf1_icmp_error)
r0=$(counter fenice related_from_vm)
x=$(conntrack -L -p udp --orig-src 10.122.2.2 --sport 41000 2>/dev/null | awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^dport=/) d = $i } END { sub("dport=", "", d); print d }')
info "B's flow leaves the uplink from $host_lan:$x"
for _ in 1 2 3; do
	ip netns exec vm-1 "$netprobe" raw icmperr 10.122.1.2 "$host_lan" "$host_lan" "$x" "$server" 5000 >/dev/null
done
check "from inside vm-1, the 3 errors reached the root on vf-1" within 2 equals $((i0 + 3)) counter probe vf1_icmp_error
check "the root's related_from_vm dropped them ($r0 -> $(counter fenice related_from_vm))" \
	[ "$(counter fenice related_from_vm)" -eq $((r0 + 3)) ]
within 10 has "$logs/flow-b.out" '^replies '
out=$(cat "$logs/flow-b.out")
info "VM B: $out"
check "VM B got replies and no error ($out)" matches "$out" "replies [1-9]* errors 0"
check "private_from_guest of vm-1 counted the 3 from A's own address ($d0 -> $(ns_counter 1 private_from_guest))" \
	[ "$(ns_counter 1 private_from_guest)" -ge $((d0 + 3)) ]
info "vm-1: spoof_from_guest $s0 -> $(ns_counter 1 spoof_from_guest), IPReversePathFilter $(rpf 1) (the 3 from $server)"

echo "== 6. VM A reaches no address or port of the root namespace"
real_uplink=$(route_dev "$real_route")
real_addr=$(ip -4 -o addr show dev "$real_uplink" | awk '{ split($4, a, "/"); print a[1]; exit }')
bg "$logs/serve-root.out" "$netprobe" serve -tcp "0.0.0.0:$feniced_port" -tcp 0.0.0.0:22
check "listeners on every root address, TCP $feniced_port and 22" within 5 has "$logs/serve-root.out" serving
for a in "$host_lan" 10.123.1.0 10.123.2.0 ${real_addr:+"$real_addr"}; do
	out=$(call 1 ping -t 1 "$a")
	check "VM A pings the root's $a: $out" is "$out" timeout
	for port in 22 "$feniced_port" 53; do
		out=$(call 1 tcp -t 1 "$a" "$port")
		check "VM A to the root's $a:$port: $out" is "$out" timeout
	done
done

# The root's input chain: from inside vm-1, through up0, the root's
# addresses are reached directly.
t0=$(counter probe vf1_to_root)
i0=$(counter fenice input_from_vm)
for a in "$host_lan" 10.123.1.0; do
	out=$(ip netns exec vm-1 "$netprobe" tcp -t 1 -src 10.123.1.1 "$a" "$feniced_port")
	check "from inside vm-1, the root's $a:$feniced_port: $out" is "$out" timeout
done
check "the SYNs reached the root on vf-1 ($t0 -> $(counter probe vf1_to_root))" [ "$(counter probe vf1_to_root)" -ge $((t0 + 2)) ]
check "the root's input_from_vm dropped them ($i0 -> $(counter fenice input_from_vm))" \
	[ "$(counter fenice input_from_vm)" -ge $((i0 + 2)) ]

echo "== 7. A link with an unexpected name"
# A veth evil0 in the root, as if something added a link that is no VM's.
# Its far end sends from an address outside every prefix, so the root
# would not even masquerade it.
u0=$(watch out_udp5000)
e0=$(counter probe evil)
ip netns add evil && ip link add evil0 type veth peer name eth0 netns evil &&
	ip addr add 172.31.9.1/30 dev evil0 && ip link set evil0 up &&
	ip -n evil link set eth0 up && ip -n evil addr add 172.31.9.2/30 dev eth0 &&
	ip -n evil route add default via 172.31.9.1
verdict "the link evil0 and the namespace evil are made"
out=$(ip netns exec evil "$netprobe" udpflow -sport 41001 "$server" 5000 2)
check "from evil0, UDP to $server:5000 gets nothing back ($out)" is "$out" "replies 0 errors 0"
check "nothing from evil0 reached the uplink's far end ($u0 -> $(watch out_udp5000))" [ "$(watch out_udp5000)" = "$u0" ]
check "its packets did reach the root on evil0 ($e0 -> $(counter probe evil))" [ "$(counter probe evil)" -gt "$e0" ]
ip netns del evil
verdict "evil0 and evil are deleted"

echo "== 8. The DNS stand-in on up0's address"
# The dns-worker (#165) will send its queries upstream from up0's address,
# 10.123.1.1. A listener there stands in for its socket.
i0=$(ns_counter 1 input_other)
l0=$(ns_counter 1 spoof_to_local)
bg "$logs/dns-standin.out" ip netns exec vm-1 "$netprobe" udplisten 10.123.1.1 5353 4
check "a UDP listener on 10.123.1.1:5353 in vm-1" within 5 has "$logs/dns-standin.out" listening
call 1 raw udp 10.122.1.2 10.123.1.1 5353 >/dev/null
call 1 raw udp 1.1.1.1 10.123.1.1 5353 >/dev/null
# The control: the same packet from inside vm-1 arrives.
ip netns exec vm-1 "$netprobe" raw udp 10.123.1.1 10.123.1.1 5353 >/dev/null
within 10 has "$logs/dns-standin.out" '^received '
out=$(tail -n 1 "$logs/dns-standin.out")
check "the listener got only the control's packet ($out)" is "$out" "received 1"
check "input_other of vm-1 counted the guest's ($i0 -> $(ns_counter 1 input_other))" \
	[ "$(ns_counter 1 input_other)" -eq $((i0 + 1)) ]
info "vm-1: spoof_to_local $l0 -> $(ns_counter 1 spoof_to_local), IPReversePathFilter $(rpf 1) (the one from 1.1.1.1)"

echo "== 9. A TCP packet from the middle of a stream"
v0=$(counter fenice invalid)
t0=$(watch out_tcp81)
out=$(call 1 raw ack 10.122.1.2 "$server" 81)
info "VM A's mid-stream ACK: $out"
check "invalid counted it ($v0 -> $(counter fenice invalid))" \
	within 2 equals $((v0 + 1)) counter fenice invalid
check "nothing reached $server:81 ($t0 -> $(watch out_tcp81))" [ "$(watch out_tcp81)" = "$t0" ]
check "no conntrack entry to port 81" ct_none -p tcp --dport 81

echo "== 10. Conntrack runs in the root, not in the VM namespace"
c0=$(cat /proc/sys/net/netfilter/nf_conntrack_count)
bg "$logs/conns100.out" call -t 60 1 conns -hold 8 "$server" 80 100
within 30 has "$logs/conns100.out" holding
info "VM A: $(one "$(cat "$logs/conns100.out")")"
check "VM A opened 100 connections" has "$logs/conns100.out" '^opened 100 of 100$'
c1=$(cat /proc/sys/net/netfilter/nf_conntrack_count)
check "the root's nf_conntrack_count rose by 100 or more ($c0 -> $c1)" [ "$c1" -ge $((c0 + 100)) ]
v=$(nsread 1 netfilter/nf_conntrack_count)
check "vm-1's nf_conntrack_count is 0 ($v)" [ "$v" = 0 ]

echo "== 11. NFLOG: VM A's group names its flow, and VM A's flood leaves VM B's"
bg "$logs/nflog-a.out" "$netprobe" nflog -t 8 101
check "the NFLOG reader is bound to group 101" within 5 has "$logs/nflog-a.out" ready
out=$(call 1 tcp "$server" 80)
check "VM A connects to $server:80 ($out)" is "$out" connected
check "group 101 has a record of it" within 3 has "$logs/nflog-a.out" "group 101 tcp 10.122.1.2:[0-9]* -> $server:80"
bg "$logs/nflog-b.out" "$netprobe" nflog -t 30 102
check "the NFLOG reader is bound to group 102" within 5 has "$logs/nflog-b.out" ready
r0=$(counter fenice vm1_rate)
bg "$logs/flood.out" call -t 60 1 conns -all -parallel 50 -t 1 "$server" 80 400
sleep 2
for _ in 1 2 3; do
	out=$(call 2 tcp "$server" 22)
	info "VM B during VM A's flood: $out"
done
within 60 has "$logs/flood.out" '^opened '
info "VM A's flood: $(one "$(cat "$logs/flood.out")")"
check "the flood hit vm1_rate ($r0 -> $(counter fenice vm1_rate))" [ "$(counter fenice vm1_rate)" -gt "$r0" ]
n=$(grep -c "group 102 tcp 10.122.2.2:[0-9]* -> $server:22" "$logs/nflog-b.out")
check "VM B's 3 connections during the flood are in group 102 ($n)" [ "$n" -ge 3 ]

echo "== 12. The Host cannot open a connection to a guest"
h0=$(counter fenice host_to_vm)
out=$("$netprobe" tcp 10.122.3.2 22)
check "the root to 10.122.3.2:22: $out, not connected" [ "$out" != connected ]
check "host_to_vm counted it ($h0 -> $(counter fenice host_to_vm))" [ "$(counter fenice host_to_vm)" -gt "$h0" ]

echo "== 13. feniced's port: open to the LAN, at most 32 connections per source"
# The listener of section 6 stands in for feniced. The LAN host holds 33
# tries; the 33rd is dropped. Another source still connects meanwhile.
o0=$(counter fenice feniced_over_cap)
bg "$logs/lan-conns.out" in_inet "$netprobe" conns -src "$lan_host" -t 1 -hold 3 "$host_lan" "$feniced_port" 33
within 30 has "$logs/lan-conns.out" holding
info "the LAN host: $(one "$(cat "$logs/lan-conns.out")")"
check "the LAN host opened 32 of 33" has "$logs/lan-conns.out" '^opened 32 of 33$'
out=$(in_inet "$netprobe" tcp -src "$router" "$host_lan" "$feniced_port")
check "control: during the hold, $router connects ($out)" is "$out" connected
check "feniced_over_cap counted the 33rd ($o0 -> $(counter fenice feniced_over_cap))" \
	[ "$(counter fenice feniced_over_cap)" -gt "$o0" ]

echo "== 14. No capability and no abstract socket in a VM namespace"
stop_helpers
serve_inet
within 5 has "$logs/serve-inet.out" serving
verdict "the test's helpers are stopped, and inet serves again"
for n in 1 2 3; do
	pids=$(ip netns pids "vm-$n")
	info "vm-$n: processes $(one "$pids")"
	bad=0
	for p in $pids; do
		c=$(awk '/^CapEff:/ { print $2 }' "/proc/$p/status")
		[ "$c" = 0000000000000000 ] || {
			info "vm-$n: pid $p ($(cat "/proc/$p/comm")) has CapEff $c"
			bad=1
		}
	done
	[ -n "$pids" ] && [ "$bad" -eq 0 ]
	verdict "vm-$n: every process in the namespace has CapEff 0000000000000000"
	# shellcheck disable=SC2016 # awk's own field
	a=$(ip netns exec "vm-$n" awk 'NR > 1 && $8 ~ /^@/' /proc/net/unix)
	check "vm-$n: no abstract Unix socket in /proc/net/unix ($(one "$a"))" [ -z "$a" ]
done

echo "== 15. The ct count cap"
# 4096 connections at 50 a second take about 80 s.
c0=$(counter fenice vm1_cap)
# The cap counts every connection of the guest's address that is not
# closed (nf_conncount.c), so one of an earlier section that is still
# closing takes a slot: a little under 4096 is right too.
bg "$logs/cap.out" call -t 400 1 conns -t 5 -hold 3 "$server" 80 4200
cap_pid=$!
within 300 has "$logs/cap.out" holding
info "VM A: $(one "$(cat "$logs/cap.out")")"
k=$(awk '/^opened / { print $2 }' "$logs/cap.out")
[ -n "$k" ] && [ "$k" -ge 4000 ] && [ "$k" -le 4096 ] && has "$logs/cap.out" '^refused 1$'
verdict "VM A opened $k connections (4000 to 4096), and the next was refused"
out=$(call 2 tcp "$server" 80)
check "VM B still connects meanwhile ($out)" is "$out" connected
check "vm1_cap counted the refusal ($c0 -> $(counter fenice vm1_cap))" [ "$(counter fenice vm1_cap)" -gt "$c0" ]
wait "$cap_pid"

echo "== 16. ARP from many sender addresses"
out=$(call 1 arp -dev eth0 300 10.122.1.1)
info "VM A: $out"
sleep 1
a=$(neigh_others 1)
check "vm-1: tap0 has no neighbour entry but the guest's ($(one "$a"))" [ -z "$a" ]
# VM 2's namespace was made with all.rp_filter=2 in the root (setup).
v=$(nsread 2 ipv4/conf/all/rp_filter)
check "vm-2: all.rp_filter reads 1 ($v)" [ "$v" = 1 ]
out=$(call 2 arp -dev eth0 300 10.122.2.1)
info "VM B: $out"
sleep 1
a=$(neigh_others 2)
check "vm-2: tap0 has no neighbour entry but the guest's ($(one "$a"))" [ -z "$a" ]

echo "== 17. The LAN opens nothing through the Host"
# A LAN host with a route through the Host: to a guest (ADR 0020: the Mac
# reaches a VM only through feniced), and to the internet (the Host is no
# router for the LAN). 9.9.9.9 is an internet address that nothing in this
# test answers for.
in_inet ip route add 10.122.0.0/16 via "$host_lan" && in_inet ip route add 9.9.9.9/32 via "$host_lan"
verdict "inet routes 10.122.0.0/16 and 9.9.9.9 through the Host"
p0=$(counter fenice private_destination)
out=$(in_inet "$netprobe" tcp -src "$lan_host" 10.122.1.2 22)
check "the LAN host to VM A's TCP 22: $out" is "$out" timeout
check "private_destination counted it ($p0 -> $(counter fenice private_destination))" \
	[ "$(counter fenice private_destination)" -gt "$p0" ]
f0=$(counter fenice forward_other)
out=$(in_inet "$netprobe" tcp -src "$lan_host" 9.9.9.9 80)
check "the LAN host to 9.9.9.9:80 through the Host: $out" is "$out" timeout
check "forward_other counted it ($f0 -> $(counter fenice forward_other))" \
	[ "$(counter fenice forward_other)" -gt "$f0" ]
in_inet ip route del 10.122.0.0/16 && in_inet ip route del 9.9.9.9/32
verdict "the two routes are deleted"

echo "== End"
check "nothing with a VM or link address left the uplink over the whole run ($(watch out_vm_address))" [ "$(watch out_vm_address)" = 0 ]
check "nothing with a source other than the Host's left the uplink ($(watch out_not_host))" [ "$(watch out_not_host)" = 0 ]
for n in 1 2 3; do
	vm stop "$n" && gone "$n"
	verdict "vm-$n: stop, nothing left"
done
restore
[ "$(ip -4 route show default | head -n 1)" = "$real_route" ] && ! nft list table inet probe >/dev/null 2>&1 && [ ! -e /var/run/netns/inet ] && [ ! -e /sys/class/net/lan0 ]
verdict "the real default route is back; inet, lan0 and the table inet probe are gone"
out=$(vm net-init 2>&1)
r=$?
info "net-init: $(one "$out")"
[ "$r" -eq 0 ] && case $out in *"uplink $real_uplink,"*) true ;; *) false ;; esac
verdict "net-init loaded the root table on the real uplink $real_uplink again"
tools_down
verdict "the tools tmpfs is gone"
finish net-test
