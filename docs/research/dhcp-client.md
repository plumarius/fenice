# The DHCP client in fenice-init: socket choice and RFC details

Date: 2026-12-15. Issue #42, pull request #70 (branch `feat/42-uplink-dhcp`,
commit `6a597d4`). Related: #48 (DHCP reservation by MAC), the M2 sysctls in
`docs/research/hardening-sysctls.md` (`rp_filter=1`, `ip_forward=1`).

Status: PR #70 went on to make changes 1 to 5 of "Recommended changes to
PR #70" below: the packet socket, `secs`, the random part of each wait and
the REQUEST retransmits. Changes 6 to 14 are still open.

The code under review is `internal/boot/dhcp.go`, `internal/boot/uplink.go`
and `internal/boot/netlink.go` at that commit. Kernel references point into
the Linux 6.18.67 tree on the build machine
(`~/.cache/fenice/output/qemu-test/build/linux-6.18.67`). Client and server
references point into the source trees listed under "Sources", each pinned
to a commit. RFC references use the section numbers and the line numbers of
the plain-text RFC from rfc-editor.org.

## Summary

- The UDP socket of PR #70 works today with every open-source server we
  read, because the client sets the BROADCAST flag and these servers honor
  it: dnsmasq, BusyBox udhcpd, ISC dhcpd and Kea. QEMU user networking also
  works.
- It has three limits, and the first two were seen live in network
  namespaces:
  1. A reply that is unicast to `yiaddr` never reaches the socket while the
     interface has no address. The kernel finds no route for it and drops
     it (`IpExtInNoRoutes` goes up). So a server that ignores the flag
     breaks the client.
  2. With `rp_filter=1` or `rp_filter=2`, the kernel drops even the
     broadcast OFFER, because there is no route back to the server's
     address yet (`TcpExtIPReversePathFilter` goes up). M2 plans
     `net.ipv4.conf.{all,default}.rp_filter=1`. After that, the first
     lease, and every new lease after a lost one, would fail.
  3. When another interface has an address (a VM TAP in M2), the kernel
     uses that address as the source of the broadcast DISCOVER. RFC 2131
     section 4.1 says it must be 0.0.0.0.
- A packet socket (`AF_PACKET`, `SOCK_DGRAM`, `ETH_P_IP`) removes all three
  limits. It needs only the `syscall` package. A working prototype is about
  120 lines, with a BPF filter, IP and UDP headers and checksums. It
  received both the unicast and the broadcast reply with `rp_filter=1` and
  no address on the interface (seen live, below).
- udhcpc, systemd-networkd and dhcpcd all use a packet socket for the
  broadcast phases. They move to a UDP socket only after the address is on
  the interface, for the unicast renewal.
- Nothing else in PR #70 breaks on the routers we can read. The other
  findings are small: `secs` is always 0, there is no jitter, the REQUEST is
  never sent again, and a NAK from any server is believed.
- Do not send a DUID-based client identifier (RFC 4361). If option 61 is
  ever sent, it must be type 1 plus the MAC. Today the client sends no
  option 61, and that is the safest choice for the MAC reservation of #48.

## Recommended changes to PR #70

### Must change before merge

Nothing we found breaks on dnsmasq (OpenWrt and most home routers that run
Linux), BusyBox udhcpd, ISC dhcpd or Kea. Two cheap changes are still worth
doing now:

1. Fill in `secs` with the seconds since the start of the exchange, and
   never send 0. RFC 2131 allows 0 (Table 5), but systemd sends at least 1
   because "Some DHCP servers will not work correctly if secs == 0"
   (systemd commit `c6f7b693fedf`, and the comment in
   `src/libsystemd-network/dhcp-client-send.c` lines 409 to 419). We could
   not find which server that was. Example:

   ```go
   // in message(), with start = the time Acquire or Renew began
   secs := max(1, min(int(time.Since(start)/time.Second), 0xffff))
   binary.BigEndian.PutUint16(b[8:], uint16(secs))
   ```

2. Correct the claim in the code comment of `listenDHCP` and in the PR text
   that "no raw packet socket is needed". Write down the three limits from
   the summary, so M2 does not turn on `rp_filter` without seeing them.

### Should change soon

Do these before M2 writes `rp_filter=1`, before VMs get TAP addresses, and
before the first test on router firmware we cannot read.

3. Use a packet socket for the broadcast phases: DISCOVER, OFFER, REQUEST
   and ACK in `Acquire`. Keep the UDP socket for `Renew`, which runs while
   the address is on the interface. About 120 lines plus tests. The
   prototype is in the appendix.
4. Retransmit like RFC 2131 section 4.1: 4 s, 8 s, 16 s, 32 s, 64 s, each
   with a random -1 s to +1 s. Today the wait doubles but has no jitter.
5. Send the REQUEST again (for example 4 times, section 3.1 step 5) before
   going back to DISCOVER. Today one lost REQUEST or ACK costs a whole new
   DISCOVER round.

### Can wait

6. In `request`, ignore a NAK whose option 54 is not the server we chose.
   An authoritative dnsmasq that was not chosen NAKs a REQUEST for another
   server ("wrong server-ID", `src/rfc2131.c` lines 1407 to 1447 and 1566
   to 1579). That only matters with two DHCP servers on one LAN.
7. Read option 58 (T1) when present, instead of always half the lease.
   dnsmasq sends T1 with some random fuzz (`src/rfc2131.c` lines 2755 to
   2788). Half the lease is also the RFC default, so this is cosmetic.
8. Clear the BROADCAST flag when `ciaddr` is set (renewal). RFC 2131
   section 4.1 says a client that can receive unicast SHOULD clear it. ISC
   dhcpd then broadcasts the ACK instead of sending it to `ciaddr`. Both
   work.
9. Keep option 121 and option 249 out of the parameter request list. That
   is correct per RFC 3442 as long as we do not request them. If we ever
   request them, we must also implement option concatenation (RFC 3396)
   and drop option 3 when 121 is present.
10. Option 12 (hostname): nice for the router's client list and its local
    DNS. Nothing breaks without it.
11. Option 57 (maximum message size): not needed while the request list is
    short. Needed if option 121 is added (RFC 3442 "Requirements to Avoid
    Sizing Constraints").
12. Address conflict detection (RFC 5227): skip for one Host with a
    reservation. If added later, it costs 4 to 7 seconds at every new lease.
13. Option overload (option 52) and option concatenation: not handled. A
    reply that uses them would be refused or read in part. We found no home
    router that does this for a short request list.
14. Lease timers use Go's monotonic clock, which stops during suspend
    (`runtime/time_linux_amd64.s` line 59 uses `CLOCK_MONOTONIC`). systemd
    uses `CLOCK_BOOTTIME`. This only matters on the laptop if it suspends.

## The socket answer

Switch to a packet socket for INIT, SELECTING and REQUESTING, and keep the
UDP socket for the renewal. Merge #70 with UDP if needed, but make the
switch before M2's `rp_filter=1`.

The evidence, in short:

- Kernel: a unicast to an address that is not on any interface finds no
  route, and `ip_route_input_slow` gives it `ip_error` as its input
  function, which drops it (`net/ipv4/route.c` lines 2392 to 2395, 2477 to
  2481, 2502 to 2506). UDP never sees it.
- Kernel: a broadcast with a non-zero source goes through
  `fib_validate_source` (`route.c` lines 2433 to 2443). With `rp_filter`
  set and no route back to the source, the lookup fails and
  `last_resort` drops it (`net/ipv4/fib_frontend.c` lines 380 to 381 and
  416 to 418).
- Live test (output in section 1): the UDP socket got the broadcast reply
  only with `rp_filter=0`, and never got the unicast reply. The packet
  socket got both, in every case.
- All three common clients use a packet socket in these states, for these
  reasons (section 1c).

## 1. UDP socket or packet socket

### 1a. What Linux does with the reply

The Host's interface is up, has a MAC, and has no IPv4 address. The kernel
still creates an `in_device` for it, so `ip_route_input_slow` runs.

Case 1: the server unicasts the OFFER to `yiaddr` (say 192.0.2.50) and to
the Host's MAC. The frame is for us at layer 2, so it reaches IP.

- `route.c` line 2338: the destination is not 255.255.255.255, so the
  packet does not take the broadcast path.
- `route.c` line 2392: `fib_lookup` for 192.0.2.50. The interface has no
  address, so there is no local route and no subnet route. The lookup
  fails.
- `route.c` lines 2393 to 2395 and 2502 to 2506: the result becomes
  `RTN_UNREACHABLE`, and `local_input` builds a route whose input function
  is `ip_error` (line 2478). `ip_error` drops the packet and counts
  `IpExtInNoRoutes`.
- With `ip_forward=1` (M2), the result is the same: the lookup already
  failed before forwarding is considered.

So the reply never reaches `udp_rcv`. The UDP socket bound to 0.0.0.0:68
would match it (a wildcard bind), but the packet is dropped one layer
lower.

Case 2: the server broadcasts the OFFER to 255.255.255.255 from its own
address (say 192.0.2.1).

- `route.c` lines 2338 to 2339: the destination is the limited broadcast,
  so the code jumps to `brd_input` (line 2433).
- Line 2441: the source is not 0.0.0.0, so the kernel calls
  `fib_validate_source_reason`.
- `fib_frontend.c` line 433: `r` is the interface's `rp_filter`, the
  maximum of `all` and the interface (`include/linux/inetdevice.h` line
  103, `IN_DEV_MAXCONF`).
- With `r == 0`, lines 435 to 456 accept the packet without a route
  lookup. That is the case today, and in QEMU.
- With `r == 1` or `r == 2`, `__fib_validate_source` runs. The reverse
  lookup for 192.0.2.1 fails (no routes at all), so line 381 jumps to
  `last_resort`, and lines 416 to 418 return `IP_RPFILTER` because `rpf` is
  not 0. The packet is dropped and `TcpExtIPReversePathFilter` goes up.

Note that loose mode (`rp_filter=2`) does not help: the lookup has no route
to find on any interface.

Case 3: the source of our own DISCOVER. The socket sends to
255.255.255.255 with no source address. `ip_route_output_key_hash_rcu`
calls `inet_select_addr(dev_out, 0, RT_SCOPE_LINK)` for a limited broadcast
(`route.c` lines 2823 to 2829). When the uplink has no address,
`inet_select_addr` walks every other interface and takes the first
suitable address (`net/ipv4/devinet.c` lines 1392 and 1410 to 1420). So
with a VM TAP at 198.51.100.1, the DISCOVER leaves with source
198.51.100.1. RFC 2131 section 4.1 (lines 1267 to 1269): "DHCP messages broadcast by
a client prior to that client obtaining its IP address must have the
source address field in the IP header set to 0." The servers we read do not
reply to the source address when `ciaddr` is 0, so this breaks nothing we
know of, but it leaks a VM network address to the LAN and is against the
RFC.

### The live test

The test ran on the build machine as root, inside two network namespaces
made for it and deleted at the end (`ip netns list` was empty after). The
build machine kernel is `7.2.9-orbstack`, not 6.18; the 6.18 behavior
above comes from reading the code, which has the same path.

Setup (from `run.sh`):

```sh
ip netns add dhcpS; ip netns add dhcpC
ip link add vS netns dhcpS type veth peer name vC netns dhcpC
ip -n dhcpS addr add 192.0.2.1/24 dev vS
ip -n dhcpS link set vS up; ip -n dhcpC link set vC up
# what dnsmasq does with SIOCSARP before a unicast to yiaddr:
ip -n dhcpS neigh replace 192.0.2.50 lladdr "$MAC_OF_vC" dev vS
```

The client listens twice on `vC`: a UDP socket set up like `listenDHCP`
(`SO_BROADCAST`, `SO_BINDTODEVICE`, bound to 0.0.0.0:68), and an
`AF_PACKET` socket for comparison. The server sends one reply to
192.0.2.50:68 and one to 255.255.255.255:68, from port 67. Output:

```
== rp_filter=0, client has no IPv4 address
packet: ip dst 192.0.2.50 payload b'unicast-to-yiaddr'
udp: ('192.0.2.1', 67) b'broadcast'
packet: ip dst 255.255.255.255 payload b'broadcast'
TcpExtIPReversePathFilter       0                  0.0
IpExtInNoRoutes                 1                  0.0
== rp_filter=1, client has no IPv4 address
packet: ip dst 192.0.2.50 payload b'unicast-to-yiaddr'
packet: ip dst 255.255.255.255 payload b'broadcast'
TcpExtIPReversePathFilter       1                  0.0
IpExtInNoRoutes                 2                  0.0
== rp_filter=2, client has no IPv4 address
packet: ip dst 192.0.2.50 payload b'unicast-to-yiaddr'
packet: ip dst 255.255.255.255 payload b'broadcast'
TcpExtIPReversePathFilter       2                  0.0
IpExtInNoRoutes                 3                  0.0
== rp_filter=0, client has 192.0.2.50/24 (as during a renewal)
udp: ('192.0.2.1', 67) b'unicast-to-yiaddr'
packet: ip dst 192.0.2.50 payload b'unicast-to-yiaddr'
```

The counters add up over the runs: each run adds one "no route" (the
unicast), and the runs with `rp_filter` 1 and 2 each add one reverse path
drop (the broadcast). The UDP socket received a reply in two cases only:
the broadcast with `rp_filter=0`, and the unicast once the address was on
the interface.

The source address test sent a DISCOVER the same way as `udpDHCP.Send`:

```
== no address anywhere in the client namespace
server got (b'discover', ('0.0.0.0', 68))
== another interface (a VM tap, here a dummy) has 198.51.100.1/30
server got (b'discover', ('198.51.100.1', 68))
```

The Go packet socket prototype (appendix) ran with `rp_filter=1` and no
address on `vC`. It sent a DISCOVER it built itself, and the server
answered with one unicast and one broadcast:

```
== Go AF_PACKET client, rp_filter=1, no IPv4 address on vC
got: unicast-to-yiaddr
got: broadcast
server got b'discover' from ('0.0.0.0', 68)
receive: read dhcp-packet: i/o timeout
```

The server's kernel accepted the hand-built datagram, so the IP and UDP
checksums were right. `go vet` reported nothing.

### 1b. Which servers ignore the BROADCAST flag

RFC 2131 section 4.1 (lines 1271 to 1281) says, for a reply not sent
through a relay: if `ciaddr` is set, unicast to `ciaddr`; if `ciaddr` is 0
and the flag is set, broadcast to 255.255.255.255; if both are 0, unicast
to `yiaddr` and `chaddr`. NAKs are always broadcast. Lines 1373 to 1385 make
the flag check a SHOULD for the server, and allow a broadcast when unicast
is not possible.

What real servers do, when `giaddr` is 0:

| Server | `ciaddr` set | `ciaddr` 0, flag set | `ciaddr` 0, flag clear |
|---|---|---|---|
| dnsmasq (`src/dhcp.c` lines 414 to 467) | unicast to `ciaddr` | broadcast | unicast to `yiaddr`, after writing the MAC into the ARP cache with `SIOCSARP` |
| BusyBox udhcpd (`networking/udhcp/dhcpd.c` lines 595 to 623) | unicast to `ciaddr` | broadcast | unicast to `yiaddr`, raw frame |
| ISC dhcpd (`server/dhcp.c` lines 4115 to 4155) | unicast to `ciaddr`, unless the flag or a server id is set: then broadcast | broadcast | unicast to `yiaddr` |
| Kea (`src/bin/dhcp4/dhcp4_srv.cc` lines 3828 to 3856) | unicast to `ciaddr` | broadcast | unicast to `yiaddr` only with the packet filter (`pkt_filter_lpf.h` line 31); else broadcast |

So every open-source server we read honors the flag. We found no source
for a server that ignores it. Closed router firmware may differ; that is
unverified. ISC dhcpd is end of life, and Kea replaced it, but old routers
may still run it.

### 1c. Why udhcpc, systemd-networkd and dhcpcd use packet sockets

BusyBox udhcpc (`networking/udhcp/dhcpc.c`):

- By default it does not set the BROADCAST flag. It sets it only with `-B`
  (lines 632 to 633). So it must receive the unicast to `yiaddr`, which only
  a packet socket can do before the address is set.
- INIT_SELECTING opens the packet socket (lines 1452 to 1456): `socket(PF_PACKET,
  SOCK_DGRAM, htons(ETH_P_IP))` bound to the ifindex (lines 1007 to 1028).
  It sends with `udhcp_send_raw_packet` (lines 691 to 697).
- BOUND -> RENEWING switches to a kernel UDP socket (lines 1499 to 1504) and
  unicasts the renewal to the server (lines 699 to 707).
- RENEWING -> REBINDING switches back to the packet socket (lines 1536 to
  1539), because the rebinding reply may be a broadcast or come from
  another server.
- The BPF filter is compiled out: `#if 0 /* Several users reported breakage
  when BPF filter is used */` (line 1030). It checks every packet in user
  space instead.

systemd-networkd (`src/libsystemd-network/dhcp-client-send.c`; at this
commit it takes the place of the older `dhcp-network.c`, which is gone):

- `client_open_raw_socket` (lines 132 to 174): `AF_PACKET`, `SOCK_DGRAM`,
  bound to the ifindex, with a BPF filter (lines 22 to 130) that checks the
  IP protocol, fragments, the UDP port, the op code, the xid and the MAC.
- `client_open_udp_socket` (lines 176 to 217): bound to 0.0.0.0, not to the
  leased address, "a server refusing the renewal broadcasts the DHCPNAK".
- `dhcp_client_send_message` (lines 665 to 690): DISCOVER, REQUEST in every
  state but RENEWING, and DECLINE go through the packet socket. Only the
  RENEWING REQUEST and RELEASE use UDP.
- The BROADCAST flag is off by default and is an option (lines 421 to 429).
  The comment says some interfaces need it on and "some networks need this
  to be disabled as broadcasts are filtered". A packet socket works both
  ways; a UDP socket works only with the flag on.

dhcpcd (`src/dhcp.c`):

- `send_message` (lines 1808 to 1910) sends through BPF (a packet socket on
  Linux, `src/bpf.c`) unless it has an address and knows the server. The
  comment at lines 1873 to 1884 says sockets bound to an address cannot
  receive broadcasts, and that receiving through BPF "guarantees we have a
  DHCP server attached to the interface we want to configure".
- After the address is set, `dhcp_bind` closes BPF and opens a UDP socket on
  the leased address (lines 2344 to 2372).
- The BROADCAST flag is off unless `-J` is given (`dhcp.c` lines 851 to
  853, `if-options.c` lines 1274 to 1275).

The common reasons: the kernel drops the unicast reply (1a, case 1), so
these clients can leave the flag off and still work on networks that filter
broadcasts; they control the source address; and they do not depend on
`rp_filter` or on routes.

### 1d. A packet socket with only `syscall`

Everything needed is in Go 1.27's `syscall` package for linux/amd64:

- `syscall.AF_PACKET`, `syscall.ETH_P_IP`, `syscall.SockaddrLinklayer` (for
  `Bind` and `Sendto`), and `syscall.SOCK_NONBLOCK`.
- `syscall.SO_ATTACH_FILTER`, `syscall.SockFilter`, `syscall.SockFprog`, and
  the `BPF_*` constants (`zerrors_linux_amd64.go` lines 37, 120, 126, 209,
  1001; `ztypes_linux_amd64.go` lines 487 to 501). `syscall.AttachLsf`
  exists (`lsf_linux.go` line 75) but is marked deprecated in favor of
  `golang.org/x/net/bpf`. A direct `setsockopt` through `syscall.Syscall6`
  does the same thing without the deprecation warning.
- `os.NewFile` on the non-blocking fd registers it with the runtime poller,
  so `File.SetReadDeadline` and `File.Read` give the same deadline behavior
  as `UDPConn` today. `File.SyscallConn().Write` wraps `Sendto`.

What the code has to do by hand:

- Sending: a 20-byte IPv4 header (version, length, TTL, protocol 17,
  source 0.0.0.0, destination 255.255.255.255, header checksum), an 8-byte
  UDP header (68 -> 67, length, checksum over the pseudo-header), and a
  `SockaddrLinklayer` with the broadcast MAC `ff:ff:ff:ff:ff:ff`. With
  `SOCK_DGRAM`, the kernel adds the Ethernet header.
- Receiving: the BPF filter keeps UDP to port 68 that is not a fragment.
  User space then checks the IP version, header length, total length,
  header checksum, the UDP ports and the UDP length, and hands the payload
  to `parseDHCPReply`, which already checks xid and MAC.

Size: the prototype in the appendix is 117 lines without blank lines,
comments and `main`. With tests (checksum, header building, a parser fuzz
target for the IP/UDP layer), about 250 lines in all. It fits the existing
`dhcpConn` interface, so `dhcp.go` does not change.

Things to keep in mind:

- It needs `CAP_NET_RAW`. fenice-init runs as root, so that is fine.
- With only a packet socket, a unicast reply to the leased address arrives
  with no UDP socket on port 68, and the kernel answers with an ICMP port
  unreachable. Keep the UDP socket open (as today) to avoid that, and use
  it for the renewal.
- We did not verify the UDP checksum of received packets in the prototype.
  Checking it is a few more lines; udhcpc does it.

## 2. Option 121 and option 249

RFC 3442 ("DHCP Client Behavior", lines 246 to 271):

- A client that does not support option 121 MUST ignore it.
- A client that supports it MUST install its routes, MUST request both 121
  and 3, and must list 121 before 3 in the parameter request list.
- "If the DHCP server returns both a Classless Static Routes option and a
  Router option, the DHCP client MUST ignore the Router option."
- A router of 0.0.0.0 means "on the link" (lines 209 to 241).
- Clients that request 121 MUST implement option concatenation (RFC 3396)
  (lines 306 to 309), and SHOULD send option 57 (lines 293 to 304).
- Servers SHOULD send both options when the client asked for both, but
  SHOULD NOT include option 3 when they send 121 to a client that asked for
  it (lines 313 to 323).

Option 249 is Microsoft's older code for the same format. dhcpcd reads it
only when 121 is absent (`src/dhcp.c` lines 569 to 581; `dhcp.h` line 128).

What the three clients do:

- udhcpc does not request 121 or 249 by default (they have no `OPTION_REQ`
  flag, `networking/udhcp/common.c` lines 64 and 73). If a server sends
  them anyway, it passes them to the script as `staticroutes` and
  `msstaticroutes` (lines 135 and 144).
- systemd-networkd requests 121 and 33 when `UseRoutes=` is on
  (`src/network/networkd-dhcp4.c` lines 1567 to 1576), and does not install
  the gateway from option 3 when 121 is present (lines 623 to 627).
- dhcpcd requests 121 in its default config (`src/dhcpcd.conf` line 30). If
  121 or 249 is present, it uses only those routes (`src/dhcp.c` lines 556
  to 590).

How often home routers send it: dnsmasq sends an option only when the
client requested it, unless the admin forces it (`src/rfc2131.c` line
2884). OpenWrt's default dnsmasq config sets no option 121
(`package/network/services/dnsmasq/files/dhcp.conf`). We found no source
for consumer firmware; that is unverified.

Recommendation: keep 121 and 249 out of the request list. Then the RFC asks
nothing more of us: we "do not support" the option, so we ignore it, and
servers that follow RFC 3442 send option 3. That is what PR #70 already
does.

If we ever want it, minimal correct handling is small but not tiny:

- Parse the descriptors: width, then `ceil(width/8)` octets, then a 4-byte
  router. About 30 lines.
- If 121 is present, ignore option 3, and take the default route from the
  0.0.0.0/0 entry. Ignoring the other routes breaks the RFC's MUST, so
  either add them through netlink (another 15 lines) or do not request 121.
- Concatenate repeated options (RFC 3396), because 121 can be longer than
  255 bytes. Today `dhcpOptions` keeps only the first copy
  (`dhcp.go` lines 236 to 238).
- Send option 57.

Example of the encoding (RFC 3442 table, lines 197 to 205): a default route
via 192.0.2.1 and an on-link route for 198.51.100.0/24 are

```
121, 13,  0, 192,0,2,1,   24, 198,51,100, 0,0,0,0
          ^ width 0       ^ width 24, 3 octets, router 0.0.0.0
```

## 3. Address conflict detection

RFC 2131:

- Section 2.2 (lines 666 to 668): "the client SHOULD probe the newly
  received address, e.g., with ARP."
- Section 3.1 step 5 (lines 891 to 908) and section 4.4.1 (lines 2118 to
  2138): the client SHOULD check the address with ARP; if it is in use, the
  client MUST send a DHCPDECLINE and SHOULD wait at least ten seconds before
  starting again. The ARP request uses sender IP 0.0.0.0.

RFC 5227 section 2.1.1 (lines 529 to 560) defines the probe: wait 0 to 1 s
(`PROBE_WAIT`), send 3 ARP probes (`PROBE_NUM`) 1 to 2 s apart
(`PROBE_MIN`, `PROBE_MAX`), then wait 2 s (`ANNOUNCE_WAIT`). Any ARP packet
from the probed address in that time means "in use". In total that is
about 4 to 7 seconds per new lease.

What the clients do:

- udhcpc: only with `-a` (off by default). One ARP request, 2000 ms by
  default (`dhcpc.c` lines 1208, 1748 to 1779). On a reply it sends a
  DECLINE, sleeps 3 s and starts over.
- systemd-networkd: only with `SendDecline=yes`, which defaults to false
  (`man/systemd.network.xml` lines 3099 to 3105;
  `networkd-dhcp4.c` line 1004). Then it runs RFC 5227 through `sd-ipv4acd`.
- dhcpcd: on by default (`DHCPCD_ARP` in the default options,
  `if-options.c` line 2803). It probes before it binds the address
  (`dhcp.c` lines 2593 to 2607), with the RFC 5227 times (`arp.h` lines 33
  to 42).

Is it worth it for one Host with a reservation? Not now. The reservation
(#48) means the router never gives our address to another DHCP client. A
conflict would need a device with a static address inside the router's
pool, which is a network mistake we cannot fix anyway. The cost is 4 to 7
seconds at boot, plus about 100 lines (an `AF_PACKET` socket for
`ETH_P_ARP`, the probe loop, DECLINE). If the packet socket of section 1
is added, the ARP part reuses most of it.

A cheaper half-step that the RFC also asks for (section 4.4.1, lines 2136
to 2138): send one gratuitous ARP after setting the address, so the
router's ARP cache is fresh. Linux does not do this when an address is
added.

## 4. Retransmission and the `secs` field

RFC 2131 section 4.1 (lines 1316 to 1332): the client MUST use a randomized
exponential backoff. On 10 Mb/s Ethernet the first wait SHOULD be 4 s plus
a random -1 to +1 s, then 8 s plus random, doubling up to 64 s. Section 3.1
step 5 (lines 913 to 926) says to retransmit the REQUEST the same way,
"four times, for a total delay of 60 seconds", before going back to INIT.
The xid may stay the same or change for each retransmission (lines 1334 to
1343).

`secs` (section 2, lines 534 to 535): "seconds elapsed since client began
address acquisition or renewal process". Table 5 (line 2032) allows "0 or
seconds since DHCP process started" in DISCOVER and REQUEST.

What PR #70 does:

- `uplink.acquire` (`uplink.go` lines 140 to 155) calls `Acquire` with a
  wait of 4, 8, 16, 32, 64, 64 ... seconds. No random part.
- Each `Acquire` sends one DISCOVER (new xid) and, after an OFFER, one
  REQUEST. The REQUEST is never sent again: if it or the ACK is lost, the
  next round starts with a new DISCOVER.
- `secs` is always 0 (`dhcp.go` line 126 makes a zeroed buffer and nothing
  sets bytes 8 and 9).

What the other clients do:

- systemd: 4 s, 8 s, ... up to 64 s, each with -1 to +1 s of random time
  (`sd-dhcp-client.c` lines 665 to 676). `secs` is the time since start,
  at least 1 (`dhcp-client-send.c` lines 409 to 419).
- dhcpcd: doubling with a jitter (`dhcp.c` lines 1828 to 1843). `secs` is
  the time since start (lines 855 to 865).
- udhcpc: a fixed 3 s between DISCOVERs by default (`dhcpc.c` line 1214),
  3 REQUESTs before giving up (lines 1485 to 1497). `secs` is the time
  since start (lines 599 to 603).

Servers and `secs`:

- dnsmasq never reads `secs` (no use in `src/rfc2131.c` or `src/dhcp.c`).
- ISC dhcpd uses it only in failover load balancing: when `secs` is above
  `load-balance-max-secs`, both peers answer; otherwise only the peer that
  owns the client's hash answers (`server/failover.c` lines 5966 to 5982).
  With `secs=0` one peer still answers.
- systemd says some servers do not work with `secs == 0` (commit
  `c6f7b693fedf`). It names none. Unverified.

For one Host, the missing jitter costs nothing in practice (there are no
thousands of clients booting at the same time). It is still a MUST in the
RFC and costs two lines:

```go
jitter := time.Duration(mrand.Int64N(int64(2*time.Second))) - time.Second
offer, err := c.await(xid, time.Now().Add(wait+jitter), dhcpOffer)
```

(`mrand` is `math/rand/v2`; it needs no seed.)

## 5. Options the client should send

Today every message carries options 53, 55 (1, 3, 6, 51), and 50 and 54 in
the SELECTING REQUEST.

Option 57, maximum DHCP message size (RFC 2132 section 9.10, lines 1559 to
1581). Without it, a server keeps the reply to 576 bytes (RFC 2131 section
2, lines 555 to 559). dnsmasq grows its reply buffer only when the client
sends 57 (`src/rfc2131.c` lines 138 to 151). Our requested options fit in
576 bytes with lots of room. udhcpc sends 576 (`dhcpc.c` line 612),
systemd sends the interface MTU (`dhcp-client-send.c` lines 583 to 607).
Nothing breaks without it.

Option 61, client identifier (RFC 2132 section 9.14, lines 1641 to 1670).
If present, servers "use this value to index their database". A common
form is type 1 (Ethernet) plus the MAC. RFC 4361 section 6.1 (lines 309 to
316) says clients that follow it MUST use a DUID-based identifier, not one
based on the MAC.

- udhcpc sends `61 = 01:<MAC>` by default (`dhcpc.c` lines 1336 to 1344).
- systemd-networkd sends a DUID-based one by default
  (`networkd-manager.c` line 774: `DHCP_CLIENT_ID_DUID`). Its comment says
  "some DHCP servers will reject messages without client identifier"
  (`dhcp-client-send.c` lines 454 to 459). Unverified which.
- dhcpcd's shipped config uses `duid`, and its comment warns: "Some
  non-RFC compliant DHCP servers do not reply with this set. In this case,
  comment out duid and enable clientid above." (`src/dhcpcd.conf` lines 13
  to 19.)

Does option 61 change which reservation a router matches? In dnsmasq:

- Without option 61, it uses the MAC (`src/rfc2131.c` lines 247 to 252).
- `find_config_match` (`src/dhcp-common.c` lines 369 to 416) tries
  reservations by client id first, then by MAC, then by hostname. A
  reservation made by MAC (`dhcp-host=<MAC>,...`, which is what OpenWrt's
  static lease page writes) still matches when the client sends option 61.
- But the lease database is keyed by client id when one is sent. A Host
  that switches between "no option 61" and "option 61" may look like two
  clients for the lifetime of the old lease.

Closed firmware may key reservations by client id; that is unverified. So
for #48: keep sending no option 61, as PR #70 does. If one is ever added,
make it `61, 7, 1, <6 bytes of MAC>`, never a DUID, and never change it
after the Host is in the field. Example:

```go
b = append(b, 61, 7, 1)
b = append(b, c.mac...)
```

Option 12, hostname (RFC 2132 section 3.14). Routers show it in their
client list, and dnsmasq puts it in its local DNS. dnsmasq can also match a
reservation by hostname (`dhcp-common.c` lines 409 to 415), but MAC
reservations come first. Nothing breaks without it. If added, use a fixed
name per Host (no home details in the repository).

Option 55, the parameter request list. Ours (1, 3, 6, 51) is enough for
an address, a default route and DNS. RFC 2131 section 4.4.1 (lines 1979 to
1981) says the same list MUST be in every later message; PR #70 does that.
Others ask for more: udhcpc 1, 3, 6, 12, 15, 28, 42 (`common.c` lines 24 to
47), systemd 1, 3, 12, 15, 6 plus extras (`sd-dhcp-client.c` lines 42 to
48). Candidates for later: 42 (NTP, see `clock-floor-and-sntp.md`), 26
(MTU), 58 and 59.

## 6. Renewal

RFC 2131 section 4.4.5 (lines 2209 to 2265):

- At T1 the client enters RENEWING and unicasts the REQUEST to the server
  that gave the lease, with `ciaddr` set and no option 54.
- At T2 it enters REBINDING and broadcasts the same REQUEST.
- T1 defaults to half the lease, T2 to 0.875 of it.
- With no answer, wait half the time left until T2 (RENEWING) or until the
  end of the lease (REBINDING), at least 60 s.
- Section 4.4.4 (lines 2195 to 2199): the client broadcasts "unless the
  client knows the address of a DHCP server". So a broadcast renewal is
  allowed, only not the default.

PR #70 broadcasts the renewal from T1 on, with `ciaddr` set and no options
50 and 54 (`dhcp.go` lines 89 to 92). Its retry wait is half the time to
the end of the lease, at least one minute (`uplink.go` line 186), which is
the REBINDING rule. That is fine.

Do servers answer a broadcast renewal before T2?

- dnsmasq: yes. For a REQUEST without option 50 it takes the "RENEWING or
  REBINDING" branch (`src/rfc2131.c` lines 1468 to 1490) and does not look
  at the time. If it has the lease and `ciaddr` matches, it ACKs and sends
  the ACK to `ciaddr` (`src/dhcp.c` lines 414 to 425). If it has no lease
  and the request was a broadcast, it stays silent (lines 1478 to 1482),
  unless it is authoritative. OpenWrt's default is `authoritative 1` and
  keeps leases in `/tmp/dhcp.leases`, so after a router reboot it can still
  answer.
- BusyBox udhcpd: yes, if it has a lease for that MAC and address
  (`networking/udhcp/dhcpd.c` lines 1246 to 1264). Otherwise silent.
- ISC dhcpd: answers, and because our flag is set, it broadcasts the ACK
  (`server/dhcp.c` lines 4115 to 4120).

The reply reaches the UDP socket in every case: the address is on the
interface by then (the last test above shows the unicast case).

Options 58 and 59 (RFC 2132 sections 9.11 and 9.12). dnsmasq sends them
in every ACK, with a random fuzz (`src/rfc2131.c` lines 2755 to 2788). We
ignore them and use half the lease, which is the RFC default. Reading 58 is
a 5-line change and can wait.

## 7. Other findings in `dhcp.go` and `uplink.go`

Checked against RFC 2131 Table 5 (lines 2023 to 2109), the fields our
messages carry are right: `op` 1, `htype` 1, `hlen` 6, `hops` 0, `xid` new
per exchange and reused from the OFFER for the REQUEST, `ciaddr` 0 except in
renewal, `yiaddr`, `siaddr`, `giaddr` 0, `chaddr` the MAC, `sname` and
`file` empty, the magic cookie, option 53 first, END, then zero padding to
300 bytes (RFC 1542 section 2.1, lines 238 to 249). The SELECTING REQUEST
has 50 and 54 and `ciaddr` 0 (section 4.3.2). The renewal has `ciaddr` and
no 50 or 54. No option order is required by RFC 2131; only RFC 3442 orders
121 before 3.

The RFC 2131 errata (rfc-editor.org errata 488, 489, 490, 6618, 7177,
7367, 7368, 7369, 8719) are all wording fixes. None changes what a client
must do.

Findings, most important first:

1. Medium. The packet socket question of section 1: unicast replies,
   `rp_filter`, and the source address. Fix with change 3.
2. Medium (only with two DHCP servers on the LAN). `request` accepts a NAK
   from any server (`dhcp.go` lines 98 to 104). An authoritative dnsmasq
   that was not chosen NAKs our SELECTING REQUEST with "wrong server-ID"
   (`src/rfc2131.c` lines 1407 to 1447, NAK built at lines 1566 to 1579,
   with its own option 54). Then the client restarts, and it may loop until
   the right server's ACK happens to come first. Fix: in SELECTING, skip a
   NAK whose option 54 is present and differs from the chosen server.
3. Low. No jitter, and the REQUEST is never retransmitted (section 4).
4. Low. `secs` is always 0 (section 4).
5. Low. The BROADCAST flag stays set in the renewal, where RFC 2131
   section 4.1 (lines 1368 to 1369) says a client that can receive unicast
   SHOULD clear it.
6. Low. No option overload (52) and no concatenation of repeated options
   (RFC 2131 section 4.1, lines 1284 to 1315; RFC 3396). A server that puts
   option 51 or 54 into `sname` or `file` would see its reply refused,
   because `parseDHCPReply` requires both.
7. Low. The ACK is not checked against the chosen server's option 54.
   Table 3 (line 1586) says every OFFER, ACK and NAK MUST carry option 54,
   so the check is possible. Only matters with two servers.
8. Low. No random 1 to 10 s wait before the first DISCOVER (section 4.4.1,
   lines 1970 to 1971, a SHOULD). Not useful for one Host; skip.
9. Low, laptop only. Lease timers use the monotonic clock, which does not
   count suspend.
10. Low. A /32 lease, or a router outside the subnet, makes
    `addDefaultRoute` fail (no on-link route to the gateway), and the loop
    retries every 10 s forever. Home routers do not do this.

Things that are right and worth keeping:

- Refusing an OFFER without option 54 is correct: Table 3 makes it a MUST
  for the server, and dhcpcd's default config refuses such replies too
  (`require dhcp_server_identifier`, `src/dhcpcd.conf` line 41).
- The xid and MAC checks in `parseDHCPReply` match section 4.4.1 (lines
  1990 to 1993): a reply with another xid is dropped silently.
- A NAK restarts the process (section 3.1 step 5, line 910). A NAK in
  renewal removes the address, as section 4.4.5 asks when the lease is
  lost.
- The lease start is the time the attempt began, which is before the
  REQUEST was sent (section 4.4.1, lines 2117 to 2119), so the Host never
  thinks its lease is longer than it is.

## Unverified claims

- That some DHCP servers refuse `secs == 0`, and that some refuse messages
  without option 61. Both come from systemd comments and commit messages
  that name no server.
- How closed consumer router firmware handles the BROADCAST flag, option
  121, and reservations when option 61 is present. We read only open-source
  servers (dnsmasq, udhcpd, ISC dhcpd, Kea).
- The live tests ran on the build machine's kernel, `7.2.9-orbstack`, not
  on 6.18.67. The 6.18 behavior comes from reading its source; the code
  paths named in section 1a are the ones the counters point to.
- The prototype does not check the UDP checksum of received packets, and it
  was not run inside the fenice image or on real hardware.
- The size estimate for address conflict detection (about 100 lines) is a
  guess based on the packet socket prototype.

## Sources

RFCs, from https://www.rfc-editor.org/rfc/ (plain text):

- RFC 2131, Dynamic Host Configuration Protocol. Sections 2, 2.2, 3.1, 4.1,
  4.3.2, 4.4.1, 4.4.4, 4.4.5; Tables 3 and 5.
- RFC 2131 and RFC 2132 errata, from https://www.rfc-editor.org/errata.json.
- RFC 2132, DHCP Options. Sections 3.14, 9.10, 9.11, 9.14.
- RFC 1542, Clarifications and Extensions for BOOTP. Sections 2.1, 3.1.1.
- RFC 3442, Classless Static Route Option.
- RFC 4361, Node-specific Client Identifiers for DHCPv4. Section 6.1.
- RFC 5227, IPv4 Address Conflict Detection. Section 2.1.1.

Source code:

- Linux 6.18.67 (build machine): `net/ipv4/route.c`,
  `net/ipv4/fib_frontend.c`, `net/ipv4/devinet.c`,
  `include/linux/inetdevice.h`.
- dnsmasq, git://thekelleys.org.uk/dnsmasq.git, commit `19234e33a2bb`:
  `src/dhcp.c`, `src/rfc2131.c`, `src/dhcp-common.c`.
- OpenWrt, https://github.com/openwrt/openwrt, branch main:
  `package/network/services/dnsmasq/files/dhcp.conf` and `dnsmasq.init`.
- BusyBox, https://github.com/mirror/busybox, commit `394f10024382`:
  `networking/udhcp/dhcpc.c`, `dhcpd.c`, `common.c`, `arpping.c`.
- systemd, https://github.com/systemd/systemd, commit `c8a2b3b1b3dc`:
  `src/libsystemd-network/dhcp-client-send.c`, `sd-dhcp-client.c`;
  `src/network/networkd-dhcp4.c`, `networkd-manager.c`,
  `man/systemd.network.xml`. Commit `c6f7b693fedf` (secs > 0).
- dhcpcd, https://github.com/NetworkConfiguration/dhcpcd, commit
  `9ad4c11608fe`: `src/dhcp.c`, `src/dhcp.h`, `src/arp.h`,
  `src/if-options.c`, `src/dhcpcd.conf`.
- ISC DHCP, https://github.com/isc-projects/dhcp, commit `2cee61e8d9db`:
  `server/dhcp.c`, `server/failover.c`, `common/lpf.c`.
- Kea, https://github.com/isc-projects/kea, commit `1165ddb78979`:
  `src/bin/dhcp4/dhcp4_srv.cc`, `src/lib/dhcp/pkt_filter_lpf.h`,
  `src/lib/dhcp/pkt_filter_inet.h`.
- Go 1.27.4 source: `src/syscall/zerrors_linux_amd64.go`,
  `ztypes_linux_amd64.go`, `lsf_linux.go`, `syscall_linux.go`;
  `src/runtime/time_linux_amd64.s`.

## Appendix: packet socket prototype

This is the code used in the live test, minus its `main`. It builds with
`CGO_ENABLED=0` and only the standard library. It implements the
`dhcpConn` interface of `dhcp.go`.

```go
//go:build linux

package boot

import (
	"encoding/binary"
	"errors"
	"os"
	"syscall"
	"time"
	"unsafe"
)

type packetDHCP struct {
	f       *os.File
	rc      syscall.RawConn
	ifindex int
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// The filter keeps IPv4 UDP datagrams to port 68 that are not fragments.
// With SOCK_DGRAM, offset 0 is the IP header.
var dhcpFilter = []syscall.SockFilter{
	{Code: syscall.BPF_LD | syscall.BPF_B | syscall.BPF_ABS, K: 9},                                  // A = protocol
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, Jt: 0, Jf: 6, K: syscall.IPPROTO_UDP}, // UDP?
	{Code: syscall.BPF_LD | syscall.BPF_H | syscall.BPF_ABS, K: 6},                                  // A = flags, fragment offset
	{Code: syscall.BPF_JMP | syscall.BPF_JSET | syscall.BPF_K, Jt: 4, Jf: 0, K: 0x1fff},             // a fragment?
	{Code: syscall.BPF_LDX | syscall.BPF_B | syscall.BPF_MSH, K: 0},                                 // X = IP header length
	{Code: syscall.BPF_LD | syscall.BPF_H | syscall.BPF_IND, K: 2},                                  // A = UDP destination port
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, Jt: 0, Jf: 1, K: 68},                  // port 68?
	{Code: syscall.BPF_RET | syscall.BPF_K, K: 0xffff},                                              // keep
	{Code: syscall.BPF_RET | syscall.BPF_K, K: 0},                                                   // drop
}

func listenPacketDHCP(ifindex int) (*packetDHCP, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, int(htons(syscall.ETH_P_IP)))
	if err != nil {
		return nil, err
	}
	// Attach the filter before bind, so no other packet queues up first.
	prog := syscall.SockFprog{Len: uint16(len(dhcpFilter)), Filter: &dhcpFilter[0]}
	if _, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_ATTACH_FILTER,
		uintptr(unsafe.Pointer(&prog)), unsafe.Sizeof(prog), 0); e != 0 {
		syscall.Close(fd)
		return nil, e
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_IP), Ifindex: ifindex}); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "dhcp-packet") // non-blocking: the runtime poller gives deadlines
	rc, err := f.SyscallConn()
	if err != nil {
		f.Close()
		return nil, err
	}
	return &packetDHCP{f: f, rc: rc, ifindex: ifindex}, nil
}

func checksum(b []byte, sum uint32) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// Send broadcasts msg from 0.0.0.0:68 to 255.255.255.255:67.
func (p *packetDHCP) Send(msg []byte) error {
	ip := make([]byte, 28, 28+len(msg))
	ip[0] = 0x45 // version 4, 20-byte header
	binary.BigEndian.PutUint16(ip[2:], uint16(28+len(msg)))
	ip[8] = 64 // TTL
	ip[9] = syscall.IPPROTO_UDP
	copy(ip[16:20], []byte{255, 255, 255, 255}) // the source stays 0.0.0.0
	binary.BigEndian.PutUint16(ip[10:], checksum(ip[:20], 0))
	udp := ip[20:28]
	binary.BigEndian.PutUint16(udp[0:], 68)
	binary.BigEndian.PutUint16(udp[2:], 67)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(msg)))
	pkt := append(ip, msg...)
	// The UDP checksum covers a pseudo-header: addresses, protocol, length.
	pseudo := uint32(0xffff+0xffff) + syscall.IPPROTO_UDP + uint32(8+len(msg))
	c := checksum(pkt[20:], pseudo)
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:], c)
	to := &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_IP), Ifindex: p.ifindex, Halen: 6,
		Addr: [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}
	var serr error
	err := p.rc.Write(func(fd uintptr) bool {
		serr = syscall.Sendto(int(fd), pkt, 0, to)
		return serr != syscall.EAGAIN
	})
	return errors.Join(err, serr)
}

// Receive returns the UDP payload of the next IPv4 datagram from port 67.
func (p *packetDHCP) Receive(deadline time.Time) ([]byte, error) {
	if err := p.f.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	buf := make([]byte, 1500)
	for {
		n, err := p.f.Read(buf)
		if err != nil {
			return nil, err
		}
		b := buf[:n]
		if n < 20 || b[0]>>4 != 4 || b[9] != syscall.IPPROTO_UDP {
			continue
		}
		hl := int(b[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(b[2:]))
		if hl < 20 || total > n || total < hl+8 || checksum(b[:hl], 0) != 0 {
			continue
		}
		udp := b[hl:total]
		ulen := int(binary.BigEndian.Uint16(udp[4:]))
		if binary.BigEndian.Uint16(udp[0:]) != 67 || binary.BigEndian.Uint16(udp[2:]) != 68 || ulen < 8 || ulen > len(udp) {
			continue
		}
		return append([]byte(nil), udp[8:ulen]...), nil
	}
}
```
