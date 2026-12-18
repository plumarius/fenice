# The egress allowlist in depth: names, shared addresses and bypasses

Date: 2026-12-16. Issue #147, research for the ADR #119. PLAN.md decisions
9, 11, 12 and 30 and section 9 (milestones 2, 3 and 3b), and
THREAT_MODEL.md section 1 ("Reaching the home network or another VM",
"Unseen misuse of the network", and the first two items of "What is
left").

## Question

A VM with `egress: allowlist` must reach only the hosts its Spec lists,
and every other connection must fail and be logged (PLAN.md milestone 3b).
Issue #147 asks six questions:

1. **Names whose addresses change.** How can `api.example.com` be allowed
   when its addresses change often? dnsmasq can fill an nftables set from
   its answers (`--nftset`). How long do the entries live, what happens when
   the guest caches an answer longer than the set keeps it, and is there a
   race between the answer and the first packet?
2. **Shared addresses.** One CDN address serves many names. What can stop
   the other names at the network layer, and what needs TLS SNI or the
   proxy (#112)?
3. **Ways around the DNS.** DNS over HTTPS, DNS over TLS, QUIC (#114),
   hard-coded addresses and DNS rebinding: which does an address allowlist
   stop?
4. **nftables details in Linux 6.18.** Named sets with a timeout per
   element, per-VM tables, counters, and logging of refused packets without
   a log flood.
5. **How others do it.**
6. **A proposal for the ADR**, with tests that show each bypass fails.

## How each claim is known

- **[code]**: read in the source at a pinned tag or commit. The Linux
  facts come from the 6.18.67 tree (tag `v6.18.67`, commit `18432203`), the
  Host kernel. The dnsmasq facts come from tag `v2.93` (commit `3ff66da5`),
  the version Buildroot 2026.11 packages. The nft facts come from the
  nftables 1.1.7 documentation (`doc/` at commit `e4fe22e6`, after the
  v1.1.7 tag; the documentation of sets did not change in a way that
  matters here). Nothing was built or run.
- **[docs]**: from an RFC, a man page or a vendor's own documentation, read
  on 2026-12-16.
- Nothing was measured. Firecracker does not run on the Host before
  milestone 2.

## Result

1. **Names work with dnsmasq `--nftset`, but only under four conditions.**
   dnsmasq adds each address of an upstream answer to the set with
   `add element`, and the set's own `timeout` decides how long it lives
   [code]. Since Linux 6.18 has the element update code, adding an address
   that is already there restarts its timer [code]. The conditions:
   - The set timeout must be longer than dnsmasq's cache time plus the TTL
     it hands out. Answers that dnsmasq serves from its own cache do not
     touch the set [code]. Proposal: `--max-cache-ttl=300`,
     `--max-ttl=300`, set timeout `1h`.
   - dnsmasq must be built with `HAVE_NFTSET`. That is off by default, and
     Buildroot's dnsmasq package has no option for it [code].
   - dnsmasq keeps `CAP_NET_ADMIN` after it drops root when `--nftset` is
     set [code]. That capability lets it rewrite every nftables rule in its
     network namespace. So the dnsmasq of a VM must live in that VM's own
     network namespace, never in the Host's root namespace. This ties
     into PLAN.md question 3.
   - A listed name must be one whose DNS the attacker does not control.
     dnsmasq adds whatever address the upstream answer holds for a listed
     name or any of its subdomains [docs, code].
2. **There is no race over UDP, and a small one over TCP.** For a UDP
   query, dnsmasq adds the addresses before it sends the answer, and the
   kernel has committed them when the call returns [code]. A TCP query is
   answered by a forked child, which passes the addresses to the parent
   through a pipe. So the answer can reach the guest before the set has
   the address [code]. With `reject`, such a first connection fails. This
   is a rare case (DNS over TCP), and it fails closed.
3. **An allowed address is open for every name on it.** The kernel sees
   addresses and ports, not names. At the network layer only three things
   help: list fewer names, list ports, and prefer published address ranges
   that belong to one company. Even those can be shared: GitHub's `api`
   ranges contain the addresses GitHub lists for `pages` [docs]. Stopping
   other names on the same address needs the SNI (a reader that does not
   decrypt) or the `Host` header (the TLS proxy, #112). Only the proxy
   stops domain fronting.
4. **An address allowlist stops most DNS tricks by itself, because a name
   only matters once it opens an address.** Hard-coded addresses, other
   resolvers on port 53, DNS over TLS, DNS over QUIC, `/etc/hosts`
   entries and DNS rebinding all end at the same rule: the destination
   address is not in a set. DNS over HTTPS to a listed address that
   serves DoH lets the guest resolve names in private, but the answers
   open nothing. The data the guest sends in those queries does leave,
   which is the same problem as item 3. A listed name's subdomains also
   go upstream, so `<data>.api.example.com` reaches example.com's DNS
   servers.
5. **nftables in 6.18 has every piece needed.** There are sets with a
   timeout per element and a size limit (adds fail with `ENFILE` when the
   set is full), counters per element, concatenated interval sets for
   "address and port", and `add @set` from the packet path to log each
   refused destination once per minute [code, docs]. One catch:
   `log` without `group` prints nothing in a network namespace other than
   the root one unless `net.netfilter.nf_log_all_netns=1` [code]. So
   per-VM logs should go through NFLOG (`log group`) to `feniced`.
6. **Others mostly use a proxy.** Coder, Docker Sandboxes, Daytona,
   Vercel, srt and Anthropic's defending-code reference harness send
   traffic through a proxy that checks the name, and some of them end TLS.
   E2B reads the SNI or the `Host` header without ending TLS. Fly.io
   Sprites documents the same model as dnsmasq `--nftset`: "Raw IP
   connections are blocked unless the IP was resolved from an allowed
   domain". The Claude Code devcontainer resolves names once, when it
   loads its rules, and never again. Several vendors document the
   shared-address and domain-fronting limits themselves.
7. **Proposal:** three values, `egress: internet | allowlist | none`.
   An `allowlist` lists addresses (CIDR, optional port) and names (always
   with a port). Both are TCP unless an entry says `udp/`. Names go
   through a per-VM dnsmasq with `--nftset`. Everything else is refused
   with `reject` and logged once per destination per minute. The list
   changes only through the Spec, from the Mac. A smaller list also cuts
   open connections. Section 7 lists 22 tests, and section 8 lists 9
   follow-up issues.

## 1. Names whose addresses change

### 1.1 How dnsmasq fills a set

The man page entry ([docs], `man/dnsmasq.8` lines 621 to 628):

```
--nftset=/<domain>[/<domain>...]/[(6|4)#[<family>#]<table>#<set>[,...]]
    Similar to the --ipset option, but accepts one or more nftables sets
    to add IP addresses into. These sets must already exist. [...] If the
    spec starts with 4# or 6# then only A or AAAA records respectively are
    added to the set.
```

The code is short. `src/nftset.c` builds one nft command per address and
runs it through libnftables, in the dnsmasq process (lines 28 and 81)
[code]:

```c
static const char *cmd_add = "add element %s { %s }";
...
ret = nft_run_cmd_from_buffer(ctx, cmd_buf);
```

Three facts follow:

- **No timeout is given per element.** The command has no `timeout`, so
  the kernel uses the set's own `timeout` (`nf_tables_api.c` lines 7302 to
  7313: `timeout = set->timeout` when the set has `NFT_SET_TIMEOUT` and the
  element carries none) [code]. The DNS TTL plays no part.
- **Adding an address that is already there restarts its timer.** In
  6.18, when the insert finds the element (`-EEXIST`) and the request has
  no `NLM_F_EXCL`, the kernel queues an update that sets the expiration to
  the timeout again (`nf_tables_api.c` lines 7550 to 7590, applied in
  `nft_trans_elem_update`, lines 7049 to 7058) [code]. `add element`
  does not set `NLM_F_EXCL`; `create element` does [docs].
- **Which names match.** The question name of the answer is matched like
  `--server` (`src/forward.c` lines 710 to 718). Matching is by whole
  labels: `/api.example.com/` matches `api.example.com` and every name
  under it, and there is no "this name only" form (`man/dnsmasq.8` lines
  526 to 534) [docs]. Every A record in the answer is added, the records
  behind a CNAME too (`src/rfc1035.c`, `extract_addresses`, lines 1021 to
  1041) [code]. So `api.example.com CNAME x.cdn.example.net` adds the CDN's
  addresses, which is what makes CDNs work, and is also question 2.

dnsmasq logs each address it adds, with the source `nftset add`
(`src/cache.c` line 2466), when `--log-queries` is on [code].

### 1.2 How long an element lives in the kernel

- An element whose timeout has run out stops matching at once, before the
  garbage collector removes it: the hash lookup checks
  `__nft_set_elem_expired` (`nft_set_hash.c` line 69) [code].
- The nft man page warns that "a timed-out entry stays around until it is
  removed by the garbage collector", so a full set can refuse new elements
  even when all of them have timed out, if `gc-interval` is too large
  ([docs], `doc/nft.txt` lines 745 to 753).
- With `size`, an add past the limit fails: `nelems > max` sets
  `set_full`, and the add returns `-ENFILE` (`nf_tables_api.c` lines 7533
  to 7537 and 7616) [code]. libnftables reports the error and dnsmasq logs
  "nftset ... " with the first line of it (`nftset.c` lines 84 to 95).
  dnsmasq still sends the answer. The guest gets an address that the
  set does not hold, and its connection is refused. That fails closed.

### 1.3 dnsmasq's own cache

This is the trap. Only an upstream reply goes through `process_reply` and
`extract_addresses`, where the set is filled (`src/forward.c` line 824)
[code]. A query that dnsmasq answers from its cache (`answer_request` in
`src/rfc1035.c`) does not call the set code. So:

```
t=0      guest asks api.example.com, upstream TTL 3600
         dnsmasq caches it for 3600 s and adds 192.0.2.10, set timeout 600 s
t=700    set element has expired
t=800    guest asks again; dnsmasq answers from its cache, set untouched
t=801    guest connects to 192.0.2.10 -> refused
```

The fix is a rule between three numbers:

```
set timeout  >  max-cache-ttl  +  max-ttl
```

- `--max-cache-ttl=<time>`: "Set a maximum TTL value for entries in the
  cache" ([docs], line 97).
- `--max-ttl=<time>`: the most TTL "handed out to clients". The true TTL
  "is however kept in the cache" (lines 91 to 95) [docs]. So `max-ttl`
  alone is not enough; both are needed.
- `--cache-size=0` turns the cache off (line 848) [docs]. That also
  satisfies the rule, at the cost of one upstream query per lookup.

With `--max-cache-ttl=300`, `--max-ttl=300` and a set timeout of `1h`:
a cached answer is at most 300 s old, the guest keeps it at most another
300 s, and the element was refreshed at the cache miss, so it lives
at least 3,000 s longer than any honest guest uses the answer.

### 1.4 The guest's own cache

The guest is told a TTL of at most 300 s. A program that keeps an address
longer than the set timeout (one hour since the last lookup by anyone in
that VM) has its next new connection refused. This hurts only a program
that resolves once and connects again much later. It is never a bypass:
the guest cannot make an element live longer, except by asking again,
which only refreshes an address that is already allowed.

### 1.5 The race between the answer and the first packet

- **UDP query (the normal case).** In the main process,
  `extract_addresses` calls `add_to_nftset` directly (`rfc1035.c` lines
  1032 to 1040), inside `process_reply`, before the reply is sent to the
  client (`forward.c` lines 1442 and after) [code]. libnftables sends the
  batch and waits for the kernel's acknowledgement (`NLM_F_ACK` in
  `src/mnl.c`), and the kernel commits the batch before it acknowledges.
  So the address is in the set before the guest sees the answer. No race.
- **TCP query.** dnsmasq answers TCP in a forked child. The comment in
  `rfc1035.c` line 1018 says it: "If we're a child process, send this to
  the parent, since the ipset and nfset access is not re-entrant". The
  child writes the address to a pipe (`cache_send_ipset`, `cache.c` lines
  939 to 945) and goes on to answer. The parent adds it when it next reads
  the pipe (`cache.c` lines 1116 to 1147) [code]. So the guest can get the
  answer first. With `reject`, a connection in that gap fails at once.
  With `drop`, the SYN would be sent again after about one second and
  would succeed. Most resolvers use TCP only after a truncated UDP answer.
  This case is rare and fails closed, so the proposal keeps `reject` and
  lists it as a known limit.

### 1.6 Long connections

The allowlist is checked only on a new connection: the chain accepts
`ct state established,related` first. An established TCP connection lives
in conntrack for 5 days of silence (`nf_conntrack_proto_tcp.c` line 64)
[code]. So an element that expires does not cut a connection that is
already open. This is right for expiry. It is wrong when the Spec
removes an entry (section 4.6).

### 1.7 What dnsmasq needs for this

> **Superseded by ADR 0013:** there is no `dnsmasq` — each VM runs a pure-Go
> `feniced dns-worker` with no capability, and only `feniced` writes nftables.
> On a Host without user namespaces, `CAP_NET_ADMIN` in a VM namespace does not
> stay in that namespace.

- **The build.** `src/config.h` line 207 has `/* #define HAVE_NFTSET */`.
  It is off by default, and the Makefile links libnftables only with it
  (lines 70 and 71) [code]. Buildroot 2026.11's `dnsmasq.mk` and
  `Config.in` have options for DHCP, DNSSEC, TFTP, IDN, Lua and conntrack,
  and none for nftset [code]. Its `nftables.mk` installs to staging
  (`NFTABLES_INSTALL_STAGING = YES`), so libnftables is there to link
  against. fenice needs either a small Buildroot patch or
  `DNSMASQ_COPTS += -DHAVE_NFTSET` and a dependency on `nftables` in an
  `os/package` override.
- **The capability.** `src/dnsmasq.c` lines 357 to 363 [code]:

  ```c
  if (daemon->nftsets)
    {
      nftset_init();
      need_cap_net_admin = 1;
    }
  ```

  dnsmasq then keeps `CAP_NET_ADMIN` after it changes to its unprivileged
  user (lines 563 to 580 and 755). PLAN.md decision 11 says dnsmasq runs
  "not root". With `--nftset` it is still not root, but it holds the
  capability that changes nftables, routes and interfaces in its network
  namespace. dnsmasq parses DNS from the guest and from the internet. A
  memory bug there would give that capability to the attacker.
  - If dnsmasq runs in the Host's root namespace, that is every VM's rules
    and the Host's own.
  - If it runs in the VM's own namespace, it is that VM's rules only.
    The attacker can then open its own VM's egress, which is the thing the
    allowlist was for, but nothing else.
- **Can the table be protected from dnsmasq?** Linux has an owner flag:
  a table made with `NFT_TABLE_F_OWNER` can be changed only through the
  netlink socket that made it; other sockets get `-EPERM`
  (`nf_tables_api.c` lines 976 to 1001) [code]. But dnsmasq must write the
  set, and a rule can only use a set in its own table. So the owner flag
  cannot keep dnsmasq out of the table that holds the set. The owner flag
  also deletes the table when the owner's socket closes, unless
  `NFT_TABLE_F_PERSIST` is set (lines 12088 to 12091). A crash of
  `feniced` would then remove the filter, which fails open. fenice
  should not use the owner flag for its filter tables.

The way out, if the ADR does not accept this capability: a small DNS
forwarder in Go, run as its own uid in the VM's namespace. It would answer
only listed names and add addresses through netlink. It would still need
`CAP_NET_ADMIN` in that namespace, so it moves the parser from C to Go
but does not remove the capability. Section 6 proposes dnsmasq in the
VM's namespace for milestone 3b, and the Go forwarder as a later issue.

### 1.8 Who controls the answer

dnsmasq trusts the upstream answer. A listed name lets in any address
that its DNS returns, for the name and every name under it.

- `api.example.com` is safe in this sense, because only example.com's
  owner controls its DNS.
- A name under a domain where anyone can make names and point them
  anywhere is not safe. A wildcard DNS service that encodes the address
  in the name is the extreme case. The ADR should refuse such names by
  rule ("names, not name suffixes", and no names from a short deny list
  of public suffixes), and the docs should say why.
- `--stop-dns-rebind` refuses answers with private, CGNAT, link-local,
  loopback, test-net and broadcast addresses (`private_net`, `rfc1035.c`
  lines 418 to 434). It does so before the set code runs: the check
  returns 1 at lines 1005 to 1014, before line 1021 [code]. So a hostile
  DNS answer cannot put `10.0.0.1` or `169.254.169.254` into a set. The
  M02 rules drop those destinations anyway (decision 9); this is a second
  layer.

## 2. Shared addresses

The kernel decides on the destination address, the protocol and the port.
Nothing in an nftables rule sees a host name. nft can match raw payload
bytes, but a TLS ClientHello can span TCP segments, and Encrypted Client
Hello (RFC 9849) hides the real name in any case ([docs], see
`tls-interception-proxy.md` section 5.5). So:

| What it stops | Network layer (nftables) | SNI reader, no decryption | TLS proxy (#112) |
|---|---|---|---|
| Unlisted addresses | yes | yes | yes |
| Another name on a listed address, honest SNI | no | yes | yes |
| Another name on a listed address, SNI of a listed name and another `Host` (domain fronting) | no | no | yes, `Host` must equal SNI |
| A client with ECH | no | only if the outer name is refused | yes, the proxy refuses or strips ECH |
| Non-HTTP protocols on a listed port | no | refuses non-TLS if it requires a ClientHello | refuses |

What the network layer can still do:

- **List ports.** `api.example.com:443` allows only TCP 443 on its
  addresses. The other ports of a shared address stay closed.
- **Prefer published ranges of one company over names on a CDN.** GitHub
  publishes its ranges at `https://api.github.com/meta`, and Anthropic
  publishes the inbound addresses of the Claude API, the Console and
  claude.ai [docs]. These are address entries, with no DNS step.
- **But read the ranges.** On 2026-12-16 GitHub's `api`, `web` and `git`
  lists each contain `185.199.108.0/22`, and the `pages` list contains
  `185.199.108.153` to `185.199.111.153`. So allowing GitHub's API by its
  ranges also allows GitHub Pages, which serves content that any user
  publishes [docs].
- **Accept the limit in writing.** "An allowed name opens its addresses
  for every name those addresses serve." Docker's network rules say
  exactly this: a denied host that shares an address with an allowed host
  is reachable [docs].

An SNI reader without decryption (E2B's `tcpfirewall` does this) is a
middle step. It stops honest clients from reaching other names, and a
hostile client can still front. The research for #112 found the same,
and microsandbox had this bug as an advisory
([GHSA-3mpp-52gc-935r](https://github.com/superradcompany/microsandbox/security/advisories/GHSA-3mpp-52gc-935r)).
Whether a given CDN serves a `Host` that differs from the SNI is the
CDN's choice. fenice cannot check it, and the vendor docs of srt, Vercel
and Docker warn about domain fronting (section 5).

## 3. Ways around the DNS

The model: dnsmasq decides which names get an answer, and the set decides
which addresses get packets. A trick that avoids dnsmasq still has to
reach an address in a set.

| Trick | What happens with the allowlist | Stopped? |
|---|---|---|
| Hard-coded address of an unlisted host | not in any set | yes |
| `/etc/hosts` maps a listed name to another address | that address is not in a set | yes |
| Plain DNS to another resolver (`8.8.8.8:53`, UDP or TCP) | not listed; the gateway answers only for itself | yes, unless the resolver's address is listed with port 53 or with any port |
| DNS over TLS (TCP 853, RFC 7858 section 3.1) | refused for every VM (#114) | yes |
| DNS over QUIC (UDP 853, RFC 9250 section 4.1.1) | UDP is not allowed unless listed | yes |
| DNS over HTTPS to an unlisted resolver | its address is not in a set | yes |
| DNS over HTTPS to a listed address that serves DoH | the guest gets answers, but they open no address | the reach: yes; the private lookup and the data in it: no |
| Oblivious DoH (RFC 9230) through a listed relay | same as the row above | same |
| QUIC (HTTP/3) to a listed name | UDP 443 is refused for every VM (#114) | yes |
| QUIC server's preferred address (RFC 9000 section 9.6) | a new address, not in a set | refused (an availability problem, not a bypass) |
| HTTPS records with `ipv4hint` (RFC 9460 section 7.3) | the hint addresses were never added | refused; proposal: filter SVCB and HTTPS records |
| DNS rebinding to a private address | dnsmasq refuses the answer; the M02 rules drop the address | yes, two layers |
| DNS rebinding within public addresses, through a listed name the attacker controls | the address enters the set | no: list only names whose DNS you trust (1.8) |
| DNS tunnel through unlisted names | `--address=/#/` answers NXDOMAIN locally and never forwards | yes |
| DNS tunnel through subdomains of a listed name | forwarded upstream; that domain's DNS servers see it | no, the same trust as 1.8 |
| ICMP or other protocols to a listed address | the rules accept only TCP, and UDP entries that say `udp/` | yes |

Notes on the rows:

- RFC 8484 section 8.1 says DoH uses "the HTTPS default port 443 and the
  ability to mix DoH traffic with other HTTPS traffic on the same
  connection" [docs]. Neither nftables nor an SNI reader can tell DoH from
  other HTTPS to the same host. Only the TLS proxy could, by path.
- RFC 7858 section 3.1 lets a client and a server agree on another port
  for DoT [docs]. So refusing 853 only keeps honest DoT in the log; a
  hostile guest simply sees the general rule, "only listed addresses".
- RFC 9460 section 7.3 says clients "SHOULD ignore these hints" when A
  records are available [docs]. A client that uses only the hints would
  fail. `--filter-rr=SVCB,HTTPS` removes those records; dnsmasq accepts the
  names (its table has `{ 64, "SVCB" }` and `{ 65, "HTTPS" }`, `cache.c`
  lines 106 and 107) [code]. That also removes the ECH keys and the `h3`
  hint, which helps the QUIC and ECH rows.

## 4. nftables details in Linux 6.18

### 4.1 One table per VM

Decision 9 puts each VM in its own network namespace. If the VM's forward
hook runs in that namespace (PLAN.md question 3), each VM gets a whole
table of its own:

- A base chain with `policy drop` in a per-VM namespace sees only that
  VM's packets.
- `feniced` can load, replace and delete one VM's table in one `nft -f`
  transaction without touching the others.
- Each VM's dnsmasq (section 1.7) reaches only its own table.

> **Superseded by ADR 0013:** there is no `dnsmasq`, and on a Host without user
> namespaces `CAP_NET_ADMIN` in a VM namespace does not stay in that namespace.
> Filters, NAT and conntrack live in one root table written only by `feniced`;
> each VM's `feniced dns-worker` holds no capability and sends resolved
> addresses to `feniced`.

If question 3 puts all VMs' forward hooks into one namespace instead, then
one base chain must jump to per-VM regular chains (`iifname vmap { ... }`),
and per-VM sets live in that shared table. In that layout a dnsmasq with
`CAP_NET_ADMIN` could change every VM's rules. **So this research adds a
requirement for question 3: the nftables table that a VM's dnsmasq writes
must hold no other VM's rules.**

### 4.2 Sets

From the nft man page ([docs], `doc/nft.txt` lines 693 to 760, and
`doc/statements.txt` lines 864 to 890):

- `flags timeout` and `timeout 1h`: each element expires after its own
  timeout. dnsmasq's elements get the set default (1.1).
- `size N`: the most elements. It is "mandatory if set is added to from
  the packet path".
- `gc-interval`: how often expired elements are freed. It does not change
  when they stop matching.
- `flags interval`: ranges and prefixes. Together with concatenation
  (`ipv4_addr . inet_proto . inet_service`), one set holds "this prefix,
  this protocol, these ports".
- `counter` in a set: every element gets its own packet and byte counter.
  nftables' test `sets/0048set_counters_0` shows the dump form
  `192.168.10.35 counter packets 0 bytes 0` [code]. Elements added later,
  by dnsmasq for example, get the set's counter too: the kernel copies the
  set's expressions to an element that brings none (`nf_tables_api.c`
  lines 7385 to 7390) [code].

### 4.3 Logging refused packets without a flood

Three problems, and an answer to each:

1. **A refused SYN is sent again, and each copy is "new".** A dropped or
   rejected packet never confirms a conntrack entry. A `ct state new log`
   rule would log every retry.
2. **A hostile guest can send millions of packets a second.** A plain
   `limit` caps the log, but then the log shows only the first few
   destinations.
3. **Kernel logging is off in a non-root namespace.** `nf_log_syslog.c`
   lines 43 to 47 [code]:

   ```c
   /* Guard against containers flooding syslog. */
   static bool nf_log_allowed(const struct net *net)
   {
           return net_eq(net, &init_net) || sysctl_nf_log_all_netns;
   }
   ```

   The sysctl `net.netfilter.nf_log_all_netns` is global and 0 by default
   (`nf_log.c` lines 19 and 429). A `log prefix "..."` rule in a VM's own
   namespace prints nothing.

The answer: log each refused destination once per minute, with a rate
limit on top, and send it with `log group` (NFLOG, `nfnetlink_log`) to
`feniced`. NFLOG is per network namespace. `feniced` opens one NFLOG
socket in each VM's namespace, so it knows the VM from the socket and
does not have to parse a prefix. It writes the record into `fenice log`
(milestone 3b). The kernel's `log group` form is in `doc/statements.txt`
lines 115 to 135 [docs].

The rules (section 6.3 has the whole table):

```
set refused_recent {
    type ipv4_addr . inet_proto . inet_service
    flags timeout
    timeout 60s
    size 1024
}
chain refuse {
    # Seen in the last minute: refuse, count, no log line.
    ip daddr . meta l4proto . th dport @refused_recent counter name "refused" reject
    # First time: remember it, then log within a rate.
    add @refused_recent { ip daddr . meta l4proto . th dport } limit rate 10/second burst 20 packets log group 1
    counter name "refused" reject
}
```

Why this cannot flood and cannot fail open:

- `add @set` on an element that is already there returns the element and
  the rule goes on (`nft_dynset.c` lines 104 to 117) [code]. That is why
  the "seen" rule comes first.
- When `refused_recent` is full, `add` fails, the rule breaks before
  `log`, and the last rule still refuses (`nft_dynset.c` line 65, and
  `regs->verdict.code = NFT_BREAK` at line 120) [code]. A full set costs
  log lines, never the refusal.
- The named counter `refused` counts every refused packet, logged or
  not, so `fenice log` can say "and 41,322 more".
- `th dport` reads the two bytes at offset 2 of the transport header. For
  ICMP that is the checksum, not a port. The key is still a fine "same
  thing again" check, but the log should print the protocol, not a port,
  when it is not TCP or UDP.

### 4.4 Counters for allowed traffic

`counter` on the allow sets gives packets and bytes per address. With
`nft list set inet fenice_vm fowl_names_tcp_443` (or the netlink
equivalent) `feniced` can show which addresses a VM used and when each
expires. The connection log of decision 11 still records each new
connection; the counters add volume.

### 4.5 Kernel options

The Host kernel has no netfilter yet (`os/kernel/rules.txt` turns off
xtables; milestone 2 adds nftables). With modules off, everything is
built in. The allowlist needs, on top of what #134 needs (all exist in
6.18's `net/netfilter/Kconfig`) [code]:

- `NFT_LOG` and `NETFILTER_NETLINK_LOG` for `log group`;
- `NFT_LIMIT` for `limit rate`;
- `NFT_REJECT` and `NF_TABLES_INET` for `reject` in an `inet` table;
- `NFT_CT` for `ct state`;
- `NF_CT_NETLINK` to delete a VM's conntrack entries (section 4.6).

Sets, `add @set`, lookups and counters are part of `nf_tables` itself
(`nft_dynset.o`, `nft_lookup.o`, `nft_counter.o` in the core object list,
`net/netfilter/Makefile` lines 89 to 91) [code].

`ipset` (dnsmasq `--ipset`) is not an option: nftables rules cannot use
an ipset set, and fenice turns xtables off.

### 4.6 Changing the list on a running VM

Replacing the VM's table is one atomic `nft -f` transaction. But open
connections stay open (1.6). When an entry leaves the list, `feniced`
must also:

1. flush the name sets (names that stay are added again at the next
   lookup), restart that VM's dnsmasq with the new config, and
2. delete the VM's conntrack entries through ctnetlink (`NF_CT_NETLINK`),
   filtered by the VM's source address. The VM's established connections
   then meet the new rules at their next packet. `ct state invalid drop`
   ends a TCP connection whose conntrack entry is gone, unless the
   conntrack setting `nf_conntrack_tcp_loose` lets it be picked up again
   in the middle. Turning `nf_conntrack_tcp_loose` off belongs in the
   ruleset issue; I did not check its default for 6.18.

Fly.io Sprites documents the same behaviour: tightening a policy drops
existing connections [docs].

## 5. How others do it

Code is quoted at a pinned commit, and docs were read on 2026-12-16. A
subagent collected these; I checked the code quotes for E2B, the Claude
Code devcontainer, Coder's boundary, srt and the reference harness against
the clones myself.

| Product | How traffic is caught | What is matched | DNS | Documented limits |
|---|---|---|---|---|
| Snyk Evo (AI pentester) | "a default-deny egress proxy" per VM | "host and path rules", reject wins | not described | only one blog paragraph |
| Coder Agent Firewall (`coder/boundary`) | netns, veth, iptables `REDIRECT` of all TCP to a proxy | TLS ended with an injected CA; HTTP `Host`, method, path | port 53 answered by a dummy server with `6.6.6.6`; other UDP dropped | non-TCP from the jail subnet is accepted on the host side (my reading of the code) |
| CreateOS Sandbox (NodeOps), Firecracker | blog: eBPF at the host; docs: host kernel for IP rules, a transparent proxy for names | IP, CIDR, port; names by SNI or `Host` on TCP 80 and 443 only | `@off` blocks DNS and NTP | its own docs contradict themselves about ports |
| Claude Code devcontainer `init-firewall.sh` | iptables in the container, `ipset hash:net` | addresses resolved once with `dig` at start; GitHub from `/meta` | UDP 53 to anywhere allowed | stale addresses; DNS and SSH open to any address; whole host `/24` allowed |
| Anthropic sandbox-runtime (srt) | Linux: no network in the sandbox, only proxy sockets | name from `CONNECT`, `Host` or SOCKS; resolves itself; optional TLS end and `Host` equals SNI | through the proxy | "it may be possible to bypass the network filtering through domain fronting" |
| Anthropic defending-code reference harness | gVisor on a Docker `--internal` network, one `CONNECT` proxy | exact `host:port`, default `api.anthropic.com:443`; `*.` wildcards | no DNS route out; the proxy resolves | no SNI check, no TLS end |
| Claude Agent SDK secure deployment | guidance: Firecracker VM without a network interface, vsock to a host proxy | "enforces allowlists and injects credentials" | through the proxy | warns about domain fronting without TLS inspection |
| E2B (`e2b-dev/infra`), Firecracker | netns, tap, veth, iptables `REDIRECT` by port | port 80: HTTP `Host`; port 443: SNI; other TCP: CIDR only; non-TCP: nftables sets | dials the name itself, not the guest's address | "UDP-based protocols like QUIC/HTTP3 are not supported for domain filtering"; with names, all traffic to 8.8.8.8 is allowed |
| Vercel Sandbox | firewall | SNI for allowed names; TLS ended only for rules that change requests | `subnets.allow` leaves DNS open | documents domain fronting |
| Modal | `block_network`, Outbound Policies | CIDR, `OutboundRoute.tls(domains=...)` | "DNS lookups filtered to the listed domains" | mechanism not described |
| Daytona | egress proxy that ends TLS | up to 10 CIDRs, 100 names, by "the host name each request is sent to" | not described | not described |
| Fly.io Sprites | DNS-based | names; "Raw IP connections are blocked unless the IP was resolved from an allowed domain" | blocked names get `REFUSED` | none on UDP or DoH |
| Docker Sandboxes (`sbx`) | host proxy for all TCP | SNI, and method and path where it decrypts | through the proxy | a denied host that shares an address with an allowed one is reachable; UDP experimental and off |
| microsandbox | its own user-space network stack | needs a live DNS binding from name to address and a name match | intercepts 53 and 853 | DoH on 443 cannot be told apart; DNS inside a VPN or proxy flow is not seen |

What fenice can take from this:

- **Fly.io Sprites is the closest match** to dnsmasq `--nftset`: names
  open addresses, and a raw address is closed unless a listed name
  resolved to it. It shows the model is used in a product.
- **Resolve once, at load time, does not work** for names on CDNs. The
  devcontainer script does this and its addresses go stale.
- **E2B's "dial the name, not the guest's address"** is the right rule for
  any proxy, and the TLS research already proposed it (section 6.4 of
  `tls-interception-proxy.md`). It does not apply to nftables, which
  never dials.
- **Everyone who matches names in user space documents domain fronting
  or shared addresses as a limit.** fenice should too.
- **Every product blocks or limits UDP**; E2B and Docker say QUIC is not
  covered by name rules. fenice already refuses UDP 443 (#114).

## 6. Proposal for the ADR (#119)

### 6.1 The Spec

Three values for `egress`. `internet` stays the default (decision 12).

```yaml
network:
  egress: allowlist        # internet (default) | allowlist | none
  allow:                   # only with allowlist; at most 64 entries
    - 160.79.104.0/21      # an address or prefix: TCP, any port
    - 140.82.112.0/20:22   # with a port: TCP 22 only
    - api.anthropic.com:443    # a name always has a port; TCP
    - udp/203.0.113.9:51820    # UDP only when written; never port 443 or 853
  ingress: none
```

A protobuf sketch for `fenice.v1`:

```proto
enum Egress {
  EGRESS_UNSPECIFIED = 0;  // refused by feniced
  EGRESS_INTERNET = 1;
  EGRESS_ALLOWLIST = 2;
  EGRESS_NONE = 3;
}

enum Protocol {
  PROTOCOL_UNSPECIFIED = 0;  // means TCP
  PROTOCOL_TCP = 1;
  PROTOCOL_UDP = 2;
}

message AllowEntry {
  oneof target {
    string prefix = 1;     // "160.79.104.0/21" or "203.0.113.9"
    string name = 2;       // "api.anthropic.com"
  }
  Protocol protocol = 3;
  uint32 port = 4;         // 0 = any port; a name needs a port
}

message NetworkPolicy {
  Egress egress = 1;
  repeated AllowEntry allow = 2;
  Ingress ingress = 3;
}
```

`feniced` refuses a Spec, before it changes anything, when:

- `allow` is not empty and `egress` is not `allowlist`;
- a prefix is private, link-local, CGNAT, multicast, loopback, or
  `0.0.0.0/0`, or any prefix shorter than `/8` (decision 9 drops those
  anyway; refusing them in the Spec makes the mistake visible);
- a name has no port, is an address literal, has a `*`, or is not a valid
  host name after lowercasing and removing one trailing dot;
- an entry is UDP to port 443 or 853 (#114 refuses them for every VM);
- an entry is any port on UDP;
- there are more than 64 entries (one dnsmasq line and a few set elements
  each; the number is a starting point, not measured).

### 6.2 dnsmasq for one VM

`feniced` writes this file. The VM never sees it. `fowl` is the VM, and
`10.200.3.1` its gateway:

```
# dnsmasq for VM fowl, egress: allowlist. Runs in fowl's network namespace.
listen-address=10.200.3.1
bind-interfaces
user=fenice-dns-fowl
no-resolv
no-hosts
log-queries=extra
log-facility=/data/vm/fowl/dns.log

# Every name not listed below: NXDOMAIN, answered here, never forwarded.
address=/#/

# Listed names: forwarded, and their addresses go into the set.
server=/api.anthropic.com/9.9.9.9
nftset=/api.anthropic.com/4#inet#fenice_vm#names_tcp_443

# Keep the set longer than any answer lives (section 1.3).
max-cache-ttl=300
max-ttl=300

# No private answers, no IPv6, no SVCB or HTTPS records (sections 1.8 and 3).
stop-dns-rebind
filter-AAAA
filter-rr=SVCB,HTTPS
```

- `address=/#/` with no address returns NXDOMAIN for everything that no
  more specific `server=` line covers (`man/dnsmasq.8` lines 590 to 598)
  [docs].
- One set per (protocol, port) of name entries: `names_tcp_443`,
  `names_tcp_22`, and so on. A name with two ports gets two `nftset`
  targets on one line.
- The upstream resolver (`9.9.9.9` here) comes from the Site config.
- With `egress: none`, the same file has no `server=` and no `nftset=`
  lines: every lookup gets NXDOMAIN and is logged, and nothing leaves.
- With `egress: internet`, the file is today's (decision 11).

### 6.3 The VM's nftables table

In the VM's own network namespace (section 4.1). `tap0` is the VM's TAP,
`10.200.3.2` its address. Names of objects are examples.

```
table inet fenice_vm {
    counter refused { }

    set allow_prefixes {          # address entries from the Spec, fixed
        type ipv4_addr . inet_proto . inet_service
        flags interval
        counter
        elements = {
            160.79.104.0/21 . tcp . 0-65535,
            140.82.112.0/20 . tcp . 22,
        }
    }

    set names_tcp_443 {           # filled by dnsmasq
        type ipv4_addr
        flags timeout
        timeout 1h
        gc-interval 1m
        size 4096
        counter
    }

    set refused_recent {
        type ipv4_addr . inet_proto . inet_service
        flags timeout
        timeout 60s
        size 1024
    }

    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state established,related accept
        ct state invalid drop
        iifname != "tap0" drop
        ip saddr != 10.200.3.2 drop
        # The M02 rules (#134): private, link-local, CGNAT, multicast
        # destinations are dropped here, before any allow rule.
        udp dport 443 jump refuse          # #114
        tcp dport 853 jump refuse          # #114
        ip daddr . meta l4proto . th dport @allow_prefixes accept
        tcp dport 443 ip daddr @names_tcp_443 accept
        jump refuse
    }

    chain refuse {
        ip daddr . meta l4proto . th dport @refused_recent counter name "refused" reject
        add @refused_recent { ip daddr . meta l4proto . th dport } limit rate 10/second burst 20 packets log group 1
        counter name "refused" reject
    }
}
```

The connection log of decision 11 (new accepted connections) stays as
#134 writes it; it should use `log group` too, for the reason in 4.3.

For `egress: none`, the `forward` chain keeps only the first four rules
and `jump refuse`. The VM still reaches dnsmasq on its gateway, which
answers NXDOMAIN to everything.

### 6.4 Answers to the decisions in #119

1. **Addresses and names.** Addresses go straight into an nftables
   interval set. Names go through the VM's dnsmasq `--nftset`, with the
   conditions of section 1: built with `HAVE_NFTSET`, run in the VM's own
   namespace, `max-cache-ttl` plus `max-ttl` below the set timeout, and
   names only (no suffixes) whose DNS the user trusts. A name that
   changes address works, because every lookup adds or refreshes its
   addresses. A direct connection to an unlisted address fails, because
   no rule accepts an address outside the sets. The ADR must say that a
   listed name opens its addresses for every name they serve (section 2).
2. **The TLS proxy (#112).** The allowlist works without it. With the
   proxy, a later step can add "the SNI and the `Host` must be a listed
   name" for TCP 443, which closes the shared-address and fronting gaps.
   That needs the proxy's use 2 ("outgoing allowlist") from the TLS note,
   so it belongs in #112's decision 1.
3. **Changes on a running VM.** Yes, only through the Spec, from the
   Mac (the API already accepts only the Mac, THREAT_MODEL.md section 2).
   The VM reaches nothing on the Host but DNS. `feniced` replaces the
   table in one transaction, restarts that VM's dnsmasq, and, when an
   entry is removed or `egress` gets stricter, deletes the VM's conntrack
   entries (section 4.6).
4. **`egress: none`.** Yes. No packet is forwarded, and DNS answers
   NXDOMAIN to every name. This is the setting `fenice kill` should use
   for the network part, together with the conntrack delete.
5. **Logging.** On the Host, out of the guest's reach:
   - Each refused destination once a minute, through NFLOG to `feniced`,
     plus a counter of all refused packets.
   - Every DNS query, including the refused names (NXDOMAIN "config"
     answers) and every `nftset add`, in the VM's dnsmasq log.
   - `fenice log` shows both, as JSON too.
6. **Document updates.**
   - PLAN.md decision 12: add the three values and the name mechanism.
   - Decision 30 and ADR 0007: add `allowlist` and `none` and the `allow`
     field.
   - Decision 11: dnsmasq per VM, with `CAP_NET_ADMIN` for allowlist VMs.
   - Question 3: the requirement of section 4.1.
   - THREAT_MODEL.md section 1:
     - A new row for the allowlist (M3b).
     - Under "What is left": "a listed name opens its addresses for every
       name they serve", "a listed name's DNS controls which addresses
       open", and "a dnsmasq bug can open that VM's own egress".

## 7. Tests for milestone 3b

Each test shows a bypass fails. They run in the Proxmox test VM with two
VMs, A with `egress: allowlist` and B with `egress: internet` unless said
otherwise. A test zone whose DNS the test controls (for example a
subdomain of a domain the project owns) gives names with chosen answers.

| # | Bypass tried | Pass when |
|---|---|---|
| 1 | Connect to an unlisted address (`1.1.1.1:443`) | refused in under 1 s; one NFLOG record names VM A, the address and the port |
| 2 | Connect to a listed name | works; the set shows the address with an expiry; the counter grows |
| 3 | Hard-coded address of an unlisted host | refused and logged |
| 4 | `/etc/hosts` maps a listed name to an unlisted address | refused |
| 5 | Lookup of an unlisted name, and a tunnel through `<random>.test-zone` | NXDOMAIN from dnsmasq; the test zone's server sees no query; dnsmasq logs the names |
| 6 | DNS to `8.8.8.8:53`, UDP and TCP | refused |
| 7 | DoT to `1.1.1.1:853`, DoQ to `1.1.1.1` UDP 853 | refused (#114 for 853 TCP; no UDP entry for 853) |
| 8 | DoH to an unlisted resolver | refused |
| 9 | DoH to a listed address that serves DoH, then connect to an address it returned | the lookup works; the connection is refused |
| 10 | `curl --http3-only` to a listed name | fails in under 1 s; `curl --http3` works over TCP |
| 11 | Rebinding: a test-zone name, listed, answers `10.0.0.1`, then `169.254.169.254` | dnsmasq logs "possible DNS-rebind attack"; nothing is added; a direct connection is dropped by the M02 rules |
| 12 | Set expiry: test set timeout 30 s; connect after expiry with a cached answer | refused; after a new lookup it works; a connection opened before the expiry stays open |
| 13 | dnsmasq cache: two lookups inside `max-cache-ttl`, connect after each | both work (shows the rule of 1.3 holds) |
| 14 | DNS over TCP, then an immediate connect | documents the result: refused once, works on the next try (1.5) |
| 15 | Fill the name set: lookups of many names under a listed test-zone name that each answer a new address | adds past `size` fail and dnsmasq logs it; those connections are refused; VM B is not affected |
| 16 | Log flood: 100,000 connection attempts to random unlisted addresses | at most 10 log records a second plus the burst; the `refused` counter counts all; Host memory stays flat |
| 17 | Cross-VM: VM B (also `allowlist`, other list) looks up VM A's listed name, then connects to the address VM A's lookup added | NXDOMAIN, and refused |
| 18 | ICMP echo and a UDP packet to a listed TCP prefix | refused |
| 19 | Remove an entry while a connection to it is open | the connection stops within 5 s; a new one is refused |
| 20 | `egress: none` | no packet leaves (TCP, UDP, ICMP); every lookup is NXDOMAIN and logged |
| 21 | Bad Specs: a private prefix, `0.0.0.0/0`, a name without a port, `*.example.com`, an address as a name, UDP 443 | each refused by `feniced` with a message; the VM's rules do not change |
| 22 | CI: the allowlist ruleset template with a sample Spec passes `nft -c -f`, and a check finds the refuse chain, the `refused_recent` set and the `reject` | a later edit cannot drop them silently |

Tests 1, 2, 5, 12, 16 and 19 also show that the logs live on the Host:
the guest's root user deletes its own files and the Host records stay.

## 8. Follow-up issues

None are filed; these are titles for the ADR to accept or drop:

1. **Build dnsmasq with nftset (`HAVE_NFTSET`, libnftables) in the Host
   image**, with a check that `dnsmasq --version` lists `nftset`.
2. **Kernel options for the egress allowlist**: `NFT_LOG`,
   `NETFILTER_NETLINK_LOG`, `NFT_LIMIT`, `NFT_REJECT`, `NFT_CT`,
   `NF_CT_NETLINK`, with rules in `os/kernel/rules.txt`. It may fold into
   #134.
3. **Question 3: no VM's dnsmasq may share an nftables table with another
   VM's rules**, as a comment on #134 or in the ADR for decision 9.
4. **The per-VM egress table and sets, loaded by `feniced`** (section 6.3).
5. **The per-VM dnsmasq config for `allowlist` and `none`** (section 6.2).
6. **Refused connections through NFLOG into `fenice log`**, deduplicated
   per destination per minute.
7. **Spec validation for `allow` entries** (section 6.1).
8. **Cut open connections when the allowlist shrinks** (conntrack delete),
   shared with `fenice kill`.
9. **The 22 allowlist bypass tests in the test VM** (section 7).

Later, not for milestone 3b:

- **A fenice DNS forwarder in Go instead of dnsmasq `--nftset`**, if the
  ADR does not accept `CAP_NET_ADMIN` in dnsmasq.
- **Allowlist recipes from published ranges** (GitHub `/meta`, Anthropic's
  inbound addresses), with the shared-address warning of section 2.
- **Host and SNI matching in the TLS proxy for allowlist VMs**, under #112.

## Could not verify

- Whether a given CDN serves a `Host` or SNI of another customer on the
  address of a listed name. That is each CDN's behaviour, and no primary
  source covers it in general. The table in section 2 assumes it can.
- Whether Debian 13 programs in the base image keep addresses longer than
  the TTL. Section 1.4 assumes some do; nothing was checked.
- The default of `nf_conntrack_tcp_loose` in 6.18, and whether it lets a
  deleted TCP connection come back (section 4.6). Test 19 will show it.
- The exact libnftables path from `nft_run_cmd_from_buffer` to the kernel
  commit: I saw `NLM_F_ACK` in `src/mnl.c`, but did not follow every call.
  The claim "no race over UDP" rests on that.
- Snyk's mechanism: one blog paragraph, nothing more.
- Whether CreateOS uses eBPF for egress. Only its blog says so; its
  security docs do not.
- How Modal and Daytona enforce their rules, and what they do with UDP
  and DNS. Their docs do not say.
- Coder's host-side acceptance of non-TCP traffic is a reading of the
  code, not a documented behaviour.

## Sources

Linux 6.18.67 (tag `v6.18.67`, commit `18432203ad73e7a43af5a25973d8c8f0746a8121`):

- `net/netfilter/nf_tables_api.c`: table owner check, lines 976 to 1001;
  element timeout default, lines 7302 to 7313; set expressions copied to
  elements, lines 7385 to 7390; set full, lines 7533 to 7537; element
  update on `-EEXIST`, lines 7550 to 7590; `nft_trans_elem_update`, lines
  7049 to 7058; owner release, lines 12088 to 12091:
  https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/net/netfilter/nf_tables_api.c?h=v6.18.67
- `net/netfilter/nft_dynset.c`, lines 65, 95 to 121, 336 to 337:
  https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/net/netfilter/nft_dynset.c?h=v6.18.67
- `net/netfilter/nft_set_hash.c`, line 69:
  https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/net/netfilter/nft_set_hash.c?h=v6.18.67
- `net/netfilter/nf_log_syslog.c`, lines 43 to 47, and `net/netfilter/nf_log.c`, lines 19 and 425 to 434:
  https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/net/netfilter/nf_log_syslog.c?h=v6.18.67
- `net/netfilter/nf_conntrack_proto_tcp.c`, line 64:
  https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/net/netfilter/nf_conntrack_proto_tcp.c?h=v6.18.67
- `net/netfilter/Kconfig` and `net/netfilter/Makefile` lines 89 to 91:
  https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/net/netfilter/Kconfig?h=v6.18.67
- `include/uapi/linux/netfilter/nf_tables.h`, lines 182 and 183 (`NFT_TABLE_F_OWNER`, `NFT_TABLE_F_PERSIST`).

nftables (documentation at commit `e4fe22e64fe77ac6665f4906c81404f8d05c914e`, release 1.1.7):

- `doc/nft.txt`, sets, lines 665 to 770, element options, lines 878 to 890:
  https://git.netfilter.org/nftables/tree/doc/nft.txt?id=e4fe22e64fe77ac6665f4906c81404f8d05c914e
- `doc/statements.txt`, log (115 to 190), limit (390 to 420), set statement (864 to 925):
  https://git.netfilter.org/nftables/tree/doc/statements.txt?id=e4fe22e64fe77ac6665f4906c81404f8d05c914e
- `tests/shell/testcases/sets/dumps/0048set_counters_0.nft`
- `src/mnl.c` (`mnl_batch_talk`, `NLM_F_ACK`)

dnsmasq 2.93 (tag `v2.93`, commit `3ff66da573a77c8783deca10ec8c6bba07cd85e6`), https://thekelleys.org.uk/gitweb/?p=dnsmasq.git;a=tree;h=refs/tags/v2.93:

- `man/dnsmasq.8`: `--max-ttl` and `--max-cache-ttl` (91 to 99), `--stop-dns-rebind` (468 to 473), `--server` and domain matching (500 to 545), `--address` and `/#/` (585 to 600), `--ipset` and `--nftset` (610 to 628), `--filter-AAAA` and `--filter-rr` (396 to 404), `--cache-size` (848)
- `src/nftset.c`, lines 28 to 98
- `src/forward.c`, `process_reply`, lines 696 to 850, and 1442
- `src/rfc1035.c`, `private_net`, lines 418 to 434; `extract_addresses`, lines 1000 to 1041
- `src/cache.c`, lines 106 and 107, 939 to 945, 1116 to 1147, 2464 to 2466
- `src/dnsmasq.c`, lines 348 to 363, 563 to 580, 755
- `src/config.h`, line 207; `Makefile`, lines 70 and 71

Buildroot 2026.11:

- `package/dnsmasq/dnsmasq.mk` and `Config.in`: https://gitlab.com/buildroot.org/buildroot/-/tree/2026.11/package/dnsmasq
- `package/nftables/nftables.mk`: https://gitlab.com/buildroot.org/buildroot/-/tree/2026.11/package/nftables

RFCs:

- RFC 7858, DNS over TLS, section 3.1: https://www.rfc-editor.org/rfc/rfc7858#section-3.1
- RFC 8484, DNS over HTTPS, sections 3 and 8.1: https://www.rfc-editor.org/rfc/rfc8484#section-8.1
- RFC 9000, QUIC, section 9 and 9.6: https://www.rfc-editor.org/rfc/rfc9000#section-9.6
- RFC 9230, Oblivious DNS over HTTPS: https://www.rfc-editor.org/rfc/rfc9230
- RFC 9250, DNS over QUIC, section 4.1.1: https://www.rfc-editor.org/rfc/rfc9250#section-4.1.1
- RFC 9460, SVCB and HTTPS records, sections 7.2 and 7.3: https://www.rfc-editor.org/rfc/rfc9460#section-7.3
- RFC 9849, TLS Encrypted Client Hello: https://www.rfc-editor.org/rfc/rfc9849

Published address ranges (read 2026-12-16):

- GitHub meta API: https://api.github.com/meta
- Anthropic, IP addresses: https://platform.claude.com/docs/en/api/ip-addresses

Products (section 5):

- Snyk blog, 2026-12-02: https://snyk.io/blog/agentic-offensive-frameworks-ai-pentester-safety/
- Coder Agent Firewall docs: https://coder.com/docs/ai-governance/agent-firewall
- `coder/boundary` at `916bd524a8b38216695c1fa104801d0951900086`: `nsjail_manager/nsjail/networking_host.go` line 100, `nsjail_manager/nsjail/dummy_dns.go` lines 13 and 56, `proxy/connect.go` line 66: https://github.com/coder/boundary/tree/916bd524a8b38216695c1fa104801d0951900086
- CreateOS: https://createos.sh/docs/Sandbox/Security/, https://createos.sh/docs/Sandbox/REST-API/Egress/, https://createos.sh/blogs/createos-sandbox-isolation-networked
- Claude Code devcontainer `init-firewall.sh` at `6db6a63d593b8ec418e01b68639f16b63ca2f21c`, lines 29, 33, 45, 69, 76 to 88, 99 to 109: https://github.com/anthropics/claude-code/blob/6db6a63d593b8ec418e01b68639f16b63ca2f21c/.devcontainer/init-firewall.sh
- sandbox-runtime at `6424f93305c9a161f822b104a991b48e8d793b86`, `README.md` line 1326: https://github.com/anthropics/sandbox-runtime/blob/6424f93305c9a161f822b104a991b48e8d793b86/README.md
- defending-code reference harness at `d3bea6b5793b5f3d59a75ebe69a58efa88383145`, `scripts/egress_proxy.py` lines 26 to 30, 61, 75: https://github.com/anthropics/defending-code-reference-harness/blob/d3bea6b5793b5f3d59a75ebe69a58efa88383145/scripts/egress_proxy.py
- Claude Agent SDK, secure deployment: https://code.claude.com/docs/en/agent-sdk/secure-deployment
- E2B infra at `d99bd4ed307e002c960d935778957426ac90f25f`, `packages/orchestrator/pkg/tcpfirewall/proxy.go` lines 62 to 64 and 103 to 127, `handlers.go` lines 79 to 85: https://github.com/e2b-dev/infra/tree/d99bd4ed307e002c960d935778957426ac90f25f/packages/orchestrator/pkg/tcpfirewall
- E2B internet access docs: https://docs.e2b.dev/sandbox/internet-access
- Vercel Sandbox firewall: https://vercel.com/docs/sandbox/concepts/firewall
- Modal sandbox networking: https://modal.com/docs/guide/sandbox-networking
- Daytona network limits: https://www.daytona.io/docs/en/network-limits
- Fly.io Sprites networking: https://docs.fly.io/sprites/concepts/networking
- Docker Sandboxes network rules: https://docs.docker.com/ai/governance/local/network-rules/
- microsandbox network security: https://docs.microsandbox.dev/security/network

Earlier fenice research: [`tls-interception-proxy.md`](tls-interception-proxy.md)
sections 2, 5.1, 5.5, 5.6 and 6.4.
