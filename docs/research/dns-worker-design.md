# The DNS worker: a simple design, checked against other forwarders and the RFCs

Date: 2026-12-22. Issue #165. ADR 0013 decides that each VM has its own DNS
forwarder, `feniced dns-worker`. This note says how to build it so that it is
easy to read, safe and fast enough. It covers the worker only. The launcher
(uid, cgroup, sockets) is the second half of #165.

## Summary

- **The worker is a forwarder, not a resolver.** It sends the guest's question
  to one public resolver and checks the reply. It has no cache, no zones and
  no DNSSEC validation.
- **One rule makes it safe and simple: no packet is ever passed on.** The
  worker reads the question, writes a new query, reads the reply, and writes
  a new reply from the records it allows. Whatever it does not know is left
  out, because no code copies it.
- **One function does the work**, for UDP and for TCP:
  `handle(query) -> reply`. One goroutine runs one query from start to end.
  There is no shared state between queries, except two counters of open work
  and the log queue.
- **Reading the code of others changed five things** in the plan. They are
  under "What we found".

## The design

```
guest --query--> 1 parse --> 2 decide --> 3 ask upstream --> 4 check --> reply
                    |            |              |               |
                 FORMERR   NODATA/REFUSED    SERVFAIL        NODATA
```

Each step is one file, and steps 1, 2 and 4 are pure functions: bytes or a
struct in, a value out, with no socket and no clock. So their tests need no
network.

| File | What it holds |
|---|---|
| `message.go` | 1 parse a query; build a query; build a reply |
| `policy.go` | 2 the table of query types; 4 the check of the addresses |
| `upstream.go` | 3 one exchange with the resolver, over UDP and then TCP |
| `worker.go` | the UDP and TCP loops, the caps, `handle` |
| `log.go` | the bounded queue of log lines |

`handle` in full, as a sketch:

```go
func (w *worker) handle(ctx context.Context, raw []byte, viaTCP bool) []byte {
	q, err := parseQuery(raw)
	if err != nil {
		return formErr(raw) // nil when even the header is broken
	}
	verdict := decide(q.Type)
	var ans answer
	if verdict == forward {
		ans, err = w.upstream.ask(ctx, q, viaTCP)
		switch {
		case err != nil:
			verdict = failed
		case hasBlockedAddress(ans):
			verdict = blocked
		}
	}
	w.log.add(q, verdict)
	return buildReply(q, verdict, ans, viaTCP)
}
```

### Step 1: parse

The query must be a request, opcode QUERY, class IN, with exactly one
question (RFC 9619). A query with a valid header but a bad body gets
`FORMERR`; with no valid header it gets nothing. A reply (`QR=1`) never gets
an answer, so that two servers cannot answer each other forever.

### Step 2: decide

| Query type | Verdict |
|---|---|
| A, MX, TXT, SRV, CNAME, PTR, NS, SOA, CAA | forward |
| AAAA, HTTPS, SVCB | `NOERROR` with no answer (NODATA) |
| everything else, also ANY, AXFR and IXFR | `REFUSED` |

NODATA for AAAA matters. RFC 4074 lists what goes wrong with another answer:
after `NXDOMAIN` for AAAA, a client may decide that the name has no IPv4
address either.

### Step 3: ask upstream

- **A new connected UDP socket for each query**, and a random ID from
  `crypto/rand`. The kernel then picks a random source port, and drops
  packets from any other address. This gives all the matching rules of
  RFC 5452 section 9.1 except the ID and the question, which the worker
  compares.
- **A reply that does not match is ignored**, and the worker keeps reading
  until the timeout. If it gave up on the first wrong packet, one forged
  packet would break a lookup. Go's own resolver does the same
  (`dnsPacketRoundTrip` in `net/dnsclient_unix.go`).
- **TC in the reply means: ask again over TCP.** A query that came over TCP
  goes upstream over TCP at once (RFC 5625 section 4.4.1).
- **2 s for each UDP try, two tries, 4.5 s in total**, TCP included. glibc
  waits 5 s by default, so the guest gets `SERVFAIL` before it gives up.

### Step 4: check and build the reply

The reply holds only:

- the guest's own ID and question;
- answer records of the type the guest asked for, and `CNAME`;
- the zone's SOA record, only when there is no answer. Clients need it to
  cache a negative answer (RFC 2308 section 5);
- our own EDNS0 record, only when the query had one (RFC 6891 section 7).

If one A record is in a blocked range, the guest gets NODATA (finding 5).

```
guest asks:      A evil.example.com
upstream says:   93.184.216.34, 192.168.1.1
guest gets:      NOERROR with no answer, reason "Blocked"
```

Over UDP, a reply larger than the guest's buffer goes back with TC and no
answers. The buffer is 512 bytes without EDNS0, and at most 1232 with it.

### Limits

These are first values. #165 asks to measure them.

| Limit | Value | Over it |
|---|---:|---|
| open queries | 64 | drop and count |
| open TCP connections | 16 | close and count |
| TCP idle time | 5 s | close |
| size of a query | 1232 bytes | drop (UDP), close (TCP) |
| log queue | 256 lines | drop the line and count |

A TCP connection handles one query at a time. RFC 7766 says a server SHOULD
work on several at once. We leave that out: it would only help a guest that
sends many queries on one connection, and one at a time is a plain loop.

## What we found

1. **DNS and the guest share one rate limit.** The rule in
   `vm-add.nft.tmpl` allows 50 new connections a second for each VM, with a
   burst of 200. The worker's address goes through the same chain, and each
   query on a new socket is a new connection for conntrack. So a program that
   looks up a name before each connection uses two of the 50. The guest only
   slows down itself, but a busy build can notice it. Reusing one socket
   would fix that and make replies easier to forge, so we do not. The fix
   belongs in the ruleset: a limit of its own for the worker's address.
2. **A valid reply can fail to parse.** `dnsmessage` refuses a label that
   contains a dot. An SOA record names its administrator that way:
   `john.doe@example.com` is the label `john.doe`. Tested: `Message.Unpack`
   then fails for the whole reply, so a plain "no such name" would become
   `SERVFAIL`. `Parser` reads record by record, and `SkipAuthority` works
   after the error. So the worker uses `Parser` and leaves out an SOA record
   it cannot read.
3. **Names are not safe to log.** `Name.String()` returns control bytes as
   they are. Tested with `\x1b]8;;`, which a terminal obeys. `log.go` escapes
   them.
4. **The address list is complete, but for one entry.** We compared
   `private4` in the nftables templates with IANA's registry of special IPv4
   addresses. Each range that is not globally reachable is covered, except
   `192.88.99.2/32`, in the block of the old 6to4 relays, which is
   deprecated. Go code and templates should share one list, with a test that
   compares them.
5. **`REFUSED` is the wrong answer for a blocked address.** We ran a small
   DNS server and asked it through glibc 2.41. AAAA always got NODATA:

   | Answer to A | IPv4 and IPv6 lookup | IPv4-only lookup |
   |---|---|---|
   | `REFUSED` | No address associated with hostname | asks twice, then "Temporary failure in name resolution" |
   | NODATA | No address associated with hostname | asks once, same error |
   | `NXDOMAIN` | Name or service not known | asks once, same error |

   "Temporary" tells a program to try again, and the answer never changes.
   microsandbox moved from `REFUSED` to `NXDOMAIN` because lookups hung. We
   recommend NODATA: it fails at once and does not say that the name does not
   exist. dnsmasq does the same, and adds the reason "Blocked" (RFC 8914, code
   15), which `dig` shows. We recommend that too, only when the query had
   EDNS0.

## Sandboxes for agents

These are the projects closest to fenice.

| Project | Commit | What it does with DNS |
|---|---|---|
| microsandbox (Rust, VMs) | `59c360a` | A forwarder on the gateway, per VM. It blocks private addresses and answers `NXDOMAIN`. It passes other record types on, so it needs about 800 lines to find names and addresses in them |
| OpenShell, NVIDIA (Rust) | `2c0083a` | Parses the query and builds a new reply. Only A and AAAA; other types get `NOTIMP`. At most 64 open UDP queries, 2 s for each try, 16 addresses, 8 CNAME steps. The guest gets a made-up address, and a proxy connects to the real one |
| Codex, OpenAI (Rust) | `2f7707b` | In its Linux sandbox, made-up addresses again, and no lookup upstream. Its parser reads one question and nothing else |
| matchlock (Go, Firecracker) | `14ad97d` | Copies packets both ways without reading them, UDP only. 32 workers and a queue of 128 |
| E2B (Go, Firecracker) | `91cbe2d` | No forwarder: guests use `8.8.8.8`. For names on the allowlist, a proxy on the host looks up the name again and refuses internal addresses |
| Claude Code's sandbox (TypeScript) | `49abe53` | No forwarder: a proxy looks up the name and checks the address it connects to |
| harden-runner (Go, CI) | `7c29a94` | Only A. It asks `dns.google` over HTTPS and returns one address |
| Coder boundary (Go) | `916bd52` | Every name gets `6.6.6.6`, so that DNS carries no data out |

What this tells us:

- **OpenShell has nearly the same design**, with the same cap and timeout. It
  also builds each reply from nothing. microsandbox shows the price of the
  other way.
- **Nobody trusts DNS alone to keep a guest away from the LAN.** The check at
  connect time is what counts. In fenice that is the drop of private addresses
  in nftables (ADR 0013). The check in the worker is a second layer.
- **For the allowlist (M03b), three of them connect through a proxy.** ADR
  0013 writes the address into nftables instead, so an allowed address also
  opens the other names on the same server. `egress-allowlist.md` covers
  this. It does not change #165.

## Other DNS forwarders

All are cloned in `_vendor/`, which git ignores. We read the forwarding code of
each, not the whole project. `miekg-dns` and `DNSCrypt-dnscrypt-proxy` are
cloned too, but not read yet.

| Project | Commit | What we take | What we leave out |
|---|---|---|---|
| Docker's resolver (Go) | `18a6432` | A cap on open queries; `SERVFAIL` when no server answers | At the cap a query waits up to 4 s. Ours is dropped at once |
| aardvark-dns, Podman (Rust) | `dd123af` | A timeout on an idle TCP connection | No cap on open queries: each UDP query starts a task |
| gvisor-tap-vsock (Go) | `1690ee1` | It builds its reply for the common types | It uses the client's UDP size with no upper limit |
| Tailscale (Go) | `71dd0c8` | It ignores packets with another address or ID | It edits packets in place, with byte offsets; about 1900 lines for many resolvers |
| CoreDNS (Go) | `25a4305` | A new ID for each query | It reuses sockets. A reply with the right ID and the wrong question ends the lookup with `FORMERR`; ours keeps waiting |
| AdGuard dnsproxy (Go) | `14469f8` | `FORMERR` for a bad body; TCP after TC | Its cap is a setting. With it on, the read loop waits for a free slot, so slow lookups stop all reads |
| Unbound (C) | `590098f` | Its test files as a list of odd replies | It removes only the bad address and keeps the rest |
| dnsmasq (C) | `457b402` | The "Blocked" reason | See ADR 0013 |

The parser stays `golang.org/x/net/dns/dnsmessage` (read at `75aa760`). Go's
own resolver uses it. We gave it hostile packets:

- A compression loop ends after 10 pointers.
- Unbound had to fix a reply that costs much CPU because many names point
  through long chains (CVE-2026-96405). The worst reply we could build took
  0.01 ms at 1232 bytes and 0.7 ms at 65535 bytes, on an Apple M1 Max.
- Building and reading one query takes 116 ns and allocates nothing.

So CPU time in the worker does not matter next to the network. We do not
trade simple code for speed.

## Left out on purpose

- **A cache.** The public resolver has one. Ours would save some
  milliseconds and add expiry, a size limit and poisoning. Look at it again
  if finding 1 hurts in practice.
- **DNSSEC.** The worker does not ask for signatures. A guest that wants to
  validate cannot do it through this resolver.
- **Random upper and lower case in names (0x20)** against forged replies. The
  random port and ID are there, and some servers do not keep the case.
- **Encryption to the resolver.** The home network and the provider can read
  and change plain DNS. That is a decision for the threat model, not for
  #165.

## Where this differs from the RFCs

RFC 5625 asks a DNS proxy to pass on everything it does not know. We do the
opposite, because its goal is that new features work, and ours is that a
guest gets nothing we did not check. The cost: a new record type does not
work until someone adds it to the table.

## Tests

The issue lists them. Add these from the findings:

- An `NXDOMAIN` whose SOA has a dot in the administrator's label stays
  `NXDOMAIN`.
- A forged reply with the wrong ID, then the right one: the guest gets the
  right one.
- A type that is not in the table, in the answer section, does not reach the
  guest.
- The Go list of blocked ranges equals `private4`.
- Fuzz targets for `parseQuery` and for the reply parser. Whatever
  `buildReply` returns must parse again and hold no blocked address.

## Decided on 2026-12-22

The text of #165 follows these two:

1. A blocked address gives NODATA with the reason "Blocked", not `REFUSED`
   (finding 5).
2. The worker checks what it copies into the reply. It never copies the
   additional section, so nothing in it reaches the guest. Checking it too
   would let an address that the guest never sees block a good answer.

Still open: a rate limit of its own for the worker in nftables (finding 1).
We recommend #437 for it, where it can be measured with a real guest.

## Sources

- RFCs, in `_vendor/dns-rfc/`: 1035 (format), 2308 (negative answers), 4074
  (AAAA), 5452 (forged replies), 5625 (DNS proxies), 6891 (EDNS0), 7766
  (TCP), 8482 (ANY), 8914 (error reasons), 9619 (one question).
- IANA IPv4 Special-Purpose Address Registry, downloaded 2026-12-22.
- glibc 2.41 `resolv/res_send.c`. Go 1.27.5 `net/dnsclient_unix.go`.
- The first plan: `pure-go-netfilter-and-dns.md`, section 4 (not in git yet).
  This note is newer where they differ: no cache, no TTL limits and no socket
  to `feniced` in this milestone. Those belong to M03b.
