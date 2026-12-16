# A TLS-intercepting proxy in front of each VM

Date: 2026-12-16. Builds on section 4.3 of
[`similar-projects.md`](similar-projects.md) (PR #100), which explains the two
credential proxy designs (Fly tokenizer and microsandbox) and does not
repeat them. Related parts of PLAN.md: decision 12 (outgoing traffic open in
v1 and logged), decision 14 (the Host never holds a GitHub token), decision
30 (the `egress` field), milestone 10 (the ADR for an outgoing allowlist).

## Question

A proxy on the Host can end each VM's TLS connections with a certificate
from a CA that only that VM trusts, and then open its own verified TLS
connection to the real server. That one piece could serve several uses:

1. credentials: the VM holds a placeholder, and the proxy puts the real
   token into requests to the right host;
2. an outgoing allowlist by host name that the VM cannot fool;
3. a request log with method, host and path;
4. a cache for apt, npm, pip and Go modules.

How does it work, which tools still work behind it, what are the edge cases
and the security problems, how did other projects build it, and what should
fenice do?

## How each claim is known

- **[tested]**: run on 2026-12-16. Tool tests ran in throwaway Docker
  containers on **arm64** (OrbStack on the Mac, Debian 13 guest, mitmproxy
  12.3.2 as the proxy). fenice runs on amd64. I expect no result to depend on
  the CPU, but none of it ran on amd64. The Name Constraints tests ran on
  macOS with Go 1.27.5 and OpenSSL 4.1.0.
- **[code]**: read in the source at the pinned tag or commit in the link.
  Nothing marked [code] was built or run.
- **[docs]**: from the project's documents, an advisory, an RFC or a paper.

No proxy for fenice was built. The test list in section 10 is a design.

## Result

1. **It works for almost every tool with the CA in the system store.**
   curl, wget, apt, git, gh, Go, Java, cargo, rustup, mise, pip and Claude
   Code's own API calls worked with no setting [tested]. Node (and so npm,
   the npm install of Claude Code, and `claude update`), uv, and PyPI
   `requests` in a venv need one environment variable each. Docker
   containers inside the VM need the CA mounted. No tool pins certificates.
2. **One CA per VM, with Name Constraints on an intermediate, and a
   separate leaf key.** Go, OpenSSL, rustls and Chrome enforce constraints
   even on a root; Java only on an intermediate. Constraints limit which
   hosts the proxy can intercept, so they conflict with uses 2 to 4. That is
   the main open decision (section 9).
3. **The upstream side is where interception products fail.** Verify the
   upstream certificate against the Host's own roots and the SNI, TLS 1.3 to
   credential hosts, never follow redirects. Even `elazarl/goproxy`, the
   best-known Go library, skipped upstream verification by default until
   2026-04-29, and Stripe's fork still does.
4. **Treat the VM as an attacker of the proxy.** Offer only HTTP/1.1 to the
   VM. Parse each request with Go's `net/http` and write a new one upstream;
   never forward the VM's bytes. Require `Host` to equal the SNI. Refuse
   `CONNECT`, absolute-form targets and upgrades other than WebSocket.
   Resolve names in the proxy and dial exactly the address that was checked.
5. **Close the side doors.** Drop UDP 443 (QUIC), or QUIC skips the proxy
   completely [tested]. Block TCP 853. Accept only connections that came
   through the redirect, or a direct connection makes the proxy connect to
   itself in a loop [tested].
6. **Fail closed.** Most real bugs in this area are "a state the code did
   not expect falls through to allow": microsandbox had four in 2026.
7. **Build it on the Go standard library.** No existing proxy fits as a
   dependency. iron-proxy shows the whole path fits in about 2,500 lines of
   Go.
8. **The VM cannot take the token, but it can use it.** A placeholder sent
   to an unlisted host goes out unchanged. But any request to a listed host
   carries the real token, so a hostile VM can add an SSH key or copy code
   to a gist. Scope each VM's token tightly, and add a path policy on
   credential hosts (section 6.8).

## 1. How it works

```
 VM (10.0.0.2)                    Host                               Internet
 +-------------------+   TCP 443  +--------------------------------+
 | curl https://     | ---------> | nftables: redirect to :8443    |
 |   api.github.com  |            | proxy (own uid, jailed, 1/VM)  |
 | trusts VM-A root  | <--------- |  1. read SNI "api.github.com"  |
 +-------------------+  leaf for  |  2. leaf signed by VM-A CA     |
                        that name |  3. parse HTTP request         |  TLS 1.3
                                  |  4. check Host == SNI, policy  | -------> api.github.com
                                  |  5. new request, own TLS,      |  verified
                                  |     verified with Host roots   |  against
                                  +--------------------------------+  Host roots
```

An example request, as the VM and the upstream server see it:

```
VM sends (inside TLS to the proxy):
  GET /user HTTP/1.1
  Host: api.github.com
  Authorization: Bearer fenice-placeholder-gh-1

Upstream receives (inside the proxy's own TLS):
  GET /user HTTP/1.1
  Host: api.github.com
  Authorization: Bearer github_pat_11AB...      (real token, only for this host)
  User-Agent: ...                               (other headers copied by the proxy)
```

The VM trusts the proxy only because the VM's root certificate is in its
system store. The CA's private key stays on the Host, readable only by that
VM's proxy uid. A test proved the guest cannot find the key [tested].

## 2. The uses, and what each one needs

| Use | What it needs from the proxy | Hosts it must intercept | Fits Name Constraints on a short list? |
|---|---|---|---|
| 1. Credentials | substitute in named headers on verified connections | only the credential hosts (GitHub, Anthropic) | yes |
| 2. Outgoing allowlist | read the real `Host` behind TLS (stops domain fronting) | every allowed host | only if the allowlist is the constraint list |
| 3. Request log | method, host, path for every request | every host | no |
| 4. Package cache | read and serve whole responses | apt, npm, PyPI, Go proxy, crates hosts | yes, with a longer list |

Two plan decisions change if fenice does use 1:

- **Decision 14** says the Host never holds a GitHub token. With use 1, the
  Host holds every VM's real token, and the VM holds only a placeholder. A
  compromised VM can still use its token through the proxy while it runs,
  but it cannot take the token away. A compromised Host exposes all tokens.
  That is a trade, and it needs an ADR that replaces part of decision 14.
- **THREAT_MODEL.md** must say that the Host sees the plain text of every
  intercepted connection: source code pushed to GitHub, the Claude Code
  conversation. With constraints on a short list, that is only the
  credential hosts.

Use 2 without interception (reading only the SNI, like E2B's `tcpfirewall`)
is weaker. The VM can send SNI `github.com` and `Host: other.example` to a
CDN that serves both, and the CDN follows the `Host`. microsandbox had this
exact bug ([GHSA-3mpp-52gc-935r](https://github.com/superradcompany/microsandbox/security/advisories/GHSA-3mpp-52gc-935r),
high, 2026-09-28) [docs].

## 3. The CA

### 3.1 One CA per VM

- Each proxy process holds only its own VM's key. With one CA for all VMs,
  one proxy bug would give a key that every VM trusts.
- `fenice delete` removes the only key that VM trusts. Nothing needs
  revoking.
- The cost is one more file written into the fresh clone before boot, like
  the authorized key and SSH host key in milestone 4.
- microsandbox moved from one shared CA to one CA per sandbox for new
  sandboxes ([docs/networking/tls.mdx at 9b601cf](https://github.com/superradcompany/microsandbox/blob/9b601cfc58f537ca962b14cd6a695330b437ef3c/docs/networking/tls.mdx)) [docs].

A VM that learned its own CA key would gain almost nothing: it could only
make certificates that it alone trusts. The key matters only if someone
trusts it elsewhere. **Never install a VM's CA on the Mac**, for example to
use code-server; the browser would then trust that VM for every site.

### 3.2 Name Constraints: who enforces them

RFC 5280 [section 4.2.1.10](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10)
defines Name Constraints. A permitted name `github.com` allows `github.com`
and every name below it, such as `api.github.com`. Section 6.1 lets a client
ignore constraints in a self-signed root, so constraints on the root alone
are not enough by the standard.

| Client | On an intermediate | On the root itself | How I know |
|---|---|---|---|
| Go `crypto/x509` | enforced | enforced | [tested] go1.27.5; [code] [constraints.go at go1.27.5](https://github.com/golang/go/blob/go1.27.5/src/crypto/x509/constraints.go) |
| OpenSSL (also curl, git, Python, Node) | enforced | enforced | [tested] OpenSSL 4.1.0; [code] [x509_vfy.c at openssl-4.1.1](https://github.com/openssl/openssl/blob/openssl-4.1.1/crypto/x509/x509_vfy.c) |
| rustls-webpki | enforced | enforced | [code] [trust_anchor.rs at v/0.103.17](https://github.com/rustls/webpki/blob/v/0.103.17/src/trust_anchor.rs) |
| Chrome | enforced | enforced since 112, no opt-out since 126 | [docs] [Chrome policy](https://chromeenterprise.google/intl/en_uk/policies/enforce-local-anchor-constraints-enabled/) |
| Firefox | enforced | enforced | [docs] [alexsci.com, 2023](https://alexsci.com/blog/name-non-constraint/) |
| Java (OpenJDK) | enforced | **not applied** | [code] [ConstraintsChecker.java at d98d33b](https://github.com/openjdk/jdk/blob/d98d33b44fbecf192a18ca9527674b66149877b5/src/java.base/share/classes/sun/security/provider/certpath/ConstraintsChecker.java); medium confidence, not run |

The test, with permitted names `github.com` and `api.anthropic.com` [tested]:

```
A: constrained intermediate, leaf github.com        -> <nil>
A: constrained intermediate, leaf attacker.example  -> x509: ... DNS name "attacker.example" is not permitted by any constraint
A: constrained intermediate, leaf *.com             -> x509: ... DNS name "*.com" is not permitted by any constraint
B: constrained root,         leaf attacker.example  -> x509: ... not permitted by any constraint

$ openssl verify -CAfile rootA.pem -untrusted interA.pem badA.pem
error badA.pem: verification failed
```

So: make a root, use it once to sign an intermediate with critical Name
Constraints, and install only the root in the VM. The proxy sends the
intermediate in each handshake. Every client in the table enforces it.

In Go the intermediate looks like this:

```go
inter := &x509.Certificate{
    SerialNumber:                serial,
    Subject:                     pkix.Name{CommonName: "fenice VM proj-a intermediate"},
    NotBefore:                   now.Add(-time.Hour),
    NotAfter:                    now.AddDate(1, 0, 0),
    IsCA:                        true,
    BasicConstraintsValid:       true,
    MaxPathLenZero:              true,
    KeyUsage:                    x509.KeyUsageCertSign,
    PermittedDNSDomainsCritical: true,
    PermittedDNSDomains:         []string{"github.com", "api.anthropic.com"},
}
```

Constraint checking is not simple code. Go fixed five bugs in it between
2025 and 2026, for example [GO-2025-4175](https://pkg.go.dev/vuln/GO-2025-4175)
(an excluded subdomain did not stop a wildcard) and
[GO-2026-4866](https://pkg.go.dev/vuln/GO-2026-4866) (case-sensitive
excluded names) [docs]. Use permitted lists only, not excluded lists.

**What to do with the root key** (decide in the ADR):

- Destroy it after signing the intermediate. Then a new permitted list
  means a new root, written into the VM disk before its next boot.
- Or keep it on the Host, sealed and not readable by the proxy uid. Then a
  new list needs only a new intermediate, and nothing changes in the VM.

### 3.3 Leaf certificates

What existing tools do [code]:

| Tool | Leaf key | Leaf lifetime | Copies fields from upstream |
|---|---|---|---|
| mitmproxy [certs.py at v12.3.2](https://github.com/mitmproxy/mitmproxy/blob/v12.3.2/mitmproxy/certs.py) | the CA's own key | 199 days | CN, all SANs, O |
| Squid [gadgets.cc at SQUID_7_8](https://github.com/squid-cache/squid/blob/16716ff240b3d1fc07dd8cf019528d2c057a1683/src/ssl/gadgets.cc) | the CA's own key | copied | subject, SANs, dates, key usage |
| go-mitmproxy [self_sign_ca.go at v1.9.6](https://github.com/lqqyt2423/go-mitmproxy/blob/v1.9.6/cert/self_sign_ca.go) | the CA's own key | 1 year | no |
| microsandbox [certgen.rs at 9b601cf](https://github.com/superradcompany/microsandbox/blob/9b601cfc58f537ca962b14cd6a695330b437ef3c/crates/network/lib/engine/tls/certgen.rs) | new key per name | 24 hours | no |
| iron-proxy [cache.go at 5ac773f](https://github.com/paradigmxyz/iron-proxy/blob/5ac773f42a87e080f527db1d2f9378469c8e334c/internal/certcache/cache.go) | new ECDSA P-256 key per name | 72 hours | no |

For fenice:

- A separate leaf key, so the intermediate key never takes part in a
  handshake. One key per process is enough; one per name is fine too.
- Exactly one SAN, the SNI. Copying upstream SANs (mitmproxy's default)
  makes one leaf valid for many names, and HTTP/2 clients then reuse one
  connection for all of them (RFC 9113 section 9.1.1), so requests for a
  second host arrive on a connection whose SNI named the first.
- Never build the leaf from what upstream presents. Superfish/Komodia did,
  and an attacker's self-signed certificate passed without a warning
  ([Valsorda, 2015](https://words.filippo.io/komodia-superfish-ssl-validation-is-broken/)) [docs].
- A short life, for example 72 hours, cached in memory by name. iron-proxy
  also checks wall time on a cache hit, because Go's monotonic clock does
  not advance while a machine sleeps ([cache.go lines 72 to 79](https://github.com/paradigmxyz/iron-proxy/blob/5ac773f42a87e080f527db1d2f9378469c8e334c/internal/certcache/cache.go#L72-L79)) [code].

Certificate Transparency does not get in the way: Chrome requires it only
for publicly trusted roots
([Chromium CT doc](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/net/docs/certificate-transparency.md)),
and Go, OpenSSL, Node and curl do not check it [docs].

## 4. Which tools work

Case A: the CA only in the Debian system store (`update-ca-certificates`),
no environment variables. Case B: Case A plus `SSL_CERT_FILE`,
`REQUESTS_CA_BUNDLE` and `NODE_EXTRA_CA_CERTS`. A tool "works" only when its
request appears in the proxy's flow log. All [tested], arm64.

| Tool | Version | Case A | Case B | Smallest fix |
|---|---|---|---|---|
| curl | 8.14.1 | works | works | |
| wget | 1.25.0 | works | works | |
| apt (https sources) | 3.0.4 | works | works | |
| git over https | 2.47.3 | works | works | |
| git over ssh | OpenSSH 10.0p2 | not intercepted (port 22) | same | |
| gh | 2.46.0 | works with a placeholder token | same | With no token at all, gh refuses before any network call |
| Node `fetch` | v24.24.0 | **fails** | works | `NODE_EXTRA_CA_CERTS` or `NODE_OPTIONS=--use-system-ca` |
| npm | 11.21.3 | **fails** | works | the same, or `npm_config_cafile` |
| Claude Code, `npm i -g` | 2.1.348 | **fails** | works | the same as npm |
| Claude Code, its own API calls | 2.1.348 | works | works | It trusts the system store by default |
| `claude update` | 2.1.348 | **fails** | works | `NODE_OPTIONS=--use-system-ca` |
| Python `requests` (Debian package) | 2.32.3 | works | works | |
| pip in a venv | 25.1.1 | works | works | |
| `requests` from PyPI in a venv | 2.32.5 | **fails** | works | `REQUESTS_CA_BUNDLE` only; `SSL_CERT_FILE` alone does not fix it |
| uv | 0.13.16 | **fails** | works | `SSL_CERT_FILE` or `UV_SYSTEM_CERTS=1` |
| Go `net/http` | 1.24.4 | works | works | |
| Java `HttpClient` | OpenJDK 21 | works | works | Debian's hook adds the CA to Java's `cacerts` |
| cargo | 1.100.1 | works | works | |
| rustup | 1.29.3 | works | works | |
| mise | 2026.12.8 | works | works | |
| dockerd | 29.10.2 | works if started after the CA was added | n/a | restart dockerd after adding the CA |
| a container inside the VM | alpine 3.22 | **fails** | n/a | mount the VM's bundle into the container |

The errors look like ordinary "unknown issuer" errors, for example:

```
npm error code UNABLE_TO_VERIFY_LEAF_SIGNATURE
error: invalid peer certificate: UnknownIssuer          (uv)
x509: certificate signed by unknown authority           (dockerd before a restart)
```

So the base image needs the root in `/usr/local/share/ca-certificates` and
four lines in `/etc/environment`:

```
NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/fenice-vm.crt
REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
UV_SYSTEM_CERTS=1
```

That covers every tool in the table except containers inside the VM.

**Pinning:** no tool in the table pins certificates. Every failure was a
bundled root store, fixed by pointing the tool at the CA. A tool that does
pin fails with a TLS error, which is the safe way to fail.

Claude Code sends `POST https://api.anthropic.com/api/event_logging/v2/batch`
even when not logged in [tested]. An allowlist must allow it or expect it to
be blocked. With an API key, that request carries the key in `x-api-key`,
like seven other paths on `api.anthropic.com`
([`auth-header-capture.md`](auth-header-capture.md), #111) [tested].

## 5. Edge cases

### 5.1 QUIC (HTTP/3 over UDP 443)

A TCP redirect does not see QUIC [tested]:

```
UDP 443 open:     curl --http3-only https://cloudflare-quic.com/ -> http=3 code=200
                  real certificate (Google Trust Services), nothing in the proxy log
UDP 443 dropped:  curl --http3-only ...  -> Connection timed out after 8000 ms
                  curl --http3 ...       -> http=2 code=200 in 0.24 s, intercepted
```

Rule: drop UDP 443 from the VM, better all UDP except DNS to dnsmasq and
NTP. Use reject rather than a silent drop, so clients fall back fast. Strip
`Alt-Svc` from responses. microsandbox drops UDP to intercepted ports by
default (`block_quic_on_intercept`) [code].

### 5.2 No SNI

RFC 6066 [section 3](https://www.rfc-editor.org/rfc/rfc6066#section-3) does
not allow an IP address in the SNI, so `curl https://140.82.112.3/` sends
none. mitmproxy then made a leaf for the IP (`subject=CN=104.20.23.154`),
and one such connection hit `mitmproxy has crashed!` [tested].

Rule: no SNI means no interception and no substitution. Refuse it at the
handshake, as iron-proxy does
([proxy.go lines 268 to 276 at 5ac773f](https://github.com/paradigmxyz/iron-proxy/blob/5ac773f42a87e080f527db1d2f9378469c8e334c/internal/proxy/proxy.go#L268-L276)) [code]:

```go
if hello.ServerName == "" {
    return nil, fmt.Errorf("no SNI provided")
}
```

### 5.3 SNI and Host differ (domain fronting)

`curl https://example.com/ -H "Host: www.debian.org"` through mitmproxy
went to example.com's address with SNI `example.com`, but the flow log
printed `GET https://www.debian.org/`, a host the bytes never went to
[tested].

Rule: the `Host` header must equal the SNI, after lowercasing and removing
a default port and a trailing dot. Otherwise answer 421 (RFC 9110
[section 15.5.20](https://www.rfc-editor.org/rfc/rfc9110#section-15.5.20)).
Exactly one `Host` is allowed. A parse failure is a refusal, never a skipped
check: microsandbox skipped the check when the request line did not parse
([GHSA-gj24-29j2-3x78](https://github.com/superradcompany/microsandbox/security/advisories/GHSA-gj24-29j2-3x78)) [docs].

### 5.4 SNI and destination IP differ

`curl --resolve example.com:443:<www.debian.org's IP> https://example.com/`
got `502 Bad Gateway` with "hostname mismatch" [tested]. Upstream
verification is what stops a VM from reaching any address under an allowed
name. A proxy that resolves the name itself and ignores the VM's
destination (section 6.4) removes the question.

### 5.5 Encrypted Client Hello

ECH is RFC 9849 (March 2026). A client that offers ECH sends an outer
ClientHello whose SNI is a public name, for example a CDN's. The proxy
cannot decrypt the inner one. It answers for the public name, and because
the VM trusts the proxy's CA, the client accepts that as "ECH rejected" and
retries without ECH, with the real SNI (sections 6.1.6 and 8.1.2) [docs].
So a trusted CA defeats ECH by design.

With Name Constraints the proxy cannot make a leaf for the CDN's public
name, so such connections fail instead. Debian 13 ships OpenSSL 3.5, so the
VM's own tools do not use ECH. Go programs that set
`EncryptedClientHelloConfigList` fail hard when ECH is rejected
([crypto/tls docs](https://pkg.go.dev/crypto/tls#Config)).

### 5.6 DNS over TLS and DNS over HTTPS

DoT uses TCP 853; block it, or DNS skips the dnsmasq log. DoH is HTTPS and
reaches the proxy like any other host. The proxy does not need the VM's DNS
answers at all if it resolves names itself.

### 5.7 TLS that is not HTTPS, and client certificates

Intercept only TCP 443 (and 80 if wanted). SMTP, IMAPS, database protocols
and git over SSH never reach the HTTP parser, and their egress is a separate
nftables question. A VM's client certificate cannot pass through a
terminating proxy; such a host must be passed through untouched or blocked.

### 5.8 HTTP/2, WebSocket and other upgrades

- HTTP/2 toward the VM brings Rapid Reset, CONTINUATION floods and HPACK
  bombs (section 6.2). Offer only `http/1.1` in ALPN. git, npm, pip, apt, gh
  and Claude Code all support HTTP/1.1, but the tool tests used a proxy
  that also offered HTTP/2, so an HTTP/1.1-only proxy is not tested yet.
  srt-proxy offers only `http/1.1`
  ([tls-terminate-proxy.ts line 525 at 6424f93](https://github.com/anthropics/sandbox-runtime/blob/6424f93305c9a161f822b104a991b48e8d793b86/src/sandbox/tls-terminate-proxy.ts#L525)) [code].
- `Upgrade: h2c` turns a proxied connection into a tunnel the proxy no
  longer reads ([Bishop Fox, h2c smuggling](https://bishopfox.com/blog/h2c-smuggling-request)) [docs].
  Refuse it.
- WebSocket frames from the client are masked (RFC 6455
  [section 5.3](https://www.rfc-editor.org/rfc/rfc6455#section-5.3)), so a
  placeholder inside them is not visible as bytes. Never substitute into
  frames. Whether to allow WebSocket at all is an open decision (section 9).

### 5.9 Redirects

The upstream client must not follow redirects. Use
`http.Transport.RoundTrip`, not `http.Client`. Go's client has sent
`Authorization` to another host after a redirect more than once
([GO-2024-2600](https://pkg.go.dev/vuln/GO-2024-2600),
[GO-2025-3420](https://pkg.go.dev/vuln/GO-2025-3420)) [docs]. Return the 3xx
to the VM; its next connection gets its own policy check.

### 5.10 The VM connects to the proxy port directly

The guest ran `curl http://10.231.0.2:8080/`, straight to the proxy's port.
That packet was not redirected, so mitmproxy read its "original
destination" as itself and connected to itself again and again: about
72,000 log lines in 5 seconds [tested].

Rule: the proxy accepts only connections that came through the redirect,
for example an nftables rule that allows the proxy port only with
`ct status dnat`, or a listening address the VM cannot route to.

## 6. Security problems

### 6.1 The upstream side: where interception products fail

"The Security Impact of HTTPS Interception" (Durumeric et al., NDSS 2017,
[PDF](https://www.ndss-symposium.org/wp-content/uploads/2017/09/ndss2017_04A-4_Durumeric_paper_0.pdf))
found that the default settings of 11 of 12 corporate middleboxes weakened
TLS, and 5 introduced severe problems; some did no certificate validation
at all [docs].

The same mistake in Go libraries:

- `elazarl/goproxy` used `InsecureSkipVerify: true` for upstream from 2012
  until commit [`f97c264`](https://github.com/elazarl/goproxy/commit/f97c264042)
  "Remove insecure skip verify from origin transport (#774)", 2026-04-29. At
  [`fd0c145`](https://github.com/elazarl/goproxy/blob/fd0c145cdd6ef42a1a9a216e18f250ff997ab3c9/certs.go#L25)
  the variable keeps its old name but is empty:
  `var tlsClientSkipVerify = &tls.Config{}`. So upstream **is** verified
  now. (`defaultTLSConfig`, two lines below, still has
  `InsecureSkipVerify: true`, but it is the TLS config for the client-facing
  side, where that field does nothing.) goproxy still ships a built-in CA
  private key (`CA_KEY` in `certs.go`) [code].
- Stripe's fork [`stripe/goproxy` at 948457f](https://github.com/stripe/goproxy/blob/948457f542a3/certs.go#L18)
  still has `tlsClientSkipVerify = &tls.Config{InsecureSkipVerify: true}`
  and uses it for the default transport (`proxy.go` line 253).
  [smokescreen at dfc1430](https://github.com/stripe/smokescreen/blob/dfc1430b2d14ecbe2624d1805314ec34deaa320f/pkg/smokescreen/smokescreen.go#L790-L802)
  has a MITM mode, sends MITM requests through that transport
  (`proxy.Tr.RoundTrip`, lines 859 and 863), and changes only its idle
  limits and `DialContext`. So, from reading the code, smokescreen's MITM
  mode does not verify upstream certificates [code, not run].

Rules:

- Verify the chain against the Host's own root bundle, built into the Host
  image (never read from the VM), and the name against the SNI. In Go, a
  `tls.Config` with `InsecureSkipVerify` false does both.
- TLS 1.3 minimum to credential hosts. Each of these completed a TLS 1.3
  handshake [tested]: github.com, api.github.com, codeload.github.com,
  objects.githubusercontent.com, api.anthropic.com, platform.claude.com,
  claude.ai, registry.npmjs.org, pypi.org, files.pythonhosted.org,
  deb.debian.org, security.debian.org, proxy.golang.org. TLS 1.2 minimum
  elsewhere.
- Never set GODEBUG values that bring back RSA key exchange or 3DES.
- Do not pin upstream keys; GitHub and Anthropic change certificates
  without notice.

### 6.2 Attacks from the VM on the proxy

The general rule is **parse and rebuild, never splice**. If Go's
`net/http` server parses the request and Go's `http.Transport` writes a new
one upstream, then upstream only sees bytes that Go wrote. That removes most
request smuggling toward upstream, and it makes "placeholder split across
two TCP writes" a non-issue. microsandbox scans and edits the raw byte
stream instead; that is the root of GHSA-gj24 [docs].

| Attack | Example source | Rule |
|---|---|---|
| CL.TE and TE.CL smuggling | RFC 9112 [section 6.3](https://www.rfc-editor.org/rfc/rfc9112#section-6.3); Go [GO-2025-3563](https://pkg.go.dev/vuln/GO-2025-3563) | one parsed request in, one new request out; close on any parse error |
| HTTP/2 to HTTP/1 smuggling | [Kettle, 2021](https://portswigger.net/research/http2); mitmproxy [CVE-2025-57804](https://github.com/mitmproxy/mitmproxy/security/advisories/GHSA-63cx-g855-hvv4) | HTTP/1.1 only toward the VM |
| Rapid Reset, CONTINUATION flood, HPACK bomb | [GO-2023-2102](https://pkg.go.dev/vuln/GO-2023-2102), [GO-2024-2687](https://pkg.go.dev/vuln/GO-2024-2687), [Calif, 2026](https://blog.calif.io/p/codex-discovered-a-hidden-http2-bomb) | HTTP/1.1 only toward the VM |
| `CONNECT` inside the tunnel | Go [GO-2026-6613](https://pkg.go.dev/vuln/GO-2026-6613) (desync after a 2xx to `CONNECT`, 2026-10-08) | answer 405 and close |
| absolute-form target (`GET http://other/`) | RFC 9112 [section 3.2.2](https://www.rfc-editor.org/rfc/rfc9112#section-3.2.2); in Go `r.Host` then comes from the URI | refuse |
| non-WebSocket `Upgrade` | Envoy [GHSA-3vhp-c83q-jqc2](https://github.com/envoyproxy/envoy/security/advisories/GHSA-3vhp-c83q-jqc2) | drop the header or refuse |
| large headers, slow clients | Go [GO-2026-6089](https://pkg.go.dev/vuln/GO-2026-6089) | `MaxHeaderBytes` 64 KB, `ReadHeaderTimeout`, a connection cap, a memory cgroup |
| `TRACE` echoes an injected header | srt-proxy [docs](https://github.com/anthropics/sandbox-runtime/blob/6424f93305c9a161f822b104a991b48e8d793b86/docs/srt-proxy.md) | refuse `TRACE` and `TRACK` |

### 6.3 Placeholders

The placeholder is not a secret. If it leaks, nothing is lost. The one
thing that must never happen is the proxy putting the real value into a
request to the wrong host. So the rule is narrow:

- substitute only in named header fields (`Authorization`, including
  `Basic base64(user:placeholder)`, which git uses);
- only on a connection where the proxy itself verified the upstream
  certificate for a host in that secret's list;
- only when `Host` equals the SNI;
- remove any real-looking credential the VM sent in those headers first.

Do not scan bodies or try to catch encoded placeholders: a hostile VM can
encode the placeholder any way it likes, and microsandbox's body scanning
caused false positives that killed `gh` requests
([#1691](https://github.com/superradcompany/microsandbox/issues/1691)) [docs].
Claude Code also gzips its request bodies
([network-config](https://code.claude.com/docs/en/network-config)) [docs].
Never let the VM choose how the secret is formatted: Fly tokenizer's `fmt`
parameter let a client learn the secret bit by bit
([GHSA-f28g-86hc-823q](https://github.com/superfly/tokenizer/security/advisories/GHSA-f28g-86hc-823q)) [docs].

**Match the whole value, never replace text inside it.** A find-and-replace
of the placeholder inside the header lets the VM choose every byte around
the token, which is the same mistake as Fly's `fmt`:

```
Authorization: Bearer <p> <p>                -> the token sent twice
Authorization: Bearer x<p>y                  -> the token inside bytes the VM chose
Authorization: Basic base64("<p>:<p>")       -> the token in the username field too
```

So each secret has a short fixed list of exact forms. The VM's value must
equal one of them, and then the proxy writes the whole new value itself:

```go
v := r.Header.Values("Authorization")
switch {
case len(v) != 1:
    return refuse(400) // zero or several Authorization headers
case v[0] == "Bearer "+s.Placeholder || v[0] == "token "+s.Placeholder:
    out.Header.Set("Authorization", "Bearer "+s.Token)
case isBasic(v[0], s.BasicUser, s.Placeholder): // exactly user:placeholder
    out.Header.Set("Authorization", basic(s.BasicUser, s.Token))
case strings.Contains(v[0], s.Placeholder) || basicContains(v[0], s.Placeholder):
    return refuse(400) // the placeholder in a form not on the list
default:
    out.Header.Del("Authorization") // a credential the VM made up: removed
}
```

The proxy checks the decoded value only for the one encoding the form
itself uses (Basic's base64). It does not look for other encodings: those
cannot match a listed form, so they never get the token.

Measured forms ([`auth-header-capture.md`](auth-header-capture.md), #111)
[tested]: `gh` sends `token {p}`. git with gh as its helper sends
`Basic base64(x-access-token:{p})` when the token is in `GH_TOKEN`, and the
account's login as the user name when gh stored the token. Copilot CLI
sends `Bearer {p}`, `token {p}`, and lowercase `bearer {p}` (to
`/copilot_internal/managed_settings`). So the GitHub secret's list needs
`bearer {p}` too.

### 6.4 Names and addresses

Rule: **the proxy resolves the SNI itself, checks every address, and dials
exactly the address it checked.** It ignores the address the VM connected
to, and resolves only once, so there is no gap between check and use.
smokescreen does this (`safeResolve`, then `dialContext` dials
`event.ResolvedAddr`) [code]. In Go, a `net.Dialer.Control` hook can refuse
an address at the last moment, as iron-proxy does
([dnsguard.go lines 139 to 158](https://github.com/paradigmxyz/iron-proxy/blob/5ac773f42a87e080f527db1d2f9378469c8e334c/internal/dnsguard/dnsguard.go#L139-L158)) [code].

The checks must cover every spelling of an address [docs]:

- `::ffff:169.254.169.254` passed microsandbox's filter
  ([GHSA-v693-3rfr-6q3q](https://github.com/superradcompany/microsandbox/security/advisories/GHSA-v693-3rfr-6q3q), critical).
- NAT64 `64:ff9b::/96` reached private IPv4
  ([GHSA-cg9x-2vfm-3j58](https://github.com/superradcompany/microsandbox/security/advisories/GHSA-cg9x-2vfm-3j58)).
- A trailing dot, letter case, and `[example.com]` in brackets bypassed
  smokescreen's deny list
  ([CVE-2022-24825](https://github.com/stripe/smokescreen/security/advisories/GHSA-gcj7-j438-hjj2),
  [CVE-2022-29188](https://github.com/stripe/smokescreen/security/advisories/GHSA-qwrf-gfpj-qvj6)).

The simplest version for fenice: dial IPv4 only, call `netip.Addr.Unmap()`
before every range check, and refuse loopback, RFC 1918, link-local,
CGNAT, metadata and the Host's own addresses. Fly tokenizer's
`TestDialFuncDeniesInternalAddresses`
([tokenizer_test.go lines 812 to 843](https://github.com/superfly/tokenizer/blob/6cafe1d230d99b538832914357e9baba5a7cc323/tokenizer_test.go#L812-L843))
is a good template for the test [code].

Resolving in the proxy also avoids a microsandbox problem: its allow rule
was tied to the VM's own DNS answer, which expired with the TTL, and a
normal Claude Code connection was then treated as a violation
([#2311](https://github.com/superradcompany/microsandbox/issues/2311), open) [docs].

### 6.5 Fail closed

Real fail-open bugs [docs]:

| Project | Bug | What failed open |
|---|---|---|
| microsandbox | [#1422](https://github.com/superradcompany/microsandbox/issues/1422) | adding the first secret later left interception off; the placeholder went out unchanged |
| microsandbox | [GHSA-gj24-29j2-3x78](https://github.com/superradcompany/microsandbox/security/advisories/GHSA-gj24-29j2-3x78) | the Host check was skipped when the request line did not parse |
| microsandbox | [GHSA-xgg5-hjwq-2gw8](https://github.com/superradcompany/microsandbox/security/advisories/GHSA-xgg5-hjwq-2gw8) | a deny rule needed a DNS record that a direct-IP connection did not have, so default allow won |
| microsandbox | [#2367](https://github.com/superradcompany/microsandbox/issues/2367) (open) | after a secret rotation, open keep-alive connections kept the old value |
| Anthropic sandbox-runtime | [GHSA-9gqj-5w7c-vx47](https://github.com/anthropic-experimental/sandbox-runtime/security/advisories/GHSA-9gqj-5w7c-vx47) | with no allowed domains, the network sandbox was not enforced at all |
| Envoy | [GHSA-23xh-2qxr-3xv8](https://github.com/envoyproxy/envoy/security/advisories/GHSA-23xh-2qxr-3xv8) | an RBAC regex failed open on valid header bytes |
| iron-proxy | [GHSA-vfgh-6jv3-4348](https://github.com/paradigmxyz/iron-proxy/security/advisories/GHSA-vfgh-6jv3-4348) | a policy was checked only for one content type |

Rules for fenice:

1. The nftables redirect is written before the VM boots and does not depend
   on proxy health. If the proxy is down, the VM gets "connection refused",
   never a direct route.
2. Substitution is decided per request from facts the proxy has itself ("I
   ended this TLS, I verified upstream as H, H is in the secret's list,
   Host equals SNI"), never from a flag that another code path may forget
   to set. That removes the #1422 class.
3. Any parse failure: close, log, send nothing upstream.
4. An empty or missing policy denies.
5. A secret rotation or policy change closes all open connections of that
   VM's proxy.
6. A wrong Host clock makes upstream verification fail. No option to skip
   the time check.

### 6.6 Logs and privacy

The proxy sees every intercepted request in plain text. Log the time, the
VM, the method, the host, the path without the query, the status, the bytes,
and which secret (by name) was used. Never log header values or bodies.
Escape every field, because the VM controls the path. Squid strips query
strings from its log by default
([strip_query_terms](http://www.squid-cache.org/Doc/config/strip_query_terms/)),
and the [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
lists tokens and session IDs as data to leave out [docs].

### 6.7 Go itself

The Go vulnerability database (downloaded 2026-12-16) lists about 50
advisories since 2022 in the parts this proxy uses: `net/http`,
`crypto/tls`, `crypto/x509` and `golang.org/x/net/http2`. Ten were published
on one day, 2026-10-08, for example
[GO-2026-6613](https://pkg.go.dev/vuln/GO-2026-6613) and
[GO-2026-6605](https://pkg.go.dev/vuln/GO-2026-6605), both `CONNECT` desync
bugs [docs]. So the proxy must be rebuilt with each Go security release,
the M10 weekly CVE report must include it, and `govulncheck` must run in CI
on its package.

### 6.8 What a hostile VM can still do with the token

Sections 6.1 to 6.4 stop the VM from taking the token away. Take the
plainest attempt: the VM sends the header to a host it controls.

```
GET / HTTP/1.1
Host: attacker.example
Authorization: Bearer fenice-placeholder-gh-1
```

`attacker.example` is not in the secret's host list, so the proxy does not
substitute, and `attacker.example` receives only the placeholder. Every
other spelling of the attempt meets a rule above: a `Host` that differs
from the SNI gets 421 (5.3), an attacker address under a listed name fails
upstream verification (6.1, 6.4), no SNI is refused (5.2), and a redirect
reaches the VM, not the proxy (5.9). With Name Constraints the proxy cannot
even make a leaf for `attacker.example`. In allowlist or log mode it can,
and then the host list is the only check, so rule 24 in section 10 tests it
on its own.

Two ways to misuse the token remain, and the rules above do not limit them.

**A listed host that echoes the request.** If any host in a secret's list
returns request headers in a response body, the VM reads the real token
there. An httpbin-style endpoint, a debug page or an error page that
prints headers would do it. `TRACE` is already refused (6.2). Rules:

- The host list holds exact names, never a suffix. A permitted name
  `github.com` in the Name Constraints covers every name below it; the
  secret's list must still name only `github.com` and `api.github.com`.
- A name is added to a secret's list only after someone checks that it
  does not echo request headers.

**Using the token through the proxy (a confused deputy).** While the VM
runs, every request it sends to a listed host carries the real token. The
VM cannot keep the token, but it can act with the token's full power, for
example:

```
POST /user/keys                      add an SSH key to the account
POST /repos/{owner}/{repo}/keys      add a deploy key to a repository
POST /gists                          copy code to a gist the attacker reads
```

The first two leave a credential that outlives the VM and fenice. That
defeats the point of keeping the token on the Host. Two limits, both for
the ADR:

- **Scope the token.** Each VM gets a fine-grained token for only the
  repositories and permissions its project needs: contents and pull
  requests, no administration, no keys, no gists.
- **A method and path policy in the proxy for credential hosts.** Refuse
  writes to the paths that create credentials or copy data out, and
  answer 403 without calling upstream. Allow-list paths rather than
  deny-list them if the needed set is small enough; `gh` and `git` use few.
  A deny list must match paths after the same normalization the server
  does (case, `%2F`, double slashes, a trailing slash), or it fails open.

Scoping is the stronger limit, because GitHub enforces it. The path policy
is a second layer, and it also catches a token that was scoped too widely
by mistake.

### 6.9 Onboarding a credential

How a credential gets into the proxy depends on its kind. None of this
section was tested; the client details are from memory and are checked in
the coding agent research (see below).

**A fixed token or API key** (a GitHub token, `ANTHROPIC_API_KEY`,
`OPENAI_API_KEY`) does not change while the VM runs:

```
$ fenice token fowl --anthropic-key
Paste the key: ****
```

1. The CLI on the Mac sends the real key to the Host's secret store for
   that VM's proxy, never to the VM.
2. The CLI writes a placeholder into the VM, for example
   `ANTHROPIC_API_KEY=fenice-placeholder-anthropic-1`.
3. The proxy gets one entry per secret:

```
gh:        hosts [github.com, api.github.com]  header Authorization  forms ["Bearer {p}", "token {p}", Basic <user>:{p}]
anthropic: hosts [api.anthropic.com]           header x-api-key      forms ["{p}"]
openai:    hosts [api.openai.com]              header Authorization  forms ["Bearer {p}"]
```

So the named header belongs to each secret's entry; it is not always
`Authorization` (Anthropic API keys use `x-api-key`). Measured in
[`auth-header-capture.md`](auth-header-capture.md) (#111) [tested]: the `gh`
entry also needs `bearer {p}` (Copilot CLI), and `<user>` is
`x-access-token` for a token in `GH_TOKEN`. Codex with the built-in
provider also sends the OpenAI key to `chatgpt.com/backend-api/codex/models`,
so the `openai` entry needs `chatgpt.com`, or the base image uses a custom
provider that keeps the key on `api.openai.com`.

**A subscription login** (Claude Code `/login`, Codex "Sign in with
ChatGPT") is OAuth. The client receives an access token and a refresh token
in a JSON response body, stores them in a file (`~/.claude/.credentials.json`,
`~/.codex/auth.json`), and later sends the refresh token in a request body
to get new tokens; the refresh token may change each time. That breaks the
rules of section 6.3 in three places:

1. The real tokens arrive in a response body, so the VM sees them before
   the proxy could replace them.
2. A refresh carries the token in a request body, where section 6.3 never
   substitutes.
3. The refresh token changes, so the proxy must track each new real value
   for the same placeholder.

Two ways to handle it:

- **A. Rewrite the token endpoints.** Exact rules for each provider's login
  and refresh endpoints: parse the JSON and swap named fields in both
  directions. This is body rewriting, limited to a few endpoints and
  fields. A client update that renames a field or moves an endpoint breaks
  login, or worse, lets a real token through to the VM.
- **B. fenice owns the login, and the VM never refreshes.** fenice runs the
  OAuth flow on the Host and refreshes the tokens itself. It writes a
  credentials file into the VM with placeholders and an expiry far in the
  future, so the client never refreshes, and the proxy substitutes only
  the header on API calls. This depends on each client's private file
  format, and it means fenice runs another product's OAuth flow with that
  product's client ID. Anthropic and Google forbid that; OpenAI offers an
  allowed way for Codex (below).

The research note [`coding-agent-auth.md`](coding-agent-auth.md) (#109)
checked each agent. What it found, per credential kind:

| Credential | How the proxy handles it |
|---|---|
| Fixed keys: Anthropic Console (`x-api-key`), `ANTHROPIC_AUTH_TOKEN` for a gateway, OpenAI, ChatGPT Business and Enterprise `at-` tokens, Gemini (`x-goog-api-key`, also for Antigravity CLI and Pi), Microsoft Foundry, Bedrock API keys, GitHub tokens (also Copilot CLI and opencode), Junie and Warp API keys (`Authorization: Bearer`) | a header swap, as above. Antigravity CLI, Junie, Warp and Pi forms are measured in [`auth-header-capture.md`](auth-header-capture.md) (#187) |
| Bedrock and Vertex AI with Claude Code | `CLAUDE_CODE_SKIP_BEDROCK_AUTH=1` or `CLAUDE_CODE_SKIP_VERTEX_AUTH=1` makes the VM send no credential (verified in [`auth-header-capture.md`](auth-header-capture.md): no `Authorization`, no `X-Amz-*` signature, no `x-goog-*` header); the proxy signs with SigV4 or adds a Google token it minted. For Bedrock it must sign `bedrock.{region}` too, not only `bedrock-runtime.{region}`. The VM holds no secret and no placeholder |
| Antigravity CLI with ADC (`AGY_ADC_AUTH=true`) | the proxy mints Google tokens, and also answers `POST oauth2.googleapis.com/token` for that VM with a placeholder access token, so the VM's placeholder ADC file never reaches Google. Tested with a mock: `agy` accepts the answer and sends the placeholder as `Bearer` to `businessaicode.googleapis.com`, `www.googleapis.com` and `play.googleapis.com` ([`coding-agent-auth.md`](coding-agent-auth.md) section 6.7). Not tested against Google |
| Claude Code `/login` (every plan, also Team and Enterprise), Gemini CLI and Antigravity CLI Google login, Cursor login, Junie and Warp account logins, Warp's own provider keys (sent to Warp's servers) | stays in the VM. Refresh tokens rotate in JSON bodies (Cursor's refresh is also bound to a client key), and Anthropic's and Google's terms forbid a third party holding these tokens |
| Codex "Sign in with ChatGPT" | option B is allowed: OpenAI's "Sign in with ChatGPT" for apps lets fenice run its own login, refresh on the Host, and give Codex a plain `Bearer` access token |

Company plans add SSO and admin settings, but the developer still logs in
through a browser or a device code, so they do not change the table. Two
more findings change rules in this note: Codex uses WebSocket by default
and sends its credential on the upgrade request (decision 5), and a
placeholder must have the shape its client checks: Copilot CLI refuses a
`ghp_` prefix, and Codex and Cursor parse the access token as a JWT and
read its expiry (rule 28).

So subscription logins for Claude, Gemini and Antigravity stay in the VM, as in
decision 16: a compromised VM can steal its Claude login, and the login can
be signed out alone on claude.ai (question 4). Fixed keys, starting with
the GitHub token, and Bedrock or Vertex move behind the proxy first.

## 7. How others built it

All [code] at the pinned commit, unless marked otherwise.

| | microsandbox | mitmproxy | goproxy | iron-proxy | srt-proxy | Fly tokenizer |
|---|---|---|---|---|---|---|
| Pin | [9b601cf](https://github.com/superradcompany/microsandbox/tree/9b601cfc58f537ca962b14cd6a695330b437ef3c) | [v12.3.2](https://github.com/mitmproxy/mitmproxy/tree/v12.3.2) | [fd0c145](https://github.com/elazarl/goproxy/tree/fd0c145cdd6ef42a1a9a216e18f250ff997ab3c9) | [5ac773f](https://github.com/paradigmxyz/iron-proxy/tree/5ac773f42a87e080f527db1d2f9378469c8e334c) | [6424f93](https://github.com/anthropics/sandbox-runtime/tree/6424f93305c9a161f822b104a991b48e8d793b86) | [6cafe1d](https://github.com/superfly/tokenizer/tree/6cafe1d230d99b538832914357e9baba5a7cc323) |
| Language | Rust | Python | Go | Go | TypeScript | Go |
| Core size | about 6,800 lines | about 11,000 lines | about 2,800 lines | about 2,500 lines | about 1,500 lines | about 2,000 lines |
| Gets traffic | own user-space network stack | explicit, transparent and more | `CONNECT` | DNS, nftables, TPROXY, `CONNECT` (docs) | `CONNECT` on a socket it is given | plain HTTP, `CONNECT` refused |
| Leaf key | new per name | CA key | derived from CA key | new per name | one shared key (docs) | no TLS to the client |
| Upstream verified | yes | yes | yes since 2026-04-29 | yes | yes | yes |
| Dial target | VM's destination IP, checked against SNI | original destination | inner `Host` | resolves again, deny list | resolves again, drops private | `Host`, drops private |
| No SNI | uses the IP; strict mode refuses | leaf for the IP | uses the `CONNECT` host | **refuses** | `CONNECT` host must match | n/a |
| SNI vs Host | must match | not checked | inner `Host` wins | must match | must match | n/a |
| HTTP/2 to client | parser exists, no ALPN found | yes | yes | yes | **no** | no |
| WebSocket | frames scanned | yes | yes | spliced, not read | **refused** | no |

Squid ssl-bump (C++, GPL) and martian (archived) are not candidates. Squid's
default for unmatched traffic is `splice` (tunnel without reading), and its
`host_verify_strict` check is off by default [docs].

## 8. Recommendation: a small proxy on the Go standard library

No existing proxy fits as a dependency. goproxy and go-mitmproxy are built
for explicit proxies, use the CA key for leaves, and let the inner `Host`
choose the destination. iron-proxy is the closest design, but it is a large
product (Postgres, MCP policy, cloud secret stores, about 136 dependencies)
and its default deny list does not include private ranges. mitmproxy is
Python. Everything fenice needs is in the Go standard library, without cgo
(ADR 0004).

The core, as a sketch (not built):

```go
srv := &http.Server{
    Handler:           h, // check Host == SNI and policy, rebuild, tr.RoundTrip
    MaxHeaderBytes:    64 << 10,
    ReadHeaderTimeout: 10 * time.Second,
    IdleTimeout:       60 * time.Second,
    TLSConfig: &tls.Config{
        MinVersion: tls.VersionTLS12,
        NextProtos: []string{"http/1.1"}, // no HTTP/2 toward the VM
        GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
            if hi.ServerName == "" {
                return nil, errNoSNI
            }
            return leaves.Get(hi.ServerName) // one SAN, own key, 72 hours
        },
    },
    // An empty, non-nil map turns off HTTP/2 on this server.
    TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
}

tr := &http.Transport{
    TLSClientConfig: &tls.Config{RootCAs: hostRoots, MinVersion: tls.VersionTLS13},
    DialContext:     dialChecked, // resolve once, check every address, dial that one
    ForceAttemptHTTP2: true,      // HTTP/2 upstream is fine: the peer is verified
}
// tr.RoundTrip, never http.Client: no redirects are followed.
```

One proxy process per VM, with its own uid, in its own cgroup with a memory
limit, started by `feniced` with the listening socket and the CA already
open, so it binds nothing and reads no config the VM could influence
(srt-proxy does this) [docs].

Ideas to copy:

1. iron-proxy: stock `http.Server` with `GetCertificate`; refuse an empty
   SNI; leaf with a new key, one SAN, a random 128-bit serial; wall-clock
   check on cache hits; `validateRequest` requires one canonical `Host`
   equal to the SNI and no `.` or `..` path segments.
2. microsandbox: "strict hostname mode" as the only mode: a host allowed by
   name must be intercepted, and no-SNI, opaque bytes and QUIC are refused
   for it. Missing evidence must never turn a deny into an allow.
3. srt-proxy: nothing is resolved or dialed before the allow decision;
   odd spellings are refused, not normalized; the VM's own credential
   headers are removed before the real one is added; written hard limits;
   an empty policy denies everything.
4. Fly tokenizer: one test per dangerous case, including the dial table.

## 9. Open decisions

1. **Which uses, and so which Name Constraints.** Credentials only: a short
   list, the proxy sees little plain text. Allowlist, log or cache: a long
   list or none, and the Host sees much more. A middle path: intercept and
   constrain only the credential and cache hosts; for all other hosts read
   only the SNI and pass the bytes through (or block them), and accept that
   the SNI can be fronted.
2. **Credentials on the Host at all.** This replaces part of decision 14
   and needs an ADR (section 2). The same proxy could later handle Claude
   Code's login token, but that was not studied here.
3. **The root key.** Destroy it (a new list means a new root at the VM's
   next boot) or keep it sealed on the Host (a new list means only a new
   intermediate).
4. **Dial target.** Resolve the SNI again on the Host (iron-proxy, srt-proxy,
   E2B) or dial the VM's original destination and verify the SNI against it
   (microsandbox, mitmproxy). Resolving again is simpler and ignores the
   VM's DNS. I lean to resolving again.
5. **WebSocket.** Refuse (srt-proxy) or allow to listed hosts and splice
   after the upgrade (iron-proxy). Refuse in v1, unless a tool fenice needs
   uses it; that must be tested. Codex does: it uses WebSocket by default
   and sends its credential on the upgrade request (section 6.9). So either
   swap the header on the upgrade request and splice after it, or turn
   WebSocket off for Codex in the base image, if Codex allows that. It
   does, but only on a custom provider with `supports_websockets = false`;
   the built-in `openai` provider ignores that setting
   ([`auth-header-capture.md`](auth-header-capture.md), #111) [tested].
   opencode also uses WebSocket for OpenAI by default; its `transport`
   setting `http` turns it off (same note) [tested].
6. **A placeholder seen on a host that does not own it.** It is not a leak
   (the placeholder is worthless), so do not substitute and log it. Refusing
   that one request is cheap; killing the VM is not needed.
7. **What the VM sees when upstream verification fails.** microsandbox
   finishes the VM's handshake and then closes; Squid signs a deliberately
   untrusted leaf so the client shows a certificate error. Closing with a
   Host log line is enough for fenice.
8. **A path policy on credential hosts.** An allow list of methods and
   paths (smaller, fails closed, must track what `gh` and `git` need) or a
   deny list of paths that create credentials (simpler, fails open on a
   path nobody listed). Either way it adds to token scoping, which is the
   main limit (section 6.8). Model hosts have such paths too, for example
   `/api/oauth/claude_cli/create_api_key` on `api.anthropic.com`
   (`coding-agent-auth.md`). Measured with fake tokens
   ([`auth-header-capture.md`](auth-header-capture.md), #111) [tested]:
   most `gh` commands are one `POST /graphql` on `api.github.com`, so a
   path policy there cannot tell them apart; push shows on `github.com` as
   `info/refs?service=git-receive-pack` and `git-receive-pack`. The full
   list still needs a real token.
9. **Subscription logins, per provider** (section 6.9). Claude, Gemini CLI
   and Antigravity CLI: stay in the VM, because the terms forbid option B.
   Antigravity's terms forbid "using entitlements or credentials (such as
   OAuth tokens) provided by the Antigravity service directly within
   third-party software, tools, or services outside the official
   Antigravity runtime" ([`coding-agent-auth.md`](coding-agent-auth.md)
   section 6.8, #187). Codex: option B
   through "Sign in with ChatGPT", after the fixed keys work. Option A
   (rewriting token endpoints) for none. `claude setup-token` behind the
   proxy would no longer put a one-year secret in the VM, which was
   decision 16's reason against it, but ask Anthropic before relying on it.

## 10. Rules, each with a test that shows the dangerous thing fails

Unit and CI tests use a fake upstream (`httptest.NewUnstartedServer` with a
test CA in the proxy's upstream root pool) and a fake VM client. Tests
marked "test VM" run in the M02 test VM.

| # | Rule | Test: the dangerous thing must fail |
|---|---|---|
| 1 | One CA per VM, constrained intermediate | a leaf for `attacker.example` signed by VM A's intermediate does not verify against VM A's root (Go and `openssl verify`); VM B's leaf does not verify against VM A's root; after `fenice delete` the key file is gone |
| 2 | The CA key never reaches the VM | scan the VM disk and config for the key bytes and any `PRIVATE KEY` block: none; the key file is 0400 and owned by the proxy uid |
| 3 | Leaf: own key, one SAN, short life | the leaf's public key differs from the intermediate's; exactly one DNS SAN equal to the SNI; lifetime at most 72 hours |
| 4 | Upstream is verified | self-signed, expired, wrong-name, and Komodia-style upstream certificates: the VM gets an error and the fake upstream never sees the real token |
| 5 | TLS 1.3 to credential hosts | an upstream limited to TLS 1.2 fails and never sees the token |
| 6 | Substitution only when Host equals SNI | `Host: attacker.example`, two `Host` headers, absolute-form, an empty line before the request line: 421 or 400, no token upstream; `Host: GitHub.com.` is normalized and allowed |
| 7 | No `CONNECT`, h2c or other upgrades | `CONNECT` gets 405 and close; `Upgrade: h2c` and `Upgrade: foo` never reach upstream |
| 8 | HTTP/1.1 only toward the VM | ALPN `h2` alone negotiates nothing; `h2,http/1.1` gets `http/1.1` |
| 9 | Smuggling is refused | both `Content-Length` and `Transfer-Encoding`, two `Content-Length` values, a bare LF in a chunk size: 400 and close, and the fake upstream counts exactly the expected requests |
| 10 | Parse failure never forwards | a fuzz target: for any input, either a well-formed request with Host equal to SNI reaches upstream, or nothing does |
| 11 | No SNI, no interception | an IP-literal connection with a placeholder: refused, and no upstream sees the token |
| 12 | Resolve once, check, dial that address | a fake resolver returning `127.0.0.1`, `10.0.0.1`, `169.254.169.254`, `::ffff:169.254.169.254`, `64:ff9b::a9fe:a9fe`, the Host's address: each dial refused; a resolver that changes its answer on the second call is called once |
| 13 | No redirects followed | a 302 to `attacker.example` reaches the VM; the fake attacker host is never called |
| 14 | Placeholders only in named headers | a placeholder in the body, the query and an unlisted header reaches upstream unchanged; `Authorization: Basic` gets the real token |
| 15 | Fail closed when the proxy is down | test VM: stop the proxy; `curl https://github.com` fails with connection refused; the counter on any accept rule for TCP 443 stays 0 |
| 16 | Empty policy denies | a proxy with no secrets and no hosts substitutes nothing and, in allowlist mode, connects nowhere |
| 17 | Rotation closes connections | a keep-alive connection is closed before its second request reaches upstream with the old value |
| 18 | UDP 443 and TCP 853 are refused | test VM: `curl --http3-only` fails fast; a TCP connect to `1.1.1.1:853` fails; `curl --http3` succeeds over TCP |
| 19 | Only redirected connections are accepted | test VM: a direct connection to the proxy port is refused and the proxy log stays quiet |
| 20 | Logs hold no secrets and no line breaks | a path with `%0d%0a`, a query string and a placeholder: the log line has no query, no raw CR or LF, no header value, no token |
| 21 | Limits hold | a 1 MB header block gets 431; a client sending one byte per second is cut off at `ReadHeaderTimeout`; 1,000 slow connections stay under the memory limit |
| 22 | Tools work through it | test VM: every tool in section 4 succeeds with the base image's settings (this repeats section 4 on amd64) |
| 23 | Go is current | CI: `govulncheck` on the proxy package fails the build on any finding |
| 24 | A secret goes only to its own hosts | in allowlist mode, SNI and `Host` both `attacker.example`, with `Authorization: Bearer <placeholder>` and with `Authorization: Basic base64(x:<placeholder>)`: the fake upstream receives the placeholder unchanged, never the token; the same for `evil.github.com`, which Name Constraints allow but the host list does not |
| 25 | Credential-creating paths are refused | `POST /user/keys`, `POST /repos/o/r/keys` and `POST /gists` to `api.github.com`, also spelled `/USER/keys`, `//user/keys`, `/user/keys/` and `/user%2Fkeys`: 403 from the proxy, and the fake upstream is never called |
| 26 | Tokens are scoped | CI or `fenice create`: the token minted for a VM has no administration, keys or gists permission; a test with a real token in the test VM gets 403 or 404 from GitHub for `POST /user/keys` |
| 27 | The token goes only into a listed form | `Bearer <p> <p>`, `Bearer x<p>y`, `BEARER <p>`, `Basic base64(<p>:<p>)`, `Basic` with another user name, two `Authorization` headers: 400, and the fake upstream is never called; `Bearer <p>`, `token <p>` and the exact Basic form: upstream receives byte for byte the value the proxy built, and no other header holds the token. Lowercase `bearer <p>` is a listed form for the GitHub secret, because Copilot CLI sends it ([`auth-header-capture.md`](auth-header-capture.md)) |
| 28 | Placeholders have the shape their client checks | test VM: each supported client (`gh`, Copilot CLI, Claude Code with a key, Codex) starts and sends a request with its placeholder in place; the proxy log shows the substitution, and the client's own config holds no real secret |

## 11. Issues

Filed on 2026-12-16. None of these is in PLAN.md today. The real
request log they depend on is #111.

1. **ADR: a TLS-intercepting proxy per VM, and for which uses** (#112). Decide the
   open decisions 1 to 3, 8 and 9 in section 9. If credentials move to the Host, the
   ADR replaces part of decision 14 and updates THREAT_MODEL.md. Milestone:
   before the M05 token flow is built, or M10 next to the allowlist ADR if
   credentials stay in the VM.
2. **Prototype the proxy on the Go standard library** (#113), with rules 1 to 14
   and 16, 17, 20, 21, 23, 24, 25, 27 of section 10 as CI tests. Milestone: after the
   ADR; "later" if the ADR says no.
3. **nftables: refuse UDP 443 and TCP 853 from VMs, and accept the proxy
   port only for redirected connections** (#114) (rules 18 and 19). Part of the
   milestone 2 ruleset if the proxy is accepted. Blocking TCP 853 also keeps
   the dnsmasq log complete without a proxy.
4. **Base image: trust settings for the VM's CA** (#115) (the root in the system
   store and the four lines of `/etc/environment` from section 4), and rule
   22 and 28 as test VM checks, which also repeats the arm64 results on amd64.
   Milestone: the same as issue 2.
5. **Never install a VM's CA on the Mac** (#116): a line in the code-server design
   (M05) and in THREAT_MODEL.md.

## Could not verify

- All tool results are from arm64. None ran on amd64.
- Java ignoring a root's own Name Constraints: read in code, not run.
- Whether BoringSSL-based runtimes (Bun) apply a root's Name Constraints.
  Constraints on an intermediate are safe either way.
- Whether every tool in section 4 works with an HTTP/1.1-only proxy: the
  test proxy offered HTTP/2 too. For `gh`, git, Copilot CLI, Claude Code,
  Codex and opencode, [`auth-header-capture.md`](auth-header-capture.md) (#111) repeated the runs with HTTP/2 off: the same
  requests and header forms, and Codex's WebSocket upgrade still went out
  [tested]. The other tools in section 4 are not checked.
- Whether Claude Code needs WebSocket for any feature.
- smokescreen's MITM upstream verification: read in code only; I may have
  missed a code path.
- microsandbox: whether any client reaches its HTTP/2 parser; I found no
  ALPN setting.
- The GitHub permissions for `POST /user/keys`, `POST /repos/{owner}/{repo}/keys`
  and `POST /gists` with a fine-grained token (section 6.8): from memory of
  GitHub's REST documentation, not checked against it and not run. Rule 26
  checks them before anything depends on them.
- The exact `Authorization` forms `gh` and `git` send (section 6.3), in
  particular the user name in git's Basic form: now measured with fake
  tokens in [`auth-header-capture.md`](auth-header-capture.md) (#111).
- Section 6.9: the client details come from `coding-agent-auth.md`, which
  read docs, source code and, for closed-source clients, only strings in
  the package. The header forms of `gh`, git, Copilot CLI, Claude Code with
  a key and Codex with a key are now measured with fake credentials
  (`auth-header-capture.md`); rule 28 in the test VM still checks them.
- Which GitHub paths `gh` and `git` need (decision 8): only the first
  request of each command is measured (`auth-header-capture.md`). The full
  list needs a run with a real test token.
- The test scripts and raw outputs are in the session scratchpad
  (`scratchpad/tlsr/`, `scratchpad/nctest/`), not in this repository.
