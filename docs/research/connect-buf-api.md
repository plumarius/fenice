# Connect and buf for the fenice API

Date: 2026-12-14. Issues #5 and #6. Decisions 5, 7 and 19 in PLAN.md.
The versions checked are listed at the end. Claims marked "tested" were run
on the Mac with Go 1.27.3 in a scratch copy, not in this repository.

## Summary

### For #5 now

- Put `buf.yaml` and `buf.gen.yaml` at the repository root, with
  `modules: [{path: api}]`. Inside `api/fenice/v1/` the lint fails. [1](#1-buf-configuration)
- Use lint `STANDARD` and breaking `WIRE_JSON`. [1](#1-buf-configuration)
- Use local plugins only. They work offline and need no buf.build account. [2](#2-local-or-remote-plugins)
- Use two tool modfiles: `tools/buf/go.mod` (buf alone) and
  `tools/protoc/go.mod` (the two plugins). One shared file forces
  protoc-gen-go to a release candidate. [3](#3-pinning-the-tools)
- Use connect-go v2 (`connectrpc.com/connect/v2`), not v1. [6](#6-hardening-the-connect-go-server)
- Check generated code with `git status --porcelain`, not `git diff --exit-code`. [4](#4-checking-generated-code)
- Day-one proto rules: `GetVersionRequest` and `GetVersionResponse`
  messages, `_UNSPECIFIED = 0` enums, `reserved` for deleted fields. [5](#5-proto-api-design-rules)

### For milestone 3

- Authenticate in `crypto/tls` with `VerifyConnection`, never
  `VerifyPeerCertificate`. [7](#7-pinned-ed25519-keys-over-tls)
- Set `ReadMaxBytes`, `http.MaxBytesHandler`, all `http.Server` timeouts,
  and a server-side deadline cap. [6](#6-hardening-the-connect-go-server)
- Turn compression off on the server. [6](#6-hardening-the-connect-go-server)
- No gRPC reflection, no health service, no WebSocket, no h2c. [8](#8-reflection-health-and-features-to-keep-off)
- Validate in `model`. Skip protovalidate for now. [5](#5-proto-api-design-rules)
- Build with Go 1.27.5 or later. [9](#9-supply-chain)

## 1. buf configuration

buf's docs say `buf.yaml` "should be placed at the root directory of the
workspace, which should generally be the root of your source control
repository", and each module `path` is relative to it
([buf.yaml v2](https://buf.build/docs/configuration/v2/buf-yaml/)).
The `PACKAGE_DIRECTORY_MATCH` lint rule (in every category) requires
package `fenice.v1` to be in `fenice/v1` relative to the module root
([lint rules](https://buf.build/docs/lint/rules/)). Tested: with `buf.yaml`
inside `api/fenice/v1/`, lint fails with `Files with package "fenice.v1"
must be within a directory "fenice/v1" relative to root`.

```yaml
# buf.yaml
version: v2
modules:
  - path: api
lint:
  use:
    - STANDARD
breaking:
  use:
    - WIRE_JSON
```

**Breaking category.** FILE and PACKAGE protect generated source code.
WIRE and WIRE_JSON protect encoded messages. The docs name WIRE_JSON "the
recommended minimum level" and say "Use WIRE_JSON if you're using Connect"
([breaking rules](https://buf.build/docs/breaking/rules/)). Our generated code
is only used inside this repository, so code breakage shows up as a failed
build. Wire breakage is what matters: after a rollback (decision 20) the host
can run an older `feniced` than the CLI. JSON matters because curl uses it.

```yaml
# buf.gen.yaml
version: v2
clean: true
managed:
  enabled: true
  override:
    - file_option: go_package_prefix
      value: github.com/plumarius/fenice/internal/api/gen
plugins:
  - local: [go, tool, -modfile=tools/protoc/go.mod, protoc-gen-go]
    out: internal/api/gen
    opt: paths=source_relative
  - local: [go, tool, -modfile=tools/protoc/go.mod, protoc-gen-connect-go]
    out: internal/api/gen
    opt: paths=source_relative
```

Go has no managed-mode default, so `go_package_prefix` is required
([managed mode](https://buf.build/docs/generate/managed-mode/)). `local` may be
a list: a command and its arguments
([buf.gen.yaml v2](https://buf.build/docs/configuration/v2/buf-gen-yaml/)).
`clean: true` deletes the `out` folders first, so files for deleted protos go
away. Tested: this produces `internal/api/gen/fenice/v1/version.pb.go`
(package `fenicev1`) and `.../fenicev1connect/version.connect.go`.
The `-modfile` path is relative to the current folder, so always run buf
from the repository root (the Makefile does).

## 2. Local or remote plugins

A remote plugin runs on buf.build: "buf generate sends the resolved input to
the BSR's plugin executor" and writes the response to disk
([remote plugins](https://buf.build/docs/bsr/remote-plugins/usage/)). So our
schema goes to buf.build on every run, and generation needs the network.
No account is needed, but unauthenticated code generation is limited to 10
requests per hour per source IP. With an account and token it is 960 per hour
([rate limits](https://buf.build/docs/bsr/rate-limits/)). CI runners share IPs,
so CI would need a `BUF_TOKEN` secret.

Local plugins run on our machine
([remote vs. local](https://buf.build/docs/bsr/remote-plugins/)). Tested:
`buf lint` and `buf generate` with local plugins succeed with
`GOPROXY=off` and a dead HTTP proxy, once the Go module cache is warm.
Local plugins are better for us: offline, no account, no secret, and the
versions are pinned in our own go.sum.

## 3. Pinning the tools

**buf says not to do this.** The install page says: "Don't install Buf via
tools.go or go tool: those approaches resolve Buf's dependencies against your
project's, which causes incompatibilities"
([installation](https://buf.build/docs/cli/installation/)).

**The real problem is a shared modfile.** buf v1.76.0 requires
`google.golang.org/protobuf v1.37.0-rc.1`
([go.mod](https://proxy.golang.org/github.com/bufbuild/buf/@v/v1.76.0.mod)).
Tool requirements take part in minimal version selection like any other
requirement ([managing dependencies](https://go.dev/doc/modules/managing-dependencies)).
Tested:

```
$ go get -tool github.com/bufbuild/buf/cmd/buf@v1.76.0 \
    google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.12 ...
go: github.com/bufbuild/buf@v1.76.0 ... requires google.golang.org/protobuf@v1.37.0-rc.1,
    not google.golang.org/protobuf@v1.36.12
```

So one `tools/go.mod` would build protoc-gen-go from a release candidate.

**Fix: one modfile for buf alone.** With buf as the only requirement, the
selected versions are buf's own. Tested: every module in the resulting
`tools/buf/go.mod` has the same version as in buf's go.mod, and buf's go.mod
has no `replace`. This matches `go install ...@v1.76.0`, which is what the buf
docs want. The plugins go in a second modfile:

```
tools/buf/go.mod      tool github.com/bufbuild/buf/cmd/buf
tools/protoc/go.mod   tool google.golang.org/protobuf/cmd/protoc-gen-go
                      tool connectrpc.com/connect/v2/cmd/protoc-gen-connect-go
```

Run with `go tool -modfile=tools/buf/go.mod buf lint`. Tested with
`CGO_ENABLED=0`: buf builds and runs. The first build takes about 16 s, then
Go caches the binary ([Go 1.24 notes](https://go.dev/doc/go1.24#go-command)).

Gotchas:

- `-modfile` uses the `.sum` file next to it, and a `go.mod` must still
  exist in the current module root (`go help build`). Tested: without one, Go
  fails with `cannot find main module, but -modfile was set`.
- Do not run `go mod tidy -modfile=tools/buf/go.mod` from the root. Tested:
  it treats the root packages as part of the tools module and fails. Run
  `cd tools/buf && go mod tidy` instead.
- `go get -tool` raised the `go` line in `tools/buf/go.mod` to `1.26.7`,
  because buf requires it.
- Dependabot: `directories` can list `/tools/buf` and `/tools/protoc`
  ([options](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference)).
  But tool modules are written as `// indirect`, and support for `tool`
  directives is still an open request
  ([issue 12050](https://github.com/dependabot/dependabot-core/issues/12050),
  [PR 17256](https://github.com/dependabot/dependabot-core/pull/17256), opened 2026-12-11).
  `allow: dependency-type: all` would also bump all 90 of buf's own
  dependencies, which undoes the fix above.

Alternative: `go install github.com/bufbuild/buf/cmd/buf@v1.76.0` with the
version in the Makefile, as connect-go's own
[Makefile](https://github.com/connectrpc/connect-go/blob/v2.2.0/Makefile) does.
Dependabot cannot update that either. Two modfiles keep go.sum hashes and
work offline, so I prefer them.

## 4. Checking generated code

I found no buf doc that describes this check. connect-go's Makefile has:

```make
checkgenerate:
	test -z "$$(git status --porcelain | tee /dev/stderr)"
```

`git status --porcelain` also reports new untracked files. `git diff
--exit-code` misses them, for example a new `.proto` whose output was never
committed. Tested: after `buf generate` on a clean tree, the porcelain output
is empty. The generated header says `protoc (unknown)` and has no timestamp,
so output is stable. connect-go also runs `buf format -d --exit-code`. That
is worth adding to `make check`.

For #6: buf's CI docs compare against
`"https://github.com/<org>/<repo>.git#branch=main"`
([CI setup](https://buf.build/docs/bsr/ci-cd/setup/)). Tested: if `main`
has no proto files, `buf breaking` fails with `had no .proto files`, so the
check only works after #5 is merged. The `bufbuild/buf-action` action
posts PR comments
([GitHub Actions](https://buf.build/docs/bsr/ci-cd/github-actions/)). A plain
`go tool` step needs fewer permissions.

## 5. Proto API design rules

From the [buf style guide](https://buf.build/docs/best-practices/style-guide/)
(all checked by `STANDARD`):

- Files are `lower_snake_case.proto`, and the package ends in a version: `fenice.v1`.
- Service names end in `Service`: `VersionService`.
- Every RPC has its own `XxxRequest` and `XxxResponse`, even when empty.
  Do not use `google.protobuf.Empty`.
- Enum values have the enum name as a prefix, and the zero value is `_UNSPECIFIED`.
- No nested enums or messages. Avoid streaming RPCs ("Polling and pagination
  are usually much simpler").

From [protobuf.dev dos and don'ts](https://protobuf.dev/best-practices/dos-donts/):
never reuse a field number; `reserved` the number (and name) of a deleted
field or enum value; use an enum instead of a bool when more states may come
later. This fits decision 30 (`egress`, `ingress`). Also "Use Different
Messages For RPC APIs and Storage". Our `api/server` to `model` conversion
already does this.

```proto
enum Egress {
  EGRESS_UNSPECIFIED = 0;
  EGRESS_INTERNET = 1;
}
message VmSpec {
  reserved 4;            // was: bool old_flag
  reserved "old_flag";
  string host = 1;
  Egress egress = 2;
}
```

**Spec and status.** The Kubernetes conventions: `spec` is the complete
desired state set by the user; `status` is the latest observation, written
by the system; the system works toward the newest spec; `observedGeneration`
tells which spec the status describes
([API conventions](https://github.com/kubernetes/community/blob/main/contributors/devel/sig-architecture/api-conventions.md#spec-and-status)).
So: `Vm { VmSpec spec; VmStatus status; int64 generation; }`, with
`observed_generation` in `VmStatus`. Change RPCs take a spec, never a status.

**Request id.** [AIP-155](https://google.aip.dev/155): put `string
request_id` on the request message, not on the resource. A duplicate must not
change anything again, and the server should return the earlier response.
UUIDs are recommended. AIP-155 makes the id optional. Decision 7 makes it
required, which is fine for our own CLI.

**protovalidate.** It runs as a Connect interceptor:
`connect.NewServer(validate.NewServerInterceptor())`
([quickstart](https://protovalidate.com/quickstart/connect-go/)).
`connectrpc.com/validate` v0.9.0 supports connect-go v1 and v2 in one module
([release](https://github.com/connectrpc/validate-go/releases/tag/v0.9.0)).
The v2 guide still names `connectrpc.com/validate/v2`, which does not exist.
Tested: it builds with `CGO_ENABLED=0` (cel-go is pure Go), and `go list` finds no cgo packages.
Costs: a BSR dependency (`deps: [buf.build/bufbuild/protovalidate]`, which
needs the network for `buf dep update`), a `managed.disable` rule for it, and
cel-go in a root binary. Validation must live in `model` anyway, because the
reconcile loop also reads specs from SQLite. My recommendation is to validate
there and skip protovalidate for now.

## 6. Hardening the connect-go server

**v1 or v2.** connect-go v2.0.0 came out on 2026-10-07 with module path
`connectrpc.com/connect/v2`. v1 still gets fixes
([v2.0.0 notes](https://github.com/connectrpc/connect-go/releases/tag/v2.0.0)).
v2 changes three security points
([v2 guide](https://github.com/connectrpc/connect-go/blob/v2.2.0/docs/v2-guide.md)):

- Only a `*connect.Error` you create sends its message. Any other error
  reaches the client as a bare code. `WithCause` keeps the real error for logs only.
- Interceptors run before decompression and unmarshaling, so auth checks
  can reject a call before any payload work.
- Decompression stops at the read limit. The code uses
  `io.LimitReader(decompressor, readMaxBytes+1)` and returns
  `CodeResourceExhausted`
  ([compression.go](https://github.com/connectrpc/connect-go/blob/v2.2.0/connecthttp/compression.go)).

There is no generated v1 code to migrate yet, so start with v2.

**Size limits.** The default `WithReadMaxBytes` is 4 MiB per message, and
`WithSendMaxBytes` has no limit
([option.go](https://github.com/connectrpc/connect-go/blob/v2.2.0/connecthttp/option.go)).
The [deployment page](https://connectrpc.com/docs/go/deployment/) still
says "Connect doesn't limit the size of messages", so set the limits
explicitly. Bound the whole request too:

```go
connecthttp.Mount(mux, server,
	connecthttp.WithReadMaxBytes(1<<20),
	connecthttp.WithSendMaxBytes(4<<20),
	connecthttp.WithCompressors(), // no arguments: compression off
)
handler := http.MaxBytesHandler(mux, 2<<20)
```

**Protocols.** A v2 server always accepts Connect, gRPC and gRPC-Web. There
is no option to turn one off
([handler.go](https://github.com/connectrpc/connect-go/blob/v2.2.0/connecthttp/handler.go)).
I see no need for extra code here: TLS rejects unknown clients first (section 7).

**net/http.** Set `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`,
`IdleTimeout` and `MaxHeaderBytes`
([http.Server](https://pkg.go.dev/net/http#Server)). The TLS handshake
deadline is the smallest of the first three
([server.go](https://cs.opensource.google/go/go/+/refs/tags/go1.27.5:src/net/http/server.go)).
`ReadTimeout` and `WriteTimeout` cover a whole stream, which is another reason
to avoid streaming RPCs. Lower `HTTP2.MaxConcurrentStreams` (default "at
least 100") ([HTTP2Config](https://pkg.go.dev/net/http#HTTP2Config)).

**Deadlines.** The client sends `Connect-Timeout-Ms`, so the client chooses
it. Add a server interceptor that wraps `ctx` with
`context.WithTimeout` to set our own maximum.

**Auth.** Do it in TLS (section 7), so an unknown client never reaches HTTP.
A v2 interceptor can still read the peer key for logs:
`connecthttp.ServerInfoForContext(ctx)` and then `.TLS().PeerCertificates`
([connecthttp.go](https://github.com/connectrpc/connect-go/blob/v2.2.0/connecthttp/connecthttp.go)).

## 7. Pinned Ed25519 keys over TLS

All quotes are from [crypto/tls.Config](https://pkg.go.dev/crypto/tls#Config).

- `VerifyPeerCertificate`: "This callback is not invoked on resumed
  connections."
- `VerifyConnection`: "This callback will run for all connections, including
  resumptions, regardless of InsecureSkipVerify or ClientAuth settings."

Tested: I pinned a client, connected, then removed the pin. The next
connection resumed with a session ticket. With `VerifyPeerCertificate` it
succeeded (`resumed=true err=<nil>`). With `VerifyConnection` it failed
(`client not allowed`). Go does not check certificates again on resumption on
purpose ([golang/go#77217](https://github.com/golang/go/issues/77217)).

```go
func pinned(pins map[[32]byte]bool) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("no peer certificate")
		}
		leaf := cs.PeerCertificates[0] // only the leaf signed the handshake
		if _, ok := leaf.PublicKey.(ed25519.PublicKey); !ok {
			return errors.New("not an Ed25519 key")
		}
		if !pins[sha256.Sum256(leaf.RawSubjectPublicKeyInfo)] {
			return errors.New("key not pinned")
		}
		return nil
	}
}

server := &tls.Config{
	MinVersion:       tls.VersionTLS13,
	Certificates:     []tls.Certificate{hostCert},
	ClientAuth:       tls.RequireAnyClientCert, // no CA check; pin checked below
	VerifyConnection: pinned(clientPins),
}
client := &tls.Config{
	MinVersion:         tls.VersionTLS13,
	Certificates:       []tls.Certificate{macCert},
	InsecureSkipVerify: true, // no CA; VerifyConnection checks the pin
	VerifyConnection:   pinned(hostPins),
}
```

Pitfalls:

1. `VerifyPeerCertificate` alone lets a removed key back in through resumption.
2. Pin only `PeerCertificates[0]`. A peer can send any extra certificates
   without holding their keys. The handshake signature is checked against
   the leaf key even with `InsecureSkipVerify`
   ([handshake_client_tls13.go](https://cs.opensource.google/go/go/+/refs/tags/go1.27.5:src/crypto/tls/handshake_client_tls13.go)).
3. `InsecureSkipVerify` without `VerifyConnection` accepts anyone. gosec
   flags it, so add a `//nolint` with the reason.
4. On resumption, the server skips a ticket whose client certificate is past
   `NotAfter`. Use `NotAfter` 9999-12-31 23:59:59 UTC, which
   [RFC 5280 4.1.2.5](https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5)
   defines as "no well-defined expiration date". This fits decision 19.
5. Do not change a `tls.Config` after use. CVE-2025-68121: `Config.Clone`
   copied the ticket keys, which allowed unexpected resumption. Fixed in
   Go 1.24.13, 1.25.7 and 1.26.0
   ([GO-2026-4337](https://pkg.go.dev/vuln/GO-2026-4337)).
6. `SessionTicketsDisabled: true` on the server removes resumption
   completely. With one client the cost is close to zero.
7. With a custom `TLSClientConfig`, `http.Transport` speaks only HTTP/1 unless
   `ForceAttemptHTTP2` or `Protocols` is set
   ([Transport](https://pkg.go.dev/net/http#Transport)).

Tested: Ed25519 self-signed certificates from `x509.CreateCertificate` work
with TLS 1.3 and both pin checks.

## 8. Reflection, health, and features to keep off

`grpcreflect/v2` and `grpchealth/v2` exist and are only active if you mount
them ([v2 guide, Ecosystem](https://github.com/connectrpc/connect-go/blob/v2.2.0/docs/v2-guide.md#ecosystem)).
We have one client and no load balancer, and `GetVersion` already shows the
server is up. Reflection would only expose the schema. Leave both out.
Keep these off too:

- WebSocket (`WithWebSocket`, added in v2.2.0, off unless you pass it).
- h2c (`SetUnencryptedHTTP2`).
- CORS.
- `SetUnknownHandler`.

Connect accepts HTTP GET for `NO_SIDE_EFFECTS` unary methods by itself
([protocol_connect.go](https://github.com/connectrpc/connect-go/blob/v2.2.0/connecthttp/protocol_connect.go)).
That is harmless behind client certificates, but mark only read-only RPCs
that way.

## 9. Supply chain

- govulncheck v1.11.0. Tested on a build with connect v2, validate,
  protovalidate and grpchealth: no module findings, but 5 standard library
  findings in Go 1.27.3, fixed in 1.27.4 or 1.27.5. One of them,
  GO-2026-6859 ("HTTP/1 server crash due to MaxBytesReader header race"),
  hits `http.MaxBytesHandler`, so build with Go 1.27.5 or later.
- buf signs its release checksums with minisign
  ([installation](https://buf.build/docs/cli/installation/)), and connect-go
  publishes a checksums file. We build from Go modules, so go.sum and the
  checksum database already cover us.
- No cgo anywhere. Tested: buf, both plugins, connect v2, validate and
  protovalidate build with `CGO_ENABLED=0` for linux/amd64 and darwin/arm64.
- `connectrpc.com/validate` v0.9.0 pulls connect-go v1 into the binary next
  to v2. That is one more reason to skip it.

## Could not confirm

- Whether Dependabot opens updates for `// indirect` tool modules when they
  are matched with `allow: dependency-name`. Test it on the first weekly run.
- Any buf doc about checking committed generated code. I only found
  connect-go's own Makefile.
- The exact `--against` form for `buf breaking` on a pull request with
  `actions/checkout` (a shallow clone with no local `main`). Settle it in #6.
- Whether `protoc-gen-go` v1.37.0 (now rc.1) changes generated code.

## Contradictions with PLAN.md and issue #5

- Issue #5 puts `buf.yaml` and `buf.gen.yaml` in `api/fenice/v1/`. That
  fails `buf lint`. They belong at the root, or at least in `api/`.
- PLAN.md section 6 and issue #5 say one `tools/go.mod`. With buf v1.76.0
  that file builds protoc-gen-go from v1.37.0-rc.1. Use two modfiles.
- PLAN.md says Dependabot covers gomod. For the tool modfiles it does not
  yet work.

## Versions checked

| Part | Latest on 2026-12-14 | Source |
|---|---|---|
| Go | 1.27.5 (Mac has 1.27.3) | [go.dev/dl](https://go.dev/dl/?mode=json) |
| buf | v1.76.0 (2026-12-03) | [releases](https://github.com/bufbuild/buf/releases) |
| connect-go | v2.2.0 (2026-12-09); v1 line v1.21.1 | [releases](https://github.com/connectrpc/connect-go/releases) |
| protobuf-go, protoc-gen-go | v1.36.12; v1.37.0-rc.1 is a pre-release | [releases](https://github.com/protocolbuffers/protobuf-go/releases) |
| protovalidate-go | v1.4.1 | [releases](https://github.com/bufbuild/protovalidate-go/releases) |
| connectrpc.com/validate | v0.9.0 | [releases](https://github.com/connectrpc/validate-go/releases) |
| grpchealth/v2, grpcreflect/v2 | v2.1.0, v2.0.0 | proxy.golang.org |
| govulncheck | v1.11.0 | proxy.golang.org (GitHub releases page is stale at v1.1.4) |
