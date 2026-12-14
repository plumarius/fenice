# A Connect API with a declarative Spec and Status

The CLI talks to `feniced` through an API in protobuf, package `fenice.v1`,
served with Connect (connect-go v2). A VM is described by a Spec (what the
user wants) and a Status (what the Host last saw), and a reconcile loop in
`feniced` moves each VM toward its Spec. If `feniced` crashes or the Host
reboots, the loop repairs what is left half-done, so most commands need no
undo logic.

Every resource has a `host` field, so a second Host can be added later
without changing the API. Every request that changes something carries a
`request_id`, so a retry after a network error does not do the change twice
([AIP-155](https://google.aip.dev/155)). AIP-155 makes the id optional; we
require it, because our own CLI is the only client.

## Considered options

- **Plain gRPC**: the same protobuf, but it needs HTTP/2 with trailers and a
  binary framing, so a plain `curl` with JSON cannot call it. Connect speaks
  the gRPC protocol too, and also plain HTTP with JSON.
- **REST with hand-written JSON**: no generated, typed client, and no
  automatic check for breaking changes.
- **Commands instead of a Spec** (`StartVM`, `StopVM` as the source of
  truth): after a crash, nothing records what the user wanted, so nothing can
  finish the job.

## Consequences

- `buf breaking` runs with `WIRE_JSON` on every pull request. After a
  rollback (decision 20) the Host can run an older `feniced` than the CLI, so
  both the binary and the JSON encoding must stay compatible; JSON matters
  because curl uses it (`docs/research/connect-buf-api.md`).
- Change requests take a Spec, never a Status.
- The generated code lives in `internal/api/gen` and is checked to be up to
  date in CI.
