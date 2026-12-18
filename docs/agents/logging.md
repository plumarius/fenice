# Logging

Read this before you add a log line to Go code in `cmd/` or `internal/`.
ADR 0023 gives the reasons; this file gives the rules.

## Log only through internal/oplog

Build a logger with `oplog.NewHandler`, and give it a component:

```go
h := oplog.NewHandler(w, &oplog.Options{Uptime: boot.Uptime})
log := slog.New(h).With(oplog.Component("feniced"), oplog.BootID(oplog.ReadBootID()))
```

Do not call `log.Printf`, `log.Fatal`, `log.Panic`, `slog.Default`,
`slog.SetDefault`, `slog.NewJSONHandler` or `slog.NewTextHandler`.
`make lint` (forbidigo) fails on them everywhere except `internal/oplog` and
`_test.go` files. `fenice-init` writes its console lines with `say()`, which
already sends each line to `oplog` too.

## Fields, not text

Keep `msg` a constant text. Put the values that change into the typed
fields: `oplog.Component`, `oplog.ReqID`, `oplog.ErrCode`, `oplog.VMIdx`,
`oplog.Err`.

```go
// Good
log.Error("restore failed", oplog.VMIdx(3), oplog.ErrCode("E_DISK"), oplog.Err(err))

// Bad: the VM name is in msg, and no rule can find it there
log.Error("restore of dev-box failed: " + err.Error())
```

Name a VM by its index (`vm_idx`), never by its name.

## What never goes into a log

Never put these into `msg`, into `err`, or into any other string you log: a
token, secret or password, a repository name, a VM name, a `$HOME` path, a
DNS query, or a destination address.

The handler protects only part of this:

- A key that is not on the allowlist is replaced with `[REDACTED]`, and so is
  a map or struct value.
- IP and MAC addresses in any string become `[ip]` and `[mac]`.
- Nothing finds a secret or a name inside free text. That part is up to you.

Check also the error you log: an error that wraps a URL, a path or a command
line can carry a secret into `err`.

## A new key

A new key goes into `allowedKeys` in `internal/oplog/oplog.go`, in its own
change, with a sentence in the pull request that says why it can never hold
any value from the list above. Add a constructor like `oplog.VMIdx` for it.

## Tests

Tests build their handlers with `Strict: true`, so a key that is not
allowed makes the test panic. Binaries, and PID 1 most of all, never set
`Strict`: there a bad key is redacted, and a panic in PID 1 panics the
kernel.

## Traffic logs are separate

Per-VM connection logs (nflog) and DNS logs (`feniced dns-worker`) are a
separate stream on `/data`. Never send them through `oplog`, and never send
operational logs into them.
