# No phone-home telemetry; allowlisted local diagnostics and a boot-state breadcrumb

When users try fenice and hit bugs, maintainers need enough Host and CLI state
to diagnose failures without turning a hardened, no-shell Host into a device
that phones home or leaks user activity, credentials, or hardware identifiers.
The Host will never send automatic telemetry or crash reports, and the `fenice`
CLI will send no automatic telemetry in the MVP or version 1. Instead, fenice
separates operational logs from traffic logs using `log/slog`, records
non-sensitive boot and rollback state in a tiny unencrypted breadcrumb file
outside `/data`, and provides two user-initiated local commands: `fenice
doctor` and an allowlisted, locally inspectable `fenice bugreport`. The
research behind this decision is in `docs/research/diagnostics-and-telemetry.md`.

## Decision

- **Zero automatic phone-home.** The Host never sends telemetry, crash uploads,
  or update beacons. The Mac CLI sends no automatic telemetry in the MVP or
  version 1.
- **Structured `log/slog` with a hard operational/traffic boundary.** From
  milestone 3 onward, a shared zero-dependency leaf package (`internal/oplog`,
  added to `leaves` in `tests/layers/layers.go`) configures `log/slog` for
  `fenice-init`, `feniced`, and `fenice` with `req_id` (decision 7),
  component, event, stable error codes, opaque `vm_idx`, one `err` key for
  error values, `boot_id` and `up` (seconds since boot, which stays ordered
  while the wall clock is still being set), UTC `time`, `<= 4 KiB` line caps,
  control/ANSI escaping of keys and values, and a handler-level key
  allowlist: any other key or group is redacted in production and panics in
  tests, so a new field is added on purpose. Free text (`msg`, string values,
  errors) cannot be held to an allowlist, so as a second layer the handler
  replaces every IP and MAC address with `[ip]` or `[mac]` (parsed with
  `net/netip`, not a regex); secrets and VM or repo names must still stay out
  of free text. `fenice-init` fans
  out operational logs to `/dev/console` (keeping the **Health line** format
  unchanged) and a bounded `/run/fenice/init.ndjson` tmpfs ring (512 KiB cap),
  plus `/run/fenice/prev-boot.json` and `/run/fenice/health.json`, so `feniced`
  can serve early-boot diagnostics even while `/data` is locked. Per-VM
  connection (`nflog`) and DNS (`feniced dns-worker`) logs stay in a strictly
  separate stream on `/data` (and optional NAS shipping in milestone 10) and
  are never read by `fenice bugreport`.
- **User-initiated local diagnostics (`fenice doctor` and `fenice bugreport`).**
  - `fenice doctor` runs active read-only checks on the Mac and (when
    reachable) the Host, prints remediation hints, supports `--json`, and exits
    non-zero when any required check fails.
  - `fenice bugreport` writes an inspectable local archive and never
    auto-uploads it. It works even while the Host is locked (ADR 0019),
    reading only Host-level state and operational log rings without requiring
    `/data` to be unlocked.
  - Every exported field comes from a typed allowlist rather than a raw dump
    plus regex scrubbing. Following ADR 0009, identifying values (serial
    numbers, UUIDs, MAC addresses, LAN IPs, hostnames, VM names, repository
    names, `$HOME` paths, tokens, and traffic/DNS logs) are left out rather
    than hashed. Per-VM guest/console details require an explicit `--vm <name>`
    flag with a warning.
  - A built-in privacy verifier checks every generated bundle before writing
    and flags or rejects MAC-shaped strings, unexpected IPs, `$HOME` usernames,
    known token prefixes, and forbidden DMI strings.
- **Dedicated unencrypted `FENICE-META` partition and boot-state breadcrumb.**
  All unencrypted pre-unlock Host metadata — `settings.toml` (ADR 0017 / #319),
  the Host TLS key (`0600`), client pins, the wrapped data partition key (ADR 0019),
  the `data-unformatted` marker until the first Unlock (ADR 0019),
  `update-pending.json` (ADR 0022), and `boot-state.json` — lives on one
  dedicated 320 MiB XFS partition (`PARTNAME=FENICE-META`, mounted
  `nosuid,nodev,noexec`), separate from `FENICE-DATA` and the two FAT32 ESPs
  (`FENICE-A`, `FENICE-B`, which remain unmounted at rest). Using XFS reuses
  `CONFIG_XFS_FS=y` (zero new kernel filesystems) while giving real `0600`
  permissions and journaled crash-atomic `tmp -> fsync -> rename -> fsync(dir)`
  writes across power loss. `boot-state.json` (`<= 4 KiB`) records only
  non-sensitive boot lifecycle state (`version`, `seq`, active **Slot**, image
  version/commit, `candidate_try`, coarse `stage`, `clean_shutdown`, and a
  `<= 256`-byte sanitized `last_error`), written only on coarse transitions
  (`init`, `ready`, `error`, `shutdown`). On reboot (including after a
  `BootNext` rollback or on hardware like the Dell laptop where `iTCO_wdt`
  hardcodes `WDIOC_GETBOOTSTATUS = 0`), `fenice-init` reads it before `/data`
  is unlocked so the **Health line** surfaces `reason=rollback`,
  `reason=failed`, or `reason=unclean` for `fenice host unlock` and `fenice
  bugreport`. Hard kernel panic stack traces remain captured via the serial
  console (`CONFIG_PANIC_TIMEOUT=10`, `debug.SetTraceback("all")`).
- **Post-v1 bar if aggregate CLI telemetry is ever revisited.** Any future
  usage counters would be Mac CLI only (never Host), strictly opt-in with a
  `local`-only default (Go `go telemetry` model), restricted to a public schema
  of integer counters (no freeform strings, paths, or IDs), previewable locally
  before upload, and disabled whenever `DO_NOT_TRACK=1` is set.

## Considered options

- **Storing pre-unlock metadata on the FAT32 EFI partitions (`FENICE-A` /
  `FENICE-B`) or adding `ext4`:** writing to an ESP on every boot risks
  corrupting an unjournaled FAT32 boot partition on sudden AC loss and lacks
  per-file `0600` permissions for the Host TLS key; adding `ext4` would add a
  third filesystem to the Host kernel solely for a handful of tiny files.
  Reusing XFS on `FENICE-META` avoids both.
- **Opt-out CLI metrics or automatic Sentry crash reporting:** breaks the
  zero-surprise trust model of a security appliance, risks leaking secrets or
  paths in stack traces, requires operating ingestion infrastructure and GDPR
  subprocessors, and triggers EU ePrivacy Directive Art. 5(3) prior-consent
  rules (EDPB Guidelines 2/2023) even for non-personal background telemetry.
- **Dumping full configs/logs and redacting with regex or schema tags:** fails
  open whenever a new field or resource omits a redaction tag (as in Talos
  `CVE-2026-77564`). A typed allowlist fails closed.
- **`efi-pstore` for kernel panic capture:** buggy UEFI NVRAM garbage
  collection can exhaust flash space and brick motherboards, and UEFI variables
  are not preserved across stop/start on AWS `.metal` or managed on OVHcloud
  (ADR 0022).
- **`pstore/blk` for kernel panic capture:** in fenice's pinned Linux `v6.18.67`
  kernel, only `drivers/mtd/mtdpstore.c` implements a `panic_write` handler; on
  NVMe, AHCI, and virtio-blk under `best_effort=y`, `fs/pstore/zone.c` skips
  flushing on `KMSG_DUMP_PANIC`. Combined with `CONFIG_PANIC_ON_OOPS=y`,
  `pstore/blk` captures no panics on fenice's disks.
- **`ramoops` (`CONFIG_PSTORE_RAM`):** safe (no NVRAM, no disk writes), but
  cold resets and UEFI DRAM/ECC scrubbing wipe it on many x86_64 machines. It
  can still be added later per **Board** if empirically verified, without
  changing this design.

## Consequences

- `fenice-init`, `feniced`, and `fenice` standardize on `internal/oplog`
  (`log/slog`) with the operational/traffic separation and `/run/fenice/`
  early-boot tmpfs handoff starting in milestone 3 (updating `tests/layers/layers.go`
  and `PLAN.md` section 6 to register `internal/oplog` as a leaf).
- The Host GPT layout adds `FENICE-META` (320 MiB XFS, between `FENICE-B` and
  `FENICE-DATA`) for all pre-unlock metadata, keeping `FENICE-A` and `FENICE-B`
  unmounted at rest. Because the Mac CLI tracks its own requested reboots
  (ADR 0019), a tampered `boot-state.json` cannot trick `fenice host unlock`
  into auto-unlocking; the CLI treats its error field as untrusted text.
- `fenice doctor` and `fenice bugreport` land in milestone 4 alongside `fenice
  host logs`, backed by unit tests that enforce the bundle privacy verifier.
- Without automatic crash uploads, early maintainers rely on GitHub Issues
  guided by `fenice doctor` and `fenice bugreport`.
