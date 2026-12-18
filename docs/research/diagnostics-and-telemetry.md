# Diagnostics, crash reporting, and telemetry: what similar systems do, and what fenice should build

Date: 2026-12-18. Read-only research. No code changed.

## Question

When people try fenice, what information should fenice collect so maintainers
can debug issues and understand failures — without breaking fenice's threat
model, exposing user secrets or browsing/coding activity, or violating EU
privacy law?

Two passes, then checked against the repository and pinned Linux kernel:

1. **Repository & `_vendor` source code**: fenice's current `cmd/`,
   `internal/`, ADRs (`0009`, `0019`, `0022`), `os/kernel/`, pinned Linux
   `v6.18.67` (`_vendor/linux`), `superfly-flyctl`, `e2b-dev-E2B`,
   `e2b-dev-infra`, `cilium-cilium`, `firecracker-microvm-firecracker`, and
   `kata-containers-kata-containers`.
2. **Primary online precedents & legal standards**: Talos Linux
   (`talosctl support`, `talosctl health`), Tailscale (`tailscale bugreport`,
   `logtail`), Go toolchain telemetry (`go telemetry`), Qubes OS
   (`qubes-hcl-report`), OrbStack / Lima / Colima, Console Do Not Track
   (`DO_NOT_TRACK`), Homebrew, GitHub CLI (`gh`), GDPR Art. 4(1) / ePrivacy
   Directive Art. 5(3) (EDPB Guidelines 2/2023), and Linux `pstore` crash
   capture.

## How each claim is known

- **[code]**: read directly in fenice, `_vendor`, or `_vendor/linux`
  (`v6.18.67`) at the cited file and line.
- **[docs]**: read in fenice's own `PLAN.md`, `THREAT_MODEL.md`, ADRs, or
  `docs/research/`.
- **[search]**: verified via web search grounding summaries against the cited
  official domains (no direct raw HTTP fetch was available in this session;
  items needing exact flag/slug re-check before user-facing docs are listed in
  Section 7).
- **[inferred]**: design synthesis and recommendations for fenice.

---

## Result

1. **Zero automatic phone-home for MVP and v1 — and never from the Host.**
   The Host is an immutable, no-shell security appliance (`THREAT_MODEL.md`).
   Security-first peers (Talos Linux, Qubes OS, Lima, Colima) send zero
   background telemetry. On top of user trust, EU ePrivacy Directive Art. 5(3)
   (EDPB Guidelines 2/2023) treats even *non-personal* background CLI telemetry
   as requiring prior opt-in consent, with no "legitimate interest" exception
   `[search]`.
2. **Do the hard-to-retrofit piece now (MVP): structured logging with a hard
   privacy boundary.** Neither `cmd/` nor `internal/` uses `log` or `log/slog`
   yet `[code]`. Designing structured operational logs (`fenice-init`,
   `feniced`, `fenice`) with stable event/error codes, request IDs (`PLAN.md`
   decision 7), and a strict rule that operational logs never hold tokens,
   `$HOME` paths, repo names, VM DNS/connection payloads, or raw LAN IPs makes
   debugging bundles trivial to add later without scrubbing hacks `[inferred]`.
3. **Build two user-initiated diagnostic commands for v1: `fenice doctor` and
   `fenice bugreport`.**
   - `fenice doctor` runs active local + Host checks (CLI/Host version match,
     TLS pin, reachability, lock state, clock/SNTP, hardening **Proof**s, disk
     floor, Firecracker/jailer status, backup/token/login health) and exits
     non-zero on failure (avoiding `flyctl doctor`'s exit-0 pitfall) `[inferred]`.
   - `fenice bugreport` builds an **allowlisted, human-inspectable local
     archive** — never auto-uploaded (`flyctl doctor diag` auto-uploads to S3
     without asking `[code]`). Following ADR 0009's rule (*leave identifiers
     out, do not hash them*), it omits DNS/connection logs, VM names, repo
     names, serials, MACs, UUIDs, LAN IPs, `$HOME` paths, and tokens, and is
     checked by an automated privacy test before archive creation `[inferred]`.
   - Because `feniced` serves the **Health line** and `fenice host logs` while
     the data partition is still locked (`ADR 0019` `[docs]`), `fenice
     bugreport` can diagnose Host boot/update/network failures **without
     unlocking VM data** `[inferred]`.
   - Talos `CVE-2026-77564` (`GHSA-7cxh-94cf-mfp6`) proves that even schema-tag
     redaction leaks secrets when one resource forgets the tag `[search]`.
     Allowlisting beats denylist scrubbing; optional `age` encryption (like
     Talos v1.14+ `--encryption-recipients` / `--no-encryption`) is useful as
     defense-in-depth for private maintainer triage, *after* local plain-text
     inspection `[inferred]`.
4. **Avoid `efi-pstore` and do not assume `pstore/blk` captures panics.**
   - `efi-pstore` risks exhausting/bricking buggy UEFI NVRAM `[search]` and
     UEFI variables are not even preserved on AWS `.metal` or OVHcloud
     (`ADR 0022` `[docs]`).
   - Verified directly in `_vendor/linux` (`v6.18.67`): **zero** NVMe/AHCI/
     virtio-blk drivers implement `register_pstore_device` with `panic_write`
     — only `drivers/mtd/mtdpstore.c:437` does `[code]`. Under `best_effort=y`,
     `fs/pstore/zone.c:221-223` skips flushing on `KMSG_DUMP_PANIC` when
     `panic_write == NULL` `[code]`. With `CONFIG_PANIC_ON_OOPS=y`
     (`os/kernel/rules.txt:355` `[code]`), `pstore/blk` will **not** capture
     kernel panics on fenice's disks.
   - For **Slot** rollback and unexpected reboots, pair serial console panic
     output (`debug.SetTraceback("all")` already set `[code]`) with a small,
     bounded **userspace** boot-state breadcrumb in the unencrypted metadata
     area outside the encrypted data partition (ADR 0019), and consider
     `ramoops` only as a per-Board tested best-effort warm-reset bonus
     `[inferred]`.
5. **If post-v1 scale ever justifies aggregate usage/crash data:** copy Go's
   `go telemetry` model — **Mac CLI only** (never Host), **`local` by default**,
   strict opt-in (`on`), schema-locked integer counters only (no freeform
   strings, no stack traces with user paths, no persistent IDs), local inspect
   mode (like `gh`'s `GH_TELEMETRY=log`), public counter schema, and honoring
   `DO_NOT_TRACK=1` `[search]` `[inferred]`.

---

## 1. Where fenice stands today

### 1.1 Logging in `cmd/` and `internal/` `[code]`
- There is **no `log`, `log/slog`, or request-ID plumbing** anywhere in non-test
  Go files yet.
- `cmd/fenice/main.go:1-28` and `cmd/feniced/main.go:1-28` are minimal stubs
  handling only `-version` via `fmt.Println(version.String(...))`.
- `cmd/fenice-init/main.go` writes exclusively to `/dev/console` (reopened on
  devtmpfs by `internal/boot/boot.go:60-75`) through `say(line string)`
  (`cmd/fenice-init/main.go:287-289`), which appends `up=%.2fs` via
  `internal/boot/uptime.go:18-20`.
- `debug.SetTraceback("all")` (`cmd/fenice-init/main.go:57`) already ensures
  unrecovered PID 1 panics print all goroutine stacks to the serial console.
- Early logging design in `docs/research/init-process-design.md:514-535` plans
  fixed-size in-RAM ring buffers per child service (e.g., 1 MiB, dropping with
  a counter on flood, never blocking PID 1), exposed later via `fenice host
  logs` `[docs]`.
- M10 Host-to-NAS log shipping (`docs/research/secure-boot-luks-and-nas-logs.md`
  §3) already defines a canonical NDJSON envelope (`<= 4 KiB`, `ts`, `host`,
  `boot_id`, `seq`, `src`, `vm`, `lvl`, `msg`, `fields`) and strict
  anti-injection escaping for logs sent to the **user's own NAS** — a separate
  concern from diagnostics shared with fenice maintainers `[docs]`.

### 1.2 **Health line** and **Proof** reporting `[code]`
- `internal/boot/health.go:19-106` tracks 10 ordered checks registered in
  `cmd/fenice-init/main.go:63-64` (`root`, `cgroup2`, `sysctl`, `hardening`,
  `uplink`, `ipv6`, `clock`, `kvm`, `hypervisor`, `ucode`), with deadlines
  `uplinkDeadline = 30s` and `hardeningDeadline = 60s`
  (`cmd/fenice-init/main.go:43-47, 122-124, 145-150`).
- `Guard` (`health.go:88-98`) catches goroutine panics, logs `debug.Stack()`,
  and marks the check failed; `Supervise` (`health.go:102-106`) restarts
  panicked loops with exponential backoff (1s–1m).
- `internal/hardening/run.go:15-85` and `judge.go:22-95` execute every
  hardening **Proof** with a 10s child timeout and report individual failure
  strings via `say("error: hardening: " + f.Error())`
  (`cmd/fenice-init/main.go:204-221`).

### 1.3 Existing privacy bar: **Hardware report** (`ADR 0009`) `[docs]`
Even though M7b (Rescue probe + generated Boards) is currently on ice
(`303887a`), `ADR 0009` and `docs/research/hardware-probe-usb.md:605-644`
establish fenice's privacy standard for user-submitted diagnostics:
- **Leave identifiers out; do not hash them.** `hardware-probe-usb.md:605-608`
  explicitly rejects `hw-probe`'s salted SHA-512 hashing (public constant salt
  `GN-4w?T]>r3FS/*_` is trivially reversed for short IDs like 7-char Dell
  Service Tags).
- **Explicitly forbidden fields** (`hardware-probe-usb.md:609-621`): DMI
  `product_serial`, `product_uuid`, `board_serial`, `chassis_serial`,
  `board_asset_tag`, `chassis_asset_tag` (note: asset tags are mode `0444`),
  MAC addresses (`/sys/class/net/*/address`), USB serials, NVMe
  `serial`/`wwid`/`nguid`/`eui`, Thunderbolt `unique_id`, PCI Device Serial
  Numbers, EDID serials, `dmesg` `DMI:` / `SerialNumber:` lines, and raw ACPI
  tables (e.g., `MSDM`).
- **Automated enforcement** (`hardware-probe-usb.md:644`, `ADR 0009:76-82`):
  a unit/CI privacy check fails if a report contains a MAC-shaped string or
  values from forbidden files.

### 1.4 Locked-boot state and **Slot** rollback (`ADR 0019`, `ADR 0022`) `[docs]`
- **Locked after every boot** (`ADR 0019:35-57`): `feniced` starts before the
  encrypted data partition (plain `dm-crypt` `aes-xts-plain64`) is unlocked,
  serving only the **Health line**, `fenice host logs`, and `Unlock`. For an
  unexpected reboot (panic, power cut, rollback), `fenice host unlock` prints
  `Reason on the health line: <reason>` and requires interactive confirmation
  before sending the disk key (`--yes` does not bypass it).
- **Unencrypted metadata area** (`ADR 0019:24-26, 37-39`; `ADR 0017:47, 84`):
  the key check value (`HMAC-SHA256`), Host TLS key, and Host settings file
  live outside the encrypted partition alongside the two FAT EFI partitions
  (`ADR 0022:27-41`). Any failed-boot reason needed before unlock must live
  outside `/data`.
- **UEFI NVRAM is unreliable** (`ADR 0022:11-23`): AWS `.metal` loses UEFI
  non-volatile variables across stop/start, OVHcloud does not create EFI boot
  entries, and GCP behavior is undocumented.

---

## 2. What `_vendor` projects do `[code]`

| Project | Diagnostics / Bundle | Automatic Telemetry / Crashes | Privacy / Scrubbing | Key takeaway for fenice |
|---|---|---|---|---|
| `superfly-flyctl` | `fly doctor` + `fly doctor diag` (auto-uploads ZIP to S3) | **Metrics on by default** (`FLY_SEND_METRICS`); **Sentry hardcoded with zero opt-out** | Weak `grepv` denylist in `diag`; **none** in `internal/sentry`; ignores `DO_NOT_TRACK` | **Cautionary example**: do not copy silent S3 upload, un-opt-outable Sentry, or denylist `grepv` scrubbing |
| `e2b-dev-E2B` (CLI) | None | **None** (only npm `simple-update-notifier` with `NO_UPDATE_NOTIFIER` + `User-Agent`) | N/A | Even a commercial Firecracker competitor ships zero CLI analytics |
| `e2b-dev-infra` | Server OTel stack | Full OTLP/gRPC metrics, traces, logs gated by `OTEL_COLLECTOR_GRPC_ENDPOINT` | Multi-tenant SaaS (`team_id`, `user_id`, `masked_api_key`) | Wrong model for self-hosted fenice; confirms hosted vs self-hosted split |
| `cilium-cilium` | `cilium sysdump` + `cilium-bugtool` + `cilium-dbg` | **None** (Prometheus feature metrics scraped locally or dumped offline) | Explicit `DISCLAIMER`, recursive JSON secret masking, deletes `*.key`, hashes IPsec keys, Hubble fail-closed L7 redaction | Good engineering patterns: explicit disclaimer + fail-closed redaction + offline feature dump |
| `firecracker` | `--log-path`, `--metrics-path` NDJSON, `FlushMetrics`, `FcExitCode` | **None** | Host-side VMM only (zero guest trust) | Gives `feniced` rich per-VM failure/exit telemetry (`148` = seccomp `BadSyscall` + syscall #) without trusting guests |
| `kata-containers` | `kata-collect-data.sh.in` (Markdown `<details>`), `kata-check` | **None** (`KATA_CHECK_NO_NETWORK` supported) | **No disclaimer and no redaction** in `kata-collect-data` | Good GitHub-ready formatting + 50-line cap per component, but dangerous without redaction |

### Notable implementation details from `_vendor`

- **`superfly-flyctl` (`_vendor/superfly-flyctl`)**:
  - `internal/command/doctor/doctor.go:39-41, 126-237` runs ordered checks
    (`auth`, `agent`, `docker`, WireGuard `ping`/`wgdns`/`wgflaps`, app IP/DNS/
    Docker context) with `--json` (`map[string]string`). Pitfall: most failed
    checks stop early and return `nil` (**exit code 0**).
  - `internal/command/doctor/diag/diag.go:31-225` zips `fly.toml`, `config.yml`,
    `Dockerfile`, `agent-logs/*.log`, and `diag.json`, and **uploads directly
    to a presigned S3 URL without prompting** (`diag.go:116-143`). Its `grepv`
    helper (`diag.go:169-223`) only drops lines containing `"_token:"`/
    `"private"` (`config.yml`) or `"private"`/`"password"`/`"set-token str"`
    (logs), while uploading `fly.toml` and `Dockerfile` raw.
  - `internal/metrics/` enables metrics by default (`SendMetrics = true`,
    `internal/config/config.go:288`), toggles via `fly settings analytics` or
    `FLY_SEND_METRICS` (`config.go:264-266`), spawns a detached `flyctl metrics
    send` on interactive exit (`db.go:28-79`), and has **zero** `DO_NOT_TRACK`
    support.
  - `internal/sentry/sentry.go:35-51, 195-341` hardcodes a Sentry DSN with
    3s sync transport; `BeforeSend` (`sentry.go:45-51`) only checks
    `buildinfo.IsDev()` — **no user opt-out and no centralized PII/secret
    scrubbing**.
- **`e2b-dev-E2B` & `e2b-dev-infra`**:
  - `packages/cli/src/index.ts:3, 11-20` has no analytics SDK at all (only
    8-hour npm update checks, disabled by `NO_UPDATE_NOTIFIER`).
  - `e2b-dev-infra/packages/shared/pkg/telemetry/` (`main.go:45-170`,
    `metrics.go:40-150`, `logs.go:28-48`, `fields.go:15-65`) runs full
    OTLP/gRPC metrics/traces/logs keyed by `team_id`, `user_id`, `node_id`,
    `cluster_id`, returning `NewNoopClient()` when `OTEL_COLLECTOR_GRPC_ENDPOINT`
    is unset (`config.go:14`, `main.go:135-137`).
- **`cilium-cilium`**:
  - `bugtool/cmd/root.go:54-60` prints an explicit `DISCLAIMER` advising users
    to review files before posting on GitHub; `bugtool/cmd/mask.go:11-56`
    recursively masks JSON fields (`api_key`, `trusted_ca`, `certificate_chain`,
    `private_key` → `"[redacted]"`); `root.go:397-406` deletes `*.key` files;
    `helper.go:195-235` replaces IPsec hex keys in `ip xfrm state` output.
  - `pkg/hubble/parser/seven/http.go:65-115` demonstrates **fail-closed**
    redaction (`"HUBBLE_REDACTED"` for all HTTP headers unless explicitly
    allowed).
  - `pkg/metrics/features/cell.go:39-44` supports
    `CILIUM_FEATURE_METRICS_WITHOUT_ENV_VERSION` to suppress host-specific
    environment metadata.
- **`firecracker-microvm-firecracker`**:
  - Host-side logger (`src/vmm/src/logger/logging.rs:20-250`) opens
    `--log-path` non-blocking so a slow consumer never stalls the VMM (increments
    `METRICS.logger.missed_log_count`, `logging.rs:179-181`).
  - Structured NDJSON metrics (`src/vmm/src/logger/metrics.rs:1-160, 1004-1065`,
    `src/firecracker/src/metrics.rs:13-55`) emit every 60s, on demand via
    `PUT /actions` `FlushMetrics` (`rpc_interface.rs:85, 804`), and inside
    deadly signal handlers right before `_exit` (`signal_handler.rs:22-28`).
  - Exact exit codes (`src/vmm/src/lib.rs:188-215`, `signal_handler.rs:21-90`):
    `Ok=0`, `GenericError=1`, `UnexpectedError=2`, `BadSyscall=148` (logs
    offending syscall number from `siginfo_t`), `SIGBUS=149`, `SIGSEGV=150`,
    `SIGXFSZ=151`, `BadConfiguration=152`, `ArgParsing=153`, `SIGXCPU=154`,
    `SIGPIPE=155`, `SIGHUP=156`, `SIGILL=157`. `feniced` can record every one
    of these without trusting the guest.
- **`kata-containers-kata-containers`**:
  - `src/runtime/data/kata-collect-data.sh.in:34-103, 280-341, 861-916` emits a
    GitHub-ready Markdown report with `<details>` blocks and caps filtered
    errors at `PROBLEM_LIMIT=50` lines per component, but prints **no privacy
    warning and performs zero redaction**.

---

## 3. What comparable online products and standards do `[search]`

### 3.1 Talos Linux (`talosctl support`, `talosctl health`)
Closest architectural peer to fenice (immutable, API-only, no-shell Linux OS
with a Go CLI):
- **Zero phone-home telemetry**: Talos has no background telemetry and supports
  air-gapped operation; diagnostics are strictly operator-initiated.
- **`talosctl support`**: collects per-node `dmesg`, core service logs, COSI
  resource state, process/IO/mount/PCI snapshots, and version info. Secrets are
  redacted via a schema-level `Sensitive` tag (`<REDACTED>`).
- **Real-world failure mode (`CVE-2026-77564` / `GHSA-7cxh-94cf-mfp6`)**: in
  Talos `<1.14.0` (fixed in `v1.12.9`, `v1.13.3`, `v1.14.0`), registry config
  resources (`registryconfigs.cri.talos.dev.yaml`) containing base64 `auth`
  credentials lacked the `Sensitive` tag and leaked unredacted into support
  bundles. **Lesson for fenice:** never dump whole config/resource trees with
  opt-out `Sensitive` tags — use a strict **allowlist** of fields/artifacts.
- **Default `age` encryption (Talos v1.14+)**: encrypts `support.zip.age` to
  Sidero Labs org keys by default so bundles attached to public GitHub issues
  do not expose IPs, hostnames, or workloads to the public, with
  `--encryption-recipients` (add user's own key) and `--no-encryption` (plain
  `.zip` for inspection).

### 3.2 Tailscale (`tailscale bugreport`, `logtail`)
- **`tailscale bugreport`** writes a marker into the node's log stream and
  prints an opaque token `BUG-<pubkey-hash>-<UTC-ts>-<random>` that contains no
  PII and is inert until pasted into a support ticket.
- **Continuous operational logs (`logtail`)**: streams daemon/NAT/connection
  metadata to `log.tailscale.com` (12-month retention) while guaranteeing
  packet payloads, WireGuard private keys, and public DNS queries are never
  collected. Opt-out (`--no-logs-no-support` / `TS_NO_LOGS_NO_SUPPORT=true`)
  explicitly forfeits log-based support and varies across builds (CLI vs Mac
  GUI app).
- **Why this does not fit fenice**: Tailscale's model depends on an existing
  cloud control plane, user accounts, and a commercial legal/compliance stack.
  What fenice *should* borrow is Tailscale's crisp **"What we collect vs. What
  we never collect"** documentation table.

### 3.3 Go toolchain telemetry (`go telemetry`)
Gold standard for privacy-preserving developer CLI telemetry
(`https://go.dev/doc/telemetry`, Russ Cox's series at
`https://research.swtch.com/telemetry`):
- **Three explicit modes (`go telemetry local | on | off`)**: defaults to
  `local` (local disk only, zero uploads); switched to strictly **opt-in**
  (`on`) after community review. Inspectable locally via `gotelemetry view` and
  clearable via `gotelemetry clear`.
- **Counter-only, public-proposal schema**: only pre-declared integer counters
  approved through an open proposal process can be uploaded; stack counters
  record only function/line pairs inside the Go toolchain itself (never user
  code, user paths, or arguments). Zero user or machine IDs.
- **Weekly randomized sampling & public datasets**: aggregates weekly and
  publishes uploaded data publicly at `https://telemetry.go.dev`.

### 3.4 Qubes OS and local Mac VM tools
- **Qubes OS**: zero OS telemetry. Its `qubes-hcl-report` closely parallels
  fenice's **Hardware report** — notably, Qubes docs explicitly warn that the
  extended support archive (`-s` / `.cpio.gz`) may include **serial numbers**
  and should not be posted to public forums/lists.
- **OrbStack vs. Lima / Colima**: OrbStack uses `orb report` (user-initiated)
  plus automatic crash reporting to Sentry (requiring a formal Privacy Policy
  and Subprocessors list at `docs.orbstack.dev/legal/privacy` and
  `.../subprocessors`). Lima and Colima send **zero** telemetry and rely
  entirely on local debug logs (`limactl info`, `--debug`, `serial.log`)
  attached manually to GitHub Issues.

### 3.5 CLI standards and EU privacy law (GDPR & ePrivacy)
- **Console Do Not Track (`DO_NOT_TRACK=1`, `https://donottrack.sh/`)**:
  standard env var signaling blanket refusal of usage telemetry, crash
  reporting, and non-essential pings. Honored by `gh` (v2.91.0+), ignored by
  `flyctl` `[code]` and Homebrew (`HOMEBREW_NO_ANALYTICS=1` required).
- **Dry-run inspection pattern (`gh`)**: `GH_TELEMETRY=log` prints the exact
  JSON payload to `stderr` instead of transmitting it — a strong trust pattern
  if fenice ever adds post-v1 CLI counters.
- **What counts as personal data under GDPR Art. 4(1)**:
  - **IP addresses** (even dynamic/transient, per CJEU *Breyer*, Case C-582/14).
  - **MAC addresses & hardware serial numbers / SMBIOS UUIDs** on personal
    devices.
  - **macOS paths** (`/Users/<realname>/...`), **hostnames**, **private GitHub
    org/repo names**, **DNS queries**, and **freeform stack traces** (which may
    contain env vars, arguments, or tokens).
- **ePrivacy Directive Art. 5(3) + EDPB Guidelines 2/2023 (the CLI trap)**:
  - Art. 5(3) protects user terminal equipment (laptops, appliances) and covers
    storing or accessing **any** information — **even strictly non-personal or
    anonymous data** — unless strictly necessary for a service explicitly
    requested by the user.
  - There is **no "legitimate interest" exception**. Background opt-out CLI
    telemetry (even "100% anonymous") is legally risky in the EU without prior
    affirmative opt-in consent.
- **Automatic telemetry vs. user-initiated local bundle**:
  - Automatic telemetry makes the maintainer a GDPR Data Controller on every
    ingestion event (privacy notice before collection, lawful basis/opt-in,
    retention schedule, Art. 28 DPAs + subprocessors, erasure workflow).
  - A user-initiated local bundle avoids ePrivacy Art. 5(3) transmission
    triggers and eliminates telemetry servers/subprocessors. Its main risk is
    **accidental public self-doxxing/secret leakage** when a user attaches a
    file to a public GitHub Issue — which strict allowlisting, an automated
    privacy check, and clear warnings directly prevent.

---

## 4. Pre-boot and rollback crash capture on a RAM-only no-shell Host

Because the Host runs from RAM with no shell and boots **locked** (`ADR 0019`),
the hardest failures happen before `feniced` answers the CLI (or during a
**Slot** update rollback, `ADR 0022`). Four mechanisms were evaluated against
pinned Linux `v6.18.67` (`_vendor/linux`) and real-world bare-metal behavior:

| Mechanism | Survives panic? | Survives cold reboot / power cut? | Safe on bare-metal x86_64 & cloud? | Verdict for fenice |
|---|---|---|---|---|
| **`efi-pstore`** (`drivers/firmware/efi/Kconfig:10-27` `[code]`) | Yes | Yes | **No** — buggy UEFI NVRAM garbage collection can permanently brick motherboards; distros disable it (`CONFIG_EFI_VARS_PSTORE_DEFAULT_DISABLE`) `[search]`. Also lost on AWS `.metal` and unmanaged on OVHcloud (`ADR 0022` `[docs]`). | **Reject.** Never enable. |
| **`pstore/blk`** (`fs/pstore/blk.c`, `fs/pstore/zone.c` `[code]`) | **No on NVMe/AHCI/virtio-blk** | N/A | In Linux `v6.18.67`, **only `drivers/mtd/mtdpstore.c:437`** calls `register_pstore_device` with a `panic_write` handler `[code]`. Under `best_effort=y` (`blk.c:304-313`), `panic_write` is `NULL`, and `zone.c:221-223` skips disk flush on `KMSG_DUMP_PANIC` (`zone.c:876-878`) `[code]`. With fenice's `CONFIG_PANIC_ON_OOPS=y` (`os/kernel/rules.txt:355` `[code]`), it captures no panics on standard disks. | **Reject** for panic capture. |
| **`ramoops` (`CONFIG_PSTORE_RAM`)** (`fs/pstore/Kconfig:68-82` `[code]`) | Yes (warm reset only) | **No** (DRAM wiped on power loss or UEFI memory scrub/ECC) | Safe (no NVRAM, no disk writes), but unreliable across x86_64 UEFI firmwares even with `reboot=w,efi` `[search]`. | **Optional post-v1**, only on Boards empirically verified to preserve RAM across warm reset. |
| **Serial console + unencrypted userspace boot-state breadcrumb** `[inferred]` | Console: yes (live); breadcrumb: userspace/watchdog/rollback only | Breadcrumb: yes | 100% portable across laptop, Proxmox, QEMU, AWS, OVHcloud; zero NVRAM risk; readable while `/data` is locked (`ADR 0019`). | **Adopt for v1.** |

### How the userspace boot-state breadcrumb fits `ADR 0019` and `ADR 0022` `[inferred]`
1. Keep a tiny fixed-size JSON file (e.g., `<= 4 KiB`, atomic write+`fsync`+
   rename) in the existing unencrypted metadata area alongside the Host TLS key
   and settings file (`ADR 0019:37-39`), holding **only non-sensitive boot
   metadata**: active **Slot**, candidate **Slot** image digest/version,
   last clean shutdown marker, last `fenice-init` failure stage/code (written
   before watchdog/rollback reboot), and rollback count. Never write VM data,
   IPs, or secrets into it.
2. On the next boot (including after `BootNext` rolls back to the confirmed
   **Slot**), `fenice-init` reads the breadcrumb:
   - If the previous boot was a `BootNext` try that never confirmed, or lacked
     a clean shutdown marker, the **Health line** surfaces the structured
     reason (`reason=rollback`, `reason=watchdog`, `reason=unclean`, etc.) —
     directly feeding `ADR 0019`'s `"Reason on the health line: ..."` prompt
     before `fenice host unlock`.
   - `fenice bugreport` can read the breadcrumb and `fenice-init`/`feniced` RAM
     ring buffers while the Host is still **locked**.
3. For hard kernel panics (where userspace cannot write), serial console
   (`console=ttyS0`, AWS serial console, Proxmox serial socket) with
   `CONFIG_PANIC_TIMEOUT=10` and `debug.SetTraceback("all")` remains the
   ground-truth capture path.

---

## 5. Concrete design for fenice `[inferred]`

### 5.1 Policy (suitable for a short ADR once settled)
- **Host never phones home.** No outbound telemetry, crash upload, or update
  beacon from the Host OS — ever.
- **No push telemetry in the Mac CLI for MVP or v1.** Debugging relies on
  user-initiated `fenice doctor` and `fenice bugreport` plus GitHub Issues.
- **Allowlist over scrubbing.** Every field exported by `fenice bugreport` is
  explicitly chosen from a typed Go struct; no raw config dumps or regex
  scrubbers as primary defense.
- **Leave identifiers out, do not hash them** (extending `ADR 0009`).

### 5.2 MVP (do now — hard to retrofit later)
Because `cmd/` and `internal/` have zero logging library today (`§1.1`), settle
this before writing `feniced` and the CLI:
1. **Standardize on stdlib `log/slog`** (zero external deps, pure Go, structured
   JSON/key-value output).
2. **Separate log streams by sensitivity from day one**:
   - **Operational logs** (`fenice-init`, `feniced`, `fenice` CLI): fixed-size
     RAM ring on the Host (`init-process-design.md` §6), tagged with `req_id`
     (`PLAN.md` decision 7), `component`, `event`, and stable `err_code`.
     **Invariant:** never log secrets, tokens, SSH keys, `$HOME` paths, GitHub
     handles/repo names, VM names (log an opaque runtime index or map on
     export), or LAN/DNS/connection payloads into operational logs.
   - **Traffic & audit logs** (per-VM `nflog` connections, pure-Go DNS worker
     queries): strictly separate stream on `/data` (and optional NAS shipping
     in M10) — **never** read by `fenice bugreport`.
3. **Structured, actionable CLI errors**: unexpected CLI/API failures print the
   `req_id`, stable error code, and a one-line pointer (`Run 'fenice doctor' or
   'fenice bugreport' if this looks like a bug.`).

### 5.3 Version 1: `fenice doctor` and `fenice bugreport`

#### `fenice doctor` (interactive + `--json`)
Runs ordered, read-only checks on Mac and Host, prints concise remediation
hints, and **exits non-zero if any required check fails**:
- Mac side: CLI version, `Site config` syntax, pinned Host TLS key present,
  SSH config (`~/.ssh/config.d/fenice`) consistency, `gh` auth presence (when
  `--repo` used).
- Host side (over pinned TLS): reachability, CLI/Host API compatibility, lock
  state (`locked`/`unlocked`), **Health line** checks and hardening **Proof**
  status, clock/SNTP skew, **Slot** / unconfirmed-update state, `/data` free
  space vs. floor, Firecracker/jailer health, backup health, token/login expiry
  warnings.

#### `fenice bugreport` (local-only, inspectable, allowlisted)
Writes a local directory or `.tar.gz` (e.g., `./fenice-bugreport-<UTC>.tar.gz`)
and prints a human-readable manifest + exact path. **Never uploads
automatically.** Works both when the Host is **unlocked** and when it is
**locked** (`ADR 0019`).

| Explicitly INCLUDED (typed allowlist) | Explicitly EXCLUDED (never collected) |
|---|---|
| `fenice` CLI version, Go version, macOS version & arch (`darwin/arm64`) | DNS logs (`feniced dns-worker`) and nftables connection logs (`nflog`) |
| Host image version, **Board** name, kernel version, built-in cmdline, uptime | GitHub tokens, Claude login details/URLs, SSH keys, Host TLS private key, disk key, restic password |
| **Slot** state & userspace boot-state breadcrumb (last rollback/unclean reason) | VM names and repo names (replaced with `vm-1`, `vm-2` in summary counts/states) |
| **Health line** & hardening **Proof** pass/fail results | Hostnames, LAN/public IPs, DHCP leases, MAC addresses, `Site config` addresses/NAS details |
| Bounded operational log ring (`fenice-init`, `feniced`, last N lines, capped) | Hardware serial numbers, SMBIOS UUIDs, NVMe/USB/PCI serials, raw `dmesg` `DMI:`/`SerialNumber:` lines (`ADR 0009`) |
| Firecracker host-side exit codes (`FcExitCode`, e.g., `148` + syscall #) & summarized VMM metrics counters | Local `$HOME` paths / macOS username (replaced with `~`), environment variables, arbitrary stack/file dumps |
| Resource summary (RAM/CPU/disk-free totals, VM count, VM **Status** states) | Guest disk contents, guest console output (unless user passes explicit `--vm <name>` with warning) |

**Defense-in-depth checks on every generated bundle:**
1. **Built-in privacy verifier** (reusing `ADR 0009`'s check pattern): scans
   the rendered bundle before writing and fails/flags if it detects any
   MAC-shaped string, IPv4/IPv6 outside RFC 5737 / fenice's known VM prefix
   placeholder, `$HOME` username, token prefixes (`ghp_`, `github_pat_`,
   `sk-ant-`, `-----BEGIN`), or forbidden DMI strings.
2. **Clear disclaimer before sharing** (like `cilium-bugtool`): prints what
   files are inside and reminds the user to inspect before posting to GitHub.
3. **Optional `--encrypt` (post-v1 / when external users arrive)**: allow
   encrypting a bundle with `age` to maintainer public keys (Talos v1.14+
   pattern) *after* letting the user inspect the plain directory, for cases
   where a user needs to share sensitive `--vm` output privately without
   posting it on a public issue.

### 5.4 Nailed-down M3 mechanics: `FENICE-META`, `boot-state.json`, and `internal/oplog` `[code]` `[docs]` `[inferred]`

#### A. Dedicated `FENICE-META` XFS partition (outside `FENICE-DATA` and the ESPs)
`docs/research/uefi-updater-and-signatures.md:182-187, 248` `[docs]` already
requires both `CONFIG_VFAT_FS=y` (for the two 512 MiB ESPs `FENICE-A` and
`FENICE-B`) and `CONFIG_XFS_FS=y` (for `FENICE-DATA`) in the Host kernel — with
no `EXT4_FS` — and keeps both ESPs **unmounted at rest** so sudden AC loss
during normal operation can never corrupt an unjournaled FAT32 boot partition.
Meanwhile, four ADRs need small unencrypted files readable **before** `/data`
is unlocked (`settings.toml` from ADR 0017 / `#319`, Host TLS key + client pins
+ key check value from ADR 0019, `update-pending.json` from ADR 0022, and
`boot-state.json` from ADR 0023).

Putting them on a dedicated **320 MiB XFS partition (`PARTNAME=FENICE-META`)**
gives:
- **Zero new kernel filesystems** (reuses `CONFIG_XFS_FS=y`; never adds
  `ext4`).
- **Crash-atomic updates across AC loss**: real XFS journaled POSIX
  `tmp -> f.Sync() -> rename() -> dir.Sync()`, avoiding FAT32's unjournaled
  rename hazards without needing dual-file CRC toggles.
- **Real POSIX permissions (`0600`)** for the Host TLS private key (FAT32 has
  mount-wide `umask` only).
- **ESPs untouched at rest**: `FENICE-A` and `FENICE-B` stay strictly
  boot-images-only, written only during `fenice host update` / `confirm`.
- **Disk layout (4 GPT partitions, discovered via `/sys/class/block/*/uevent`
  `PARTNAME=`):**
  1. `FENICE-A` — 512 MiB FAT32 ESP (**Slot** A, unmounted at rest)
  2. `FENICE-B` — 512 MiB FAT32 ESP (**Slot** B, unmounted at rest)
  3. `FENICE-META` — 320 MiB XFS (unencrypted Host metadata, mounted
     `MS_NOSUID|MS_NODEV|MS_NOEXEC`; 300 MiB is `mkfs.xfs`'s minimum since
     xfsprogs 5.19; sparse in QEMU test images)
  4. `FENICE-DATA` — remainder of disk, plain `dm-crypt` (`aes-xts-plain64`) →
     XFS mounted at `/data` after `fenice host unlock`

#### B. `boot-state.json` schema and transitions
On the Dell laptop, `iTCO_wdt` hardcodes `WDIOC_GETBOOTSTATUS = 0`
(`docs/research/uefi-updater-and-signatures.md:217` `[docs]`), so hardware
watchdog registers cannot tell the Host it rebooted uncleanly. `boot-state.json`
(`<= 4 KiB` on `FENICE-META`) closes that gap:

```json
{
  "version": 1,
  "seq": 42,
  "slot": "b",
  "image_version": "0.4.0",
  "commit": "1f8adcd",
  "candidate_try": true,
  "stage": "hardening",
  "clean_shutdown": false,
  "last_error": "hardening: finit_module proof failed"
}
```

- **Boot-time classification in `fenice-init`:**
  1. Mount `FENICE-META` early in stage 2 (before uplink, so `settings.toml` is
     available for ADR 0017 / `#319`).
  2. Read previous `boot-state.json` (missing → `reason=first_boot`; corrupt →
     `reason=corrupt`; never blocks boot).
  3. Classify previous boot:
     - `prev.candidate_try && currentSlot != prev.slot` → `reason=rollback`
       (preserving `prev.image_version`, `prev.stage`, `prev.last_error`).
     - `!prev.clean_shutdown && prev.last_error != ""` → `reason=failed`.
     - `!prev.clean_shutdown && prev.last_error == ""` → `reason=unclean`
       (power cut, hard kernel panic, or watchdog reset).
     - `prev.clean_shutdown` → `reason=clean`.
  4. Atomically write the new boot's record (`seq = prev.seq + 1`,
     `stage = "init"`, `clean_shutdown = false`, `last_error = ""`).
  5. Update only on coarse transitions (at most 3–4 writes per boot: `init` →
     `ready` once `HEALTHY`, `error` with sanitized `<= 256`-byte ASCII
     `last_error` before deliberate failure reboot, `shutdown` with
     `clean_shutdown = true` on requested reboot/update).

#### C. `internal/oplog` leaf package & `/run/fenice/` tmpfs handoff
- **Package layer (`tests/layers/layers.go:44-66` `[code]`):** add zero-dep
  leaf `internal/oplog` to `leaves` alongside `internal/model`, `internal/keys`,
  `internal/version`, and `internal/vmnet` so `fenice-init`, `feniced`, and
  `fenice` share one `log/slog` handler without crossing program lines.
- **Privacy guard in `oplog.SafeHandler`:** caps each JSON line at `<= 4 KiB`,
  escapes control/ANSI bytes (`< 0x20`, `0x7f`, `0x1b`), uses opaque `vm_idx`
  (never VM/repo names), and enforces a banned-key guard (`token`, `secret`,
  `password`, `key`, `repo`, `vm_name`, `dns_query`, `dst_ip`, `home`) that
  panics in tests and redacts to `[REDACTED]` in production.
- **Early-boot handoff (`fenice-init` → `feniced` via `/run/fenice/` tmpfs):**
  - `fenice-init` fans out `slog` events to `/dev/console` (preserving the
    exact `fenice-init: ... up=X.XXs` and **Health line** format for
    `make test`) **and** a bounded rotating file `/run/fenice/init.ndjson`
    (2 × 256 KiB = **512 KiB cap** on tmpfs; never blocks PID 1).
  - `fenice-init` writes `/run/fenice/prev-boot.json` (parsed prior breadcrumb
    + `reason`) and updates `/run/fenice/health.json` (structured checks +
    per-**Proof** results) atomically on tmpfs.
  - `feniced` reads all three read-only — **even while `/data` is locked**
    (`ADR 0019`) — and keeps its own operational `slog` output in a bounded
    1 MiB RAM ring (mirrored to `/data/logs/spool/` once unlocked for M10 NAS
    shipping). `fenice host logs` and `fenice bugreport` read these rings over
    Connect without ever touching per-VM `nflog` or `feniced dns-worker` logs.

### 5.5 Post-v1 (only if scale ever justifies aggregate telemetry)
Do not build until there are enough external users that GitHub Issues cannot
answer "which Boards or commands fail silently?" If built later:
- **Mac CLI only** (Host stays strictly zero phone-home).
- **Go `go telemetry` architecture**: `local` by default (zero network),
  explicit opt-in (`fenice telemetry on`), `fenice telemetry off`, and
  `DO_NOT_TRACK=1` always wins.
- **Public schema of integer counters only** (command name, exit category,
  Board name, CLI/Host version pair — zero freeform strings, zero user/machine
  IDs, zero stack traces with paths).
- **Dry-run preview**: `FENICE_TELEMETRY=log` (like `gh`'s `GH_TELEMETRY=log`)
  and `fenice telemetry view` so users can verify every byte before opting in.
- Publish the full "What we collect / What we never collect" policy and data
  retention terms before turning any collector on.

---

## 6. Settled decisions & remaining follow-ups

1. **Settled in ADR 0023 (`THREAT_MODEL.md` §6):** `boot-state.json` lives on
   the dedicated 320 MiB XFS `FENICE-META` partition alongside other pre-unlock
   Host metadata; tampering cannot bypass interactive unlock because the Mac
   CLI tracks its own requested reboots (`ADR 0019`).
2. **Settled in ADR 0023 (`PLAN.md`):** `internal/oplog`, `/run/fenice/`
   early-boot handoff, and `boot-state.json` land in milestone 3; `fenice
   doctor` and `fenice bugreport` land in milestone 4 alongside `fenice host
   logs`; `FENICE-META` is created by the milestone 7 provisioning tool.
3. **Remaining follow-up (milestone 4 / pre-external-users):** add
   `.github/ISSUE_TEMPLATE/bug_report.yml` aligned with `CONTRIBUTING.md`
   ("Reporting a bug") asking for `fenice doctor` / `fenice bugreport` output
   with an explicit "do not paste tokens, SSH keys, or DNS/connection logs"
   check and a pointer to `SECURITY.md` for isolation bugs.

---

## 7. Verification notes & gaps

- Every `[code]` claim above was read directly in `/Users/goose/isolation`,
  `_vendor/`, or `_vendor/linux` (`v6.18.67`).
- `[search]` claims (Talos `talosctl support` flags & `CVE-2026-77564`,
  Tailscale KB retention/slugs, `gh` v2.91.0 telemetry defaults, Go telemetry
  docs, Qubes HCL warning, OrbStack legal pages, EDPB Guidelines 2/2023) were
  verified through web search grounding summaries rather than direct raw HTTP
  fetches. Re-verify exact CLI flags/KB slugs directly if linking them in
  public user-facing docs.
- `ramoops` warm-reset behavior is firmware-dependent on x86_64 and must be
  tested empirically on each **Board** if ever considered.

---

## Sources

### fenice & `_vendor` source code `[code]` `[docs]`
- fenice logging, **Health line**, and **Proof**s: `cmd/fenice-init/main.go`,
  `cmd/fenice/main.go`, `cmd/feniced/main.go`, `internal/boot/boot.go`,
  `internal/boot/health.go`, `internal/boot/uptime.go`,
  `internal/hardening/run.go`, `internal/hardening/judge.go`.
- fenice ADRs & research: `docs/adr/0009-the-rescue-image-probes-a-machine-and-boards-are-generated.md`,
  `docs/adr/0019-the-data-partition-is-encrypted-and-the-mac-unlocks-it.md`,
  `docs/adr/0022-the-default-slot-lives-on-disk-and-bootnext-only-tries.md`,
  `docs/research/hardware-probe-usb.md` (§5.8, D9),
  `docs/research/init-process-design.md` (§6),
  `docs/research/secure-boot-luks-and-nas-logs.md` (§3),
  `docs/research/uefi-updater-and-signatures.md` (§1.3, §3.1, §5),
  `tests/layers/layers.go`,
  `os/kernel/rules.txt` (`CONFIG_PANIC_TIMEOUT=10`, `CONFIG_PANIC_ON_OOPS=y`).
- Pinned Linux `v6.18.67`: `_vendor/linux/fs/pstore/Kconfig`,
  `_vendor/linux/fs/pstore/blk.c`, `_vendor/linux/fs/pstore/zone.c`,
  `_vendor/linux/drivers/mtd/mtdpstore.c`,
  `_vendor/linux/drivers/firmware/efi/Kconfig`,
  `_vendor/linux/Documentation/admin-guide/pstore-blk.rst`.
- `_vendor/superfly-flyctl`: `internal/command/doctor/doctor.go`,
  `internal/command/doctor/diag/diag.go`, `internal/metrics/command.go`,
  `internal/metrics/db.go`, `internal/metrics/api.go`,
  `internal/config/config.go`, `internal/sentry/sentry.go`,
  `internal/sentry/ignore.go`.
- `_vendor/e2b-dev-E2B`: `packages/cli/src/index.ts`,
  `packages/cli/tests/attribution.test.ts`.
- `_vendor/e2b-dev-infra`: `packages/shared/pkg/telemetry/config.go`,
  `main.go`, `metrics.go`, `traces.go`, `logs.go`, `fields.go`.
- `_vendor/cilium-cilium`: `cilium-cli/sysdump/sysdump.go`,
  `bugtool/cmd/root.go`, `bugtool/cmd/mask.go`, `bugtool/cmd/helper.go`,
  `pkg/hubble/parser/seven/http.go`, `pkg/metrics/features/cell.go`.
- `_vendor/firecracker-microvm-firecracker`: `src/vmm/src/logger/logging.rs`,
  `src/vmm/src/logger/metrics.rs`, `src/firecracker/src/metrics.rs`,
  `src/vmm/src/lib.rs`, `src/vmm/src/signal_handler.rs`,
  `src/vmm/src/rpc_interface.rs`.
- `_vendor/kata-containers-kata-containers`:
  `src/runtime/data/kata-collect-data.sh.in`,
  `src/runtime/cmd/kata-runtime/kata-check.go`.

### Online primary sources `[search]`
- Talos Linux: `https://docs.siderolabs.com/talos/latest/reference/cli/talosctl/#support`,
  `siderolabs/talos` `CVE-2026-77564` / `GHSA-7cxh-94cf-mfp6`.
- Tailscale: `tailscale.com/kb/` (bug reports, client log opt-out, data
  retention & privacy policy).
- Go telemetry: `https://go.dev/doc/telemetry`, `https://telemetry.go.dev`,
  Russ Cox's Transparent Telemetry series (`https://research.swtch.com/telemetry`).
- Qubes OS: `qubes-os.org` (HCL `qubes-hcl-report`, privacy policy, issue
  tracking).
- Local Mac VM tools: `https://docs.orbstack.dev/legal/privacy`,
  `https://docs.orbstack.dev/legal/subprocessors`, `lima-vm.io`,
  `https://github.com/abiosoft/colima`.
- CLI telemetry & EU privacy law: `https://donottrack.sh/`,
  `https://docs.brew.sh/Analytics`, `https://github.com/cli/cli` (v2.91.0
  telemetry), GDPR Art. 4(1) & CJEU *Breyer* (Case C-582/14), EDPB Guidelines
  2/2023 on Technical Scope of Art. 5(3) of the ePrivacy Directive
  (`edpb.europa.eu`).
- Linux kernel docs: `https://www.kernel.org/doc/html/latest/admin-guide/ramoops.html`,
  `Documentation/admin-guide/kernel-parameters.txt`.
