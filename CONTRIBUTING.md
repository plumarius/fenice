# Contributing

fenice is built in the open, one issue at a time. Read `PLAN.md` for the
goal and the decisions, `GLOSSARY.md` for the words, and `THREAT_MODEL.md`
before you touch anything that a VM can reach. Coding agents also read
`AGENTS.md`.

## One change, one pull request

- Every change goes through a pull request, also `docs`, `chore` and `ci`
  changes: `main` is protected by a ruleset.
- One pull request per user-visible change. It is squash merged after the
  owner approves it, and CI must pass: `make check`, `golangci-lint`,
  `govulncheck`, `buf breaking`, `commit subjects` and `kernel config`.
- Most work starts from an issue. Name it in the pull request
  (`Closes #12`).
- Pull requests from outside the project are on hold until fenice has a
  contributor license agreement. Issues and bug reports are welcome. fenice
  is under the GNU AGPL, version 3 only (`LICENSE`).

## Reporting a bug

A bug is fenice doing something other than what a test, a doc, an ADR,
`THREAT_MODEL.md` or plain sense says it should do: a crash, a hang or a leak
counts even when no doc mentions it. A wrong ADR or a hole in the threat
model is a bug too. Asking for something no doc promises, a faster boot, or a
clearer error message is a feature request.

- A VM that reaches something it must not is a security problem. Report it
  privately, as `SECURITY.md` says.
- In the bug form, say what you expected and where that is written, the steps
  to reproduce, and what happened instead.
- A bug in Firecracker or the kernel that fenice does not make worse belongs
  to that project.

`docs/agents/bug-policy.md` is the full policy that triage follows.

## One worktree per change

Make each change in its own git worktree, from the latest `origin/main`, so
changes never mix:

```
git fetch origin
git worktree add -b docs/readme ../fenice-readme origin/main
cd ../fenice-readme
# work, commit, push, open the pull request
cd - && git worktree remove ../fenice-readme
```

## Checks

`make check` runs what CI runs, except the image build and govulncheck: shellcheck (pinned in `scripts/shellcheck`, so the Mac and CI find the same warnings), the
script tests, `buf lint` and `buf format`, the generated-code check, builds
for Linux and macOS, `go vet`, `go test`, and `golangci-lint` (`make lint`,
pinned in `tools/golangci-lint/go.mod`). Go code is formatted with
`gofmt` and `goimports`. `make vulncheck` runs govulncheck (pinned in
`tools/govulncheck/go.mod`), which reports known vulnerabilities that the
code can reach. It reads vuln.go.dev, so it is not part of `make check`;
CI runs it on every pull request.

On the Mac, `make check` cannot run the Linux-only Go tests: files with
`//go:build linux` are not even built. `make check-linux` builds their test
binaries on the Mac and runs them on an Ubuntu 24.04 x86-64 VM, the way CI
does: every package as a user that is not root, then `internal/hardening`
and `internal/boot` as root. It catches a stock kernel table entry that is
wrong before CI does, in about 10 seconds. Run it before you push a change to
Linux-only code. The VM is named in the Site config (`linux_test_host`,
`linux_test_key`, see `docs/site.example.toml`). To make one on Proxmox
from the Ubuntu 24.04 cloud image, with UEFI and the kernel flavor of the
GitHub runners:

```
qm create 104 --name fenice-linux-tests --memory 1024 --cores 1 --cpu host \
  --ostype l26 --bios ovmf --efidisk0 local-lvm:1,efitype=4m,pre-enrolled-keys=0 \
  --net0 virtio,bridge=vmbr0 --scsihw virtio-scsi-single \
  --scsi0 local-lvm:0,import-from=/var/lib/vz/template/iso/noble-server-cloudimg-amd64.img \
  --ide2 local-lvm:cloudinit --boot order=scsi0 --serial0 socket --vga serial0 \
  --ciuser goose --sshkeys fenice_linux_tests.pub --ipconfig0 ip=dhcp
qm resize 104 scsi0 10G && qm start 104
# then in the VM:
sudo apt-get install -y linux-azure && sudo reboot
```

The image build runs in its own workflow, `Image`
(`.github/workflows/image.yml`): `make os` and `make test` for `qemu-test`.
It is slow, so it does not run on every pull request. It runs every Monday,
on each `v*` tag, and by hand. It keeps the `.img`, the `.efi` and the serial
logs as workflow artifacts. To run it for a pull request, add the label
`build-image`, or start it on the branch:

```
gh workflow run image.yml --ref my-branch
```

`gh workflow run` and the "Run workflow" button work only once the workflow
file is on `main`; the label works before that too.

The cross toolchain (`make toolchain`, about 10 minutes) comes from the
Actions cache when `main` has saved one for the same key. Only runs on
`main` save it. A push to `main` that changes the toolchain's inputs, such
as the Makefile or `os/configs/toolchain_defconfig`, builds it for the
cache right away. A `v*` tag builds its own.

Go packages follow the layer rules in `PLAN.md` section 6; a test
(`tests/layers`) fails when a package imports something it must not.

## Hardening needs a proof

Every hardening item needs a **Proof**: code that tries the dangerous thing
on the running Host kernel and must see it fail. A change that adds or
changes hardening adds its proof in the same pull request. Then a later
change that undoes the hardening fails a test, instead of passing review
unnoticed. ADR 0011 says why it works this way.

An item is a kernel option in `os/kernel/rules.txt` or
`os/kernel/hardening.config`, a sysctl in `internal/boot/sysctl.go`, or one
parameter of a Board's `CONFIG_CMDLINE`, such as `cmdline:noinitrd`. For
example, `MODULES` is off, so its proof is:

```go
// internal/hardening/proofs.go: the table, built on every OS
{Name: "finit_module -> ENOSYS", Covers: []string{"CONFIG_MODULES"}},

// internal/hardening/run_linux_amd64.go: the code, by the same name
"finit_module -> ENOSYS": {inInit, tryFinitModule},
```

fenice-init runs every proof on every boot, after the sysctls, and the
health line says `hardening=ok`, or names each proof that failed:

```
fenice: FAILED hardening: finit_module -> ENOSYS: got bad file descriptor
```

To add a proof:

1. Pick where the try runs (ADR 0012). `inInit` is only for one system call
   in PID 1, or reads such as a stat or a file in `/proc`, that cannot block
   and change nothing when they work by mistake.
   `asNobody` is for hardening that limits only users that are not root.
   `asRoot` is for anything else that root may try. `mustCrash` is for a try
   that the kernel must kill with `SIGSEGV`.
2. Make the try thin: the system call, then a judge such as `wantErrno`. The
   judge wants exactly one error: any other error means the call exists, so
   the hardening is gone.
3. Add the proof to the `stock` table in `stock_linux_amd64_test.go`: `fails`
   when the try fails on the stock Ubuntu kernel of CI as root, or `same: `
   and why not. The try must get to the dangerous step there: a refusal of
   an earlier step, such as `mknod` for a user that is not root, proves
   nothing. A proof that cannot fail proves nothing, and the stock test also
   catches a system call number written wrong by hand.
4. When CI cannot show the failure (`same: `), boot once with the hardening
   removed, and put the `fenice: FAILED hardening: ...` line in the pull
   request.

An item without a proof needs an entry in `Exceptions`, with a reason:

- `NotHardening("...")`: the Host needs the item to work, not to be safe,
  such as `CONFIG_KVM`.
- `NoProof("...")`: hardening that no test on the Host can try, such as a fix
  that only matters when the kernel hits a bug. Say what checks it instead.

The coverage test in `internal/hardening` runs in `make check`. It fails when
an item has neither a proof nor an exception, or has both, when a proof or
exception names something that is no item anymore, and when a reason is
empty.

The command line items come from each Board's own `CONFIG_CMDLINE`, so a
parameter removed from a Board would also remove its item. So
`boardCmdline` in `internal/hardening/coverage.go` lists the parameters
that every Board must have, such as `kvm_intel.nested=0`, and a test fails
for each Board that lacks one. A parameter that only some Boards need, such
as `console=ttyS0`, is not in that list.

A rule in `scripts/check-rootfs`, such as "no shell in the image", together
with its case in `tests/rootfs/run.sh`, is already a proof: it opens the
real image on every build. Those rules are not items.

A change to the Host kernel config also runs `make kernel-metrics` and
commits `os/kernel/metrics.txt`. The file holds the number of options that
are on for each Board, so the diff shows how much a pruning change removes.
The count leaves out the options that only describe the compiler, such as
`CONFIG_CC_HAS_...`.
The file also holds the size of each Board's kernel and the number of
system calls it builds, read from the build. So build both Boards first,
with `make os BOARD=qemu-test` and `make os BOARD=dell-precision-5540`;
`make kernel-metrics` fails when a build is missing or has other options
on than the current config.
The `kernel config` check fails when the file is stale. Pruning pull
requests made at the same time conflict on this file. After a rebase, run
`make kernel-metrics` again and commit the result.

## A fixed bug gets a lint rule

A regression test proves that a bug is fixed in one place. The same mistake
can still be in other files, or come back later. A lint rule that matches
the pattern of the bug finds every copy now, and blocks new ones in CI.

1. When you fix a bug, check whether a lint rule can match its pattern.
2. If one can, add the rule in the same pull request, and fix every place it
   finds.
3. Use the linters that `golangci-lint` already has. First check whether
   `gosec` has a rule for the bug that is still off in `.golangci.yml`.
   Otherwise use `forbidigo` for a call that is never allowed, and
   `gocritic` with `ruleguard` for a pattern, as a rule written in Go. Add
   no new tool such as Semgrep: `golangci-lint` is already pinned in
   `tools/golangci-lint/go.mod`.
4. Each rule has a test in `tests/lint`: code that the rule must flag, and
   code that it must not flag.
5. If no rule can match the bug, say so in one line in the pull request.

A ban looks like the logging rule in `.golangci.yml` (issue #423). Outside
`internal/oplog` and `_test.go` files, it fails on any call that matches:

```yaml
forbidigo:
  analyze-types: true
  forbid:
    - pattern: ^log\.(Print|Fatal|Panic)
      pkg: ^log$
      msg: log through internal/oplog, see docs/agents/logging.md
    - pattern: ^slog\.(Default|SetDefault|NewJSONHandler|NewTextHandler)$
      pkg: ^log/slog$
      msg: build loggers with oplog.NewHandler, see docs/agents/logging.md
```

A pattern rule looks like this. It is an example only: it does not say that
fenice has this bug.

```go
//go:build ruleguard

package gorules

import "github.com/quasilyte/go-ruleguard/dsl"

// Files on the Host that hold keys or VM state are 0600, never 0644.
func worldReadableWrite(m dsl.Matcher) {
	m.Match(`os.WriteFile($_, $_, 0644)`, `os.WriteFile($_, $_, 0o644)`).
		Report(`write with 0600; see THREAT_MODEL.md`)
}
```

`.golangci.yml` has no `ruleguard` setup yet. It comes with the first bug
fix that needs a pattern rule, so that it is tested against a real case.

## Commit messages

Commit subjects and pull request titles follow
[Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/):

```
type(scope)!: description
```

- `type` is one of `build`, `chore`, `ci`, `docs`, `feat`, `fix`, `perf`,
  `refactor`, `revert`, `style` and `test`.
- The scope and the `!` (a breaking change) are optional. A scope is
  lowercase, such as `cli` or `api`.
- The description does not end with a period.
- The whole subject has at most 72 characters.

Examples:

```
feat(cli): print the version
fix: keep the serial output bounded
feat(api)!: rename the VM service
```

Pull requests are squash merged, and the title becomes the commit subject on
`main`. CI checks the title and every commit of the pull request. GitHub adds
the pull request number to the subject, as in `fix: keep the serial output
bounded (#57)`, so a subject on `main` can be up to about 80 characters. That
is expected. The hook and CI check only the commits of a pull request, never
the ones already on `main`.

## Git hook

The `pre-push` hook runs the same check before a push. Install it once per
clone; worktrees share the setting:

```
git config core.hooksPath scripts/hooks
```

To check a range by hand:

```
scripts/check-commits origin/main..HEAD
```
