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
  `buf breaking`, `commit subjects` and `kernel config`.
- Most work starts from an issue. Name it in the pull request
  (`Closes #12`).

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

`make check` runs what CI runs, except the image build: shellcheck, the
script tests, `buf lint` and `buf format`, the generated-code check, builds
for Linux and macOS, `go vet` and `go test`. Go code is formatted with
`gofmt` and `goimports`.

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

// internal/hardening/run_linux.go: the code, by the same name
"finit_module -> ENOSYS": tryFinitModule,
```

An item without a proof needs an entry in `Exceptions`, with a reason:

- `NotHardening("...")`: the Host needs the item to work, not to be safe,
  such as `CONFIG_KVM`.
- `NoProof("...")`: hardening that no test on the Host can try, such as a fix
  that only matters when the kernel hits a bug. Say what checks it instead.

The coverage test in `internal/hardening` runs in `make check`. It fails when
an item has neither a proof nor an exception, or has both, when a proof or
exception names something that is no item anymore, and when a reason is
empty.

A rule in `scripts/check-rootfs`, such as "no shell in the image", together
with its case in `tests/rootfs/run.sh`, is already a proof: it opens the
real image on every build. Those rules are not items.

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
`main`. CI checks the title and every commit of the pull request.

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
