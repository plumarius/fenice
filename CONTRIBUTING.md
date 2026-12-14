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

Go packages follow the layer rules in `PLAN.md` section 6; a test
(`tests/layers`) fails when a package imports something it must not.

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
