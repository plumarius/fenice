# Contributing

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
