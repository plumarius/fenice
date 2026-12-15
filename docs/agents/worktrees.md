# Worktrees

`CONTRIBUTING.md` ("One worktree per change") gives the rule and the
commands. This file adds what matters when agents work in parallel.

## Who gets a worktree

- An agent that edits files gets its own worktree and branch, for one issue.
  In Claude Code, start it with `isolation: "worktree"`.
- An agent that only reads, such as an explorer or a reviewer, works in the
  worktree of the change it reads.
- The main clone stays on `main` and stays clean.

## Where worktrees live

Make them under `.claude/worktrees/` (gitignored) or next to the clone, such
as `../isolation-<branch>`. A scratchpad or `/tmp` gets cleared, and a
worktree there can vanish with unpushed commits.

## What a worktree does not share or isolate

- Gitignored files are missing from a new worktree. If the task needs
  `SITE.local.md`, read it from the main clone. It stays out of every commit.
- The Buildroot output is shared: every worktree builds into
  `~/.cache/fenice/output/<image>` in the build machine. Run one `make os` or
  `make test` for an image at a time.

## Removing a worktree

Remove only a worktree you made, and only after its pull request is merged.
Another session may be working in a worktree that looks idle. A branch is
merged when `gh pr list --head <branch> --state merged` lists its pull
request. Then:

```
git worktree remove <path>
git branch -D <branch>
```
