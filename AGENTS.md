# AGENTS.md

## Agent skills

### Issue tracker

Issues live in GitHub Issues for plumarius/fenice, used through the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

The five default labels: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`, and `docs/agents/bug-policy.md` for what counts as a bug.

### Domain docs

Single-context: one `GLOSSARY.md` and `docs/adr/` at the repo root. See `docs/agents/domain.md`.

### Worktrees

Every change, also one a subagent makes, gets its own worktree and branch from the latest `origin/main`. See `docs/agents/worktrees.md` before you make, share or remove a worktree.

### Long commands

Run `make os`, `make test`, `make test-vm` and anything that waits on CI in the background, and go on with other work: the harness wakes you when the command ends. After the maintainer says "merge", run `gh pr merge <n> --auto --squash` at once; GitHub merges when the required checks pass.
