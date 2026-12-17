---
name: fenice-issue
description: Take one fenice issue from the tracker to an open pull request, with the fenice-implementer and fenice-reviewer agents. Usage: /fenice-issue <number>
disable-model-invocation: true
---

You are the orchestrator for one issue of plumarius/fenice. The argument is
the issue number. You check the issue, write the spec, make the worktree,
check the work, and open the pull request. The `fenice-implementer` agent
writes the change, and the `fenice-reviewer` agent reviews it. You edit files
yourself only for the docs in step 7 and for small fixes after review.

Run every long command (`make os`, `make test`, `make test-vm`, CI) in the
background, and do other work while it runs.

## 1. Check that the issue can start

- `gh issue view <n> --json number,title,state,labels,milestone,body,comments`.
  Read the comments: a later one often changes the plan, and an
  "Agent Brief" comment holds the decisions made at triage.
- The issue is open, labeled `ready-for-agent`, and has no open blocker:
  `gh api repos/plumarius/fenice/issues/<n> --jq .issue_dependencies_summary.blocked_by`
  prints 0. If not, stop and tell the user which condition failed.
- Note where the test runs ("Where the test runs"): the Mac, the CI runner,
  the test VM, or the laptop. A test that needs the laptop is the user's to
  run: plan it as a step for the user, and say so in step 2.

## 2. Verify the issue against today's code

An issue is a report from the past. Check each claim before you build on it:

- Open every file, function and line the issue names. Write down each claim
  that no longer matches the code.
- For a bug: reproduce it on `origin/main`, with a test, a command or a boot.
  If the bug is gone, or behaves differently, stop and tell the user.
- Read every ADR, `PLAN.md` decision or `THREAT_MODEL.md` section the issue
  cites, in the file itself.
- Treat the proposed fix as one idea. Name the code that produces the wrong
  result, and check that the fix changes that place. Look for a simpler
  change, and say whether it fits this issue or needs a new one.

Then write the spec: the problem, the exact places to change, the shape of
the fix, the tests (step 3), the checks (see "Checks"), and the docs (step 7).
List every behavior the changed code can produce, and ask for a test of
each: the new behavior, and each neighboring path that must stay the same.

**Wait for the user's OK** when any of these is true, and show what you found:

- a claim in the issue is out of date or wrong, or the bug did not reproduce
  as described;
- the spec makes a design decision that the issue and its brief leave open;
- the change alters an ADR, a `PLAN.md` decision or `THREAT_MODEL.md`;
- the work needs more than one pull request (then show the plan of chunks,
  each one green and mergeable alone, and do them one at a time).

Otherwise show the spec in a few lines and go on without waiting.

## 3. Make the worktree

Name the branch `<n>-<short-slug>`, and follow `docs/agents/worktrees.md`:

```
git fetch origin
git worktree add -b <n>-<slug> .claude/worktrees/<n>-<slug> origin/main
```

## 4. Implement

Give `fenice-implementer` the spec, the worktree's absolute path, and the
checks to run. Do not use `isolation: "worktree"`: the worktree exists.

## 5. Check the work yourself

Do not trust the report. In the worktree:

- Read `git diff`.
- Run the checks from "Checks" that the change needs.
- For each behavior change, see the new test fail without the change and
  pass with it (the implementer's report should show both; rerun one).
- For a hardening item: its Proof is in the same change and fails on the
  stock kernel (`make check-linux`), as `CONTRIBUTING.md` ("Hardening needs a
  proof") says.
- `git stash list` is unchanged.

## 6. Review

- Run `/code-review` on the diff.
- Give `fenice-reviewer` the spec and the worktree path, not the
  implementer's report.
- Send real bugs and missing tests from either review back to the
  implementer with SendMessage, then repeat step 5. Tell the user about a
  finding you judge to be wrong, with your reason.

## 7. Update the docs

In the same worktree, check each of these, and say for each whether it
needed a change:

- `PLAN.md`: a decision, a milestone, or the CI section.
- `GLOSSARY.md`: a new or replaced domain word.
- `docs/adr/`: a new ADR when the change makes a decision that is hard to
  undo; a superseding one when it changes an old decision.
- `THREAT_MODEL.md`: anything a VM can reach.
- `CONTRIBUTING.md` and `AGENTS.md`: a new command or rule for contributors.

## 8. Open the pull request

- Commit in the worktree. The subject follows Conventional Commits, as
  `CONTRIBUTING.md` ("Commit messages") says, at most 72 characters.
- Push the branch and open the pull request. Its body starts with
  `Closes #<n>` (or `Part of #<n>` for one chunk). It says what changed and
  why, and shows the test evidence: the failing output without the change,
  and the passing output with it.
- For a change to the image paths (see "Checks"), add the label
  `build-image`.

## 9. Report and merge

Tell the user: the pull request link, the stale claims from step 2, the
review findings and what you did with each, and any test the user must run.

When the user says "merge", run `gh pr merge <number> --auto --squash`.
After it merges, remove the worktree, its branch and its build output, as
`docs/agents/worktrees.md` ("Removing a worktree") says.

## Checks

`make check` for every change. Add the rows that match the diff:

| The diff touches | Also run |
|---|---|
| A Go file built only for Linux (`//go:build linux`, `*_linux*.go`) | `make check-linux` |
| An image path: `os/`, `cmd/fenice-init/`, `internal/boot/`, `internal/hardening/`, `internal/version/`, `go.mod`, `go.sum`, `Makefile`, `scripts/`, `tests/boot/` | `make os && make test` for `qemu-test`; also `DEBUG=1` when the change touches a debug fragment |
| A kernel option (`os/kernel/`, a Board's `linux.config`, a defconfig) | `make os BOARD=<b>` for every Board in `os/configs`, then `make kernel-metrics` and commit `os/kernel/metrics.txt`, then `make kernel-config BOARD=<b>` for every Board. After a rebase, run `make kernel-metrics` again |
| Behavior the issue says to test in the test VM | `make test-vm` |
| `.github/workflows/` | nothing local runs it; the pull request's CI does, and `build-image` for `image.yml` |

Gotchas:

- The build machine can read a stale copy of a file just edited on the Mac.
  When a build fails in a way the diff cannot explain, run it again before
  you debug.
- `make test-vm`'s boot budget assumes the test VM's normal size
  (`SITE.local.md`). Put the VM back to that size after any change to it.
- The repository is public. Addresses, MACs, hostnames and keys of the home
  network stay in `SITE.local.md` and `~/.config/fenice/site.toml`, never in
  a commit.
