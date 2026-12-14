# Issue tracker: GitHub

Issues and specs for this repo live as GitHub issues in
`plumarius/fenice`. Use the `gh` CLI for all operations; run it inside the
clone and it picks the repo from `git remote`. File issues only into this repo.

## Commands

- **Create an issue:** `gh issue create --title "..." --body "..."`. Use a
  heredoc for multi-line bodies.
- **Read an issue:** `gh issue view <number> --json number,title,body,labels,comments`.
- **List issues:** `gh issue list --state open --json number,title,body,labels,comments`,
  with `--label` and `--state` filters as needed.
- **Make a sub-issue:** `gh issue create --parent <parent> ...`, or
  `gh issue edit <parent> --add-sub-issue <child>` afterwards.
- **Blocking:** use GitHub's native issue dependencies:
  `gh issue create --blocked-by <n>,<n> ...` or
  `gh issue edit <child> --add-blocked-by <blocker>`. An issue is unblocked
  when every blocker is closed.
- **Count open blockers:**
  `gh api repos/plumarius/fenice/issues/<n> --jq .issue_dependencies_summary.blocked_by`.
  0 means the issue can start. (`gh issue view <n> --json blockedBy` also
  lists closed blockers.)
- **Comment:** `gh issue comment <number> --body "..."`.
- **Labels:** `gh issue edit <number> --add-label "..."` or `--remove-label "..."`.
  The label names are in `docs/agents/triage-labels.md`.
- **Close:** first post the explanation with `gh issue comment`, then
  `gh issue close <number>`. On an issue that is already closed,
  `gh issue close --comment` drops the comment and still exits 0.

## Milestones

Each milestone in PLAN.md section 9 is a GitHub milestone, named with two
digits (`M00 Foundation`). Its description holds its "done when". `gh` has no
milestone command, so use the API for the milestones themselves.

- **List milestones:**
  `gh api repos/plumarius/fenice/milestones --jq '.[] | "\(.number) \(.title)"'`.
- **Create an issue in a milestone:** `gh issue create --milestone "M00 Foundation" ...`.
- **Every issue says where its test runs:** on the Mac, on the CI runner, in
  the Proxmox test VM, or on the laptop.
- **Milestone check issue:** each milestone has one issue that holds its
  "done when" and is blocked by every other issue of the milestone.

## Pull requests

Pull requests are not feature requests here. Don't triage them like issues.

## When a skill says...

- "publish to the issue tracker": create a GitHub issue.
- "fetch the relevant ticket": read it as in **Read an issue** above.
