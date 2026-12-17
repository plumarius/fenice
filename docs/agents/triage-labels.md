# Triage labels

This repo uses the five default label names unchanged. When a skill names a
triage role, apply the label with the same name:

| Label | Meaning |
| --- | --- |
| `needs-triage` | The maintainer needs to evaluate this issue |
| `needs-info` | Waiting on the reporter for more information |
| `ready-for-agent` | Fully specified; an agent can do it without a human |
| `ready-for-human` | Needs a human to implement it |
| `wontfix` | Will not be done |

Every triaged issue also gets one category label:

| Label | Meaning |
| --- | --- |
| `bug` | Something is broken |
| `enhancement` | New work or an improvement |

Every `bug` also gets one severity label: `critical`, `major` or `minor`.
`docs/agents/bug-policy.md` says what counts as a bug, how to pick its
severity, and when it is ready to fix. Read it before you label an issue
`bug`.

A rejected `enhancement` is closed with `wontfix`, and its reason goes into
`.out-of-scope/<concept>.md`. Triage reads that folder before it labels a
new issue.
