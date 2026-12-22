# Bug policy

Triage reads this file to decide between `bug` and `enhancement`, to pick a
severity, and to decide when a bug is ready to fix. `CONTRIBUTING.md`
("Reporting a bug") is the short version for outside reporters.

## What is a bug

A bug breaks a **reference point**: a written source, or a plain expectation,
says fenice should do X, and it does Y. These reference points count:

1. A test fails, or the build fails.
2. The code goes against an ADR, `PLAN.md`, `THREAT_MODEL.md`, or a
   milestone's "done when".
3. The code goes against its own docs, comments, or `--help` text.
4. The code goes against an outside spec it says it follows, such as a
   kernel interface or the Firecracker API.
5. No source says it, but any reasonable user expects it: no crash, no hang,
   no resource leak.

A reference point can itself be wrong. An ADR, `PLAN.md` or `THREAT_MODEL.md`
that leaves a hole, or that decides something that does not work, is a bug.
Its fix starts with a new ADR that supersedes the old one (or an edit to the
plan or threat model), and the code change comes after it.

With no reference point, the issue is an `enhancement`.

Scripts, hooks, CI workflows and tests are code, and the same rules apply to
them. A check that lets bad input pass is a bug; a slow CI job is an
`enhancement`, as "Speed and size" says.

Example:

- "init panics when the kernel cmdline has no `fenice.net=` key" is a bug
  (point 5: nobody expects a panic).
- "init should accept a `fenice.net=` key" is an enhancement when no source
  promises that key.

## Security problems

- **Isolation break.** Code in a VM reaches something `THREAT_MODEL.md` says
  it must not: the Host, another VM, the Mac, the home network, or the
  network outside the allowlist. Always a bug, always `critical`. It is
  reported privately, as `SECURITY.md` says. An isolation break found in a
  public issue: ask the reporter to move it to a private report, and hide
  the details.
- **Hardening gap.** No break is known, but a defense layer that a source
  promises is missing or weaker than promised, such as a sysctl from
  `docs/research/hardening-sysctls.md` that is not set. A bug, `major`. It is
  `minor` when the missing check has no reachable effect, and the issue says
  why: for example, a parser skips a length check but still never reads past
  the end of the packet. The fix follows `CONTRIBUTING.md` ("Hardening needs
  a proof"): a test shows the dangerous thing fails.
- **Defense-in-depth idea.** A new layer that no source promises. An
  `enhancement`.

## What is not a bug

- **Outside the threat model.** `THREAT_MODEL.md` says what fenice does not
  defend against, and its "Known gaps in v1" are known already. Close as
  `wontfix` with a link to the section, unless the threat model itself is
  wrong: then it is a bug, as above.
- **Unsupported setup.** A Board that is not supported, or a changed Host
  image. Close as `wontfix`, or relabel as an `enhancement` to support it.
- **Bug only in a dependency.** Firecracker, the kernel, or a Go module has a
  bug that fenice does not make worse. Close with a link to the upstream
  report. It is a fenice bug when fenice can work around it, or when fenice
  pins a version that is known to be broken.
- **Speed and size.** An `enhancement`, unless a source promises a number,
  such as a "done when" line. Then it is a bug.
- **Unclear error message.** fenice fails correctly, but the message is hard
  to understand. An `enhancement`.

## Unlikely bugs

Some bugs need conditions that almost never happen. Ask who controls the
conditions, not how likely they are:

| Who controls the conditions | Example | Treatment |
| --- | --- | --- |
| Code in a VM | A race that needs 10,000 tries, but the guest can retry in a loop | A normal bug. Being unlikely does not lower it: an attacker makes the conditions happen on purpose. |
| Nobody: they happen by chance | The Host loses power in the 5 ms in which `feniced` renames the state file | Close as `wontfix`, unless it is `critical` or the fix is small |
| Someone the threat model trusts | The Mac owner edits the state file by hand while `feniced` runs | Close as `wontfix`, as "Outside the threat model" says |

A fix is **small** when it is a few lines plus a test, with no design change.
Fixing it then costs about as much as discussing it, so fix it.

The closing comment states the conditions, such as "needs a power loss in a
5 ms window; never seen". When it happens in real life, reopen the issue and
triage it as usual.

Example: `feniced` leaks one file descriptor when two `fenice create` calls
with the same name arrive in the same millisecond. Only the Mac sends these
calls, so no VM controls the conditions, and the impact is `minor`. If the fix
is a `defer f.Close()` and a test, fix it; if not, close it as `wontfix` with
the conditions in the comment.

## Severity

Every `bug` gets exactly one severity label at triage.

| Label | Meaning | Example | What it changes |
| --- | --- | --- | --- |
| `critical` | Isolation break or data loss | A VM can write to the Host disk | Private report; fixed before any other work; released with a security advisory |
| `major` | A promised feature does not work, or a hardening gap | `fenice run` hangs when the network is down | Blocks the current milestone's check issue |
| `minor` | Wrong, but small or with a workaround | `--help` lists a removed flag | Fixed when convenient; blocks no milestone |

To block the milestone with a `major` bug:
`gh issue edit <check issue> --add-blocked-by <bug>`.

## Ready to fix

A bug leaves `needs-triage` for `ready-for-agent` or `ready-for-human` only
when the issue has all three:

1. The reference point it breaks, from "What is a bug".
2. Steps to reproduce, and where they run: on the Mac, on the CI runner, in
   the Proxmox test VM, or on the laptop.
3. The expected result and the actual result.

When one is missing and triage cannot fill it in from the code, label it
`needs-info` and ask the reporter for it.

## Fixed

A bug is fixed when its pull request adds a regression test that fails before
the fix and passes after it. For the `fenice.net=` example above: a test boots
init with that cmdline and checks for a clean error instead of a panic.

When a lint rule can match the pattern of the bug, the pull request also adds
the rule, as `CONTRIBUTING.md` ("A fixed bug gets a lint rule") says.

When no test can show the bug, such as a hardware fault that shows only on
the laptop, the pull request says why, and describes the manual check that
was done and its result.
