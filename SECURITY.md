# Security policy

fenice runs untrusted code in VMs, so a hole in its isolation is the kind of
bug that matters most here. `THREAT_MODEL.md` says what fenice defends
against and what it does not.

## Report a vulnerability privately

Do not open a public issue for a vulnerability. Use GitHub's private report
instead:

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability**.
3. Describe the problem, how to reproduce it, and what an attacker gains.

Direct link: <https://github.com/plumarius/fenice/security/advisories/new>

Only the maintainer sees the report. You should get an answer within 7 days.
Please give us 90 days to fix the problem before you publish it; we will
agree on a date with you, and credit you in the advisory unless you ask us
not to.

## Supported versions

fenice has no release yet. Once it does, only the latest release gets
security fixes.

## In scope

- Anything that lets a VM reach the Host, another VM, the Mac or the home
  network (`THREAT_MODEL.md`, section 1).
- Anything that lets someone other than the enrolled Mac talk to `feniced`.
- Anything that lets a VM token change `main`, create a release, or get an
  image onto the Host.
- Secrets that leak outside the VM they belong to.

Bugs in Firecracker, the Linux kernel or other upstream projects go to those
projects; tell us too if fenice needs a change because of them.
