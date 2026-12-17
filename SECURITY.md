# Security policy

fenice runs untrusted code in VMs, so a hole in its isolation is the kind of
bug that matters most here. `THREAT_MODEL.md` says what fenice defends
against and what it does not.

## Report a vulnerability

Please do not open a public issue for a security problem.

Report it privately instead: open the repository's
[Security tab](https://github.com/plumarius/fenice/security) and click
**Report a vulnerability**, or go straight to the
[new advisory form](https://github.com/plumarius/fenice/security/advisories/new).
Only you and the maintainer can see the report.

If you can't use GitHub, email
[security@plumarius.dev](mailto:security@plumarius.dev) instead.

Please include:

- the output of `fenice --version`, and the Host image version
- the Board (for example `qemu-test`)
- the steps to reproduce the problem, such as the commands you ran inside
  the VM

Do not include addresses, MAC addresses or hostnames of your own network.

fenice is maintained by one person in their free time. I will try to reply
within a week. When a fix is ready, I will publish a new release and a
GitHub security advisory that credits you, unless you ask me not to.

## Supported versions

fenice has no release yet. Once it does, only the latest release gets
security fixes.

## What counts

Some examples of problems I want to hear about:

- A VM can reach the Host, another VM, the Mac or the home network
  (`THREAT_MODEL.md`, section 1).
- Someone other than the enrolled Mac can talk to `feniced`.
- A VM can take the Host down, or starve the other VMs of memory, CPU or disk.
- A secret leaks outside the VM it belongs to.
- A VM token can change `main` or create a release, or the Host accepts an
  image that the Mac did not sign.

Problems in Firecracker, the Linux kernel or another dependency are welcome
too. If you can, also report them to that project.
