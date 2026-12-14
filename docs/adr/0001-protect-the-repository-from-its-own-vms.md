# Protect the repository from its own VMs with an organization and a machine account

fenice is developed inside fenice VMs, and each such VM holds a GitHub token
with Contents write on this repository. A compromised VM must not be able to
merge to `main` or create `v*` release tags. So the repository lives in the
`plumarius` organization, and VM tokens come from a separate machine account,
`fenice-dev`, an organization member with the Write role on this repository
and no ruleset bypass. The owner is an organization admin and keeps the bypass,
so they can still merge their own pull requests.

## Considered options

Tested on 2026-12-14 on a throwaway public repository, with fine-grained
tokens that had Contents and Pull requests write:

- **Tokens of the owner, owner has a bypass.** A direct push to `main` was
  blocked, but a REST merge of an unapproved pull request and the creation of
  a `v0.0.1` tag both succeeded. A token carries its owner's bypass with no
  extra flag.
- **Tokens of the owner, no bypass.** The tag creation was blocked (HTTP 422),
  but then a solo owner cannot merge their own pull requests, because a pull
  request author cannot approve their own pull request.
- **A machine account as a collaborator on a personal repository.** Not
  possible: a fine-grained token only reaches repositories of its own account
  or of an organization the account belongs to.

## Consequences

- The Go module path is `github.com/plumarius/fenice`.
- Organization settings: fine-grained tokens allowed with administrator
  approval, classic tokens restricted, base permission "No permission", and
  a maximum lifetime of 90 days for fine-grained tokens (decision 14; the
  default is 366 days). The machine account reaches only the repositories it
  is added to.
- Every project whose VM should not be able to merge or tag must live in the
  `plumarius` organization, with `fenice-dev` added to it. For a repository
  under a personal account the VM token comes from that account and carries
  its bypass.
- GitHub allows one free machine account per person, so one machine account
  serves every VM.
- The host accepting only images signed on the Mac (decision 21) still stops
  a VM from getting an image onto the host. The rulesets are a second layer
  that protects the code itself.
