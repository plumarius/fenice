# Many users on one Host: the simplest safe design

Date: 2026-12-17. Input for #320. Read-only research; no code changed.

## Question

Many people use one Host. Each person must see and control only their own
VMs, from any network. What is the simplest design that is still safe? How
do similar products do it, and how did their designs break?

Sources:
- the official docs of Coder, GitHub Codespaces, Proxmox VE, Incus, Fly.io,
  E2B, Daytona, Talos, Qubes OS, Ona, Teleport, Cloudflare Access,
  Tailscale and Headscale;
- the security advisories of Coder, Incus, Talos and Proxmox;
- in this repository: ADR 0006, ADR 0020, #184, #302,
  `agent-mcp-and-scoped-keys.md` and `feniced-tls-sqlite-adoption.md`.

## How each claim is known

- **[V]**: read on the cited page during this research.
- **[S]**: seen only in a search summary or a third-party page.
- **[I]**: my own inference or design.

The design in sections 3 to 6 is all [I].

## Result

1. **No new network layer.** ADR 0020 already sends every byte from a
   person to a VM through `feniced`'s pinned TLS connection, one stream per
   connection. Coder, Codespaces, Teleport and Cloudflare Access all check
   "this person, this machine" in one central place that sees both the
   identity and the target [V]. In fenice that place is `feniced`.
   WireGuard on the Host (#320's first idea) becomes a considered option.
   WireGuard would only be the pipe: Fly.io's WireGuard peers reach "any
   app within that organization", and the per-app limit comes from another
   layer [V].
2. **Users, an owner on each VM, and one check.** The smallest safe model:
   - a `users` table, with each pinned client key belonging to a user;
   - two roles, `admin` and `user`;
   - an owner on every VM;
   - one `authorize` function that both the API and the forward path call;
   - a quota per user, and an audit log.

   Most products start with the same two roles: Fly (`Admin`, `Member`),
   Daytona (`Owner`, `Member`), Ona (`Admin`, `Member`), Coder (`Owner`,
   `Member`) [V].
3. **An admin manages the Host, but does not get a shell in your VM.**
   Coder: "Organization Admin doesn't include SSH, application, or terminal
   access to workspaces other members own" [V]. Codespaces: "Only the
   creator of a codespace can connect" [V].
4. **Do one thing now, in milestone 3.** The store draft records the owner
   as the client key that created the VM (`vms.created_by_client`,
   `feniced-tls-sqlite-adoption.md`), and makes VM names unique across the
   whole Host. Replacing a Mac key would then leave its VMs with no owner.
   Adding users later would also need a migration of every row. A `users`
   table with one admin user, a `user_id` on each client key, and
   `owner_user_id` on each VM cost almost nothing in milestone 3. They make
   #184 and multi-user additions instead of migrations.
5. **Design against known bug classes.** The products' advisories show 13
   classes (section 2). The most common one: a second way in skips a check
   that the main way has. Coder's agent API ignored a suspended user
   (GHSA-r3vq) [V]. Proxmox says in its docs that disabling a user does not
   end their running terminal sessions [V]. So fenice has one `authorize`
   function, and removing a user closes their live streams.

Left out on purpose: sharing a VM between users, groups, OIDC login,
organizations, ownership transfer, SSH certificates and WireGuard. Each is
a later addition to the same tables (section 7).

## 1. What the products do

| Product | Who owns a machine | Roles | Identity | Removing a person | Limits | Sharing |
|---|---|---|---|---|---|---|
| Coder | one owner per workspace | `Owner`, `User Admin`, `Template Admin`, `Auditor`, `Member`, plus organization roles [V] | password, OIDC, GitHub; API tokens; scoped keys [V] | suspend; live tunnels not stated [V] | quota in "credits", checked at start and stop [V] | yes, `use` or `admin` level [V] |
| Codespaces | the creator | none inside; organization policies [V] | GitHub account [V] | by organization policy [S] | maximum codespaces per user, machine types [V] | no; ports can be private, org or public [V] |
| Proxmox VE | no owner; access rules on paths (`/vms/102`, `/pool/dev`) [V] | `Administrator`, `PVEAdmin`, `PVEVMAdmin`, `PVEVMUser`, `PVEAuditor`, `NoAccess` [V] | users in realms (PAM, LDAP, OIDC); tokens never get more rights than their user [V] | disable; running terminals "will not be terminated automatically" [V] | none per user [I] | another access rule [I] |
| Incus | the project [V] | OpenFGA relations: `admin`, `operator`, `user`, `viewer`, `can_exec`, ... [V] | pinned TLS client certificates, restricted to projects; OIDC [V] | remove the certificate [I] | `limits.*` per project [V] | a relation on one instance [V] |
| Fly.io | the organization [V] | `Admin`, `Member` [V] | macaroon tokens that can only be narrowed; 20 years by default [V] | remove a member; tokens not stated [V] | per organization [I] | all members share everything [V] |
| Daytona | the organization [V] | `Owner`, `Member` with assignments [V] | API keys per organization [V] | remove a member [V] | per organization [V] | "the organization is the trust boundary" [V] |
| Talos | none; one admin API per machine [I] | `os:admin`, `os:operator`, `os:reader`, `os:etcd:backup`, stored in the client certificate [V] | mTLS client certificate [V] | rotate the CA; no revocation of one certificate [S] | none | none |
| Qubes OS | one user | none | none | none | none | "a single-user operating system" by design [V] |

Two other choices exist, and both are simple. Daytona and Fly trust every
member of an organization with every machine [V]. Qubes allows one user only
[V]. #320 asks for the opposite: each person controls only their own VMs.
So fenice must check ownership on every call.

### How a person reaches their machine

| Product | Pipe | Where the check is |
|---|---|---|
| Coder | WireGuard, direct or through a DERP relay [V] | the coordinator, per tunnel: "the user can add tunnels to their own workspace agents" (coder/coder#14717) [V] |
| Codespaces | `gh cs ssh --stdio` as a `ProxyCommand`, over a relay on port 443 [S] | the GitHub API gives a token per codespace [S] |
| Teleport | TLS to a proxy; reverse tunnels from the machines [V] | the proxy; locks "terminate active connections" [V] |
| Cloudflare Access | an outbound `cloudflared` tunnel [V] | the Access policy at the edge; short-lived SSH certificates [V] |
| Tailscale | a WireGuard mesh [V] | a coordinator compiles rules for each node. `autogroup:self` "does not apply to tags" [V], so "each user reaches only their VMs" would need one tag per user, kept in step with VM ownership [I] |
| fenice (ADR 0020) | a TLS stream per connection through `feniced` | `feniced`, per forward call |

`fenice proxy` as the SSH `ProxyCommand` has the same shape as Codespaces'
`gh cs ssh --stdio` [S].

## 2. Bug classes from the advisories

Each class is a test the design must pass.

| # | Class | Example |
|---|---|---|
| 1 | A second way in skips a check that the main way has | Coder GHSA-r3vq: the agent token path "did not check the workspace owner's account status" [V] |
| 2 | A handler takes "I could load it" as permission to act | Coder GHSA-9frj: read-only users got the agent token [V] |
| 3 | A call with two objects checks only one | Incus GHSA-c9f5: copy checked the target project, never the source [V] |
| 4 | The check runs on the request, not on the final object | Incus GHSA-mq9x: privileged settings came in when the source was merged after the check [V] |
| 5 | A missing field counts as allowed | Incus GHSA-53cg: leaving out `security.idmap.isolated` skipped the check [V] |
| 6 | A scoped token makes a stronger token | Coder GHSA-x3gf: a new key "defaulted to `coder:all`" [V] |
| 7 | A lower admin acts on a higher one | Coder GHSA-29xf: `user-admin` could reset the `owner` password [V] |
| 8 | Loose identity match | Coder GHSA-7cc2: `exploitcorp.com` matched `corp.com` [V] |
| 9 | Removal does not end live sessions | Proxmox docs [V]; Coder sharing needs a restart [V] |
| 10 | The lowest role gets a method with Host side effects, or a response with secret fields | Talos GHSA-vpfm (a reader could reboot through `TimeCheck`), GHSA-4mmx (private key not hidden) [V] |
| 11 | An object ID from the client is trusted | Coder GHSA-9rjw [V] |
| 12 | A certificate cannot be revoked alone | Talos must rotate its CA [S] |
| 13 | The audit log trusts a header | Coder GHSA-vprw: `X-Forwarded-For` falsified the log [V] |

Class 12 does not apply to fenice: removing a key is deleting its pin (ADR
0006). Class 8 does not apply either: a pin is an exact SHA-256 match.

## 3. The design

### 3.1 Tables

The milestone 3 store, with three changes:

```sql
CREATE TABLE users (
    id          TEXT PRIMARY KEY,     -- server UUID
    name        TEXT NOT NULL UNIQUE, -- ^[a-z][a-z0-9-]{0,31}$
    role        TEXT NOT NULL,        -- "admin" | "user"; any other value fails closed
    state       TEXT NOT NULL,        -- "active" | "disabled"
    max_vms     INTEGER NOT NULL,     -- quota; 0 means none allowed, never "no limit"
    max_vcpus   INTEGER NOT NULL,
    max_mem_mib INTEGER NOT NULL,
    max_disk_gib INTEGER NOT NULL,
    created_at  TEXT NOT NULL
) STRICT;

-- clients: add user_id; a key belongs to exactly one user.
--   clients.user_id TEXT NOT NULL REFERENCES users(id)
-- vms: replace created_by_client with owner_user_id, and make names unique per owner.
--   vms.owner_user_id TEXT NOT NULL REFERENCES users(id)
--   UNIQUE (owner_user_id, name)
```

- **The owner is a user, not a key.** A person with a laptop key and a
  desktop key sees the same VMs. Replacing a key keeps them.
- **Names are unique per owner.** Ana's `fowl` and Bob's `fowl` can both
  exist. Then "create" can never tell Bob that a name is taken, so it is not
  a way to find other users' VM names. Inside `feniced` everything uses the
  server's own id and `short_id` (netns, uid, addresses), never the name.
- **In milestone 3 there is one user,** the admin, made at enrollment. Every
  VM belongs to it. Nothing visible changes for one person.

### 3.2 One check, used by every path

```go
// internal/core: the only place that decides.
func authorize(c Caller, action Action, vm *VM) error {
    if c.User.State != "active" || c.Key.State != "active" {
        return ErrUnauthenticated
    }
    if vm == nil || vm.OwnerUserID != c.User.ID {
        if c.User.Role == "admin" && adminMay[action] {
            return nil
        }
        return ErrVMNotFound // the same answer as for a VM that does not exist
    }
    if c.Key.Scope != nil && !c.Key.Scope.Allows(action, vm) { // #184
        return ErrVMNotFound
    }
    return nil
}
```

`adminMay` holds `read`, `stop`, `kill` and `delete`. It does not hold
`connect` (SSH, console, port forward), `exec`, `logs` with content, or
`backup` and `restore` of another user's VM.

The rules:

- **Every API method declares one action**, in a table next to the
  protobuf service. A method with no entry is refused. A test reads every
  method from the protobuf descriptors and fails if one has no entry. This
  answers bug classes 1 and 10.
- **The Connect interceptor and the forward path (`fenice proxy`, console,
  log follow) call the same `authorize`.** There is no second check written
  by hand (class 1).
- **The owner comes from the server's record, never from the request.**
  `CreateVm` sets `owner_user_id` from the caller. A request that names an
  owner is refused (class 11).
- **Calls with two objects check both:** fork, snapshot, restore and
  reset-from-snapshot check the source and the result (class 3).
- **Quota and policy are checked on the final Spec,** after defaults are
  filled in, inside the same `BEGIN IMMEDIATE` transaction as the create.
  Then two creates at the same time cannot both pass (class 4).
- **Missing means no:** a quota of 0 allows nothing, and an unknown role,
  state or field fails closed (class 5). This is also what an older
  `feniced` must do after an A/B rollback (#292).

### 3.3 Roles

| Can... | `user` | `admin` |
|---|---|---|
| create, list, start, stop, delete, fork, snapshot, reset **own** VMs | yes, within quota | yes |
| SSH, console, port forward, logs, backup, restore **own** VMs | yes | yes |
| list **other users'** VMs (name, owner, size, state) | no | yes |
| stop, kill, delete **other users'** VMs | no | yes |
| SSH, console, forward, logs, exec, restore **other users'** VMs | no | no |
| users, keys, quotas, Host update and confirm, Host logs, Base images | no | yes |

**An admin is not a shell in your VM.** The admin can stop an abusing VM,
or delete it, but cannot read its code through fenice. The admin is still
powerful: with the separate update-signing key (decision 21), an admin can
install a Host image that reads every disk. So this rule protects against
a stolen admin TLS key and against mistakes. It does not protect against a
hostile admin. THREAT_MODEL.md must say so.

**No role between the two in the first version.** Talos's `os:reader`
shows that a "safe" read role needs a review of every method (GHSA-vpfm,
GHSA-4mmx) [V]. Add one only when someone needs it.

**Admin actions on admins:** a user cannot change their own role. An admin
cannot remove or disable the last active admin, so the Host is never left
without one (class 7).

### 3.4 Agent keys (#184) fit in the same table

An agent key is a client row of a user, with a scope. The scope can only
narrow what the user may do: allowed methods, a name prefix, lower quotas.
No method can create a key with more rights than the caller's own key
(class 6). Agent keys cannot manage keys at all.

### 3.5 Adding and removing people

No enrollment method is open to strangers (#302). The admin adds each key
over their own authenticated connection:

```
# on Ana's Mac
$ fenice key new
pin sha256:4f1c...e9          # a hash of a public key: not a secret

# on the admin's Mac, after Ana sends the pin (chat, email)
$ fenice user add ana --max-vms 4 --max-vcpus 8 --max-mem 16G --max-disk 200G
$ fenice user key add ana --label ana-mbp --pin sha256:4f1c...e9

# on Ana's Mac: pin the Host, checked out of band, as in #302
$ fenice enroll --name office --addr host.example.com:7443 --pin sha256:aa01...
$ fenice create fowl                    # owner: ana
$ ssh fowl                              # ProxyCommand: fenice proxy fowl 22

# Bob tries
$ fenice proxy fowl 22                  # with Bob's key
error: vm "fowl" not found

# Ana leaves
$ fenice user disable ana
```

The admin must be sure that the pin is Ana's, for example by asking her on
a call. The pin itself is not secret.

**Disable closes live streams at once** (class 9). `feniced` keeps, for
each key, the set of its open streams: forwards, console, log follow and
API streams. Disable cancels them. TLS sessions of a disabled key are
refused, also resumed ones, because the pin check runs in
`VerifyConnection` (ADR 0006). Teleport needed "locks" for exactly this
[V].

**The VMs of a disabled user stop and are kept.** Then the admin decides
what to do with them. Ownership transfer is left out (section 7). A
transfer would need to rewrite the VM's `authorized_keys`, because the old
owner's SSH key is inside the guest.

### 3.6 SSH keys inside the VM

The VM's `authorized_keys` (written before the first boot, milestone 4)
holds only the owner's SSH key. That is a second lock that does not depend
on `feniced`. Each user's CLI makes its own SSH key; `fenice user key add`
does not carry it. The owner's CLI gives it at create time, and
`feniced` writes it into the clone. `agent-mcp-and-scoped-keys.md` section
2.4 already says why SSH keys must be separate per caller.

### 3.7 What each user sees

- `fenice list` shows only your VMs. An admin adds `--all`.
- The warnings at the top of each command show only your own VMs' problems
  (backups, tokens, quota). The Host's problems (disk space, an update
  waiting) go to admins only. A user sees "the Host is low on space", but
  no other user's VM names.
- `fenice log`, the flow records and alerts (#380) are per VM, so only the
  owner sees them.
- The audit log (#382) records the user and the key for every call, taken
  from the TLS key, never from a header (class 13). Admins read all of it.
  A user reads their own lines.

## 4. Isolation between users that already exists

Every VM already has its own uid, network namespace, `/30`, nftables
chain, cgroup and core scheduling cookie (ADR 0010, ADR 0013). VMs cannot
reach each other. So two users' VMs are as far apart as two VMs of one user
today. Multi-user adds no new boundary in the Host. It changes who the
adversary is: another user is now an attacker, not only a VM.

What is shared, and what to do about it:

| Shared | Risk | Answer |
|---|---|---|
| CPU in the Shared pool | one user with many VMs slows everyone | a cgroup per user above the VMs, `fenice/user-<id>/vm-<n>`, with equal `cpu.weight` per user. One level in the tree, no new code path |
| Disk space on the data partition | one user fills it; every VM stops | the quota counts the sum of disk sizes plus snapshots. The free-space floor stays |
| The Host's public address | one user's VM scans or sends spam, and the address gets blocked for all (THREAT_MODEL "Abuse reports") | the scan limits and port 25 drop already planned (#356, #380) |
| Base images | a poisoned image reaches every user | only admins push images |
| Backups | one repository holds everyone's VMs | the backup carries the owner; restore checks that the caller owns the backup's VM; the restic password stays with the admin |
| `feniced` | a crash or restart drops every user's sessions | accepted; restart only on update |
| The new-connection limit per source address (ADR 0020) | ten users behind one office NAT count as one address | count after the handshake, per key, or raise the limit |

Side channels between VMs on sibling CPU threads are already handled by
core scheduling (ADR 0010). THREAT_MODEL.md section 1 already says that a
new side channel with no microcode fix means turning SMT off. With users
who do not trust each other, that answer comes sooner.

## 5. What it costs

- one table, one column on two tables, and a per-owner unique name;
- one `authorize` function and a table of actions per method, with a test
  over every method;
- a set of open streams per key, so disable can close them;
- `fenice user add | disable | list` and `fenice user key add | remove`;
- a cgroup level per user.

No new kernel option, key type, port or network code. Nothing about
WireGuard, a CA or OIDC.

## 6. Tests that show the dangerous thing fails

Run on the Proxmox test VM with two users, `ana` and `bob`:

- With Bob's key, every method on Ana's VM returns "not found":
  list, get, start, stop, delete, fork, snapshot, reset, console, logs,
  proxy. A listener in Ana's VM sees no connection. The answer is the same
  as for a name that does not exist.
- Bob creates a VM with an `owner` of Ana in the request: refused.
- Bob forks or restores from Ana's VM or backup: "not found".
- Bob creates his own `fowl` while Ana has one: it works, and each sees
  only their own.
- Ana is over her quota: create and start fail. Two creates at the same
  time cannot both pass.
- Ana is disabled while her `ssh fowl` is open: the session ends within 1
  second. A new handshake with her key fails, also a resumed TLS session.
- An admin key: list `--all` works, stop and delete work, and SSH, console,
  logs and restore on Ana's VM return "not found".
- A `user` key calls a Host method or a user-management method: refused.
  A method added with no action entry: the descriptor test fails.
- A user changes their own role, or an admin disables the last admin:
  refused.
- A scoped agent key of Ana's makes a key: refused. It reaches Bob's VM:
  "not found".
- In unit tests: every action of `authorize` with a disabled user, a
  disabled key, an unknown role and a missing quota.

## 7. Left out, and how each fits later

| Later | Why not now | How it fits |
|---|---|---|
| Sharing a VM | Coder warns that shared users act as the owner for git and share one home directory [V]. It is mostly "trust that person fully" | a `vm_access(vm_id, user_id, level)` table that `authorize` reads |
| Groups and organizations | one Host, few people | an `org_id` on users and VMs |
| OIDC or SSO login | needs a browser flow and an outside provider; pins are enough for a few people | an identity provider maps to the same `users` row; keys stay pinned |
| Ownership transfer | must rewrite `authorized_keys` in the guest | an admin action that stops the VM, rewrites the key, changes the owner |
| A read-only role | every method needs a review (Talos) | a third role value, with its own column in the action table |
| WireGuard, a silent port, UDP to VMs | ADR 0020 covers TCP; WireGuard adds kernel code and a second source of truth | WireGuard inside the `fenice` CLI, as flyctl does (ADR 0020's upgrade path). `authorize` stays in `feniced` |
| A Host at home reached from outside | needs one forwarded TCP port on the home router, the same as WireGuard | later: an outbound relay, as `cloudflared` and Teleport do, with the pinned TLS end to end through it [V][I] |

## 8. For #320

- New title: "Users and VM ownership in feniced".
- Decide in the ADR: the tables (3.1), the two roles and the admin rule
  (3.3), disable closing live streams (3.5), the per-user cgroup and quota
  (4), the connection limit per key (4), and THREAT_MODEL.md's new
  adversary, another user.
- Split into small issues: the milestone 3 store change (users table, one
  admin, `owner_user_id`, names per owner); the action table and its
  descriptor test; `fenice user` and `fenice user key`; streams closed on
  disable; the per-user cgroup; per-user warnings and list filtering.

## Could not verify

- Whether Coder closes live tunnels when a user is suspended.
- Fly's SSH CA details come from Fly's blog, not its reference docs.
- Codespaces' transport comes from summaries of the `cli/cli` source.
- The Proxmox CVE numbers came only from search results, so this note does
  not cite them.
- The Kubernetes rule that stops a user from granting rights they do not
  hold: the page was cut off when I fetched it.

## Sources

- Coder: https://coder.com/docs/admin/users/groups-roles , https://coder.com/docs/admin/users , https://coder.com/docs/admin/users/quotas , https://coder.com/docs/user-guides/shared-workspaces , https://coder.com/docs/admin/networking , https://github.com/coder/coder/issues/14717 , https://github.com/coder/coder/security/advisories
- Codespaces: https://docs.github.com/en/codespaces/reference/security-in-github-codespaces , https://docs.github.com/en/codespaces/developing-in-a-codespace/forwarding-ports-in-your-codespace , https://docs.github.com/en/codespaces/managing-codespaces-for-your-organization/restricting-access-to-machine-types
- Proxmox VE: https://pve.proxmox.com/pve-docs/chapter-pveum.html
- Incus: https://linuxcontainers.org/incus/docs/main/authorization/ , https://linuxcontainers.org/incus/docs/main/explanation/projects/ , https://github.com/lxc/incus/security/advisories
- Fly.io: https://docs.fly.io/security/org-roles-permissions , https://docs.fly.io/security/tokens , https://docs.fly.io/networking/private-networking , https://www.fly.io/blog/ssh-and-user-mode-ip-wireguard/
- Daytona: https://www.daytona.io/docs/en/organizations/
- Talos: https://docs.siderolabs.com/talos/v1.9/security/rbac , https://github.com/siderolabs/talos/security/advisories
- Qubes OS: https://doc.qubes-os.org/en/latest/user/downloading-installing-upgrading/installation-guide.html
- Ona: https://ona.com/docs/ona/organizations/organization-roles
- Teleport: https://goteleport.com/docs/reference/architecture/proxy/ , https://goteleport.com/docs/identity-governance/locking/
- Cloudflare: https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/
- Tailscale and Headscale: https://tailscale.com/kb/1337/policy-syntax , https://headscale.net/stable/ref/policy/
- WireGuard: https://www.wireguard.com/protocol/
