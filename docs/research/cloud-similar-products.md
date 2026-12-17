# How similar products run their VMs in the cloud and give users access

Date: 2026-12-17.

## Question

fenice may run in the cloud: AWS and Google Cloud with nested KVM, or
Hetzner and OVHcloud dedicated servers. How do similar products run their
microVMs in the cloud, and how do their users reach a VM? The main subject is
E2B, the product the owner named as the closest. The others are covered only
for deployment and access: where their hosts run, bare metal or nested, how a
user reaches a VM, how the cloud metadata server is blocked, and what they
promise in writing about privacy.

This note does not repeat `docs/research/similar-projects.md` (CLIs, features,
credentials outside the VM), `docs/research/agent-sandbox-interfaces.md`
(the E2B, Daytona and Modal SDK calls) or `docs/research/nested-virtualization.md`
(what each cloud supports, and what nesting does to the threat model). It
builds on them.

## Sources and pinned refs

- `e2b-dev/infra` (the README now calls it "E2B Runtime" and links to
  `github.com/e2b-dev/runtime`), `main` at commit
  `8d1bd4a985c66fb8607a2812e31e68086a4a768e` (2026-12-17). All paths below
  without another ref are at this commit.
- `e2b-dev/infra` at commit `1875237447427cd44ab58877dcced8380bbc0840`, the
  last commit before `8a1c48884` "chore(deploy): retire Nomad-based deployment
  ahead of a new deploy path" (2026-09-10) deleted the `iac/` folder. That
  folder held the Terraform and Packer files E2B used for its own multi-node
  clusters on GCP and AWS. Paths marked "(old iac)" are at this commit.
- `e2b-dev/E2B` (SDKs), `main` at commit
  `75a7d664636b25d3393e90a69de41e8a47cf0aa7` (2026-12-16).
- E2B docs, read on 2026-12-17: BYOC (https://docs.e2b.dev/byoc), persistence
  (https://docs.e2b.dev/sandbox/persistence), secured access
  (https://docs.e2b.dev/sandbox/secured-access), internet access
  (https://docs.e2b.dev/sandbox/internet-access), public URL
  (https://docs.e2b.dev/network/public-url.md), SSH access
  (https://docs.e2b.dev/sandbox/ssh-access), and the enterprise page
  (https://e2b.dev/enterprise).
- Other products: official docs and blog posts, linked in each section.
- The public GitHub security advisory lists of `e2b-dev/infra` and
  `e2b-dev/E2B` (`gh api repos/e2b-dev/<repo>/security-advisories`), read on
  2026-12-17.

Nothing was run. No account was created and no E2B service was called.

## Summary

- **E2B Cloud runs on Google Cloud, in nested virtualization.** Its docs say
  cloud sandboxes run in "E2B's Google Cloud account". The old iac built the
  sandbox node image with GCE's `enable-vmx` license and set
  `n1-standard-8` with `min_cpu_platform = "Intel Skylake"` as the example
  node. A third-party scan reports the same machine type in production. So the
  largest Firecracker sandbox product runs at scale on nested KVM, not on bare
  metal.
- **Self-hosting comes in three forms.** E2B Embed is the whole stack on one
  machine (Docker Compose, or Terraform on GCP, AWS or Azure), open source and
  with no E2B account. BYOC is the multi-node stack in the customer's cloud
  account, but E2B operates it. The open multi-node Terraform was retired in
  September 2026.
- **The host is a general-purpose Ubuntu 24.04 with Docker.** On AWS the
  Terraform uses `m8i.xlarge` with nested virtualization on, or any `.metal`
  type. On GCP it uses `n4-standard-4` with nested virtualization on. Guest
  kernel 6.1.177, a Firecracker fork based on 1.17.
- **Users reach a sandbox through one HTTPS edge.** Every port is at
  `https://<port>-<sandboxID>.<domain>`. TLS ends at E2B's load balancer.
  User ports are public by default: "By default, a sandbox's public URLs are
  reachable by anyone who knows them." The in-VM agent `envd` needs a
  per-sandbox token. There is no SSH service; the docs show SSH tunnelled
  over a WebSocket on a public port.
- **Network isolation is a network namespace per sandbox, with nftables and a
  userspace TCP proxy.** One hard-coded deny list holds the private ranges,
  CGNAT, link-local (with 169.254.169.254) and, since 2026-11-22, Azure's
  `168.63.129.16`. A December 2025 fix stopped an allowed domain name from
  being dialed at an internal address.
- **Firecracker runs as root without the jailer.** The orchestrator starts it
  with `unshare -m` and `ip netns exec`. fenice's jailer with one uid per VM
  is stronger and should stay.
- **Speed comes from memory snapshots in object storage, loaded lazily with
  userfaultfd.** fenice holds userfaultfd off on purpose, so this part cannot
  be copied as it is.
- **Privacy promises are short.** SOC 2 Type II (report under NDA), HIPAA BAA
  on request, "Google Cloud's default encryption" at rest. Paused sandboxes
  are kept "indefinitely" by default. No page says which E2B staff can read
  sandbox data. No GitHub security advisory has been published.
- **The others:** Fly.io (Machines, Sprites) and exe.dev run on their own or
  rented bare metal; Vercel Sandbox runs Firecracker on AWS (bare metal by a
  secondary source); Modal uses gVisor or microVMs on clouds it does not name;
  Daytona and CodeSandbox do not say. Sprites and exe.dev keep URLs private by
  default; E2B and Vercel make exposed ports public.
- **Most useful for fenice:** a per-cloud list of platform addresses with a
  test per cloud, no secrets in instance user data, a VM DNS upstream that is
  not the cloud resolver, end-to-end SSH instead of a TLS-ending edge, a way
  to reach the VM network over the internet, and VM data on a disk that
  outlives the Host instance. See section 9.

---

## 1. E2B

E2B runs "Firecracker microVMs that resume from a snapshot, run untrusted
agent code, and pause when the agent stops" (`README.md`). The README draws
the services like this:

```
SDK / CLI --REST--> API --gRPC--> orchestrator --> Firecracker microVM --> envd --> your processes
browser --https://<port>-<sandbox>.<domain>--> client-proxy --> orchestrator proxy --> envd
```

The API decides where a sandbox runs; the orchestrator on each node runs it.
"Sandbox traffic goes straight from the edge to the node and never passes
through the API" (`README.md`).

### 1.1 Where the Firecracker hosts run

**E2B Cloud: Google Cloud, nested.** The BYOC page says that cloud sandboxes
run in "E2B's Google Cloud account", and the enterprise page says data at
rest is "under Google Cloud's default encryption on E2B Cloud". The old iac
shows how the sandbox nodes were built. The Packer file that made the node
image turned on nested virtualization with an image license:

```hcl
# iac/provider-gcp/nomad-cluster-disk-image/main.pkr.hcl (old iac)
  # Enable nested virtualization
  image_licenses = ["projects/vm-options/global/licenses/enable-vmx"]
```

The source image was `ubuntu-2404-noble-amd64-v20260517`
(`variables.pkr.hcl`, old iac). The documented example for the sandbox
("client") nodes was:

```
CLIENT_CLUSTERS_CONFIG='{"default": {"cluster_size": 1, "hugepages_percentage": 80,
  "machine":{"type":"n1-standard-8","min_cpu_platform":"Intel Skylake"}, ...
  "cache_disks":{"disk_type":"local-ssd","size_gb":375,"count":1}}}'
```

(`.env.gcp.template`, old iac). A local SSD holds the template cache. A
third-party post reports that a scan in February 2026 found E2B's production
sandboxes on GCP `n1-standard-8` VMs with nested virtualization, running
Firecracker 1.10.1
([Bex, 2026-09-24](https://bex.co/blog/2026/09/24/e2b-l2-guests-firecracker-nested-virtualization-vs-hetzner-microvms),
which cites a scan by Digger). This matches the old iac, but it is not an
E2B statement.

**AWS in the old iac: nested on `m8i`.** The AWS sandbox nodes defaulted to
`m8i.4xlarge` with `client_server_nested_virtualization = true`
(`iac/provider-aws/variables.tf`, old iac), and the launch template set
`cpu_options { nested_virtualization = "enabled" }`
(`iac/provider-aws/modules/nodepool-client/main.tf`, old iac). The old
`self-host.md` says: "Firecracker requires bare metal or nested
virtualization support".

**The current deployment.** `docs/ARCHITECTURE.md` says "the supported way to
run them is the Kubernetes-based distribution", with sandbox nodes that run
the orchestrator "directly on the host (it needs root for Firecracker,
namespaces, NBD, cgroups), configured with hugepages and local template
caches". The Kubernetes distribution for many nodes is not in the public
repository.

### 1.2 Self-hosting: Embed, BYOC, and the retired Terraform

| Option | Who runs it | Nodes | Open source |
|---|---|---|---|
| E2B Embed | You | One machine | Yes, Apache-2.0, "No E2B account and no license key needed" (`embed/README.md`) |
| BYOC | E2B, in your cloud account | Many, autoscaled | No (Terraform and machine images that E2B applies) |
| Old iac (until 2026-09-10) | You | Many, Nomad and Consul | Yes, now deleted |

**E2B Embed** runs every service on one node. The Terraform modules in
`embed/terraform/{aws,gcp,azure}` create one VM with nested virtualization in
an autoscaling group of one, install Docker, and run
`docker compose up -d --wait`.

On AWS (`embed/terraform/aws/main.tf`):

```hcl
locals {
  # A .metal type has /dev/kvm directly and takes no nested-virtualization
  # flag.
  metal = can(regex("\\.metal", var.instance_type))
}
...
  cpu_options {                       # added only when the type is not .metal
      nested_virtualization = "enabled"
  }
  # IMDSv2 only, one hop: ...
  # Containers on Docker's bridge
  # network do not, and sandboxes never do (Firecracker answers that address
  # inside the guest).
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
```

The default type is `m8i.xlarge`. The variable's text says AWS offers nested
virtualization on `m7i`, `c7i`, `r7i`, `m8i`, `c8i`, `r8i` and their `-flex`
forms, and that "Graviton instances offer no nested virtualization"
(`embed/terraform/aws/README.md`).

On GCP (`embed/terraform/gcp/main.tf`):

```hcl
  # Sandboxes are Firecracker microVMs; the instance itself must expose KVM.
  advanced_machine_features {
    enable_nested_virtualization = true
  }
```

The default type is `n4-standard-4` with a Hyperdisk boot disk. The README
adds that GCE's arm64 types have no nested virtualization, "metal included",
and that metal types "run the stack on their bare `/dev/kvm`". The Azure
module needs a D size of a recent generation; "there is no per-instance
nested-virtualization flag" there (`embed/terraform/azure/variables.tf`).

What Embed leaves open, in its own words (`embed/README.md`,
`embed/terraform/*/README.md`):

- "Plain HTTP. Embed answers over HTTP at the machine's own address, with no
  TLS of its own, which is why it belongs inside your network."
- The cloud firewall opens only ports 3000, 3001 and 3002 to `client_cidrs`.
  "The orchestrator's unauthenticated control port 5008 in particular stays
  inside the instance."
- No persistent data disk: "Every replacement starts from a fresh volume,
  rebuilds the `base` template and loses the templates you built."
- Secrets go to the instance through user data or startup-script metadata.
  The AWS README says anyone allowed `ec2:DescribeLaunchTemplateVersions` can
  read them, "and any process on the host, root or not, through the metadata
  service". The GCP README says the same for `compute.instances.get`.
- Admin access is through AWS Session Manager or SSH through GCP IAP; there is
  no open port 22.

**BYOC** (https://docs.e2b.dev/byoc, https://e2b.dev/enterprise): for
Enterprise customers, on AWS, Google Cloud and Azure ("BYOC in production on
AWS and GCP"). "E2B provisions the cluster, monitors it", using Terraform and
machine images, in a dedicated account or project. Inside the customer's VPC
are the orchestrators, an "Edge Controller" (routing, the cluster management
API and "a gRPC proxy for the E2B control plane"), monitoring and storage.
"Sandbox templates, snapshots, and runtime logs are stored within the
customer's BYOC VPC." "Anonymized system metrics such as cluster memory and
cpu are sent to the E2B Cloud." The load balancer can be internal, reached by
VPC peering or Private Link. The control plane stays in E2B Cloud. Neither
page names instance types.

### 1.3 The host image and kernel

- **Host OS:** Ubuntu 24.04 everywhere: the old Packer images on GCP and AWS
  (`ubuntu-noble-24.04-amd64-server-*`), and the Embed Terraform default.
  The Embed guide asks for "kernel 6.8 or newer (6.10 or newer on arm64)",
  cgroup v2, `/dev/kvm` and `/dev/net/tun` (`embed/compose/README.md`). The
  old image also installed Docker, Nomad, Consul and `gcsfuse`.
- **Host kernel features E2B depends on:** NBD (one device per running
  sandbox; `NBDS_MAX` defaults to 64), 2 MiB hugepages ("a sandbox reserves
  its whole guest memory in this pool when it starts, idle or not"), and
  userfaultfd with write-protect ("restoring a sandbox needs userfaultfd
  write-protect, which arm64 gained in Linux 6.10").
- **Guest:** `E2B_KERNEL_VERSION=vmlinux-6.1.177_5008931` and
  `E2B_FIRECRACKER_VERSION=v1.17-0.5.0`, a build of E2B's own Firecracker
  fork (`embed/compose/.env`).

### 1.4 How a user reaches a sandbox

**Two endpoints.** The SDK calls the REST API (`https://api.e2b.app`, header
`X-API-Key`) for the lifecycle, and talks to `envd` inside the VM for
commands and files. `docs/research/agent-sandbox-interfaces.md` section 1.1
lists the calls.

**One wildcard edge.** Every sandbox port has its own host name:

```
https://3000-i62mff4ahtrdfdkyn2esc.e2b.app      # port 3000 of sandbox i62mff4ahtrdfdkyn2esc
https://49983-i62mff4ahtrdfdkyn2esc.e2b.app     # envd
```

`packages/shared/pkg/proxy/host.go` parses `<port>-<sandboxID>.<domain>`;
for an IP address or `sandbox.<domain>` it reads routing headers instead. The
`client-proxy` service looks the sandbox up in Redis, forwards to the node's
orchestrator proxy on port 5007, and that proxy forwards to the sandbox's
slot address. If the sandbox is paused, client-proxy asks the API to resume
it: "paused sandboxes wake transparently on traffic"
(`docs/ARCHITECTURE.md`, "Client proxy").

TLS ends at the edge. In the old GCP iac, a Google Certificate Manager
certificate for `[var.domain_name, "*.${var.domain_name}"]` sits on a Google
load balancer, and Cloudflare holds the DNS records
(`iac/provider-gcp/nomad-cluster/network/main.tf`, old iac). From the edge
inward the hops are plain HTTP; `envd` "speaks plaintext"
(`packages/shared/pkg/proxy/ingress.go`). So E2B, and the cloud's load
balancer, see every request to a sandbox in clear text.

**Tokens.**

- `envd` checks an `X-Access-Token` header. The orchestrator delivers the
  token, through Firecracker's MMDS and the `/init` call, after boot or resume
  (`docs/ARCHITECTURE.md`, "Envd"). Since SDK 2.0.0 every sandbox has one; the
  SDK option `secure` is now "accepted for backward compatibility and
  ignored" (`packages/js-sdk/src/sandbox/sandboxApi.ts` in `e2b-dev/E2B`).
  Before that, "anyone with a sandbox ID can access the controller APIs and
  control the sandbox" (secured access docs).
- Other ports are open unless the sandbox was created with
  `allowPublicTraffic: false`. The OpenAPI text says: "When omitted or null on
  create, the project's default applies, which is true unless the project
  changed it" (`spec/openapi.yml`). With it off, a client must send
  `e2b-traffic-access-token`; the edge compares it in constant time and
  removes the header before forwarding:

  ```go
  // packages/shared/pkg/proxy/ingress.go, ResolveIngress
  if token := config.GetTrafficAccessToken(); !envd && token != "" {
      supplied := r.Header.Get(trafficAccessTokenHeader)
      ...
      if subtle.ConstantTimeCompare([]byte(supplied), []byte(token)) != 1 {
          return nil, NewErrInvalidTrafficAccessToken(id, trafficAccessTokenHeader)
      }
      r.Header.Del(trafficAccessTokenHeader)
  }
  ```

- `envd`'s control routes (`/init`, `/upgrade`, the freeze and thaw hooks)
  share port 49983 with the public API. The edge refuses them by path, from a
  list generated from `x-internal: true` in the spec. The architecture note
  warns that a new control route not marked that way "ships reachable from
  the internet".
- `envd` also forwards services that listen only on loopback to the
  sandbox's network interface, so they become public too. That is on by
  default (`exposeLocalhostPorts`).

**SSH.** There is no SSH service. The docs build a template with
`openssh-server` and `websocat`, and tunnel SSH through a public port:

```bash
# inside the sandbox (the template's start command)
sudo websocat -b --exit-on-eof ws-l:0.0.0.0:8081 tcp:127.0.0.1:22
# on the user's machine
ssh -o 'ProxyCommand=websocat --binary -B 65536 - wss://8081-%h.e2b.app' user@<sandbox-id>
```

(https://docs.e2b.dev/sandbox/ssh-access). Port 8081 is then reachable by
anyone who knows the sandbox ID, unless public traffic is off; only sshd's
own authentication protects it, and the page does not set any up.

### 1.5 Network isolation

Each sandbox gets a "slot": a network namespace with a veth pair and a TAP
device, a host-side address from `10.11.0.0/16`, NAT, and nftables in the
namespace (`packages/orchestrator/pkg/sandbox/network/slot.go`). Every guest
has the same address, `169.254.0.21`, inside its own namespace.

**The deny list** is one Go slice, used by nftables and by the userspace
proxy:

```go
// packages/shared/pkg/sandbox-network/firewall.go
var DeniedSandboxCIDRs = []string{
	"10.0.0.0/8",     // RFC 1918 private.
	"100.64.0.0/10",  // RFC 6598 CGNAT / shared address space; used by some cloud providers for internal services.
	"127.0.0.0/8",    // RFC 1122 loopback.
	"169.254.0.0/16", // RFC 3927 link-local (incl. cloud metadata 169.254.169.254).
	"172.16.0.0/12",  // RFC 1918 private.
	"192.168.0.0/16", // RFC 1918 private.

	"168.63.129.16/32", // Azure host endpoint: VM agent (WireServer, host plugin), platform DNS, health probes.

	"::1/128",   // RFC 4291 loopback.
	"fc00::/7",  // RFC 4193 unique local.
	"fe80::/10", // RFC 4291 link-local.
}
```

The Azure address is a public address, so a list of private ranges does not
catch it. It was added on 2026-11-22 (commit `0e71c2279`, "fix(network): add
a platform address to the sandbox deny list"), about two months after the
Azure Embed module existed.

**How the rules are built.** Non-TCP traffic is checked by nftables against
the deny set. TCP is redirected to a userspace proxy in the orchestrator, on
three ports: 5016 reads the HTTP `Host`, 5017 reads the TLS SNI, and 5018
checks only the address "to avoid protocol detection blocking on
server-first protocols like SSH" (`network/pool.go`). Domain rules exist only
for ports 80 and 443.

**A fixed bug worth learning from.** Before commit `558437e92`
("fix: tcp firewall hostname spoof", 2025-12-29), a connection whose SNI or
Host matched an allowed domain was dialed without checking where the name
pointed. Now the proxy dials the name itself and checks the resolved address
after DNS and before `connect()`:

```go
// packages/orchestrator/pkg/tcpfirewall/handlers.go (as added in 558437e92)
// This prevents DNS spoofing attacks where the sandbox modifies /etc/hosts to redirect
// an allowed domain to an arbitrary IP. ...
ControlContext: func(_ context.Context, _, address string, _ syscall.RawConn) error {
    ...
    if isIPInAlwaysDeniedCIDRs(resolvedIP) {
        return fmt.Errorf("hostname resolved to internal IP %s", resolvedIP)
    }
```

No advisory was published for this.

**An operator switch can open the metadata server.** `ALLOW_SANDBOX_INTERNAL_CIDRS`
exempts ranges for every sandbox on a node, and the comment warns: "A wide
prefix such as 0.0.0.0/0, a link-local prefix or 100.64.0.0/10 also opens
cloud metadata endpoints such as 169.254.169.254" (`network/pool.go`).

**The second layer for the host's own metadata.** On AWS, Embed sets IMDSv2
with a hop limit of 1. Inside a guest, `169.254.169.254` is answered by
Firecracker's MMDS, not by AWS. On GCP there is no such second layer; the
nftables deny set is the only control.

**DNS.** Sandboxes use `DefaultNameserver = "8.8.8.8"`
(`sandbox-network/firewall.go`). The AWS README lists "DNS to 8.8.8.8 for the
sandboxes" as a needed egress. So sandbox DNS never goes to the cloud's own
resolver.

**Process isolation.** Firecracker is not started through the jailer:

```go
// packages/orchestrator/pkg/sandbox/fc/process.go
cmd := exec.CommandContext(execCtx, "unshare", "-m", "--", "bash", "-c", startScript.Value)
```

and the start script ends with
`ip netns exec {{ .NamespaceID }} {{ .FirecrackerPath }} --api-sock ...`
(`fc/script_builder.go`). The orchestrator runs as root, so Firecracker runs
as root in its own mount and network namespace, with Firecracker's built-in
seccomp filters but no uid of its own and no chroot. No file in
`packages/orchestrator` mentions the jailer.

### 1.6 Storage, snapshots, pause and resume

- **Templates are pre-booted snapshots.** "Templates are pre-booted VMs
  (memory, disk, and machine state) stored in object storage. 'Creating' a
  sandbox means restoring one, not booting a kernel" (`README.md`).
- **Object storage layout:** `{buildID}/memfile`, `{buildID}/rootfs.ext4`,
  `{buildID}/snapfile`, `{buildID}/metadata.json` and `.header` index files,
  on GCS or S3 (`docs/ARCHITECTURE.md`, "Data stores"). A paused sandbox has
  "the same artifact shape" as a template: a new build stored as diffs.
- **Lazy restore:** "a userfaultfd handler serves page faults directly from
  the template's memfile, so only touched pages are read". The root file
  system is a read-only image with a per-sandbox copy-on-write layer, served
  to Firecracker as an NBD device by the orchestrator itself.
- **Pause** "diffs memory and disk against the template and ships the diff to
  object storage. Resume prefers the node that still has it cached"
  (`README.md`). The docs give "approximately 4 seconds per 1 GiB of RAM" to
  pause and "approximately 1 second" to resume, and "paused sandboxes are
  kept **indefinitely**; there is no default time-to-live" (persistence docs).
- **Lifetime caps:** 24 hours of continuous run on Pro and 1 hour on Hobby;
  pause and resume reset the count. The default timeout action is kill.

So on E2B Cloud, a paused sandbox's memory, with whatever secrets it held, is
a file in E2B's Google Cloud Storage, under Google's default encryption.

### 1.7 Security and privacy claims, and incidents

Claims (marketing claims unless a document is linked):

- "SOC 2 Type II report available from the trust center at
  https://trust.e2b.dev." The report is under NDA. "HIPAA BAA and the
  subprocessor list are available on request" (https://e2b.dev/enterprise).
- Encryption: "TLS in transit", and at rest "under Google Cloud's default
  encryption on E2B Cloud" or "under the customer's own controls on BYOC".
- Secrets: "No API response, log, or sandbox holds them." The README says
  secrets are "metadata-only on the control plane: no value ever crosses the
  API, a log, or a span".
- BYOC: "Sandbox traffic goes from the client to the VPC, never through E2B
  Cloud"; "Aggregate CPU and memory metrics and control-plane API traffic
  reach E2B". E2B still operates the cluster in that account.
- Not found on any page: which E2B staff can read sandbox data, files or
  memory images, and a data retention period for E2B Cloud.

Incidents and advisories:

- The GitHub security advisory lists of `e2b-dev/infra` and `e2b-dev/E2B`
  are empty.
- Two fixes in the code are security fixes without an advisory: the hostname
  dial bug above (`558437e92`, 2025-12-29) and the late Azure address
  (`0e71c2279`, 2026-11-22).
- The SDK 2.0.0 change from "anyone with a sandbox ID" to a token for
  `envd` (already in `similar-projects.md` section 4.2).

### 1.8 What fenice can copy, and what it does differently on purpose

| E2B | fenice | Copy? |
|---|---|---|
| Nested KVM on GCP for the whole cloud product | Nested is one of the targets | Yes: proof that nested works at scale. The threat model changes (`nested-virtualization.md`) |
| One cloud flag per provider: `enable_nested_virtualization`, `cpu_options.nested_virtualization`, or `.metal` | One board folder per machine (decision 4) | Yes: a cloud board needs these flags, and a check at boot that `/dev/kvm` exists |
| A hard-coded deny list with cloud platform addresses | nftables drops private, link-local, CGNAT and multicast (decision 9) | Yes: add the per-cloud addresses and test them per cloud |
| Dial the allowed name, then check the resolved address | Egress allowlist (#119) | Yes: the same check belongs in fenice's allowlist proxy |
| Sandbox DNS to 8.8.8.8, not the cloud resolver | dnsmasq on the gateway | Yes for the upstream; keep dnsmasq for the log |
| IMDSv2, hop limit 1 on AWS | (not planned) | Yes, as a second layer |
| Secrets in user data | Enrollment with pinned keys from the Mac | No: never put a secret in user data |
| TLS ends at a shared edge; ports public by default | `ssh` end to end, pinned host key; no public ports | No |
| Firecracker as root, no jailer | Jailer, one uid per VM (ADR 0015) | No |
| userfaultfd lazy restore, memory in object storage | userfaultfd off; restic-encrypted backups | No (see lesson 8) |
| 1 to 24 hour lifetimes, kill by default | Long-lived VMs | No |
| Ubuntu host with Docker, SSM or IAP for admin | No shell, no SSH on the Host | No: fenice needs another way to debug a cloud Host (lesson 10) |

---

## 2. Fly.io Machines and Sprites

**Hosts.** "Our own hardware deployed in secure data centers like Equinix",
with Firecracker for compute
([Security at Fly.io](https://docs.fly.io/security/security-at-fly-io)). So
bare metal, not a public cloud. Sprites "run on top of Fly Machines"
([Design and Implementation of Sprites](https://fly.io/blog/design-and-implementation/)).

**Storage.** "The root of storage is S3-compatible object storage", with "very
hacked-up JuiceFS" and local NVMe as "a read-through cache"; checkpoint and
restore "merely shuffle metadata around" (same post).

**Access.** `sprite console` is "Interactive shell (like SSH)";
`sprite proxy 5432` forwards a port to `localhost`. Each Sprite has
`https://<name>-<org-id>.sprites.app`, and "A Sprite URL is private by
default": only members of the org, by browser login or an org token.
`sprite url update --auth public` opens it
([networking](https://docs.fly.io/sprites/concepts/networking),
[CLI](https://docs.fly.io/sprites/cli/commands)). Fly Machines use a WireGuard
mesh for private networking (security page). Real SSH is possible by adding a
key with `sprite exec` and connecting through `sprite proxy`.

**Egress and internal networks.** "By default, a Sprite's outbound is
unrestricted." Under a policy, "Private IPs are always blocked", and raw IPs
are blocked unless resolved from an allowed domain. The policy file
`/.sprite/policy/network.json` is read-only inside the Sprite (networking
page). The docs do not mention a metadata server; Fly's own hardware has no
cloud metadata service to block.

**Privacy promise.** SOC 2 Type 2 (report after an NDA); volumes encrypted
with LUKS; staff access through SSO and phishing-resistant 2FA with audits.
No page says whether staff can read a Machine's disk.

## 3. Daytona

**Hosts.** Daytona-managed "Shared Regions" in the US and EU, and since
January 2026 "Custom Regions" with self-hosted runners that connect to
Daytona's control plane
([January 2026 update](https://www.daytona.io/dotfiles/updates/what-s-new-at-daytona-january-2026)).
The provider behind the shared regions is not named. The architecture page
says each sandbox is "an isolated instance with its own Linux namespaces"
and does not name a VM technology
([architecture](https://www.daytona.io/docs/en/architecture)). The core code
has been private since June 2026 (`agent-sandbox-interfaces.md` section 1.2).

**Access.** An SSH gateway with a short token as the user name:

```bash
ssh <token>@ssh.app.daytona.io        # token from createSshAccess(), 60 minutes by default
```

Tokens can be revoked one by one or all at once
([SSH access](https://www.daytona.io/docs/en/ssh-access)). Previews are at
`https://{port}-{sandboxId}.{daytonaProxyDomain}`; for a sandbox that is not
public, the client sends `x-daytona-preview-token`, or uses a signed URL with
the token in the host name ([preview](https://www.daytona.io/docs/en/preview)).

**Metadata blocking and privacy.** Not found in the pages read.

## 4. CodeSandbox (now Together AI)

**Hosts.** Firecracker microVMs since 2021, with memory snapshots and clones
through userfaultfd; "we start and resume 2 million VMs on a weekly basis"
([joining Together AI](https://codesandbox.io/blog/joining-together-ai-introducing-codesandbox-sdk),
[cloning with userfaultfd](https://codesandbox.io/blog/cloning-microvms-using-userfaultfd)).
No source names the hardware or provider. The product is now "Together Code
Sandbox", and Together's docs call the CodeSandbox SDK "legacy"
([Together docs](https://docs.together.ai/docs/together-code-sandbox-legacy)).

**Access, metadata blocking, privacy promise.** Not checked further: the
product is being moved to Together's platform, and nothing found was specific
to deployment.

## 5. Vercel Sandbox

**Hosts.** Firecracker on Vercel's Hive platform: a "Box" is one of "the bare
metal machines that run the virtual machines in Hive"
([Hive deep dive](https://vercel.com/blog/a-deep-dive-into-hive-vercels-builds-infrastructure)).
Pricing is per Vercel region (`iad1`), and Secure Compute peers with "your own
AWS VPC" ([docs](https://vercel.com/docs/vercel-sandbox)), so the hosts are
in AWS. That they are EC2 `.metal` hosts comes only from secondary sources.

**Access.** SDK and `sandbox` CLI with Vercel OIDC or access tokens;
`sandbox exec --sudo <name> -- <command>`. "Exposed ports are accessible via
a public URL, so be mindful of what services you run"
([security model](https://vercel.com/docs/sandbox/concepts/security)).

**Network.** Outbound is open by default; a per-sandbox firewall can restrict
it and inject credentials, decrypting TLS only for domains with such rules,
with "a certificate authority (CA) unique to your sandbox" (security model).
The pages read do not say how the metadata server or Vercel's internal
network is blocked.

**Privacy promise.** "Sandboxes run on Vercel's infrastructure, which
maintains SOC 2 Type II certification. Sandbox snapshots ... are encrypted at
rest." The security page is the only one in this note that names hardware
side channels plainly: two cooperating workloads on one host "can measure
timing variations ... to exchange low-bandwidth signals", and "no
multi-tenant compute platform eliminates them entirely". Vercel runs a public
$1 million escape challenge.

## 6. Modal (briefly)

"Each container runs in its own sandbox, isolated from the host", with gVisor
or microVMs ([security](https://modal.com/docs/guide/security)). The page does
not name the clouds. Privacy promises are the most concrete of this group:
function inputs and outputs deleted "after up to 7 days", logs kept 1 day on
Starter and 30 days on Team, and staff read logs and metadata "only with your
permission, to help troubleshoot an issue". SOC 2 Type II; HIPAA on
Enterprise, with memory snapshots and user code out of scope.

## 7. exe.dev, and other "a VM per developer" products

**exe.dev** is the closest in spirit to fenice: persistent VMs, SSH first.

- **Hosts:** "The public product runs on bare metal hosting providers and we
  rack our own clusters"; one VMM process per VM
  ([llms-full.txt](https://exe.dev/llms-full.txt)). An engineer said the VMM
  is derived from crosvm ([Hacker News](https://news.ycombinator.com/item?id=46397609)).
- **Access:** "The exe.dev API is SSH." `ssh exe.dev new` creates a VM;
  `ssh <vm>.exe.xyz` opens a shell on it; `https://<vm>.exe.xyz/` is proxied
  to the VM. VMs have no public address of their own. "By default, only users
  with access to the VM can access the HTTP proxy."
- **Egress:** "A standalone VM reaches the whole internet by default"; a
  policy `integrations` blocks the public internet but keeps exe.dev's own
  services. Integrations hold secrets the VM "can never read".
- **Privacy:** "We record activity on your account, notably including HTTP
  requests to your VMs." Support access to a VM is opt-in and revocable:

  ```
  grant-support-root <vm-name> on
  grant-support-root <vm-name> off
  ```

  No page says whether staff can read a VM's disk without this.

**Others seen but not studied:** Koyeb Sandboxes ("bare-metal microVMs"),
Blaxel, Northflank (BYOC sandboxes) and many small Firecracker hosts that
write about "bare metal versus nested". None added a deployment or access
pattern that the products above do not show.

## 8. Comparison

| Product | Hosts | Bare metal or nested | Access path | Metadata server blocking | Privacy promise | Self-host option |
|---|---|---|---|---|---|---|
| E2B | Google Cloud (E2B Cloud); AWS, GCP, Azure (BYOC, Embed) | Nested on GCP (old iac: `n1-standard-8` Skylake, `enable-vmx`); nested `m8i` or `.metal` on AWS | REST API with `X-API-Key`; `https://<port>-<id>.<domain>` through a TLS-ending edge; `envd` token; user ports public by default; SSH only tunnelled over WebSocket | Hard-coded deny list with 169.254.0.0/16, 100.64.0.0/10, private ranges and Azure `168.63.129.16`, in nftables and a TCP proxy; IMDSv2 hop limit 1 on AWS Embed; DNS to 8.8.8.8 | SOC 2 Type II (NDA), HIPAA BAA on request, Google default encryption at rest; paused sandboxes kept indefinitely; staff access not stated | Embed (open, one node); BYOC (E2B-operated, many nodes) |
| Fly.io Machines and Sprites | Fly's own hardware in data centers such as Equinix | Bare metal | `sprite console`, `sprite proxy`, private-by-default `*.sprites.app` URL; Fly Machines over WireGuard | No cloud metadata service; Sprite policy blocks private IPs | SOC 2 Type 2 (NDA), LUKS volumes | None |
| Daytona | Daytona regions (US, EU), provider not named; customer runners | Not stated; "Linux namespaces" | SSH gateway with a 60-minute token as user name; `{port}-{id}` previews with `x-daytona-preview-token` | Not found | Not found in the pages read | Custom Regions (Daytona control plane); older AGPL code |
| CodeSandbox / Together | Not stated | Not stated (Firecracker) | SDK; not checked further | Not found | Not checked | None found |
| Vercel Sandbox | AWS regions (Hive) | Bare metal "Boxes" (Vercel); EC2 `.metal` by secondary sources | SDK, `sandbox` CLI; exposed ports public | Not stated | SOC 2 Type II; snapshots encrypted at rest; side channels named | None |
| Modal | Clouds not named | gVisor or microVMs | SDK | Not stated | SOC 2 Type II; input and output 7 days; logs 1 or 30 days; staff only with permission | None |
| exe.dev | Rented bare metal and own racks | Bare metal (crosvm-derived VMM) | `ssh <vm>.exe.xyz` through exe.dev; private-by-default HTTPS proxy | Not stated (no cloud metadata service) | Logs HTTP requests; support root access opt-in | None |

## 9. Lessons for fenice's cloud design

1. **Nested KVM is good enough for a product, so fenice should support both
   nested and bare metal, behind one flag per cloud.** E2B Cloud runs nested
   on GCP, and E2B's Terraform accepts nested `m8i` or `.metal` on AWS
   (sections 1.1, 1.2). A cloud board folder needs the instance flag
   (`enable_nested_virtualization` on GCE, `NestedVirtualization=enabled` on
   EC2) and a boot check that `/dev/kvm` exists, which the health line can
   report. The cost is in `nested-virtualization.md`: the provider joins the
   trusted parties. Hetzner and OVHcloud dedicated servers, like Fly and
   exe.dev, avoid that layer.

2. **Keep one deny list, with each cloud's platform addresses named, and a
   test per cloud.** E2B needed a commit in November 2026 to add Azure's
   `168.63.129.16`, which no private range catches (section 1.5). Before
   fenice calls a cloud "fully supported", its isolation test should try
   that cloud's addresses from inside a VM: at least `169.254.169.254`
   (AWS, GCP, Hetzner Cloud), AWS's `169.254.169.253` (DNS) and
   `169.254.169.123` (time), and the name `metadata.google.internal`. fenice
   already drops all of 169.254.0.0/16 and 100.64.0.0/10 (decision 9), so
   most of this is a test, not a new rule. Azure is out of scope, but the
   lesson is that a cloud can put a platform service on a public address.

3. **Use a DNS upstream for VMs that is not the cloud's resolver.** On GCP
   the resolver of a VM is the metadata server address, `169.254.169.254`
   ([internal DNS](https://docs.cloud.google.com/compute/docs/internal-dns)).
   If dnsmasq on the Host forwards VM queries there, a VM can resolve the
   project's internal names, even if it cannot connect to them. E2B sends
   sandbox DNS straight to `8.8.8.8` (section 1.5). fenice should keep dnsmasq
   for the DNS log and give it a public upstream in a cloud board.

4. **Never put a secret in instance user data or metadata, and turn on IMDSv2
   with hop limit 1 on AWS as a second layer.** E2B's own README says user
   data is readable by anyone with a read-only describe permission and by any
   process on the host (section 1.2). fenice's Host has no secret at first
   boot; enrollment with pinned keys from the Mac should stay the only way a
   Host gets its identity in a cloud too. On AWS, a hop limit of 1 means a
   routed VM, one hop behind the Host, gets no IMDSv2 token even if an
   nftables rule were wrong. GCP has no such second layer, so there the
   nftables test is all.

5. **Keep SSH end to end; do not add a TLS-ending edge.** E2B, Vercel and
   Daytona route users through their own HTTPS edge, where TLS ends and the
   operator sees the traffic; E2B ports are public by default (section 1.4).
   fenice's `ssh fowl` with a pinned host key gives the cloud provider only
   ciphertext. Fly Sprites and exe.dev show the safe default if fenice ever
   adds URLs: private unless the owner opens them.

6. **fenice needs a way to reach the VM network over the internet. This is
   the open design question that the cloud adds.** On the laptop, the Mac
   routes `10.200.0.0/16` through the Host. In a cloud there is no such route.
   The products show three answers: a vendor SSH front door (exe.dev
   `ssh <vm>.exe.xyz`, Daytona `ssh <token>@ssh.app.daytona.io`), a port
   forward through the management channel (`sprite proxy`, `fly proxy`), or a
   WireGuard mesh (Fly). fenice's Host has no SSH, so the first is out unless
   `feniced` grows a forwarder. A WireGuard interface on the Host keeps
   today's routed design and today's `ssh` command unchanged; a forward
   inside the `feniced` TLS channel needs no new port. PLAN.md lists
   "remote access (Tailscale subnet router)" for later; a cloud Host makes it
   a requirement.

7. **Do not trust the cloud firewall alone, and do not trust the Mac's
   address.** E2B Embed relies on a security group for an unauthenticated
   control port (5008) and for plain HTTP, and asks for `client_cidrs`
   (section 1.2). fenice's `feniced` is TLS with pinned keys on every path,
   which is what makes a cloud deployment safe when the Mac's public address
   changes. The cloud firewall should be a second layer: open only the
   `feniced` port and the remote-access port.

8. **Do not copy E2B's memory snapshots in object storage, and keep
   userfaultfd off.** E2B's fast create and resume rest on userfaultfd and on
   memory files in GCS under the provider's default encryption
   (section 1.6). THREAT_MODEL.md holds userfaultfd off, and fenice's VMs are
   long-lived, so a slower resume is acceptable. If fenice ever stores a
   snapshot or a backup off the Host in a cloud, it should go through restic,
   encrypted with a key the cloud never sees, as the NAS backups are now.

9. **Keep VM data on a disk that outlives the Host instance.** E2B Embed loses
   every template when the autoscaling group replaces the instance
   (section 1.2). fenice already separates the Host image from the XFS data
   partition; on AWS and GCP that partition should be its own EBS or
   persistent disk, so a new Host image or a replaced instance finds the VMs.
   On Hetzner and OVHcloud the data is on local NVMe, and only the backups
   survive a dead server, so the backup target (no NAS in a cloud) must be
   decided before those are "fully supported".

10. **A Host with no shell needs another way to be debugged in a cloud.**
    Every E2B option reaches the host with Session Manager, IAP SSH or a
    console shell (section 1.2). fenice will have none of these, by design.
    The serial console (`aws ec2 get-console-output`, GCE's serial port
    output) and `fenice host logs` must then carry everything: the health
    line, the boot log and the update result.

11. **Write the privacy promise down, because fenice can promise more.** The
    products promise SOC 2 reports under NDA and "default encryption"; only
    Modal and exe.dev say when staff may look, and E2B BYOC is operated by
    E2B inside the customer's account (sections 1.7, 6, 7). fenice has no
    operator: no one but the owner holds a key to `feniced`, the Host has no
    login, and backups are encrypted before they leave. What it cannot
    promise, in a cloud, is protection from the provider, which can read VM
    memory (`nested-virtualization.md`). THREAT_MODEL.md should say both.

12. **Keep the jailer.** E2B runs Firecracker as root with only a mount and a
    network namespace (section 1.5). fenice's one uid per VM in a jail
    (ADR 0015) is a real step above the closest product.

### What contradicts the current plan

- PLAN.md section 3: "`feniced` listens on all addresses; nftables lets only
  the Mac reach its port." In a cloud the Mac has no fixed address, so the
  pinned TLS key is the gate and the address filter can only be a coarse
  second layer (lesson 7).
- PLAN.md section 3: "`ssh fowl` ... (route 10.200.0.0/16 via host)". This
  cannot work over the internet without a tunnel (lesson 6). "Access from
  outside the home network" is listed under "Not in version 1"; a cloud Host
  moves it into scope.
- PLAN.md must-have 11: backups "to an append-only server on the NAS". A
  cloud Host has no NAS (lesson 9).
- PLAN.md must-have 6 and decision 11: dnsmasq for the VMs. Its upstream on
  GCP would be the metadata server (lesson 3).
- THREAT_MODEL.md "Out of scope: ... an attacker with long physical access to
  the laptop". In a cloud, the provider has more than that, all the time, and
  must be named as trusted (lesson 11).
- Nothing found contradicts keeping userfaultfd off, the jailer, the deny
  ranges of decision 9, or end-to-end SSH.

## Could not verify

- Which machine types E2B Cloud uses today. The old iac example
  (`n1-standard-8`, Skylake) and one third-party scan agree, but the current
  Kubernetes distribution is not public.
- Whether E2B Cloud has any bare-metal capacity, and which instance types
  BYOC uses on AWS.
- Whether E2B blocks `metadata.google.internal` by name. It does not need to
  while the address range is denied and sandbox DNS goes to 8.8.8.8, but no
  test for the name was found.
- Which E2B staff can access sandbox files or memory images, and E2B Cloud's
  data retention period. The DPA in the trust center was not read (it needs
  an NDA).
- That Vercel Sandbox hosts are EC2 `.metal` instances (secondary sources
  only), and how Vercel blocks the metadata server.
- The hosting provider and isolation technology of Daytona's shared regions
  and of CodeSandbox.
- Whether exe.dev staff can read a VM's disk without `grant-support-root`.
- The third-party claim that E2B production ran Firecracker 1.10.1 in early
  2026. Embed pins E2B's fork `v1.17-0.5.0`.
