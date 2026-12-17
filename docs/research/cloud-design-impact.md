# Which design decisions change in the cloud

Date: 2026-12-17. PLAN.md section 4 (decisions 4, 9, 10, 11, 18, 19, 20, 23,
25, 26, 27, 32), section 2 (the tests), section 9 (milestones 7, 7b, 8),
THREAT_MODEL.md, ADRs 0003, 0006, 0009, 0010, 0013.

## Question

Today fenice targets one laptop on a home LAN, with a NAS for backups and a
Mac on the same LAN. Which decisions in PLAN.md and the ADRs still hold when
the Host is:

- a virtual instance with nested KVM on AWS EC2 or Google Compute Engine, or
- a rented dedicated server at Hetzner or OVHcloud?

For each decision that changes: what it assumes today, what is different on
each provider, and what fenice would have to change. Azure is out of scope
(`docs/research/nested-virtualization.md` explains why).

## How each claim is known

- **[doc]**: read in the provider's own documentation on 2026-12-17. The URL
  is given next to the claim or in "Sources".
- **[code]**: read in this repository at `001224d`, or in the Linux 6.18.67
  tree at `/Users/goose/isolation/_vendor/linux`.
- **[earlier]**: taken from an earlier research note in `docs/research/`,
  named next to the claim. Not checked again.
- **[third party]**: from a blog, forum or mailing list, not from the
  provider. Treat as likely, not as known.
- **[dig]**: a DNS lookup run on 2026-12-17 from the Mac.
- Nothing was run on a cloud. No account was created and no cloud API was
  called. Every cloud behavior below is from documentation.

## Result

- **The DHCP client refuses Google's lease today.** Compute Engine gives a
  Linux instance a `/32` address [doc], and `internal/boot/dhcp.go` line 262
  refuses every `/32` lease [code]. So a fenice Host on Google Cloud gets no
  address. Two ways out: accept a `/32` with an on-link route to the router
  (what systemd-networkd does), or create the subnet with
  `--resolve-subnet-mask`, which makes DHCP give the subnet's mask [doc].
- **The DHCP client does not ask for the MTU.** Google's default VPC MTU is
  1460, and Google sends it in DHCP option 26 [doc]. fenice requests only
  options 1, 3, 6 and 51 [code], so its uplink stays at 1500 and large
  packets are lost. AWS allows 1500 everywhere [doc], so AWS works as is.
- **fenice's VM prefix can collide with a cloud network.** Google's
  auto-mode subnet for `europe-west9` (Paris) is `10.200.0.0/20` [doc],
  inside fenice's `10.200.0.0/16`. Since PR #321 the Host refuses such a
  lease. AWS's default VPC (`172.31.0.0/16`) does not collide.
- **The hardware watchdog of decision 20 does not exist on AWS or Google**
  [earlier, nested-virtualization.md]. On AWS, a CloudWatch alarm on
  `StatusCheckFailed_Instance` can reboot a Host whose network stops
  answering ARP, and it needs no credential on any machine of ours [doc].
  On Google, no equivalent for one instance was found. Inside the Host,
  `softdog`, `softlockup_panic=1` and the buddy hard-lockup detector turn
  most hangs into the panic that decision 20 already handles.
- **`BootNext` is not proven on any cloud.** AWS keeps non-volatile UEFI
  variables across reboot and stop/start for instances launched after
  2022-05-11 [doc]. Whether AWS's or Google's firmware honors `BootNext` was
  not found in any documentation. This must be tested before the disk
  layout of milestone 7 is fixed.
- **The link-local drop already covers both metadata servers** (AWS
  `169.254.169.254`, Google `169.254.169.254`), and IPv6 off covers
  `fd00:ec2::254` and `fd20:ce::254`. Two outer layers should be added: on
  AWS turn the metadata service off or require IMDSv2 with hop limit 1; on
  Google create the instance with no service account, because its metadata
  server hands out access tokens to any process that can reach it [doc].
- **The Mac is not on the LAN, so decision 10 (a route on the Mac) and the
  "only the Mac's address" rule of decision 19 do not work.** A WireGuard
  tunnel ending in the Host replaces both. PLAN lists remote access as
  "later"; on a cloud it is required from the first day.
- **Backups need a new target, and the append-only rule needs a new
  form.** restic must delete its own lock files, so an object store cannot
  simply refuse deletes [third party]. The form that works: a versioned
  bucket, a Host key that cannot delete old versions, and prune from the
  Mac with a second key.
- **Rescue needs no USB stick but a different path on each provider:**
  attach the disk to a helper instance (AWS, Google), or the provider's
  network-booted rescue system and KVM console (Hetzner, OVH). On all four,
  whoever holds the provider account can read every VM disk, because there
  is no disk encryption in v1.
- **Dedicated servers keep the side-channel controls; cloud instances do
  not.** Many Hetzner and OVH servers are AMD, and the Host kernel has
  `# CONFIG_KVM_AMD is not set` (`os/kernel/rules.txt` line 91) [code]. So
  either fenice supports only Intel dedicated servers, or AMD support
  becomes a decision with its own threat model rows.

## 1. Update rollback (decision 20)

**What it assumes.** Two EFI partitions, one per Slot. The new Slot boots
once through `BootNext`. The Mac must run `fenice host confirm` within 10
minutes, or the Host reboots into the old Slot. A panic reboots after 10 s
(`CONFIG_PANIC_TIMEOUT=10`, `os/kernel/hardening.config` line 70). A
hardware watchdog catches a hang ("where it works"). Milestone 1b tests
`BootNext` and `iTCO_wdt` on the Dell.

**AWS.**

- UEFI variables: "For instances that are launched on or after May 11,
  2022, UEFI variables that are marked as non-volatile are persisted on
  reboot and stop/start." Bare metal instances do not keep them across
  stop/start [doc, uefi-variables]. `BootNext` is a non-volatile variable,
  so it is stored. That the firmware acts on it is not documented.
- No virtual watchdog device [earlier].
- The instance status check sends ARP requests to the network interface
  every minute [doc, status checks]. A CloudWatch alarm on
  `StatusCheckFailed_Instance` can take the action "Reboot this instance".
  AWS recommends three periods of one minute [doc, alarm actions]. The
  alarm uses the service-linked role `AWSServiceRoleForCloudWatchEvents`,
  so no key sits on the Host or the Mac after setup.
- This catches a dead kernel, a dead network driver and an exhausted
  memory. It does not catch a live kernel where `feniced` hangs, because
  the kernel still answers ARP.

**Google Cloud.**

- Whether non-volatile UEFI variables written by the guest survive a reset
  or a stop/start was not found in Google's documentation.
- No virtual watchdog device [earlier].
- No per-instance "reboot when unhealthy" action was found. Managed
  instance groups can recreate an instance after a failed health check;
  whether that keeps the boot disk was not checked.
- Serial port output is readable through the API, so the Health line can
  be read without a network path to the Host.

**Hetzner and OVH.** Real hardware, so a chipset watchdog (`iTCO_wdt` on
Intel, `sp5100_tco` on AMD) or an IPMI watchdog may exist. The Rescue image
probe must find it, as on the laptop. Both providers have an API that
power-cycles the server:

- Hetzner Robot: `POST /reset/{server-number}` [doc, Robot webservice]. A
  webservice user is valid for the whole Robot account and has no read-only
  or per-server role [third party]. Such a credential can order and cancel
  servers, so only the Mac should hold it.
- OVH: an API token can be limited to one method and path, such as
  `POST /dedicated/server/ns123.ip-1-2-3.eu/reboot` [doc, OVH token rules].

**Can the Host get itself out of a hang without a hardware watchdog?**
Mostly, with three kernel features that work in a VM:

| Hang | What catches it | Option |
|---|---|---|
| A kernel thread loops with preemption off | Soft-lockup detector, then panic, then `panic=10` | `kernel.softlockup_panic=1` (`Documentation/admin-guide/sysctl/kernel.rst` line 1425) |
| A CPU loops with interrupts off | Hard-lockup detector. The "buddy" detector uses another CPU's timer and needs no perf NMI, so it should also work under nested KVM | `CONFIG_HARDLOCKUP_DETECTOR` with `HARDLOCKUP_DETECTOR_BUDDY` (`lib/Kconfig.debug` line 1143); it `depends on DEBUG_KERNEL` |
| PID 1 or `feniced` stops making progress | `softdog`: fenice-init opens `/dev/watchdog` and feeds it only while its own checks pass | `CONFIG_SOFT_WATCHDOG=y`. Its Kconfig says it "will fail to reboot your system from some situations that the hardware watchdog will recover from" (`drivers/watchdog/Kconfig` line 152) |
| The whole VM is frozen by the outer hypervisor | Nothing inside. AWS status check plus a reboot alarm; on Google, nothing found | Cloud setup, not image |

Each of these is a hardening item under ADR 0011 and needs a Proof. Example:
the proof for `softlockup_panic` reads `/proc/sys/kernel/softlockup_panic`
and wants `1`; a real soft lockup cannot be tried on every boot.

**Could the cloud API be the watchdog?** Yes, but only from outside the
Host. The Host cannot hold the key that resets itself: a hung Host cannot
use it, and a VM that escapes would get it. Three holders are possible:

1. No one: the AWS alarm above. Best where it exists.
2. The Mac: `fenice host reset` calls the provider API. Works only while
   the Mac is on, which is also true of `fenice host confirm`.
3. A small scheduled function at the provider (AWS Lambda, Google Cloud
   Run job) that probes the Host and resets it, with a role that allows only
   the reset of this one instance. Example AWS policy for that role:

   ```json
   {"Effect": "Allow",
    "Action": "ec2:RebootInstances",
    "Resource": "arn:aws:ec2:eu-central-1:111122223333:instance/i-0abc123"}
   ```

**What changes.**

- Decision 20's ADR (milestone 1b) must not depend on a hardware watchdog.
  It should name the chain: panic, soft-lockup panic, hard-lockup panic,
  `softdog`, then the provider's reset.
- `BootNext` must be tested on AWS and Google before the milestone 7 disk
  layout is fixed. If a cloud ignores it, a design that does not need UEFI
  variables is the fallback: a small loader at the removable-media path
  `\EFI\BOOT\BOOTX64.EFI` that counts tries in file names on the EFI
  partition, as systemd-boot's Automatic Boot Assessment does
  (https://systemd.io/AUTOMATIC_BOOT_ASSESSMENT/). That adds a program to
  the boot chain, which ADR 0003 avoided.
- The 10-minute confirm window holds. It needs the Mac to reach the Host
  over the tunnel of section 6.

## 2. Network (decision 9, decision 11, ADR 0013, the DHCP client)

**What it assumes.** One uplink, found by name pattern and carrier. DHCP
from a home router gives a subnet such as a `/24` and a router on it.
`internal/vmnet` keeps `10.200.0.0/16` (VMs) and `10.201.0.0/16` (veth
links). IPv6 is off on the whole Host. VMs may not reach any private,
link-local, CGNAT or multicast address. The VMs' DNS goes to a public
resolver from the Site config.

### 2.1 The lease

| | AWS | Google Cloud | Hetzner dedicated | OVH dedicated |
|---|---|---|---|---|
| Address by DHCP | Yes, with the subnet's mask | Yes, but a `/32` mask by default [doc, instance netmasks] | Not stated by Hetzner; installs use a static `/32` [doc] | Not found for the main IP |
| Router | On the subnet | Outside the `/32` | "first usable address" of the server's subnet, reached point-to-point [doc] | Often `x.y.z.254`, or `100.64.0.1` on HG and Scale [doc] |
| What fenice does today | Works | Refuses the lease (`dhcp.go` line 262) | No DHCP path for a static address | Unknown |

Google's page says: "Linux: instances are configured with a /32 netmask",
and the netmask of the subnet only "if set" with `--resolve-subnet-mask` on
the subnet (GA on 2026-07-30) [doc]. Hetzner says its "infrastructure
rejects any Ethernet packets that are not addressed to the gateway"
[doc, systemd-networkd page], so a `/32` with an on-link gateway is the
right setup there too.

**What changes.** Two small changes in `internal/boot`:

1. Accept a `/32` lease when the router is outside it, and add a link-scope
   route to the router before the default route, as systemd-networkd does
   [third party, systemd-devel patch]. The overlap check stays: it now
   checks the `/32` and the router address. The routes the Host needs:

   ```
   ip route add 10.156.0.1 dev eth0 scope link
   ip route add default via 10.156.0.1 dev eth0
   ```

2. A static uplink from the Site config (address, `/32`, gateway), for
   Hetzner and OVH, where DHCP is not documented. Example Site config:

   ```toml
   [uplink]
   address = "203.0.113.10/32"
   gateway = "203.0.113.1"
   ```

   The same checks apply as to a lease: no overlap with `internal/vmnet`.

### 2.2 MTU

- AWS: every instance type supports 1500. Jumbo frames (9001) work only
  inside the VPC; "an internet gateway in your VPC will forward packets up
  to 1500 bytes only" [doc, network_mtu]. fenice needs only 1500.
- Google: the VPC default is 1460; any value from 1300 to 8896 is allowed;
  "custom guest OS images" must accept option 26 or set the MTU themselves
  [doc, vpc/mtu].
- Hetzner and OVH: 1500 (not checked; it is the Ethernet default).

The VMs' TAPs use 1500. With a 1460 uplink, a VM's 1500-byte packet with
the DF bit needs an ICMP "fragmentation needed" from the Host. That ICMP
comes from the root namespace's own output, which ADR 0013 never sends
toward a VM, so Path MTU Discovery would fail silently.

**What changes.** The simplest choice: create the Google VPC with MTU 1500
(allowed by the range above), and document it as a requirement. As a second
layer, clamp TCP MSS in the forward chain:

```
table inet fenice {
    chain forward {
        tcp flags syn tcp option maxseg size set rt mtu
    }
}
```

and read option 26 in the DHCP client, setting the uplink MTU from it.

### 2.3 The VM prefixes against cloud ranges

- AWS default VPC: `172.31.0.0/16` (https://docs.aws.amazon.com/vpc/latest/userguide/default-vpc.html).
  No overlap.
- Google auto mode: all subnets "fit inside the `10.128.0.0/9` CIDR block",
  and `europe-west9` is `10.200.0.0/20` [doc, vpc/subnets]. A Host in an
  auto-mode VPC in Paris gets a lease inside `10.200.0.0/16` and refuses it
  (PR #321). Every other region's auto subnet is outside both fenice
  prefixes.
- Hetzner and OVH: public addresses on the uplink, no overlap. A Hetzner
  vSwitch or OVH vRack uses private ranges that the user chooses.

**What changes.** Document "use a custom-mode VPC" for Google. Separately,
decide before milestone 3 whether the VM prefixes stay fixed. They appear in
the API's Status (VM addresses), in the Mac's SSH config, in WireGuard's
`AllowedIPs` (section 6) and in the nftables ruleset. A Site config value
is cheap now and costly after milestone 4.

### 2.4 Link-local services and the metadata servers

| Service | AWS | Google | Covered today by |
|---|---|---|---|
| Metadata | `169.254.169.254`, `fd00:ec2::254` [doc] | `169.254.169.254`, `fd20:ce::254` [doc] | The link-local drop; IPv6 off |
| Time | `169.254.169.123`, `fd00:ec2::123` [doc] | `metadata.google.internal` [doc] | Same |
| DNS | Route 53 Resolver at `169.254.169.253` and the VPC base plus 2 (not read here) | `169.254.169.254` (from DHCP; not read here) | Link-local drop, private drop |

On Google, "instances receive ARP replies for ... Link local range
(169.254.0.0/16)" [doc, instance netmasks]. Every link-local address
answers, so the drop must cover the whole `/16`, which it does.

The Google metadata server answers any request that carries
`Metadata-Flavor: Google`, and rejects requests that carry
`X-Forwarded-For` [doc, querying-metadata]. That header check stops a
confused proxy, not a hostile VM behind NAT. It serves
`/computeMetadata/v1/instance/service-accounts/default/token`. So the only
thing between a VM and the instance's cloud credentials is fenice's drop
rule.

**What changes.** Two outer layers, set when the instance is created, and
written in the setup guide:

- AWS: turn the metadata service off (`--http-endpoint disabled`), or
  require IMDSv2 (`--http-tokens required`) with
  `--http-put-response-hop-limit 1` [doc, configuring-IMDS]. A VM's packet
  crosses two forward hops in fenice (VM namespace, then root namespace),
  so a token reply with hop limit 1 never reaches it. Turning the metadata
  service off does not touch the Time Sync Service, which is a different
  address.
- Google: create the instance with no service account
  (`gcloud compute instances create ... --no-service-account --no-scopes`;
  the flags are from the gcloud reference, the default account is attached
  when they are missing; not read on a Google page today).
- A Proof-like test in milestone 2 or 3, run in the cloud setup check:
  from inside a VM, `curl -m 2 http://169.254.169.254/` must time out.

### 2.5 IPv4, IPv6 and the cost of a public address

- AWS charges $0.005 per hour for every public IPv4 address, in use or idle
  [doc, vpc/pricing], about $3.65 for 730 hours. Google's price was not
  read. Hetzner and OVH include one IPv4 with the server (not checked for
  2026 models).
- An IPv6-only Host does not work for v1: the Host has IPv6 off on its
  command line, and the VMs need IPv4 anyway. `github.com` and
  `api.github.com` have no AAAA record [dig]. NAT64 at AWS needs a NAT
  gateway, which costs more than the address.
- A public IPv4 address on the Host is the cheapest design. It must answer
  nothing except the tunnel of section 6.

### 2.6 Dedicated servers: MAC filtering and additional IPs

- Hetzner: a bridged VM needs a virtual MAC per address, set in Robot;
  subnets are always routed [doc, additional IPs]. Hetzner drops Ethernet
  frames not addressed to the gateway [doc].
- OVH: bridged Additional IPs need a virtual MAC from the control panel;
  they use a `/32` with a route to the gateway [doc, OVH bridging].

fenice routes and NATs every VM behind the Host's one MAC and one address,
so MAC filtering needs no change. Additional IPs are not needed in v1.

### 2.7 The public DNS resolver (ADR 0013)

Holds on all four. `feniced` refuses a private, link-local or CGNAT
resolver, so the cloud's own resolvers (`169.254.169.253`,
`169.254.169.254`) are refused for VMs, and a public one such as
`1.1.1.1` is used. Hetzner's resolvers (`185.12.64.1`, `185.12.64.2`
[doc, NetworkManager page]) are public addresses and would be allowed.
The Host itself may still use the link-local resolver from DHCP for its own
SNTP lookups.

### 2.8 Open egress on rented machines (decision 12)

On a home LAN a hostile VM's traffic comes from the owner's address. On a
rented server it comes from the provider's address, under the provider's
terms. Hetzner's terms forbid "the scanning of foreign networks or foreign
IP addresses" (https://www.hetzner.com/legal/dedicated-server/), and its
system policies allow it to "suspend access to all of our products"
(https://www.hetzner.com/legal/system-policies/). So one VM can get every
server of the account cut off. `egress: allowlist` (milestone 3b) and the
connection log matter more here than at home.

## 3. Clock (decision 25)

**What it assumes.** The clock floor is applied first. Then fenice-init
queries `time.cloudflare.com` (`internal/boot/clock.go` line 28) over plain
SNTP, takes the median of up to three replies, and never marks the clock as
synchronized.

**What is different.**

- AWS: an NTP source at `169.254.169.123` (and `fd00:ec2::123` on Nitro),
  for every instance. It "offers a leap smearing view of the UTC timescale,
  while the PHC does not smear time". Link-local services share a limit of
  1024 packets per second [doc, configure-ec2-ntp]. A PTP hardware clock
  needs a precision-time placement group and the ENA driver's PHC part,
  which is in Linux 6.18.67 (`drivers/net/ethernet/amazon/ena/ena_phc.c`)
  [code].
- Google: "configure your compute instances to use a single NTP server, the
  internal NTP server provided by Google" (`metadata.google.internal`). It
  smears a leap second over 24 hours, and Google warns that mixing it with
  an outside source "can cause unpredictable changes in the system time"
  [doc, configure-ntp].
- Hetzner and OVH: no provider source checked. Internet SNTP as today.

**What it means for security.** The cloud's link-local time source is
reached without crossing the internet. Its only on-path party is the
provider, which already can read every VM's memory. So on a cloud it is a
better source than unauthenticated SNTP over the internet, and the clock
floor still guards the lower bound.

**What changes.**

- The list of time servers becomes a Board or Site config value, not a
  constant: `169.254.169.123` on AWS, `169.254.169.254` on Google,
  `time.cloudflare.com` elsewhere. Do not mix a smearing and a non-smearing
  source in one median.
- The Host may reach link-local; VMs may not. The drop is on the forward
  path, and the Host's own query leaves through the root namespace's output
  path, so nothing in ADR 0013 changes. A test: from a VM,
  `169.254.169.123:123` must not answer.
- "Never mark the clock synchronized" can stay as it is in v1.

## 4. Disks and storage (decision 10, `docs/research/xfs-reflinks-and-mac-routing.md`)

**What it assumes.** One local NVMe, an XFS data partition with reflinks,
the Host runs `FITRIM` on a schedule instead of the `discard` mount option,
Firecracker with `"discard": true`, a free-space floor.

**Network block storage (EBS, Persistent Disk, Hyperdisk).** XFS sees a
normal NVMe or SCSI block device, so reflinks work the same; they are a
file system feature, not a device feature.

- TRIM on EBS: "Amazon EBS supports TRIM on all volume types", only on
  Nitro instances. It is off by default on `gp3` and on by default on the
  new `gp3a`; turning it on (`TrimOnAttach`) takes effect only at the next
  attach, so for a root volume after a stop. AWS recommends periodic TRIM
  over the `discard` mount option, because TRIM "use[s] your volume's
  provisioned IOPS" [doc, ebs-trim]. That matches the XFS note's choice
  of a scheduled `FITRIM`. Trimmed blocks are left out of later snapshots.
- Google recommends mounting with `-o discard` [doc, format-mount-disk-linux].
  Billing is by provisioned size there, so TRIM saves nothing on the bill.
- IOPS and throughput are limits of the volume, shared by every VM. A
  fuzzing VM can starve the others' disks. Not measured; the per-VM
  Firecracker rate limiter on the block device is the tool if needed.

**Local NVMe.** AWS instance store and Google Local SSD are lost on stop.
Google: "Compute Engine discards the data of any Local SSD disks attached to
the instance by default", but data survives live migration [doc, local-ssd].
So the data partition must be on network storage. Local NVMe could hold
only things that are safe to lose, which in fenice is nothing (the Host
already runs from RAM).

**Growing a disk.** Both clouds grow a volume while it is attached. The Host
then has to move the GPT backup header, grow the data partition, and grow
XFS with the `XFS_IOC_FSGROWFSDATA` ioctl (`fs/xfs/libxfs/xfs_fs.h` line
1059) [code]. All three can be done in pure Go in `feniced`; there is no
`xfs_growfs` on the Host. XFS cannot shrink.

**Snapshots.** An EBS or Google snapshot of the whole data disk is a
crash-consistent copy of every VM at once. It is a useful extra layer, but
anyone with the cloud account can read or delete it, and it holds every VM
disk unencrypted (no disk encryption in v1). It does not replace restic.

**Dedicated servers.** Hetzner and OVH servers usually come with two disks
(not checked per model). fenice has no software RAID. One disk failure loses
the data partition; the restic backup is then the only copy. Either accept
that and restore, or add RAID 1 (`CONFIG_MD_RAID1`), which is a new
decision.

**What changes.** Data partition on network storage on clouds (EBS `gp3`
with TRIM on, or a Persistent Disk or Hyperdisk), never on local NVMe.
`feniced` grows the partition and XFS. The scheduled `FITRIM` holds.

## 5. Backups (decision 18, milestone 6)

**What it assumes.** restic to `rest-server --append-only --private-repos
--tls` on the NAS. The Host can add backups but not delete them. Prune runs
only on the NAS.

**What is different.** There is no NAS. The targets are S3, Google Cloud
Storage, a Hetzner Storage Box, or OVH Object Storage.

- restic needs to delete its own lock files in `locks/`. A key that cannot
  delete at all leaves stale locks. The common answer is to deny delete on
  `data/`, `index/`, `snapshots/` and `keys/` only, and to turn bucket
  versioning on, because `PutObject` can overwrite a file
  [third party, restic forum].
- S3: the same key may `DeleteObject` (which only adds a delete marker in a
  versioned bucket) but not `DeleteObjectVersion`. A lifecycle rule removes
  old versions after, for example, 30 days. Object Lock in governance mode
  is a stronger form [third party].
- Google Cloud Storage: soft delete is on by default for new buckets, with
  7 days of retention [doc, soft-delete]. That is a short window; a longer
  retention or object versioning is needed for the same protection as the
  NAS.
- Hetzner Storage Box: SFTP, SCP, SMB, WebDAV and others; sub-accounts see
  only their own folder; a folder can be set read-only for a sub-account;
  automatic snapshots, 10 to 40 slots by size [doc, storage-box]. No
  append-only mode is documented. The snapshots, which the Host's
  sub-account cannot reach (not verified), are the protection.
- OVH Object Storage: S3 API. Its Object Lock support was not checked.
- Running `rest-server --append-only` or `rclone serve restic --append-only`
  on the Host does not help: the Host would then hold the storage key.

**Credentials.** Example S3 policy for the Host's key, scoped to one bucket:

```json
{"Statement": [
  {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:DeleteObject"],
   "Resource": ["arn:aws:s3:::fenice-backup-1", "arn:aws:s3:::fenice-backup-1/*"]},
  {"Effect": "Deny", "Action": "s3:DeleteObject",
   "Resource": ["arn:aws:s3:::fenice-backup-1/data/*", "arn:aws:s3:::fenice-backup-1/index/*",
                "arn:aws:s3:::fenice-backup-1/snapshots/*", "arn:aws:s3:::fenice-backup-1/keys/*"]},
  {"Effect": "Deny", "Action": ["s3:DeleteObjectVersion", "s3:PutLifecycleConfiguration",
                                "s3:PutBucketVersioning"], "Resource": "*"}]}
```

On AWS the Host could instead get short-lived keys from an instance role,
but that needs the metadata service on, which section 2.4 turns off. A
static scoped key on the data partition is simpler and keeps the metadata
service off.

**Client-side encryption** holds: restic encrypts before upload, and the
password is made on the Mac (decision 18). The provider sees sizes and
times only.

**Offsite.** On a cloud the backup is naturally "offsite" from the Host,
but it is with the same provider unless chosen otherwise. A bucket in
another account (or another provider) keeps the backups safe when the
Host's provider account is taken over.

**What changes.** Decision 18 becomes "restic to an object store with
versioning; the Host's key cannot remove old versions; prune runs only from
the Mac with a second key". The `--keep-within` rule and the weekly
`restic check` hold. `fenice list` must warn when the bucket's versioning
or retention is off, if the API lets the Host's key read that setting.

## 6. Mac access (decisions 10 and 19, question 7)

**What it assumes.** The Mac and the Host are on one LAN. The Mac reaches
the VMs through a route (`networksetup -setadditionalroutes`), and
nftables lets only the Mac's address reach `feniced`'s TLS port. The XFS
note proposes DNAT ports on the Host's LAN address instead (its Option 4b).
Remote access is "later" (Tailscale subnet router).

**What is different.** The Mac reaches the Host over the internet, from
changing addresses. A DNAT port per VM on a public address puts every VM's
`sshd` on the internet. Opening `feniced`'s port to the internet exposes
its TLS stack to everyone, even with pinned keys.

**What changes.** A WireGuard interface in the Host (`CONFIG_WIREGUARD`,
`drivers/net/Kconfig` line 75 [code]):

- The Host's public address answers only the WireGuard UDP port. A packet
  without a valid peer key gets no reply, so a scan sees nothing.
- `feniced` listens only on the WireGuard address. The nftables rule "only
  the Mac" becomes "only from `wg0`".
- The Mac routes the VM prefix into the tunnel, so the route exists only
  while the tunnel is up. That also settles question 7 for the cloud:
  there is no route on the Wi-Fi service.
- The cloud firewall (AWS security group, Google VPC firewall) allows only
  that UDP port inbound, as a second layer. Google's default network
  allows SSH from anywhere by default (not read today), which must be
  removed.
- WireGuard's key exchange is not post-quantum. Its `PresharedKey` option
  adds a symmetric key; with it, recorded traffic stays safe against a
  later quantum computer. The TLS inside keeps its hybrid key exchange.

Example, Mac side:

```
[Interface]
PrivateKey = <Mac key>
Address = 10.202.0.2/32

[Peer]
PublicKey = <Host key>
PresharedKey = <shared key>
Endpoint = 203.0.113.10:51820
AllowedIPs = 10.202.0.1/32, 10.200.0.0/16
```

Host side, nftables:

```
iifname "wg0" ip saddr 10.202.0.2 tcp dport 7443 accept   # feniced
iifname "wg0" ip saddr 10.202.0.2 ip daddr 10.200.0.0/16 tcp dport 22 accept   # forward
```

Open points this raises:

- Enrollment (milestone 3) must work with no LAN: the first pin exchange
  happens over the internet. The Host's WireGuard key and TLS pin can be
  written into the data partition or the EFI partition by the provisioning
  tool before the disk is uploaded, or read from instance user-data. Both
  hold only public keys and the Mac's key pins, but user-data is readable
  by every process that reaches the metadata server.
- WireGuard is a second key to enroll and to rotate, next to ADR 0006's
  TLS pins.
- The address `10.202.0.0/16` in the example would be a third reserved
  prefix in `internal/vmnet`.
- On a home LAN the tunnel can be used too, which makes one design for both
  cases. That is the reason to decide it before milestone 4 builds the
  DNAT design.

## 7. Rescue and repair (milestone 7b, the Rescue image)

**What it assumes.** A USB stick with the Rescue image, a console shell,
physical access.

| | AWS | Google | Hetzner | OVH |
|---|---|---|---|---|
| Boot another image on the same machine | No. Detach the data volume and attach it to a helper instance | Same | Rescue system over PXE: "a Debian based Linux live environment", root over SSH, one boot [doc] | Rescue mode over the network (not read today) |
| Console | EC2 serial console, off by default, granted per instance by IAM [doc] | Serial port output by API; interactive serial console off by default (not read today) | KVM console on request, "with a bootable ISO of your choice" [doc] | IPMI or KVM on many models (not read today) |
| Can the fenice Rescue image run | As a helper instance, if it is shipped as a cloud image | Same | From the KVM console as an ISO | Not known |

**What changes.**

- The Rescue image needs a raw disk image form (for AWS `import-snapshot`
  and a Google image), next to the USB stick form. Decide its format in
  milestone 7b.
- A Host image with no shell and no SSH is fine on all four: the serial
  console of a normal image shows the Health line and nothing to log in
  to. A Debug build must never be uploaded to a cloud: it has a root shell
  on `ttyS0`, and the cloud serial console reaches `ttyS0`.
- Every rescue path above is open to whoever holds the provider account,
  without fenice's keys. Section 10 takes this up.

## 8. Hardware detection and the Hardware report (decisions 4 and 32, ADR 0009)

**What it assumes.** The Rescue image boots on a new machine, probes it,
and writes a report; `make board-config` makes the Board. The uplink is
found by name pattern and carrier, the data partition by label.

**What is different.**

- Cloud instance types are the same in every copy, so one Board per family
  is enough, such as one for Nitro x86 (ENA and NVMe) and one for Google's
  series (gVNIC or virtio-net, NVMe or virtio-SCSI) [earlier,
  nested-virtualization.md table]. The probe runs once per family, by
  booting the Rescue image as a cloud image.
- The probe's privacy rules hold and matter: on EC2 the DMI fields carry
  the instance id (not checked today), which ADR 0009 already leaves out
  with every other id.
- The `watchdog` Role is empty on clouds. ADR 0009 says the probe fails
  when a required Role is missing; the watchdog must be optional for a
  cloud Board.
- Dedicated servers are like the laptop, but the probe must run from the
  KVM console or by writing the Rescue image to disk from the provider's
  rescue system. A report made on the provider's Debian rescue kernel is a
  "foreign kernel" draft (ADR 0009).
- Name pattern `eth*` and carrier work on all four: there is no udev, so
  the kernel names the first NIC `eth0`.
- The console Role becomes `ttyS0` on clouds.
- Boot mode: some dedicated servers may boot in legacy BIOS mode. fenice is
  EFI only. Not checked for Hetzner or OVH.

## 9. CPU and memory (decisions 26 and 27, ADR 0010)

Covered in `docs/research/nested-virtualization.md`. In short:

- On AWS and Google, core scheduling keeps VMs off vCPUs the Host thinks are
  siblings, but the outer hypervisor decides which real threads those are.
  The vulnerability files say "Unknown", microcode is the provider's, and
  VMSCAPE's mitigation does not run in a guest. The side-channel rows of
  THREAT_MODEL.md section 1 do not hold as written.
- Every VM exit goes through the provider's nested KVM code first. Google
  states "10% or greater decrease in performance" for CPU-bound work. AWS
  supports nesting on Intel types only.
- On dedicated servers every control holds as on the laptop, if the CPU is
  Intel. For AMD (most Hetzner AX and many OVH models; not counted here),
  `KVM_AMD`, AMD microcode and AMD's own side channels would be new
  decisions. Today `os/kernel/rules.txt` keeps `KVM_AMD` off.

## 10. Other assumptions of a laptop, a home LAN, a NAS or physical access

| Where | The assumption | In the cloud or on a rented server |
|---|---|---|
| PLAN.md section 1, THREAT_MODEL.md "What we protect" | "The home network: the NAS, the router" | Becomes the provider's network: other instances in the VPC, the metadata and time services. The private and link-local drops cover them |
| THREAT_MODEL.md "Who we defend against" | "A thief who takes the laptop"; long physical access is out of scope | The provider, its staff, and whoever takes over the provider account. They can snapshot the disk, boot a rescue system, or read Host memory. Disk encryption (milestone 10 ADR) gains weight; on a cloud the key must not sit on the same disk |
| THREAT_MODEL.md section 6 | "What a stolen laptop exposes" | Same list, for a stolen cloud account. The cloud account's password and keys become as important as the Mac |
| Decision 23 | Secure Boot later, with Microsoft's keys for Dell option ROMs | AWS registers an image with its own UEFI variable store, which can carry custom Secure Boot keys (not read today); Google Shielded VM takes custom keys at image creation (not read today). No Microsoft key is needed. A vTPM exists on both, which helps "UKI and TPM" later |
| Decision 24 | Built-in command line | Holds; the Board sets `console=ttyS0` |
| PLAN.md section 2 tests | Power pull, "powers on by itself" | Cloud: `stop --force` and start, and the provider's restart policy (Google `automaticRestart`, AWS automatic recovery). Not tested |
| PLAN.md section 2 tests | Uplink adapter unplugged for a minute | Does not apply on a cloud. Replace with a DHCP renew test and a stop/start that changes the public address (no Elastic IP) |
| PLAN.md section 2 tests | Isolation test: "the Mac, the NAS, the router's admin page" | Add: the metadata server, the time service, the cloud DNS, another instance in the same VPC, the Host's own public address |
| Decision 11 | Logs for DNS and connections | Holds. Logs to the NAS (milestone 10) need another target |
| Milestone 7 | "Disk layout and a provisioning tool" that writes a local disk | Must also write a raw disk image to import (AWS, Google) or to `dd` from a rescue system (Hetzner, OVH) |
| Milestone 4 | "DHCP reservations for the Mac and the Host" (#48) | Not needed on clouds; the address is the provider's |
| Section 11 risks | "USB network adapter" | Does not apply |
| ADR 0003 | The OS in RAM counts against VM memory | Holds, and RAM is the main cost of a cloud instance |

## The decision table

| Decision | Holds / changes / unknown | What to do |
|---|---|---|
| 1, 2, 3, 5 to 8 | Holds | Nothing |
| 4 Hardware found at boot | Changes a little | Cloud Boards per instance family; watchdog Role optional; console `ttyS0` |
| 9 Routed network | Holds, with additions | Isolation test adds metadata, time, cloud DNS, VPC neighbors. MSS clamp. Document the IMDS and service-account layers |
| 9, DHCP client (#42, #321) | Changes | Accept a `/32` lease with an on-link router; read option 26; static uplink from the Site config |
| ADR 0013 prefixes `10.200/16`, `10.201/16` | Unknown | Collides with Google auto mode in `europe-west9`. Decide: fixed and documented, or a Site config value |
| 10 Route on the Mac | Changes | WireGuard tunnel; `AllowedIPs` carries the route |
| 11 DNS on the gateway, logs | Holds | Public resolver as today |
| 12 Open egress | Holds, higher risk | On rented machines one VM can get the account suspended; push `egress: allowlist` |
| 13 to 17 | Holds | Nothing |
| 18 Backups to rest-server on the NAS | Changes | Versioned object store, Host key without version delete, prune from the Mac |
| 19 Pinned TLS, "only the Mac's address" | Changes in part | Pins hold; the address rule becomes "only from `wg0`"; enrollment over the internet |
| 20 `BootNext`, watchdog | Unknown on clouds | Test `BootNext` on AWS and Google; replace the hardware watchdog with softdog, lockup panics and the AWS reboot alarm |
| 21, 22 | Holds | Nothing |
| 23 Secure Boot with Microsoft keys | Changes | Own keys only on clouds |
| 24 Built-in command line | Holds | Console per Board |
| 25 Clock floor and SNTP | Changes a little | Time servers per Board or Site config; cloud link-local source on AWS and Google |
| 26 Core scheduling, SMT on | Does not hold on clouds; holds on Intel dedicated servers | As nested-virtualization.md: health line `hypervisor=`, THREAT_MODEL.md section for a Host that is a VM |
| 27 Microcode, `nested=0` | Microcode does not apply on clouds; `nested=0` holds | AMD dedicated servers need a decision |
| 28, 29, 30, 31, 33, 34 | Holds | New hardening items (softdog, lockup panics) each need a Proof |
| 32 Rescue image probes a machine | Changes | Rescue image as a raw cloud image too |
| THREAT_MODEL.md "thief", "home network" | Changes | Provider and provider account as attackers or trusted parties; disk encryption priority rises |

## Decide before milestone 8

These are costly to change after the code that depends on them exists:

1. **The rollback mechanism (decision 20, milestone 7).** Test `BootNext`
   on AWS and Google first. If either ignores it, the disk layout and the
   provisioning tool need a design without UEFI variables.
2. **The provisioning tool's output (milestone 7).** It must make a raw
   disk image (two EFI partitions and the data partition), not only write
   a local NVMe.
3. **Mac access through a tunnel (decision 10, question 7, milestones 3
   and 4).** Enrollment and `feniced`'s listen address depend on it. If
   WireGuard is the design, milestone 4 should not build the DNAT ports of
   the XFS note first.
4. **The VM prefixes (ADR 0013, `internal/vmnet`).** Fixed or a Site
   config value. They spread into the API, the Mac's SSH config and the
   ruleset.
5. **The DHCP client: `/32` leases, option 26, a static uplink.** Small
   now, in `internal/boot`; later every Board depends on it.
6. **The backup model without a NAS (decision 18, milestone 6).** The
   append-only promise needs the versioned-bucket form before the backup
   code is written.
7. **The watchdog chain (decision 20 ADR, milestone 1b).** Write the ADR so
   a hardware watchdog is optional.
8. **Intel only, or AMD too, on dedicated servers (decision 27).** It
   changes `rules.txt`, the microcode package and THREAT_MODEL.md.

## Could not verify

- Whether AWS's or Google's UEFI firmware honors `BootNext`, and whether
  Google keeps guest-written UEFI variables across reset and stop/start.
- Google: an automatic per-instance reboot for a hung guest; whether a
  managed instance group's autohealing keeps the boot disk; whether
  instances with nested virtualization live migrate.
- The default IMDS PUT hop limit for a new instance (the page read gives
  only how to change it).
- That AWS sends the MTU in DHCP option 26; it does not matter for fenice
  because 1500 is allowed.
- Whether Hetzner or OVH dedicated servers answer DHCP for the main IPv4.
  Hetzner's NetworkManager page shows a DHCP setup "will probably look
  something like" `method=auto`, but no page says DHCP is supported.
- Whether Hetzner and OVH models boot in UEFI mode by default, and whether
  their firmware keeps `BootNext` with PXE first in the boot order.
- Which hardware watchdog Hetzner and OVH boards have.
- That a Hetzner Robot webservice user cannot be limited to one server or
  to resets (third party only).
- OVH Object Storage Object Lock, OVH rescue mode details, and whether the
  Host's Storage Box sub-account can delete snapshots.
- Google's price for a public IPv4 address.
- The buddy hard-lockup detector under nested KVM: from Kconfig it needs
  no perf NMI; not run.
- Every claim about restic and object locks comes from the restic forum
  and blogs, not restic's own documentation.

## Sources

AWS:

- MTU: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/network_mtu.html
- Time Sync Service and PHC: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configure-ec2-ntp.html
- Instance metadata options: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-existing-instances.html
- UEFI variables: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/uefi-variables.html
- Status checks: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitoring-system-instance-status-check.html
- Alarm actions: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/UsingAlarmActions.html
- EBS TRIM: https://docs.aws.amazon.com/ebs/latest/userguide/ebs-trim.html
- Serial console: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-serial-console.html
- Public IPv4 price: https://aws.amazon.com/vpc/pricing/
- Default VPC: https://docs.aws.amazon.com/vpc/latest/userguide/default-vpc.html

Google Cloud:

- VPC MTU: https://docs.cloud.google.com/vpc/docs/mtu
- Instance netmasks: https://docs.cloud.google.com/vpc/docs/compute-instance-netmasks
- Subnet ranges, auto mode: https://docs.cloud.google.com/vpc/docs/subnets
- NTP: https://docs.cloud.google.com/compute/docs/instances/configure-ntp
- Metadata server: https://docs.cloud.google.com/compute/docs/metadata/overview and https://docs.cloud.google.com/compute/docs/metadata/querying-metadata
- Local SSD: https://docs.cloud.google.com/compute/docs/disks/local-ssd
- Format and mount: https://docs.cloud.google.com/compute/docs/disks/format-mount-disk-linux
- Cloud Storage soft delete: https://docs.cloud.google.com/storage/docs/soft-delete

Hetzner:

- Additional IPs: https://docs.hetzner.com/robot/dedicated-server/ip/additional-ip-adresses/
- systemd-networkd and the gateway rule: https://docs.hetzner.com/robot/dedicated-server/network/network-configuration-using-systemd-networkd/
- NetworkManager, DHCP to static: https://docs.hetzner.com/robot/dedicated-server/network/networkmanager-dhcp-to-static/
- Rescue system: https://docs.hetzner.com/robot/dedicated-server/troubleshooting/hetzner-rescue-system/
- Robot webservice (reset): https://robot.hetzner.com/doc/webservice/en.html
- Storage Box: https://docs.hetzner.com/storage/storage-box/general/
- Terms: https://www.hetzner.com/legal/dedicated-server/ and https://www.hetzner.com/legal/system-policies/

OVHcloud:

- Additional IPs in bridge mode: https://help.ovhcloud.com/csm/en-dedicated-servers-network-bridging?id=kb_article_view&sysparm_article=KB0043731
- Proxmox on HG and Scale (gateway `100.64.0.1`): https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/proxmox-network-hg-scale
- API token rules: https://docs.ovhcloud.com/en/guides/account-and-service-management/account-information/iam-policies-api and https://github.com/ovh/go-ovh

Third party:

- systemd-networkd host route to a `/32` gateway: https://systemd-devel.freedesktop.narkive.com/ZNI9TGjW/patch-network-dhcp-create-explicit-host-route-to-gateway
- restic with S3 and delete rights: https://forum.restic.net/t/securing-restic-backups-with-s3-backend/5185
- Robot webservice users have no scoped roles: https://github.com/stack74/hetzner-mcp
- systemd Automatic Boot Assessment: https://systemd.io/AUTOMATIC_BOOT_ASSESSMENT/

Code (this repository at `001224d`, Linux 6.18.67):

- `internal/boot/dhcp.go` lines 212, 259 to 266, 289 to 323; `internal/boot/clock.go` line 28; `internal/vmnet/vmnet.go`
- `os/kernel/hardening.config` line 70; `os/kernel/rules.txt` lines 91 and 288
- `drivers/watchdog/Kconfig` line 152; `lib/Kconfig.debug` line 1143; `Documentation/admin-guide/sysctl/kernel.rst` line 1425; `drivers/net/Kconfig` line 75; `drivers/net/ethernet/amazon/ena/ena_phc.c`; `fs/xfs/libxfs/xfs_fs.h` line 1059
