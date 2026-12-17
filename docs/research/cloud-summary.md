# fenice in the cloud: summary of the research

Date: 2026-12-17. This note sums up six research files written on the
same day. Each claim here links to the file that holds its sources.

## Question

Most people who would use fenice do not have a spare machine; they rent
one. Which clouds should fenice fully support, what does each need, which
design decisions change, and what privacy can fenice actually deliver
there?

## The files

| File | Topic |
|---|---|
| [cloud-providers.md](cloud-providers.md) | Which clouds: nested KVM, boot, UEFI variables, Secure Boot, console, price, terms |
| [cloud-boards.md](cloud-boards.md) | Boards and kernel drivers for each target, image packaging |
| [cloud-design-impact.md](cloud-design-impact.md) | PLAN.md decisions and ADRs that change |
| [cloud-privacy-security.md](cloud-privacy-security.md) | What each provider can see, the privacy statement, the controls to build |
| [cloud-similar-products.md](cloud-similar-products.md) | How E2B and similar products run and give access |
| [cloud-install-and-operations.md](cloud-install-and-operations.md) | Install, updates, day-2 work, monthly cost |

They build on [nested-virtualization.md](nested-virtualization.md) and
[remote-attestation.md](remote-attestation.md).

## Result

1. **"Not even the provider" is out of reach in any cloud.** No cloud
   offers a confidential VM that can also run KVM. On AWS, SEV-SNP is only
   on AMD types and nesting only on Intel types; on Google, TDX guests
   cannot run VMX. Firecracker has no SEV-SNP. The only path is SEV-SNP
   on a rented EPYC server with a Cloud Hypervisor driver: a separate
   project, not a cloud milestone. (providers, privacy section 2)
2. **The privacy fenice can deliver:**

   > Your VMs can be read by you, by whoever controls your cloud account
   > while your Host is unlocked, and by your provider, which runs the
   > hardware. A copy of your disk shows nothing without your Mac. The
   > only open port is WireGuard. On AWS and Google Cloud, US courts can
   > reach your data, also in EU regions.

   On a dedicated server this includes the provider too: it runs the
   firmware, the BMC and the network boot, so it can change what boots
   before the Mac sends the disk key. (privacy section 11)
3. **Supported targets.** Four candidates remain; three are out.

   | Target | How fenice runs | Per month (4 vCPU / 16 GB, 200 GB, backups, egress) | Status |
   |---|---|---:|---|
   | AWS, Intel 7i/8i | Nested KVM | about USD 210 | Support |
   | Hetzner dedicated, Intel EX | Bare metal | EUR 152 + EUR 74 setup (much bigger machine) | Support |
   | OVH dedicated, Intel RISE | Bare metal | about EUR 58 (much bigger machine) | Support, after tests |
   | Google Cloud, N2 / C3 | Nested KVM | about USD 182 | Later |
   | Hetzner Cloud | None | | Out: "nested virtualization ... not possible" |
   | OVH Public Cloud | Nested, unsupported | | Out: a live migration "may panic" the guest |
   | Azure | None | | Out: only Hyper-V is supported nested |

4. **The order is a decision to make.** The providers file puts Hetzner
   first; the install file puts AWS first. See "Open decisions" below.
5. **Three bugs exist in today's code**, with or without the cloud:
   - The DHCP client refuses every `/32` lease
     (`internal/boot/dhcp.go` lines 259 to 263). Google Cloud gives `/32`
     leases, and Hetzner documents a static `/32` with a point-to-point
     gateway.
   - The DHCP client never asks for option 26 (MTU). Google's default MTU
     is 1460, and Google says a custom image must honor option 26.
   - On OVH both the public port and the private (vRack) port have
     carrier, so "the first `eth*` with carrier" can pick the wrong one.
6. **The VM prefix collides with Google.** Google's auto-mode subnet for
   `europe-west9` is `10.200.0.0/20`, inside fenice's `10.200.0.0/16`. The
   Host refuses that lease (PR #321). (design-impact section 2)
7. **Most cheap dedicated servers are AMD**, and the Host kernel forbids
   `KVM_AMD` (`os/kernel/rules.txt` line 91). Intel-only targets work
   today; AMD needs an ADR, `AMD_IOMMU`, AMD microcode and a rules file per
   CPU vendor. (boards section 1)

## What changes in PLAN.md

From [cloud-design-impact.md](cloud-design-impact.md), shortened:

| Decision | Change |
|---|---|
| 4, 32, ADR 0009 (hardware found at boot) | Accept a `/32` lease and option 26; a static uplink from the Site config on Hetzner and OVH; a rule for two ports with carrier. One Board per cloud (`aws-nitro`, `gce`) and one per server model (`hetzner-ex63`) |
| 9, ADR 0013 (network) | The link-local drop already blocks the metadata server. Add outer layers: no IAM role or service account, IMDSv2 with hop limit 1, IMDS off after first boot on AWS. VM prefixes: fixed or a Site config value |
| 10, 19 (Mac access) | The Mac is not on the LAN. WireGuard ends in the Host, `feniced` listens only on the tunnel, and the route to the VM prefixes goes through the tunnel. Remote access moves from "later" to "required for the cloud" |
| 18 (backups) | No NAS. restic to a versioned bucket with Object Lock; the Host's key may delete only `locks/*`; the Mac prunes with a second key |
| 20 (rollback) | `BootNext` holds on AWS virtual instances and Hetzner. It is lost on AWS `.metal` stop/start, OVH boots its own iPXE, Google does not document it. Add a fallback `EFI/BOOT/BOOTX64.EFI` that starts the confirmed slot. No watchdog device in AWS or Google: softdog, lockup panics, and on AWS a CloudWatch reboot alarm |
| 23 (Secure Boot) | Own keys work on AWS and Google. Hetzner does not support them, OVH does not document them |
| 26, 27 (CPU) | Under nesting, the side-channel controls are no longer fenice's own; the health line must say `unknown`, never `ok` |
| THREAT_MODEL.md | The provider becomes a named trusted party; new attackers: the cloud account, the internet; "stolen laptop" becomes "anyone who gets the disk"; disk encryption becomes required before cloud support |

## New controls

[cloud-privacy-security.md](cloud-privacy-security.md) section 12 lists
18 controls, each with the test that must see the attack fail. The main
ones:

- dm-crypt on the data partition, with the key sent from the Mac over the
  pinned TLS connection. A person confirms an unexpected reboot before the
  key is sent.
- First boot with only public data in user-data; the Host makes its own
  keys and the Mac checks them through the provider's console API.
- Only one open port, UDP for WireGuard:

  ```
  $ nmap -Pn -p- <host>        # from outside: no open TCP port
  $ nc -vz <host> <feniced-port>
  nc: connect to <host> port <feniced-port> (tcp) failed
  ```

- A per-VM limit on new connections and outgoing port 25 dropped, because
  Hetzner and OVH forbid scanning, and one VM can get the whole server or
  account blocked.

## Lessons from E2B

From [cloud-similar-products.md](cloud-similar-products.md):

- E2B runs on Google Cloud with nested KVM. Self-hosting is one Ubuntu VM
  (nested AWS m8i or Google n4, or AWS `.metal`).
- Firecracker runs as root without the jailer. User ports are public URLs
  by default, and there is no SSH.
- Its deny list for the metadata server and internal ranges grew over
  time; Azure's `168.63.129.16` was added on 2026-11-22. Lesson: run the
  isolation test against each cloud's platform addresses before calling
  that cloud supported.
- Its privacy promise is a SOC 2 report under NDA. fenice can promise
  more, because the user owns the account and there is no operator.

## Decisions taken

The maintainer decided on 2026-12-17:

1. **AWS is the first cloud target.** Hetzner dedicated follows.
2. **The VM prefixes become configurable**, with a default that avoids
   the common cloud, container and home network ranges.
3. **AMD is a must.** `KVM_AMD` comes in, with its own kernel rules.
4. **Disk encryption is required before cloud support.**
5. **The Mac reaches the VMs through `feniced`'s TLS connection**, not
   WireGuard (ADR 0020). This file's WireGuard proposals are replaced by
   that ADR.

Each still needs an ADR. The text below is kept as the input to them.

## The decisions as they were open

1. **First target: AWS or Hetzner.**
   - AWS: serial console in both directions, documented UEFI variables,
     own Secure Boot keys, create and destroy by the hour for tests, one
     Board for all Intel Nitro types. But nested KVM, a US company, and
     the highest price.
   - Hetzner EX: bare metal (fenice keeps its own side-channel controls),
     an EU company, egress included. But no serial console, no own Secure
     Boot keys, a setup fee and a monthly minimum for every test server.
   - My recommendation: AWS first, because it is the easiest to test and
     debug for a Host with no shell, and it keeps the "only your signed
     images" promise. Hetzner EX second, as the EU option.
2. **VM prefixes:** keep `10.200.0.0/16` fixed and refuse overlapping
   networks, or make the prefix a Site config value.
3. **AMD:** stay Intel-only, or allow `KVM_AMD` with its own rules.
4. **Disk encryption timing:** before any cloud support, as the privacy
   file says, which moves it from milestone 10.

## Unknowns that need a real instance

- Whether Google keeps UEFI variables that the guest writes.
- Whether `BootNext` wins over OVH's PXE-first boot order.
- Whether NitroTPM or Google's vTPM work with nesting on.
- Whether Hetzner and OVH dedicated servers answer DHCP and boot UEFI by
  default.
- Whether a GPT-only image imports into Google Cloud.

## Proposed next steps

1. Issues for the three bugs in today's code (`/32` lease, option 26, two
   ports with carrier). They help the laptop on unusual networks too.
2. An ADR for cloud targets, with the four open decisions above.
3. ADRs for the rollback fallback (`BOOTX64.EFI`), Mac access over
   WireGuard, and the backup model without a NAS.
4. A THREAT_MODEL.md change with the provider as a trusted party.
5. A short test on one AWS instance and one Hetzner server to settle the
   unknowns, after the Boards exist.
