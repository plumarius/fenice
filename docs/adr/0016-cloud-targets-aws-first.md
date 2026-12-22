# Cloud targets: AWS first, then dedicated servers

fenice was planned for one machine at home, a laptop. Most people who
would use it have no spare machine; they rent one. The cloud research
(`docs/research/cloud-summary.md` and the six files it links, PR #332)
checked which clouds can run a Host, what each needs, and what privacy
fenice can deliver there. This ADR records which targets fenice supports
and what "supported" means.

## Decision

- **The targets, in order:**

  | Order | Target | How the Host runs |
  |---|---|---|
  | 1 | AWS, Intel 7i and 8i instance families | Nested KVM in a virtual instance; `.metal` also works with the same Board |
  | 2 | Hetzner dedicated servers (Intel EX, AMD AX) | Bare metal |
  | 3 | OVHcloud dedicated servers | Bare metal |
  | later | Google Cloud, Intel N2 and C3 | Nested KVM |

- **Out, with the reason:**
  - Azure: Microsoft supports only Hyper-V as a nested hypervisor.
  - Hetzner Cloud: Hetzner says nested virtualization is not possible.
  - OVHcloud Public Cloud: it passes VMX, but OVHcloud says a live
    migration may panic a nested guest.
- **AWS first** because it is the easiest target to test and debug for a
  Host with no shell: a serial console in both directions, UEFI variables
  that survive stop and start on virtual instances (so `BootNext` works as
  on the laptop), Secure Boot with our own keys, and instances that are
  made and deleted by the hour for tests.
- **One Board per cloud and one per server model** (ADR 0009). The first
  is `aws-nitro`: the ENA network driver, NVMe, `console=ttyS0,115200`
  and `nvme_core.io_timeout=4294967295`. AMD servers follow ADR 0018.
- **The provider is a trusted party.** No cloud offers a confidential VM
  that can also run KVM, so fenice cannot protect VMs from the provider.
  What fenice promises is in `docs/research/cloud-privacy-security.md`
  section 11: a copy of the disk shows nothing without the Mac, the only
  open port is `feniced`'s, which refuses any client without a pinned
  key (ADR 0020), and the provider, the cloud account and a
  legal order to a US provider are named in THREAT_MODEL.md.
- **The Host holds no cloud credential, with one exception:** the key of
  the backup bucket (ADR 0021), which can add backups and not delete them,
  and reaches nothing else. All cloud API calls run on the
  Mac, with the user's own login, at install and for day-2 work (console,
  reboot, delete). On AWS the instance has no IAM role, and the metadata
  service is off after first boot (IMDSv2 with hop limit 1 until then).
- **No public image.** `fenice host create --cloud aws` uploads the
  release the CLI has already checked (SHA-256 and attestation) into the
  user's own account.
- **A target counts as supported only when all of these hold on it:**
  1. The data partition is encrypted (ADR 0019).
  2. The Mac reaches the VMs only through `feniced` (ADR 0020), and the
     cloud firewall opens only `feniced`'s port.
  3. A failed update rolls back. Where `BootNext` is lost, a fallback
     `EFI/BOOT/BOOTX64.EFI` starts the confirmed slot.
  4. The network isolation test passes, including the target's platform
     addresses (such as `169.254.169.254` and `fd00:ec2::254` on AWS).
  5. Under nested KVM, the health line shows the side-channel status as
     `unknown`, never `ok` (`docs/research/nested-virtualization.md`).

## Considered options

- **Hetzner first.** Cheaper for its size, bare metal (fenice keeps its
  own side-channel controls), an EU company. But there is no serial
  console, Hetzner does not support our own Secure Boot keys, and every
  test server costs a setup fee and a month. It stays second, as the EU
  option.
- **A shared `cloud` Board with every cloud driver.** Fewer images, but
  every Host would carry drivers it never uses, against ADR 0009.
- **A public AMI.** Easier install, but the user would trust our build
  account instead of checking the release themselves.

## Consequences

- PLAN.md gets milestone 12, "Cloud: AWS", after the laptop milestones.
  Access from outside the home network moves from "later" into it.
- Before milestone 12, these issues and ADRs are needed: #333 and #334
  (DHCP), ADR 0017 (VM prefixes), ADR 0019 (disk encryption), and new
  ADRs for the backup model without a NAS and the
  rollback fallback.
- THREAT_MODEL.md gets the provider, the cloud account and the internet
  as named parties. That change is its own pull request.
- The unknowns that need a real instance (`cloud-summary.md`, "Unknowns
  that need a real instance") are tested on AWS first, then on Hetzner.
