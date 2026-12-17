# Privacy and security of a fenice Host in the cloud

Date: 2026-12-17. Research for running fenice on AWS, Google Cloud,
Hetzner and OVHcloud. It touches THREAT_MODEL.md (all sections),
PLAN.md decisions 9, 10, 18, 19, 20, 21 and 27 and open question 7,
ADR 0006 (pinned keys over TLS) and ADR 0013 (filters in the root
namespace). It builds on `remote-attestation.md` (confidential VMs, TPM
quotes), `nested-virtualization.md` (the Host as a guest),
`xfs-reflinks-and-mac-routing.md` (the route to the VMs on the Mac) and
the security review notes `security-review-identity-updates.md` (Dive 3,
enrollment) and `security-review-backups-nas.md` (Dive 8). At the time of
writing the security review notes are in the main clone and not yet on
`main`, so this note names them but does not link them.

## Question

The owner wants to offer fenice in the cloud with "privacy we can
actually deliver". The draft claim to test is:

> Nobody but you and the provider can read your VMs; the provider could,
> because it runs the hardware.

For AWS and Google Cloud (a Host in a VM with nested KVM) and for
Hetzner and OVHcloud (a Host on a rented dedicated server):

1. What can the provider see, and what does it log, by default or on
   request?
2. Can any cloud run a confidential VM (SEV-SNP, TDX) that also runs
   nested KVM? If not, what would "not even the provider" need?
3. What does encryption at rest protect against when the provider can
   read RAM, and where does the key come from at boot?
4. How does the Host get its identity and the user's key on first boot
   without secrets in user-data or in the image?
5. How does the Mac reach the Host and the VMs: WireGuard, Tailscale or
   Headscale, or an SSH gateway?
6. Which cloud credentials does the Host hold, and how are backups made
   append-only?
7. How are the VMs kept away from the metadata server?
8. Which laws reach each provider?
9. Which provider terms affect security work, and what does an abuse
   report do to the whole Host?
10. Which THREAT_MODEL.md entries change?

## How each claim is known

- **[docs]**: the provider's own documentation, terms or policy page,
  read on 2026-12-17. The URL is next to the claim.
- **[spec]**: a specification or a statute (Intel TDX module spec, 18
  U.S.C. 2713, the GDPR).
- **[code]**: a project's source or issue tracker (Linux, Cloud
  Hypervisor, Firecracker, restic).
- **[case]**: a court or Department of Justice record.
- **[forum]**, **[blog]**, **[news]**: a user forum, a company blog or a
  news report. These are weaker. They are used only where no primary
  source was found, and they are marked.
- **[fenice]**: this repository at `ee54af3`.
- **[inference]**: my own conclusion from the sources around it.
- No cloud account was made and no cloud API was called. Every claim
  about provider behavior comes from what the provider writes, not from
  a test. Section 13 lists what I could not verify.

## Result

1. **The draft claim is wrong in two directions.** It names too few
   readers, and it treats all providers as the same.
   - More people than "you and the provider" can read a VM today: anyone
     who controls your cloud account (they can snapshot a disk, boot a
     rescue system, read the console and change user-data), anyone who
     can legally compel the provider, and every service a VM talks to
     (GitHub, Anthropic). Network observers and the DNS resolver see
     metadata. Sections 1.6, 8.
   - "The provider could" is true for all four, but in different ways.
     AWS states in its Service Terms that its staff have "no technical
     means" to read a Nitro instance's memory or encrypted disk. Google
     can read VM memory and logs most staff access in Access Transparency.
     Hetzner and OVHcloud have physical access and can attach a console,
     boot another system or analyse traffic. Section 1.
2. **"Not even the provider" is out of reach for fenice in any cloud
   today.** No provider offers a confidential VM that can run its own
   KVM. AWS gives SEV-SNP only on AMD types and nesting only on Intel
   types. On Google, SEV-SNP is on AMD N2D, where nesting is not offered,
   and TDX guests cannot run VMX at all: every VMX instruction raises
   `#UD`. KVM refuses to run inside an SEV guest. The only path is a
   bare-metal AMD EPYC server with SEV-SNP, a Cloud Hypervisor driver
   and a key broker the user runs. Firecracker does not support SEV-SNP.
   OVHcloud advertises SEV for its Scale 2026 servers and runs an alpha
   attestation service; Hetzner's AX162 has a Genoa EPYC, but I found no
   statement that SEV-SNP can be turned on. Section 2.
3. **Disk encryption by fenice, with the key not stored at the provider,
   is the control that changes the most.** It does not stop a provider
   that reads RAM. It does stop disk snapshots, rescue boots, a disk the
   provider gives to the next customer, and anyone with only cloud
   account access to the disk. Provider-managed and KMS keys do not stop
   any of these for the provider, because the provider decrypts for you.
   The key should come from the Mac over the pinned TLS channel, and
   only after a person confirms an unexpected reboot. Section 3.
4. **First boot can carry only public data.** User-data (AWS, Google) and
   the config drive (OVHcloud BYOI) are readable by the cloud account and
   by the provider; AWS says not to put secrets there. Put the Mac's
   public key pin in it, let the Host make its own keys, print only the
   Host's public pin on the serial console, and let the Mac read it
   through the provider's console API. Section 4.
5. **WireGuard in the Host, on one UDP port, is the best fit.** It
   answers nothing to unauthenticated packets, puts the route to the VM
   prefixes on a tunnel interface that exists only while the tunnel is
   up (which closes PLAN.md question 7), and adds no third party.
   Tailscale adds a US company whose coordination server can add nodes
   unless Tailnet Lock is on. Section 5.
6. **The Host should hold no IAM role and no service account.** It holds
   one static backup key, scoped to one bucket, unable to delete anything
   outside `locks/`, on a bucket with Object Lock in compliance mode.
   restic always deletes its lock files, even with `--no-lock`, so a
   fully "no delete" key breaks backups. Cloud admin credentials stay on
   the Mac. Section 6.
7. **The metadata server is the classic way out of a cloud VM.** The
   Capital One breach (2019) used an SSRF to read IAM credentials from
   `169.254.169.254`. fenice already drops link-local destinations for
   VMs (decision 9). Second layers: no IAM role at all, IMDSv2 required
   with a hop limit of 1, the IMDS endpoint turned off after first boot
   on AWS, and a Host-side drop for its own traffic to the metadata
   address. Google's metadata server cannot be turned off. Section 7.
8. **AWS and Google are under the US CLOUD Act for data anywhere.**
   Hetzner says it accepts orders only from German and Finnish
   authorities. OVHcloud says only its US subsidiary is under the CLOUD
   Act, but a Canadian court in 2025 ordered the French parent to hand
   over data held in France. Section 8.
9. **On Hetzner and OVHcloud, one VM can take down the whole Host.**
   Hetzner forbids scanning foreign networks, detects scans
   automatically, blocks the IP if nobody answers, and may suspend all
   of an account's products. OVHcloud forbids intrusion attempts without
   written consent. Section 9.
10. **The THREAT_MODEL.md changes are about one new trusted party (the
    provider), one new attacker (anyone with cloud account access), the
    internet instead of the home network, and the stolen-laptop section,
    which becomes "someone gets the disk".** Section 10.

## 1. What the provider can see and log

### 1.1 AWS (a Host in an EC2 VM with nested KVM)

| What | What AWS can do or keeps | Source |
|---|---|---|
| Instance memory | AWS states: "By design the Nitro System has no operator access. There is no mechanism for any system or person to log in to EC2 Nitro hosts, access the memory of EC2 instances, or access any customer data stored on local encrypted instance storage or remote encrypted EBS volumes." Maintenance uses "a limited set of authenticated, authorized, logged, and audited administrative APIs" | [docs] https://docs.aws.amazon.com/whitepapers/latest/security-design-of-aws-nitro-system/no-aws-operator-access.html |
| The same, as a contract | Since 2023 the AWS Service Terms say: "There are no technical means or APIs available to AWS personnel to read, copy, extract, modify, or otherwise access Your Content on an AWS Nitro System EC2 instance or encrypted-EBS volume" | [docs] https://aws.amazon.com/service-terms/, announced in https://aws.amazon.com/blogs/security/delivering-on-the-aws-digital-sovereignty-pledge-control-without-compromise/ |
| Independent review | AWS paid NCC Group to review the claim; the AWS blog quotes it as finding "no gaps in the Nitro System that would compromise these security claims". The report is a point-in-time design review | [blog] same AWS blog post |
| Disks | EBS volumes are encrypted with a data key from KMS. "Amazon EC2 uses the plaintext data key in the Nitro hardware to encrypt disk I/O to the volume. The plaintext data key persists in memory as long as the volume is attached" | [docs] https://docs.aws.amazon.com/ebs/latest/userguide/how-ebs-encryption-works.html |
| Snapshots | Anyone in your account with `ec2:CreateSnapshot` can copy a volume. Snapshots of an encrypted volume are encrypted with the same KMS key, so they open for anyone who may use that key | [docs] same page |
| Network | VPC Flow Logs record IP traffic metadata (addresses, ports, bytes), not content, and only when you create a flow log. Traffic Mirroring copies packets, also only when you set it up | [docs] https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs.html |
| Serial console | `GetConsoleOutput` returns buffered console output. "Only the instance owner can access the console output." The latest output can be read during the instance's life on Nitro types. `GetConsoleScreenshot` returns a picture of the screen | [docs] https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-console.html |
| User-data and metadata | "the data is not protected by authentication or cryptographic methods ... you should not store sensitive data, such as passwords or long-lived encryption keys, as user data." Anyone in the account can read user-data with `describe-instance-attribute`, and can change it on a stopped instance | [docs] https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-metadata.html, https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/user-data.html |
| API audit log | "CloudTrail is enabled by default"; Event history keeps "the past 90 days of management events" and is immutable | [docs] https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html |

What this means for fenice:

- The fenice VMs live inside the Host's memory, so the Nitro claim
  covers them too [inference]. AWS staff, by AWS's own contract, have no
  tool to read them.
- AWS still runs the hardware, the Nitro firmware and the hypervisor,
  and it ships updates to them. Nobody outside AWS can check that a
  future update keeps the claim. The claim also says nothing about a
  legal order (section 8) [inference].
- The disk is the weak part. Every person or program with EC2 and KMS
  rights in the account can snapshot the Host's data volume and read it.
  That is outside the Nitro claim, because it is "you", not AWS.

### 1.2 Google Cloud (a Host in a Compute Engine VM with nested KVM)

| What | What Google can do or keeps | Source |
|---|---|---|
| Memory, live migration | During live migration "Google Cloud copies all the guest memory to the target VM". The page says the connection is authenticated; it does not say the memory is encrypted on the way | [docs] https://docs.cloud.google.com/compute/docs/instances/live-migration-process |
| Memory dumps | On customer-supplied keys, Google writes that "memory dumps are disabled or scanned for key material", which tells us Google's systems can produce memory dumps | [docs] https://docs.cloud.google.com/docs/security/encryption/customer-supplied-encryption-keys |
| Staff access | Access Transparency "logs record the actions that Google personnel take when accessing Customer Data", with the reason and the accessor. It is "enabled by default for every Google Cloud organization". Compute Engine and Persistent Disk are listed as covered with no limitations | [docs] https://docs.cloud.google.com/assured-workloads/access-transparency/docs/overview, https://docs.cloud.google.com/assured-workloads/access-transparency/docs/supported-services |
| Reasons Google may access | The log reasons include `THIRD_PARTY_DATA_REQUEST` (legal process), `GOOGLE_INITIATED_REVIEW` (security, fraud, abuse, compliance) and `GOOGLE_INITIATED_SERVICE` (system management) | [docs] https://cloud.google.com/cloud-provider-access-management/access-transparency/docs/reading-logs |
| Disks | Encrypted at rest by default. With customer-supplied keys, Google "doesn't permanently store your keys", but the raw key sits in storage system memory while an operation runs | [docs] CSEK page above |
| Network | Packet Mirroring copies "all traffic and packet data, including payloads and headers", but only on a policy you create | [docs] https://docs.cloud.google.com/vpc/docs/packet-mirroring |
| Serial console | The API returns "the most recent 1 MB of output per port". Logging serial output to Cloud Logging "is disabled" by default; when on, it is kept 30 days | [docs] https://docs.cloud.google.com/compute/docs/troubleshooting/viewing-serial-port-output |
| Metadata | "any process that can query the metadata URL has access to all values in the metadata server" | [docs] https://docs.cloud.google.com/compute/docs/metadata/overview |
| API audit log | "Admin Activity audit logs are always written; you can't configure, exclude, or disable them." Data Access logs are off by default | [docs] https://docs.cloud.google.com/logging/docs/audit |

What this means for fenice: Google can technically read the Host's
memory (live migration moves it; dumps exist), and it says that most
staff access to customer data is logged. That is a promise of
logging, not of impossibility. Access Transparency logs are worth
showing to the user, but fenice cannot read them from the Host: they
are in the user's Google Cloud organization [inference].

### 1.3 Hetzner (a rented dedicated server)

| What | What Hetzner can do or keeps | Source |
|---|---|---|
| Physical access | Hetzner owns and runs the machine. Its technicians "can attach a remote console" with keyboard, video and mouse, which "enables full control of the server" | [docs] https://docs.hetzner.com/robot/dedicated-server/maintenance/kvm-console/ |
| Another system on the machine | The account holder can turn on a rescue system in Robot for the next boot and force a reset; the rescue system runs from RAM and can read every disk. vKVM boots the installed disk in a VM | [docs] https://www.hetzner.com/unternehmen/rescue-system/, https://docs.hetzner.com/robot/dedicated-server/virtualization/vkvm/ |
| Staff access to data | "No, in general, our employees do not access the data stored on your servers." Support may look at settings or logs when you ask | [docs] https://docs.hetzner.com/general/company-and-policy/data-protection-at-hetzner/ |
| Network | In abuse cases or on lawful requests, "we may need to check your server or analyse network traffic." Outgoing scans are detected automatically ("Netscan detected") | [docs] same page; [forum] https://community.hetzner.com/tutorials/solving-potential-netscan-on-windows/ |
| Disks after you leave | Hetzner names "standardised deletion processes (wipe processes), which vary depending on the product". A 2012 forum thread reports a wipe that missed a disk, so a new customer found the old customer's data | [docs] same page; [forum] https://www.webhostingtalk.com/showthread.php?t=1185038 |
| Encryption advice | "we recommend using disk encryption if your product supports it" | [docs] same page |
| Memory | No live migration on a dedicated server. RAM is readable only through physical or firmware attacks on the running machine (cold boot, DMA, a memory interposer; see `remote-attestation.md` sections 5.2 and 8) | [inference] |
| User-data, metadata server | None that I found for dedicated servers. Hetzner Cloud (VMs) has a metadata service, but Hetzner Cloud has no nested KVM and is not a candidate | [inference] |

### 1.4 OVHcloud (a rented dedicated server)

| What | What OVHcloud can do or keeps | Source |
|---|---|---|
| Physical access, console | IPMI gives "direct access to a dedicated server ... without depending on the operating system". Serial over LAN goes through an OVHcloud SSH gateway | [docs] https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/ipmi |
| Install path | Bring Your Own Image takes an `imageURL` and an optional checksum. "When you set any customization on this page, OVHcloud adds a small config drive partition", with cloud-init user-data and an SSH key | [docs] https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/bring-your-own-image |
| Staff access, law enforcement | OVHcloud US: no customer content "without a properly served, valid, and binding court order"; customers are notified unless the law forbids it | [docs] https://us.ovhcloud.com/legal/faqs/legal-law-enforcement/ |
| Memory | As for Hetzner: no live migration, physical access only | [inference] |

I found no OVHcloud page that describes disk wiping between customers or
traffic analysis for abuse; see section 13.

### 1.5 Summary

| | AWS | Google Cloud | Hetzner | OVHcloud |
|---|---|---|---|---|
| Staff can read RAM | No, by contract and design (Nitro) | Yes; access logged (Access Transparency) | Yes. The provider runs the BMC, the firmware and the network boot, and Hetzner does not support your own Secure Boot keys, so it can change what boots next. The Mac would then send the disk key to that image at the next reboot. Without that, a physical attack on the running machine | Same as Hetzner; OVH boots every server through its own iPXE |
| Provider holds the disk key by default | Yes (KMS) | Yes | No encryption by default | No encryption by default |
| Console output kept | Yes, buffered | Last 1 MB; logging off by default | Only while you watch (KVM) | Only while you watch (SoL) |
| User-data visible to provider and account | Yes | Yes | Not used | Yes, config drive |
| API audit log by default | 90 days of management events | Admin Activity, always on | Robot has no audit log that I found | Not checked |
| Traffic content captured by default | No | No | Analysed in abuse cases | Not checked |

### 1.6 Readers that the draft claim forgets

- **Anyone with your cloud account rights.** On AWS and Google they can
  snapshot the disk, read and change user-data, read the console, stop
  the Host and boot another image. On Hetzner and OVHcloud they can boot
  a rescue system and read the disk. Without fenice's own disk
  encryption, this person reads every VM disk, and with it every
  GitHub token and Claude login (THREAT_MODEL.md section 5).
- **The services the VMs use.** GitHub, Anthropic, package mirrors and
  any site a VM visits see what the VM sends them. This is the same at
  home.
- **The DNS resolver of the VMs.** ADR 0013 makes it a public address.
  That resolver sees every name every VM looks up.
- **Anyone on the network path.** They see the Host's public address,
  the Mac's address, the times and sizes of WireGuard packets, and the
  destinations of the VMs' outgoing connections, because those leave
  from the Host's public address.
- **A legal order to the provider** (section 8).

## 2. Confidential computing and nested KVM

### 2.1 No cloud offers both

fenice in a cloud VM needs the VM to run KVM (nested virtualization).
"Not even the provider" needs that VM to be a confidential VM. No
provider offers both.

| Provider | Confidential VM types | Nested KVM types | Overlap |
|---|---|---|---|
| AWS | SEV-SNP on `m6a`, `c6a`, `r6a` (AMD) | `M7i`, `C7i`, `R7i`, `M8i`, `C8i`, `R8i`, `X8i`, `I7i`, `I7ie` and their variants, all Intel; "KVM and Hyper-V are the supported L1 hypervisors" | None: SEV-SNP is AMD only, nesting is Intel only |
| Google Cloud | SEV and SEV-SNP on AMD (SEV-SNP: N2D); TDX on `c3-standard-*`, `c4-standard-*`, `a3-highgpu-1g` | Intel types; "You can't use ... VMs powered by AMD processors, except N4D" | None in practice: SNP is on N2D, where nesting is not offered; TDX guests cannot run VMX (below) |

Sources: AWS https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/sev-snp.html
and https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nested-virtualization.html;
Google https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/supported-configurations
and https://docs.cloud.google.com/compute/docs/instances/nested-virtualization/overview
[docs]. Neither provider's page says in words "confidential VMs cannot
use nested virtualization"; the gap is shown by the type lists and by
the hardware facts below.

The hardware reasons:

- **TDX.** The Intel TDX module fixes `CR4.VMXE` to 0 in a trust domain,
  and the Linux TDX documentation lists "All VMX instructions" among the
  instructions that raise `#UD` in a TDX guest [spec]
  https://cdrdv2-public.intel.com/853286/intel-tdx-module-base-spec-348549006.pdf.
  TDX 1.5 has "TD partitioning", where the first VM inside a trust
  domain acts as a hypervisor for up to three more VMs [spec]
  https://cdrdv2-public.intel.com/865799/intel-tdx-module-td-partitioning-spec-354807005.pdf.
  Its known users are Microsoft's paravisor on Azure, which is out of
  scope. I found no sign that upstream KVM, Google or AWS support it as
  an L1 hypervisor; a 2024 Intel talk still listed "Need to engage with
  KVM" [blog] https://lpc.events/event/18/contributions/1918/attachments/1632/3406/02-lpc2024_mc_tdp_vtpm.pdf.
  And even then, the L2 VMs would be Intel's partitions, not Firecracker
  VMs [inference].
- **SEV, SEV-ES, SEV-SNP.** An AMD engineer: running `kvm_amd` in an SEV
  guest fails with "KVM is unsupported when running as an SEV guest",
  because the outer hypervisor must read the L1 guest's memory to handle
  L2 [code] https://github.com/AMDESE/AMDSEV/issues/63. A 2026 kernel
  commit makes Linux treat SVM as unsupported inside an SEV guest even if
  CPUID offers it [code] https://github.com/kvm-x86/linux/commit/e30aa03d032d.

So, stated plainly: **in AWS and Google Cloud, fenice cannot keep the
provider out.** The provider's word (AWS's contract, Google's logging)
is the only protection against the provider.

### 2.2 What "not even the provider" would need

It needs a bare-metal server that the user rents, where fenice itself is
the hypervisor and runs each VM as an SEV-SNP guest:

| Piece | Status on 2026-12-17 | Source |
|---|---|---|
| CPU | AMD EPYC 7003 (Milan) or newer. Not Ryzen, not EPYC 4004/4005 | `remote-attestation.md` section 6.4 |
| Hetzner | The AX162 has an "AMD EPYC 9454P (48-core, Genoa)", which supports SEV-SNP. The AX42 and AX102 are Ryzen and cannot. I found no Hetzner statement that SEV-SNP is turned on in the BIOS, or that the KVM console allows the change | [docs] https://www.hetzner.com/dedicated-rootserver/matrix-ax/ |
| OVHcloud | "the Scale 2026 range supports AMD SEV technology for confidential computing workloads" (press release, 2026-02-09). OVHcloud Labs runs OCCAM, an "alpha attestation service", that verified SEV-SNP on single-socket Genoa and Turin servers and TDX on Xeon 6; it says "On Bare Metal you run the host OS and the hypervisor yourself", and asks for SEV firmware 1.58.6 for strict checks on Turin | [docs] https://corporate.ovhcloud.com/en/newsroom/news/ovhcloud-bare-metal-2026-amd/, https://labs.ovhcloud.com/en/confidential-computing-occam/ |
| VMM | Firecracker: no SEV-SNP, "not on our roadmap" (issue #2332). Cloud Hypervisor: SEV-SNP guests on KVM since v52.0 (May 2026), with measured boot of kernel, command line and initrd; v55.0 added CPU hotplug for them | [code] https://github.com/firecracker-microvm/firecracker/issues/2332, https://www.cloudhypervisor.org/blog/cloud-hypervisor-v52.0-released/, https://www.cloudhypervisor.org/blog/cloud-hypervisor-v55.0-released/ |
| Host kernel | `CONFIG_KVM_AMD` is off and has a rule against it today (`os/kernel/kvm.config`, `os/kernel/rules.txt` line 91) | [fenice] |
| Key broker | Must not run on the Host; the user's Mac or the user's own server checks the report and releases the disk key | `remote-attestation.md` section 6.7 |

Even then, AMD puts physical memory attacks outside the SEV-SNP threat
model (Battering RAM, TEE.fail; `remote-attestation.md` section 8). A
data center operator is exactly the party with physical access. So
"not even the provider" becomes "not the provider's software or staff
without a physical attack on a running server", and only after a new
VMM driver, a new Board and a key broker. That is the separate project
described in `remote-attestation.md` section 10.3, not a cloud milestone.

## 3. Encryption at rest

### 3.1 Three kinds, and what each stops

| Kind | Who holds the key | Stops | Does not stop |
|---|---|---|---|
| Provider-managed (EBS default, Google default) | The provider | A stolen or discarded physical drive | The provider; anyone in the account (snapshots open for them) |
| Customer-managed in the provider's KMS (AWS KMS key, Google CMEK) or Google CSEK | The provider's KMS; you can disable the key | The provider's staff who lack KMS access; you can make the disk unusable by disabling the key ("the attachment fails" on the next attach) | The provider (it runs the KMS; for CSEK the raw key sits in Google's memory during use); anyone in the account with KMS rights |
| fenice's own dm-crypt on the data partition, key not stored at the provider | The Mac (and the Host's RAM while unlocked) | Snapshots, rescue boots, vKVM, a reused or discarded drive, anyone with only cloud account rights, a Hetzner or OVHcloud server where the disk wipe fails | Anyone who reads the Host's RAM while it runs: the provider by a memory attack, or a VM escape (THREAT_MODEL.md section 1) |

Sources: https://docs.aws.amazon.com/ebs/latest/userguide/how-ebs-encryption-works.html,
https://docs.cloud.google.com/docs/security/encryption/customer-supplied-encryption-keys
[docs]; the dm-crypt column is [inference].

The key point: **when the provider can read RAM, no disk encryption
stops the provider while the Host runs.** It stops everyone who only
gets the disk. On a dedicated server, that is most of the provider's
easy paths too: a rescue boot or a KVM console reboot clears RAM, and
the disk is then only ciphertext. On AWS and Google, the gain is against
the account's other users and against snapshots.

Use both layers on a hyperscaler: keep the provider's EBS or PD
encryption on (it costs nothing) and put fenice's dm-crypt under the
data partition. The EBS key adds nothing against AWS, but a disabled KMS
key gives the user a fast "make this volume dead" switch [inference].

### 3.2 Where the key comes from at boot

| Source | How it works | Who else can get the key | Fit |
|---|---|---|---|
| Typed by a person | Console prompt | Anyone who watches the console (provider, account) | No: fenice has no shell and no person at the Host |
| Stored in user-data or on the disk | Read at boot | Everyone who can read user-data or the disk | No: this undoes the encryption |
| A vTPM (NitroTPM, Google Shielded VM vTPM) sealed to PCRs | The key unseals only when the measured boot matches | The provider (it runs the vTPM). A snapshot booted on a new instance gets a different vTPM and cannot unseal [inference] | Good against account users and snapshots; nothing against the provider. NitroTPM: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nitrotpm.html; Shielded VM: https://docs.cloud.google.com/compute/shielded-vm/docs/shielded-vm. Whether either works with nested virtualization on: not verified |
| The physical TPM of a dedicated server | The same, with a real TPM | The provider with physical access (bus attacks, `remote-attestation.md` section 2.7) | Same as above; the Host kernel has no TPM driver yet |
| The Mac sends it over the pinned TLS channel | After boot, `feniced` waits; the Mac connects with its pinned client key, checks the Host's pin, and sends the key | Only the Mac and the Host's RAM | Best, with the rule below |
| A network key server (Tang/Clevis style) the user runs elsewhere | The Host asks the user's server | The user's server | Possible later; one more machine to run |

Recommendation: **the Mac sends the key**, and two rules make it safe.

1. **The Mac never unlocks without a person after an unexpected
   reboot.** The Host's TLS private key must live somewhere that a disk
   copy does not reveal: in the encrypted area it cannot (the Mac must
   check the Host before it sends the key), so it lives in the clear
   data area or in a TPM. If it is in the clear area, anyone who copies
   the disk can boot a fake Host with the same key and ask the Mac for
   the disk key. So the Mac keeps the Host's boot id from the last
   unlock, and a new boot that the Mac did not start asks:

   ```
   $ fenice unlock
   ! Host "fra1" booted at 03:12 UTC; you did not start this boot.
     Unlock its disk? [y/N]
   ```

   Where a TPM or vTPM works, seal the Host's TLS key to it too. Then a
   copied disk on another machine cannot answer as the Host at all
   [inference].
2. **The LUKS2 header is checked before use.** `remote-attestation.md`
   section 6.7 names a real attack where a host supplies a LUKS2 header
   with the `crypto_null` cipher. `feniced` must accept only
   `aes-xts-plain64` (or the one cipher fenice chooses) and refuse any
   other header.

The cost: after a reboot, no VM starts until the Mac unlocks. That
changes PLAN.md's `autostart` (decision 30): in the cloud, "autostart"
means "start when unlocked". The Host needs `CONFIG_DM_CRYPT` and the
XTS and AES options, with Proofs (ADR 0011) [inference].

## 4. First boot without secrets

### 4.1 What may go into the image, user-data and the config drive

Only public data. The Host image is a public release (decision 21).
User-data on AWS and Google is readable by the whole account and by the
provider, and changeable on a stopped AWS instance (section 1.1). The
OVHcloud config drive is written by OVHcloud. Hetzner has neither; the
installer writes the data partition from the rescue system.

This matches Dive 3's offline seeding: a `bootstrap.json` with "public
data only" (the Mac's client key pin, the update signing public keys,
the allowed client addresses) and the hard rule that `feniced` "refuses
to open its network listener" without it.

### 4.2 Options

| | Trust on first use, checked on the console | One-time token in user-data |
|---|---|---|
| How | The Host makes its TLS key and WireGuard key on first boot, prints only their public pins on the serial console, and the Mac reads the console through the provider API, then pins them | The Mac puts a random token in user-data; the first client that shows it may enroll |
| Who can read the secret | There is no secret | The whole cloud account and the provider, for as long as user-data exists |
| Attack window | An attacker must fake the provider's console API answer, which needs the user's cloud credentials | Anyone with read access to the account can race the Mac |
| Works on | AWS (`get-console-output --latest`), Google (`get-serial-port-output`), OVHcloud (Serial over LAN), Hetzner (KVM console, by a person reading a screen) | AWS, Google, OVHcloud |

Recommendation: **trust on first use, checked on the console**, with
mutual authentication from the first packet. The Mac's client pin is in
`bootstrap.json`, so the Host never talks to anyone else; the Mac checks
the Host's pin against the console. Example console lines (public data
only):

```
fenice-host-pin: sha256:5f1c...9a2e
fenice-wg-pubkey: q3m6...Xk0=
```

And the Mac side:

```
$ fenice enroll --name fra1 --aws i-0abc123
reading the console of i-0abc123 through the AWS API...
host pin sha256:5f1c...9a2e, wireguard key q3m6...Xk0=
connected; the Host's pin matches the console. Enrolled.
```

Rules that follow:

- `fenice-init` and `feniced` read user-data or the config drive **once**,
  on the first boot, and store it. A later change to user-data is
  ignored, so someone who edits user-data on a stopped instance cannot
  replace the Mac's pin.
- Nothing secret is ever printed on the console. On Google the console
  can be logged to Cloud Logging for 30 days; on AWS it is buffered and
  readable by the account.
- The WireGuard preshared key (section 5) and the disk key come over the
  pinned TLS session after enrollment, never through user-data.

## 5. Remote access

### 5.1 Options

| | WireGuard in the Host | Tailscale | Headscale (self-hosted Tailscale control) | An SSH gateway |
|---|---|---|---|---|
| Open ports | One UDP port | None needed (NAT traversal), or one UDP port | One UDP port on the Host, plus a server for Headscale | TCP 22 |
| Answers unauthenticated packets | No: "the server does not even respond at all to an unauthorized client" | Same (WireGuard underneath) | Same | Yes: a banner and a key exchange |
| Third party | None | Tailscale: its coordination server "can add and remove nodes from a tailnet" unless Tailnet Lock is on; DERP relays forward encrypted packets | The user's Headscale server | None |
| Code on the Host | Kernel WireGuard and key setup over netlink | The Tailscale client | The Tailscale client | sshd, a shell or a forwarding-only account; contradicts "no SSH on the Host" |
| Fits ADR 0013 | Yes: one more interface, filtered like the uplink | Yes, with more code | Yes, with more code | No |

Sources: https://www.wireguard.com/protocol/,
https://tailscale.com/blog/how-tailscale-works,
https://tailscale.com/kb/1226/tailnet-lock [docs].

Recommendation: **WireGuard terminated in the Host.** PLAN.md lists "remote
access (Tailscale subnet router)" for later; this note suggests WireGuard
first, and Tailscale only as an option for users who already use it.

### 5.2 What it looks like

On the Host, the only rule open to the internet:

```
# root namespace, input, on the uplink
udp dport 51820 accept    # WireGuard
# everything else on the uplink: drop (feniced's TLS port listens on wg0 only)
```

The cloud firewall (security group or VPC firewall) allows the same, so
two layers must both be wrong before a TCP port is open.

On the Mac (wg-quick format):

```
[Interface]
PrivateKey = <made on the Mac>
Address = 10.199.0.2/32

[Peer]
PublicKey = q3m6...Xk0=            # from the console, section 4
PresharedKey = <sent over pinned TLS at enrollment>
Endpoint = 203.0.113.7:51820
AllowedIPs = 10.199.0.1/32, 10.200.0.0/16
```

(`10.199.0.0/24` is an example address for the tunnel; it must not
overlap the VM prefixes.)

How it fits PLAN.md:

- **Decision 10 and question 7.** The route to `10.200.0.0/16` belongs to
  the tunnel interface. It exists only while the tunnel is up, and a
  packet to a VM address goes only to a peer that proved its key. The
  off-network leak of question 7 cannot happen for a cloud Host
  [inference]. `xfs-reflinks-and-mac-routing.md` recommends a DNAT and
  `ProxyCommand` design for the home network; on a cloud Host that
  design would open one public TCP port per VM, so the tunnel is the
  better fit there.
- **ADR 0006.** `feniced` keeps pinned-key TLS inside the tunnel. The
  tunnel hides the port; TLS stays the authentication of the API.
- **Post-quantum.** WireGuard's handshake is not post-quantum. Its
  preshared key adds a symmetric secret to the key exchange, which
  protects recorded traffic if the preshared key stays secret
  (WireGuard paper, https://www.wireguard.com/papers/wireguard.pdf)
  [spec]. Send it over the pinned TLS session, which already uses
  `X25519MLKEM768` (decision 19).

### 5.3 What observers learn

- **A network observer** sees UDP packets between the Mac's current
  address and the Host's address, their sizes and times, and that they
  look like WireGuard. Not the content, not the VM addresses inside.
- **The provider** sees the same, plus flow logs if the user turns them
  on. It also sees every outgoing connection of every VM, with its
  destination, because those leave from the Host's address in clear
  form (TLS hides content, not the destination address or SNI).
- **Tailscale, if used,** sees node names, keys, addresses and when
  nodes connect.

## 6. Cloud credentials and backups

### 6.1 No role, no service account

The Host gets **no IAM role (instance profile) on AWS and no service
account on Google** (`gcloud compute instances create ... --no-service-account --no-scopes`).
Then the metadata server has no cloud credentials to give, even if a
VM reaches it. This is the lesson of Capital One (section 7).

The user's cloud admin credentials stay on the Mac. The `fenice` CLI uses
them at install (create the instance, the firewall, the bucket, the
scoped backup key) and to read the console at enrollment. The Host never
receives them.

### 6.2 One scoped, append-only backup key

The Host holds one static key, stored on the encrypted data partition,
that can only add to one bucket. restic needs one exception: "backup
does ignore the --no-lock option but always writes and removes locks"
[forum] https://forum.restic.net/t/any-way-to-get-restic-to-work-with-s3-object-locking-or-a-read-only-key/6858.
A key with no delete right at all makes every backup fail, so delete is
allowed only under `locks/`. I did not find this in restic's own manual;
see section 13.

Example policy for the Host's IAM user on AWS:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
     "Resource": "arn:aws:s3:::fenice-fra1-backup"},
    {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
     "Resource": "arn:aws:s3:::fenice-fra1-backup/*"},
    {"Effect": "Allow", "Action": "s3:DeleteObject",
     "Resource": "arn:aws:s3:::fenice-fra1-backup/locks/*"}
  ]
}
```

And the bucket is created with versioning and Object Lock in
**compliance** mode, with a default retention (for example 30 days):

- "In compliance mode, a protected object version can't be overwritten
  or deleted by any user, including the root user in your AWS account."
- A simple `DELETE` without a version id only adds a delete marker; a
  `DELETE` of a protected version returns `403`.
- A `PUT` over an existing key makes a new version; the old version stays
  locked.

Source: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html
[docs]. So restic's lock deletes work (they add delete markers), and
nothing the Host does can remove an old backup before its retention
ends [inference]. Governance mode is not enough: anyone with
`s3:BypassGovernanceRetention` can delete.

The same works on Hetzner Object Storage and OVHcloud Object Storage,
which both offer Object Lock with compliance mode, set only when the
bucket is created [docs]
https://docs.hetzner.com/storage/object-storage/faq/buckets-objects/,
https://docs.ovhcloud.com/en/guides/storage-and-backup/object-storage/s3-managing-object-lock.
Hetzner's status page shows Object Lock was unavailable in Falkenstein
from 2025-11-10 to 2026-01-17 [docs] https://status.hetzner.com/incident/5517a22b-2040-4ee3-9929-d2f480e7e163.

On Google Cloud Storage a locked retention policy blocks every delete
of a young object, with `403 retentionPolicyNotMet`
https://docs.cloud.google.com/storage/docs/bucket-lock [docs]. That
would also block restic's lock deletes. I did not test a GCS layout that
works with restic; section 13.

Two more points from Dive 8 (`security-review-backups-nas.md`) still
hold: prune runs only from the Mac with a separate admin credential,
and only with `--keep-within`. The backup bucket sits with a different
provider or at least in a different account from the Host if the user
wants a lost cloud account not to lose the backups too [inference].

The restic password is made on the Mac (decision 18). On a cloud Host it
is stored on the encrypted data partition, so it is readable only while
the Host is unlocked.

### 6.3 rest-server instead of a bucket

PLAN.md decision 18 uses `rest-server --append-only --private-repos
--tls`. "--append-only ... allows creation of new backups but prevents
deletion and modification of existing backups"
https://github.com/restic/rest-server [docs]. In the cloud this needs a
second machine that the user runs, so object storage with Object Lock is
the simpler first option.

## 7. The metadata server

### 7.1 The classic incident

In 2019 a former AWS engineer used a misconfigured web application
firewall on an EC2 instance to make server-side requests (SSRF) to the
metadata service, took the temporary credentials of the instance's IAM
role, and copied data from S3. She was convicted in June 2022 of wire
fraud and computer intrusions; the Department of Justice says she
stole personal information of "more than 100 million people" [case]
https://www.justice.gov/usao-wdwa/pr/former-seattle-tech-worker-convicted-wire-fraud-and-computer-intrusions.
The SSRF-to-metadata chain is described in a peer-reviewed analysis
[paper] https://dl.acm.org/doi/full/10.1145/3546068.

A fenice VM is a much stronger version of that attacker: it does not
need an SSRF bug, it can send any packet it likes.

### 7.2 The layers

| Layer | AWS | Google | Hetzner, OVHcloud dedicated |
|---|---|---|---|
| 1. VMs cannot reach link-local (decision 9, ADR 0013) | Drops `169.254.169.254`, the time service `169.254.169.123` and the DNS service `169.254.169.253` | Drops `169.254.169.254`; `metadata.google.internal` is not resolvable through the VMs' public resolver | Drops the range; no metadata service found |
| 2. IPv6 metadata | `fd00:ec2::254` is off unless turned on; IPv6 is off in the Host anyway | `fd20:ce::254`, only on IPv6-only instances | |
| 3. Nothing to steal | No instance profile | No service account, no scopes | |
| 4. Token and hop limit | `--http-tokens required --http-put-response-hop-limit 1`: a token reply cannot cross the Host's NAT hop | The `Metadata-Flavor: Google` header is required and requests with `X-Forwarded-For` are rejected | |
| 5. Turn the endpoint off | After first boot, the CLI on the Mac runs `aws ec2 modify-instance-metadata-options --instance-id i-0abc123 --http-endpoint disabled` | Not possible: I found no way to turn the metadata server off | |
| 6. The Host's own traffic | After first boot, `output` drops the Host's own packets to `169.254.169.254` | Same; the Host does not need metadata after first boot | |

Sources: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-existing-instances.html,
https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html
("if the hop limit is 1 in a container environment, the call might not
receive a response at all because going to the container is considered
an additional network hop"),
https://docs.cloud.google.com/compute/docs/metadata/querying-metadata
[docs]. "Metadata concealment" on Google is a GKE feature, deprecated in
favor of Workload Identity Federation, and does not apply to a plain
Compute Engine VM
https://docs.cloud.google.com/kubernetes-engine/docs/how-to/protecting-cluster-metadata
[docs].

The test that must fail, run as root inside a VM:

```
# AWS: no token, no answer
vm# curl -s -m 3 -X PUT http://169.254.169.254/latest/api/token \
      -H 'X-aws-ec2-metadata-token-ttl-seconds: 60'; echo "exit $?"
exit 28
# Google
vm# curl -s -m 3 -H 'Metadata-Flavor: Google' \
      http://169.254.169.254/computeMetadata/v1/instance/; echo "exit $?"
exit 28
vm# getent hosts metadata.google.internal; echo "exit $?"
exit 2
```

Exit 28 is curl's timeout: the packet was dropped, not answered.

### 7.3 A network detail for the installer

On Google, auto-mode VPC subnets lie inside `10.128.0.0/9`, which
contains fenice's VM prefix `10.200.0.0/16` [inference from Google's
documented auto-mode range]. `fenice-init` refuses a DHCP lease that
overlaps the VM prefixes (THREAT_MODEL.md section 3), so the Host would
not come up in some regions. The installer must create a custom-mode
VPC with a subnet outside `10.200.0.0/16`. On AWS, the default VPC uses
`172.31.0.0/16` and does not overlap.

## 8. Jurisdiction and legal access

This section states facts. It is not legal advice.

| Provider | Law that can reach the data | What the provider says | Source |
|---|---|---|---|
| AWS | US CLOUD Act, 18 U.S.C. 2713: a provider must disclose data "within such provider's possession, custody, or control", "regardless of whether such communication, record, or other information is located within or outside of the United States" | AWS will "challenge requests that conflict with the law, are overbroad", will "notify the customer if legally permitted", and "has not disclosed any enterprise or government content data stored outside the U.S. to the U.S. government" since it began reporting this in 2020. It recommends encryption: "Encrypted content is useless without the applicable decryption keys" | [spec] https://www.law.cornell.edu/uscode/text/18/2713; [docs] https://aws.amazon.com/compliance/cloud-act/ |
| Google | The same statute | Google says it redirects governments to the enterprise customer and notifies the customer before disclosure unless the law forbids it; it publishes request numbers for enterprise cloud customers | [docs] https://services.google.com/fh/files/misc/google_cloud_governmentrequestsfor_cloud_customer_data_v2_1018.pdf |
| Hetzner | German and Finnish law; GDPR | "For our data centers in Germany, we only accept requests and court orders from German authorities and courts." "Authorities from the USA or Singapore have no direct access to the contents of your server data stored within the EU." It notes that requests can come through mutual legal assistance, and that German or Finnish authorities may share lawfully obtained data with foreign ones. It publishes a contact for authorities under the EU Digital Services Act | [docs] https://docs.hetzner.com/general/company-and-policy/data-protection-at-hetzner/, https://www.hetzner.com/legal/legal-notice/ |
| OVHcloud | French law; GDPR; the CLOUD Act for its US subsidiary | OVH Groupe "believes that only its US subsidiary is subject to these rules, as it segregates its non US activities". OVHcloud US: under the CLOUD Act a request "could include data stored outside of the United States". OVHcloud publishes yearly transparency reports under the Digital Services Act | [docs] https://corporate.ovhcloud.com/sites/default/files/2022-12/ovh-groupe-urd-2022-vdef.pdf, https://us.ovhcloud.com/legal/faqs/cloud-act/, https://corporate.ovhcloud.com/en/trusted-cloud/ethics-compliance/ |

Two more facts:

- **GDPR Article 48** says a foreign court order to transfer personal data
  is recognised only if based on an international agreement such as a
  mutual legal assistance treaty [spec] https://eur-lex.europa.eu/eli/reg/2016/679/oj.
  This is the legal basis for Hetzner's and OVHcloud's position.
- **An EU company is not out of reach of every non-EU court.** In 2025
  the Ontario Court of Justice upheld a Royal Canadian Mounted Police
  production order against OVHcloud's French parent for subscriber data
  and metadata of four IP addresses hosted in France, the UK and
  Australia, based on the company's Canadian presence. OVHcloud
  challenged it [news] https://www.heise.de/en/news/Canadian-Court-OVHcloud-from-France-must-hand-over-user-data-11092029.html.
  I did not read the judgment itself (section 13).

What fenice can promise from this: with fenice's own disk encryption and
the key only on the Mac, a provider that is ordered to hand over a disk
or a snapshot hands over ciphertext. A provider ordered to act on a
running Host is a different matter, and on Google or a dedicated server
it is technically able to [inference].

## 9. Provider terms that affect security users

| Provider | Rule | What happens | Source |
|---|---|---|---|
| Hetzner | Prohibited on dedicated servers: "The scanning of foreign networks or foreign IP addresses", "Manually changing the hardware address (MAC)", "The use of fake source IPs", crypto mining | "Hetzner Online has the right to suspend access to all of our products"; for DDoS or open mail relays it may "lock the server and terminate the contract without notice" | [docs] https://www.hetzner.com/legal/dedicated-server/, https://www.hetzner.com/legal/system-policies/, https://www.hetzner.com/legal/terms-and-conditions/ |
| Hetzner | Automatic scan detection | Customers get "Netscan detected from host ..." and must answer through a statement form; the IP is blocked after manual checking if nobody answers. A 2026 advisory showed that outside traffic can trigger the detection; Hetzner said this is the customer's responsibility | [forum] https://community.hetzner.com/tutorials/solving-potential-netscan-on-windows/, https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/KWSEYSWFKD55P4VVBYOTHHOEIBRZODRT/ |
| Hetzner | Answer time | A Hetzner representative wrote "Our 'official' deadline for abuse cases is 24 hours" | [forum] https://www.webhostingtalk.com/showthread.php?t=1246752 |
| OVHcloud | "The Client will not carry out intrusion or attempted intrusion activities using the Services without the prior express written consent of OVHcloud." Pen tests of the client's own services are allowed | Breach of the general terms | [docs] https://storage.gra.cloud.ovh.net/v1/AUTH_325716a587c64897acbef9a4a4726e38/contracts/86292e8-contrat_genServices-IE-9.0.pdf |
| AWS | Pen tests of your own EC2 resources need no approval; DoS and flooding are prohibited. The AUP forbids use to "violate the security, integrity, or availability of any user, network, computer or communications system" | AWS may "remove or disable access to any content or resource that violates this Policy" | [docs] https://aws.amazon.com/security/penetration-testing/, https://aws.amazon.com/aup/ |
| Google | The AUP forbids spam, malware and unauthorized access to the Services | Not stated on the page | [docs] https://cloud.google.com/terms/aup |

What this means for fenice:

- **The Host is one IP address and one customer for the provider.** An
  abuse report caused by one VM lands on the whole Host. On Hetzner the
  answer can be a blocked IP (every VM and the WireGuard port go dark) or
  suspension of all products in the account.
- **fenice's routed design already fits two Hetzner rules.** VMs never
  appear on the provider network with their own MAC address, because
  they sit behind the Host's NAT (decision 9), and fenice drops faked
  source addresses (one source rule per TAP). Hetzner's scan detection
  also reacts to traffic to private ranges; fenice drops those from VMs.
- **Open egress is the risk.** Decision 12 leaves outgoing traffic open.
  In the cloud that should change: limit new connections per VM per
  second (a port scan makes many), drop outgoing TCP port 25 by default
  (mail spam is the most common abuse report), and show the user which
  VM caused an abuse report from the connection log (decision 11).
- **Security research that scans other networks does not belong on a
  Hetzner or OVHcloud Host** without written consent from the provider
  and the target.

## 10. THREAT_MODEL.md entries that change in the cloud

Suggested wording. A cloud Host is a new Board with its own section
"Running in the cloud"; the home entries stay for the laptop.

| Where | Today | Suggested for a cloud Host |
|---|---|---|
| What we protect | "The home network: the NAS, the router and every other device." | "The network the Host sits in: the home network, or the cloud provider's network, its metadata service and the user's other cloud resources." |
| What we protect | "The backups on the NAS." | "The backups, on the NAS or in an object storage bucket." |
| Who we defend against | "Someone on the home network" | Add: "Anyone on the internet. A cloud Host has a public address; only its WireGuard port answers." |
| Who we defend against | (none) | Add: "Someone with access to the user's cloud account, but not the Mac: they can snapshot the disk, boot a rescue system, read the console and change user-data." |
| Who we defend against | "A thief who takes the laptop." | "Anyone who gets the Host's disk: a thief, a snapshot, a rescue boot, a drive the provider reuses." |
| Out of scope | "an attacker with long physical access to the laptop" | Add: "The cloud provider: whoever runs the hardware, the firmware and the outer hypervisor. On AWS we rely on its contract that staff cannot read instance memory; on Google on its access logging; on Hetzner and OVHcloud on its policy. A legal order to the provider." |
| Section 1, side channels | "Every VM has its own core scheduling cookie ... The CPU (906ED) has no MDS or L1TF" | "In a cloud VM the Host does not know which vCPUs share a physical core, and the CPU vulnerability files say 'Unknown'. Core scheduling still runs, but the health line reports side-channel status as unknown (`nested-virtualization.md`)." |
| Section 1, microcode | "Microcode built into the kernel (decision 27)" | "In a cloud VM, microcode is the provider's job; the loader does not run." |
| Section 1, IOMMU | Thunderbolt DMA row | "Does not apply in a cloud VM. On a dedicated server, the provider has physical access; the IOMMU does not stop a provider." |
| Section 1, network | "every private, link-local, CGNAT and multicast destination dropped" | Add: "This covers the cloud metadata service (`169.254.169.254`). Second layers: no IAM role or service account, IMDSv2 with hop limit 1, the endpoint off after first boot on AWS, and a Host `output` drop." |
| Section 1, what is left | | Add: "In a cloud VM, a fenice VM's exits go to the provider's nested KVM code first. A bug there attacks the provider's host, not fenice." |
| Section 2, what is left | "The route to the VMs stays on the Mac's Wi-Fi service away from home (question 7)." | For a cloud Host: "The route to the VMs belongs to the WireGuard interface and exists only while the tunnel is up." |
| Section 3, table | "nftables lets only the Mac's address reach its port" | "`feniced` listens only on the WireGuard interface. The only open port on the uplink is WireGuard's UDP port, which answers nothing without a known key. The cloud firewall allows the same port." |
| Section 3, DHCP | "A device on the home network sends the Host bad DHCP replies" | "In the cloud the DHCP server is the provider's, which is trusted anyway. The installer picks a subnet outside the VM prefixes." |
| Section 3, what is left | "A device on the home network can still flood the Host's network port." | "Anyone on the internet can flood the Host's address. The provider's DDoS handling is the only defense." |
| Section 3, unknowns | "Enrollment ... is not designed yet" | "Enrollment in the cloud: public data only in user-data, keys made on the Host, public pins read from the serial console through the provider API." |
| Section 5 | "The VM can also use the home internet connection, so its traffic comes from your address." | "In the cloud a VM's traffic comes from the Host's address. An abuse report about one VM goes to the account holder and can get the whole Host blocked or the account suspended (Hetzner)." |
| Section 6 | "What a stolen laptop exposes: every VM disk in plain text ..." | "What the disk exposes: with fenice's disk encryption and the key only on the Mac, ciphertext. The Host's TLS key is in the clear area unless a TPM holds it, so after an unexpected reboot the Mac unlocks only after a person confirms." |
| Section 6 | "The restic password, so the thief can read the backups" | "The restic password and the backup key are on the encrypted partition. The backup key can add to one bucket and delete only lock files; Object Lock in compliance mode keeps old backups." |
| Section 7 | "Network bandwidth is not limited in v1. One VM can fill the home uplink." | Add: "On AWS and Google, outgoing traffic is billed. One VM can raise the bill. A per-VM new-connection rate limit and an SMTP drop reduce abuse reports." |
| Known gaps in v1 | "No disk encryption for the VM data partition." | "Cloud support needs disk encryption first. It is not a gap a cloud Host may ship with." |

## 11. Draft privacy statement

Written for users, in short sentences. Two versions, because the
providers differ.

### 11.1 What we promise everywhere

- fenice has no login. The Host has no shell and no SSH. We, the fenice
  project, have no way into your Host.
- Your Host runs only images signed with your own key. We cannot push an
  update to it.
- Your Host makes its own keys. Your Mac checks them on first contact.
  No secret is ever in your cloud's user-data or in the image.
- Your VM disks are encrypted. The key is on your Mac, not at the
  provider. A snapshot, a rescue boot or a reused drive shows only
  ciphertext.
- Your VMs cannot reach the cloud metadata service. Your Host holds no
  cloud role. Its only cloud key can add backups to one bucket, and it
  cannot delete them.
- The only open port is WireGuard. It does not answer anyone without your
  key.

### 11.2 What we do not promise

- We do not promise that the provider cannot read your VMs. While your
  Host runs, its memory holds your VMs and the disk key.
- We do not promise anything about a court order to the provider.
- We do not hide where your VMs connect to. The provider and the network
  see those addresses, and your DNS resolver sees the names.
- We do not protect a VM from itself. A VM that runs bad code can leak
  its own token and its own code.

### 11.3 On AWS or Google Cloud

- AWS: AWS says in its contract that its staff have no technical means to
  read your instance's memory or its encrypted disks. We cannot check
  this. AWS can be ordered by US courts to hand over data, also in EU
  regions.
- Google Cloud: Google can technically read your Host's memory. It logs
  most staff access in Access Transparency, which you can read. Google
  can be ordered by US courts to hand over data, also in EU regions.

### 11.4 On a Hetzner or OVHcloud dedicated server

- The provider owns the machine and can touch it. It can attach a
  console, reboot it, or boot another system. A reboot clears the disk
  key from memory, and your disk stays encrypted.
- The provider also runs the firmware, the BMC and the network boot.
  Hetzner does not support your own Secure Boot keys, and OVHcloud boots
  every server through its own iPXE. So the provider can change what
  boots next, and at the next planned reboot (an update) your Mac would
  send the disk key to that changed image. The promise "your Host runs
  only images signed with your own key" does not hold here. Only measured
  boot with attestation (`remote-attestation.md`) would close this.
- Without such a change, reading memory from a running server needs a
  physical attack. We cannot stop one.
- Hetzner and OVHcloud are EU companies. They say they answer only EU
  authorities for EU data centers. OVHcloud's US subsidiary is under US
  law.
- If one of your VMs scans other networks or sends spam, the provider
  can block your whole server or your whole account.

### 11.5 The draft claim, corrected

> Your VMs can be read by you, by whoever controls your cloud account
> while your Host is unlocked, and by your provider, which runs the
> hardware. AWS says in its contract that its staff cannot; Google says
> it logs when its staff do; on a dedicated server the provider controls
> the firmware and the network boot, so it can change what boots before
> your Mac sends the disk key. A copy of your disk shows nothing without
> your Mac.

## 12. Controls fenice must build

Each control has a Proof or a test that tries the dangerous thing and
must see it fail (ADR 0011). "CI" means the test runs without a cloud;
"cloud" means it needs a real instance.

| # | Control | The test that must fail | Where |
|---|---|---|---|
| 1 | VMs cannot reach link-local (decision 9), also on a cloud Board | From a VM: the three `curl` and `getent` commands of section 7.2 time out or fail; the connection log shows the drop | CI (QEMU with a fake `169.254.169.254` listener) and cloud |
| 2 | The Host itself stops talking to the metadata service after first boot | After enrollment, a Host-side proof opens a socket to `169.254.169.254:80` and must get no answer; the health line says `mds=blocked` | CI and cloud |
| 3 | No IAM role, no service account; IMDS off on AWS | `aws ec2 describe-instances --query 'Reservations[].Instances[].[IamInstanceProfile,MetadataOptions.HttpEndpoint]'` must show `null` and `disabled`; on Google `gcloud compute instances describe` must show no `serviceAccounts`. The CLI refuses to finish the install otherwise | Cloud, install step |
| 4 | User-data is read once and holds only public data | Change user-data on the stopped instance to a different Mac pin, start it: the old Mac still connects, a client with the new pin is refused. The installer refuses to write anything that parses as a private key | Cloud; the refusal in CI |
| 5 | Nothing secret on the console | After enrollment, unlock and a backup, fetch the console through the provider API and search it for the disk key, the restic password, the backup secret key, PEM private key headers: none found | CI (QEMU serial capture) and cloud |
| 6 | Keys made on the Host, pins checked on the console | A second machine on the same address with another key: `fenice enroll` refuses because the pin does not match the console | CI |
| 7 | Disk encryption with the key from the Mac | Take a snapshot (or read the raw partition from a rescue system): no XFS signature, `blkid` finds no file system, and a VM's known file content is not found in the raw bytes | CI and cloud |
| 8 | Only one LUKS2 cipher accepted | A data partition with a `cipher_null` header: `feniced` refuses to unlock and says why | CI |
| 9 | No silent unlock after an unexpected reboot | Boot a copy of the disk on a second instance: `fenice unlock` asks a person instead of sending the key; with `--yes` in a script it still refuses for an unknown boot | CI |
| 10 | Only WireGuard is open | From an outside machine: `nmap -Pn -p- <host>` shows no open TCP port; a random UDP packet to 51820 gets no reply; `nc -vz <host> <feniced-port>` fails. The cloud firewall read through the API allows only UDP 51820 | Cloud; the nftables part in CI |
| 11 | `feniced` listens only on the tunnel | A client with the right TLS key but from outside the tunnel cannot connect | CI |
| 12 | Backup key is append-only | With the Host's key: deleting a version under `data/` returns `403`; `put-bucket-policy`, `delete-bucket` and listing another bucket fail; deleting `locks/x` succeeds. The CLI also checks with `aws iam simulate-principal-policy` at install | Cloud |
| 13 | Object Lock in compliance mode | With the user's admin key: deleting a locked version before its date returns `403` | Cloud, install step |
| 14 | No outbound scanning or mail by default | A VM sends SYNs to 500 addresses in one second: after the per-VM limit, packets drop and the log names the VM. `nc -vz <mail-server> 25` from a VM fails | CI |
| 15 | The health line does not claim side-channel safety in a VM | On a nested Board with the hypervisor bit set, the health line shows the side-channel status as `unknown`, never `ok` | CI (QEMU) |
| 16 | The serial console gives nothing | On the EC2 serial console or OVHcloud Serial over LAN, typed text has no effect and the health line does not change | Cloud |
| 17 | The VPC does not overlap the VM prefixes | The installer refuses a subnet that overlaps `10.200.0.0/16` (this already fails at boot through the DHCP check; the installer should catch it first) | CI |
| 18 | No crash dump, no hibernation | The Host kernel has no kexec and no hibernation (already in section 1); the installer never turns on EC2 hibernation; a proof checks `/sys/power/state` has no `disk` | CI |

New kernel options and their Proofs: `CONFIG_WIREGUARD`,
`CONFIG_DM_CRYPT` with AES-XTS, and later `CONFIG_TCG_TPM` with
`CONFIG_TCG_CRB` for a vTPM or a server TPM. WireGuard keys can be set up
from Go without cgo through netlink (`golang.zx2c4.com/wireguard/wgctrl`
uses generic netlink on Linux) [code, not checked in detail].

## 13. Could not verify

- Whether AWS NitroTPM or Google's vTPM work on an instance with nested
  virtualization turned on.
- Whether Hetzner turns on SEV-SNP in the AX162's BIOS, or lets a
  customer change it through the KVM console.
- Whether AWS `.metal` instances or Google bare metal let a customer run
  SEV-SNP or TDX guests with their own hypervisor.
- The default IMDS hop limit for an AMI that fenice registers itself. The
  AWS blog on IMDSv2 hop limits could not be read in full; section 7
  sets the limit explicitly, so the default does not matter.
- Whether Google encrypts memory during live migration; the page says
  only that the connection is authenticated.
- Google's exact list of cases where Access Transparency writes no log.
- OVHcloud's disk wipe process between customers, its abuse deadlines,
  and whether it analyses traffic for abuse.
- A Hetzner audit log for Robot actions (rescue, reset, KVM console
  requests).
- restic's own manual text on `--no-lock` and `backup`; the claim comes
  from the restic forum.
- A layout of Google Cloud Storage (retention policy, soft delete, IAM
  conditions on the `locks/` prefix) that works with restic; not tested.
- Whether Hetzner has a US subsidiary that could be reached by the CLOUD
  Act through its US cloud locations.
- The text of the Ontario judgment in King v. OVH, and whether the
  challenge was decided in 2026; only news and blog reports were read.
- The exact section number of the Nitro text in the AWS Service Terms.
- That `wgctrl` has no cgo on Linux; only its design was recalled, not
  its code.

## Sources

AWS:
- https://docs.aws.amazon.com/whitepapers/latest/security-design-of-aws-nitro-system/no-aws-operator-access.html
- https://aws.amazon.com/service-terms/
- https://aws.amazon.com/blogs/security/delivering-on-the-aws-digital-sovereignty-pledge-control-without-compromise/
- https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nested-virtualization.html
- https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/sev-snp.html
- https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-console.html
- https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-metadata.html
- https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html
- https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-existing-instances.html
- https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/user-data.html
- https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nitrotpm.html
- https://docs.aws.amazon.com/ebs/latest/userguide/how-ebs-encryption-works.html
- https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html
- https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs.html
- https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html
- https://aws.amazon.com/compliance/cloud-act/
- https://aws.amazon.com/security/penetration-testing/
- https://aws.amazon.com/aup/

Google Cloud:
- https://docs.cloud.google.com/assured-workloads/access-transparency/docs/overview
- https://docs.cloud.google.com/assured-workloads/access-transparency/docs/supported-services
- https://cloud.google.com/cloud-provider-access-management/access-transparency/docs/reading-logs
- https://docs.cloud.google.com/compute/docs/instances/live-migration-process
- https://docs.cloud.google.com/compute/docs/instances/nested-virtualization/overview
- https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/supported-configurations
- https://docs.cloud.google.com/compute/docs/troubleshooting/viewing-serial-port-output
- https://docs.cloud.google.com/compute/docs/metadata/querying-metadata
- https://docs.cloud.google.com/compute/docs/metadata/overview
- https://docs.cloud.google.com/kubernetes-engine/docs/how-to/protecting-cluster-metadata
- https://docs.cloud.google.com/logging/docs/audit
- https://docs.cloud.google.com/vpc/docs/packet-mirroring
- https://docs.cloud.google.com/docs/security/encryption/customer-supplied-encryption-keys
- https://docs.cloud.google.com/compute/shielded-vm/docs/shielded-vm
- https://docs.cloud.google.com/storage/docs/bucket-lock
- https://services.google.com/fh/files/misc/google_cloud_governmentrequestsfor_cloud_customer_data_v2_1018.pdf
- https://cloud.google.com/terms/aup

Hetzner:
- https://www.hetzner.com/legal/dedicated-server/
- https://www.hetzner.com/legal/system-policies/
- https://www.hetzner.com/legal/terms-and-conditions/
- https://www.hetzner.com/legal/legal-notice/
- https://docs.hetzner.com/general/company-and-policy/data-protection-at-hetzner/
- https://docs.hetzner.com/robot/dedicated-server/maintenance/kvm-console/
- https://docs.hetzner.com/robot/dedicated-server/virtualization/vkvm/
- https://www.hetzner.com/unternehmen/rescue-system/
- https://www.hetzner.com/dedicated-rootserver/matrix-ax/
- https://docs.hetzner.com/storage/object-storage/faq/buckets-objects/
- https://status.hetzner.com/incident/5517a22b-2040-4ee3-9929-d2f480e7e163
- [forum] https://community.hetzner.com/tutorials/solving-potential-netscan-on-windows/
- [forum] https://lists.torproject.org/mailman3/hyperkitty/list/tor-relays@lists.torproject.org/message/KWSEYSWFKD55P4VVBYOTHHOEIBRZODRT/
- [forum] https://www.webhostingtalk.com/showthread.php?t=1246752
- [forum] https://www.webhostingtalk.com/showthread.php?t=1185038

OVHcloud:
- https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/bring-your-own-image
- https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/ipmi
- https://docs.ovhcloud.com/en/guides/storage-and-backup/object-storage/s3-managing-object-lock
- https://storage.gra.cloud.ovh.net/v1/AUTH_325716a587c64897acbef9a4a4726e38/contracts/86292e8-contrat_genServices-IE-9.0.pdf
- https://us.ovhcloud.com/legal/faqs/cloud-act/
- https://us.ovhcloud.com/legal/faqs/legal-law-enforcement/
- https://corporate.ovhcloud.com/sites/default/files/2022-12/ovh-groupe-urd-2022-vdef.pdf
- https://corporate.ovhcloud.com/en/trusted-cloud/ethics-compliance/
- https://corporate.ovhcloud.com/en/newsroom/news/ovhcloud-bare-metal-2026-amd/
- https://labs.ovhcloud.com/en/confidential-computing-occam/
- [news] https://www.heise.de/en/news/Canadian-Court-OVHcloud-from-France-must-hand-over-user-data-11092029.html

Confidential computing:
- https://cdrdv2-public.intel.com/853286/intel-tdx-module-base-spec-348549006.pdf
- https://cdrdv2-public.intel.com/865799/intel-tdx-module-td-partitioning-spec-354807005.pdf
- https://lpc.events/event/18/contributions/1918/attachments/1632/3406/02-lpc2024_mc_tdp_vtpm.pdf
- https://github.com/AMDESE/AMDSEV/issues/63
- https://github.com/kvm-x86/linux/commit/e30aa03d032d
- https://github.com/firecracker-microvm/firecracker/issues/2332
- https://www.cloudhypervisor.org/blog/cloud-hypervisor-v52.0-released/
- https://www.cloudhypervisor.org/blog/cloud-hypervisor-v55.0-released/

Law and incidents:
- https://www.law.cornell.edu/uscode/text/18/2713
- https://eur-lex.europa.eu/eli/reg/2016/679/oj
- https://www.justice.gov/usao-wdwa/pr/former-seattle-tech-worker-convicted-wire-fraud-and-computer-intrusions
- https://dl.acm.org/doi/full/10.1145/3546068

Remote access and backups:
- https://www.wireguard.com/protocol/
- https://www.wireguard.com/papers/wireguard.pdf
- https://tailscale.com/blog/how-tailscale-works
- https://tailscale.com/kb/1226/tailnet-lock
- https://github.com/restic/rest-server
- [forum] https://forum.restic.net/t/any-way-to-get-restic-to-work-with-s3-object-locking-or-a-read-only-key/6858
