# Cloud providers: where fenice can run, and what each one offers

Date: 2026-12-17. Research for running the Host in the cloud. It touches
PLAN.md decisions 4, 9, 10, 12, 18, 20, 23, 26 and 27, the "Not in
version 1" list (access from outside the home network), THREAT_MODEL.md
sections 1 and "Who we defend against", and builds on
`nested-virtualization.md`, `remote-attestation.md` and `similar-projects.md`.

## Question

Which clouds can run the Host, and what does each one need and offer? For
AWS, Google Cloud, Hetzner (Cloud and dedicated servers), OVHcloud (Public
Cloud and dedicated servers), and Azure (only to confirm it is out):

1. Can the Host run there: a virtual instance with nested KVM, or a
   dedicated or bare-metal server with a real `/dev/kvm`?
2. How does a custom UEFI image get there, in which format, with which
   size limits?
3. Are UEFI variables kept across a reboot and a stop and start? Decision
   20 uses `BootNext` for the A/B rollback.
4. Can we enroll our own Secure Boot keys?
5. Is there a vTPM, and does it work together with nested virtualization?
6. Are there confidential VMs (AMD SEV-SNP, Intel TDX), and can one also
   run nested KVM? This decides whether "not even the provider can read
   your VMs" is possible.
7. Serial console: read-only log, interactive access, and whether the
   provider logs it.
8. Is there a watchdog device for the guest?
9. Price for about 4 vCPU and 16 GB, and 8 vCPU and 32 GB, in an EU and a
   US region; the cheapest suitable dedicated server; egress per GB.
10. Regions and the company's jurisdiction.
11. Terms of service that matter to us: nested VMs, scanning, security
    tools.

## How each claim is known

- **[docs]**: the provider's own documentation, API reference, price page or
  terms page, read on 2026-12-17. The URL is given next to the claim.
- **[spec]**: a vendor specification (Intel TDX).
- **[tracker]**: a third-party price tracker that copies the provider's
  price list. Used only where the provider's page is built by script and
  could not be read. The tracker and its date are named.
- **[third party]**: a blog, forum or another company's page. Used only where
  no primary source was found, and marked every time.
- **[fenice]**: this repository at `001224d` (`main`).
- **[inference]**: my own conclusion from the sources around it.
- No cloud account was made, no cloud API was called and nothing was run.
  Prices are list prices without VAT, on-demand, on 2026-12-17 unless
  another date is given. "Per month" is the hourly price times 730 hours
  unless the provider gives a monthly price.

## Result

- **No cloud lets the Host run inside a confidential VM.** On AWS, SEV-SNP
  exists only on AMD `m6a`, `c6a` and `r6a`, and nested virtualization only
  on Intel types [docs]. On Google Cloud, SEV and SEV-SNP run on AMD types,
  which do not support nesting (except N4D, which is not a confidential
  type); TDX runs on C3 and C4, but inside a TDX guest "VMX instructions
  are not directly available" [spec]. So the owner's draft claim is right:
  the provider can always read the VMs. "Not even the provider" is not
  possible on any of the four clouds in 2026.
- **Two kinds of target work, and they differ in what fenice controls.**
  A dedicated server (Hetzner, OVHcloud, AWS `.metal`) gives a real
  `/dev/kvm`; the Host's own side-channel controls (core scheduling,
  microcode, `vulnerabilities/*` files) hold as on the laptop. A nested
  instance (AWS 7th and 8th generation Intel, Google Cloud Intel types)
  works, but those controls depend on the outer hypervisor, as
  `nested-virtualization.md` found.
- **Hetzner Cloud is out:** "nested virtualization possible? No, this is
  not possible on cloud server" [docs]. **OVH Public Cloud is out for
  production:** it passes the `vmx` flag, but "as soon we will live-migrate
  your instance ... your kernel may panic" [docs]. **Azure is out:**
  "Non-Microsoft virtualization on Hyper-V virtualization isn't supported"
  [docs].
- **The A/B rollback of decision 20 needs one design per provider.** AWS
  virtual instances keep non-volatile UEFI variables across reboot and stop
  and start; AWS bare metal does not keep them across stop and start
  [docs]. Google does not document it. OVHcloud dedicated servers must keep
  network boot first in `BootOrder`, and OVH's own iPXE then chains the file
  named by the API field `efiBootloaderPath` [docs]. So on OVH the
  "default slot" is a setting in OVH's API, not in the server's NVRAM.
- **Own Secure Boot keys are easy on AWS and Google Cloud, hard on
  dedicated servers.** AWS takes a full variable store at
  `register-image --uefi-data` [docs]; Google takes PK, KEK, db and dbx
  files at `gcloud compute images create` [docs]. Hetzner says "You can
  enable it, but we do not support it", and then the rescue system stops
  working [docs]. OVH does not document it.
- **AMD dedicated servers need a kernel change.** The Host kernel has
  `# CONFIG_KVM_AMD is not set` [fenice]. The cheapest Hetzner and most OVH
  servers are AMD. An Intel-only start limits us to Hetzner EX-line and
  OVH RISE-1, RISE-2, RISE-6, Advance-5 and Scale-i servers.
- **No cloud VM has a documented watchdog device.** A Google engineer wrote
  in 2024 that GCE "will introduce a virtual watchdog timer device,
  implemented to appear as an Intel 6300ESB" [third party: Debian bug], but
  no Google page documents it. Dedicated servers have the chipset's own
  watchdog.
- **Scanning from the Host gets the whole server blocked.** Hetzner forbids
  "The scanning of foreign networks or foreign IP addresses"; OVHcloud
  forbids "intrusion attempts (including, but not limited to port scans,
  sniffing, spoofing)" [docs]. A hostile VM that scans gets every VM on
  that Host cut off. The egress allowlist and a per-VM connection rate
  limit matter more in the cloud than at home.
- **Price for one Host with room for several VMs** (8 or more cores, 32 GB
  or more): OVH RISE-1 (Intel, 6 cores, 32 GB) EUR 56.99 per month; Hetzner
  EX63 (Intel, 20 cores, 64 GB) EUR 149 per month; AWS `m7i.2xlarge`
  nested (8 vCPU, 32 GB) about USD 294 (us-east-1) to USD 353 (Frankfurt)
  per month; AWS `c7i.metal-24xl` about USD 3,127 per month. Dedicated
  servers include traffic; AWS charges about USD 0.09 per GB out [tracker],
  Google USD 0.12 per GiB (Premium Tier) [docs].
- **Recommendation:** support Hetzner dedicated (Intel EX line) first, then
  OVHcloud dedicated and AWS (nested on Intel 7i/8i, and `.metal`) second,
  Google Cloud later, and Hetzner Cloud, OVH Public Cloud and Azure never.
  Section 12.

## 1. Can the Host run there?

| Provider and product | Real `/dev/kvm` or nested | Which types | Turned on by |
|---|---|---|---|
| AWS EC2 virtual | Nested. "KVM and Hyper-V are the supported L1 hypervisors" | Intel only: M7i, M7i-flex, M8i, M8id, M8i-flex, C7i, C7i-flex, C8i, C8id, C8i-flex, R7i, R7iz, R8i, R8id, R8i-flex, X8i, I7i, I7ie | `--cpu-options "NestedVirtualization=enabled"` at launch, or `modify-instance-cpu-options --nested-virtualization enabled` when stopped |
| AWS EC2 `.metal` | Real | Any x86 `.metal`, for example `c7i.metal-24xl` | Nothing |
| Google Cloud | Nested. "Only Linux KVM is supported" | All except E2, Arm, memory-optimized (but M4 and M4N) and AMD (but N4D) | `gcloud compute instances create VM --enable-nested-virtualization`; API field `advancedMachineFeatures.enableNestedVirtualization`; the org policy `compute.managed.disableNestedVirtualization` (and the legacy `compute.disableNestedVirtualization`) must not be enforced |
| Hetzner Cloud | No | "No, this is not possible on cloud server" | |
| Hetzner dedicated | Real | Every line; AX is AMD, EX is Intel | Nothing |
| OVH Public Cloud | Nested, but not stable | `vmx` is passed; "as soon we will live-migrate your instance ... your kernel may panic" | Nothing |
| OVH dedicated | Real | Every range; most are AMD | Nothing |
| Azure | Hyper-V only | "Non-Microsoft virtualization on Hyper-V virtualization isn't supported" | |

Sources: AWS nested virtualization page
(https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nested-virtualization.html),
Google nested overview, enabling and constraint pages
(https://docs.cloud.google.com/compute/docs/instances/nested-virtualization/overview,
https://docs.cloud.google.com/compute/docs/instances/nested-virtualization/enabling,
https://docs.cloud.google.com/compute/docs/instances/nested-virtualization/managing-constraint),
Hetzner Cloud FAQ (https://docs.hetzner.com/cloud/servers/faq/), OVH Public
Cloud FAQ (https://docs.ovhcloud.com/en/guides/public-cloud/cross-functional/faq-pci),
Microsoft Learn (https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/nested-virtualization).

Corrections to earlier research:

- `nested-virtualization.md` lists AWS as "C8i, M8i and R8i from
  2026-02-16; more 7th and 8th generation Intel types from 2026-06-18".
  Today's AWS page lists the 18 families in the table above. The earlier
  note is right, only less complete.
- The private notes say Azure supports nested virtualization "on Dv3+/Dv5
  families". That is true for Hyper-V inside, but not for KVM, which is what
  fenice needs.

What this means for fenice [inference]:

- On a nested instance, everything in the "Which THREAT_MODEL.md section 1
  controls still hold" table of `nested-virtualization.md` applies: core
  scheduling (decision 26) does not hold by itself, microcode (decision 27)
  is the provider's job, and the `vulnerabilities/*` files say "Unknown".
- The Host kernel builds only Intel KVM: `os/kernel/rules.txt` line 91 has
  `# CONFIG_KVM_AMD is not set`, and `os/kernel/kvm.config` the same
  [fenice]. Every nested type on AWS is Intel, and Google's are Intel except
  N4D, so nested targets fit today's kernel. AMD dedicated servers need
  `CONFIG_KVM_AMD=y` and a new set of rules (SEV and the nSVM code in
  `nested-virtualization.md`).

## 2. Boot: how a custom UEFI image gets there

The Host image is a GPT disk with two EFI partitions (A and B) and a data
partition (decision 20). Each provider takes it differently.

### AWS

Upload a raw disk to S3, turn it into an EBS snapshot, and register an AMI
from the snapshot in UEFI mode:

```
aws ec2 import-snapshot \
    --disk-container 'Format=raw,UserBucket={S3Bucket=my-bucket,S3Key=fenice.raw}'
aws ec2 register-image --name fenice-0.4.0 --architecture x86_64 \
    --boot-mode uefi --ena-support --tpm-support v2.0 \
    --virtualization-type hvm --root-device-name /dev/xvda \
    --block-device-mappings 'DeviceName=/dev/xvda,Ebs={SnapshotId=snap-...}' \
    --uefi-data "$(cat uefi-store.bin)"
```

- VM Import/Export accepts OVA, VMDK, VHD/VHDX and raw, and both boot modes,
  `uefi` and `legacy-bios` [docs:
  https://docs.aws.amazon.com/vm-import/latest/userguide/prerequisites.html].
- `--uefi-data` and `--tpm-support` are described in sections 3 to 5.
- Size limits for the snapshot import were not checked. The Host image is
  small, so they do not matter for the boot disk.
- The Board needs `CONFIG_ENA_ETHERNET` and `CONFIG_BLK_DEV_NVME`
  (`nested-virtualization.md`).

### Google Cloud

Pack the raw disk as `disk.raw` in a gzip tar, upload it to Cloud Storage
and create an image with the UEFI feature:

```
tar --format=oldgnu -Sczf fenice.tar.gz disk.raw
gcloud compute images create fenice-0-4-0 \
    --source-uri gs://my-bucket/fenice.tar.gz \
    --guest-os-features=UEFI_COMPATIBLE,GVNIC
```

- The file must be named `disk.raw`, the tar must use `--format=oldgnu`,
  the disk can be at most 2048 GB, and its size must be a whole number of GB
  [docs: https://docs.cloud.google.com/compute/docs/import/import-existing-image].
- The same page asks for "an MBR partition table, or a hybrid GPT partition
  table with an MBR bootloader". That page is about the old import tool and
  does not mention UEFI. `UEFI_COMPATIBLE` "boots the image with UEFI
  firmware and enables Shielded VM features" [docs:
  https://docs.cloud.google.com/compute/docs/images/create-custom]. Whether
  a pure GPT disk with no MBR boot code is accepted was not verified.
- Google says image import is moving to "Migrate to Virtual Machines".
- The Board needs `CONFIG_GVE` or `CONFIG_VIRTIO_NET`, and `CONFIG_BLK_DEV_NVME`
  or `CONFIG_SCSI_VIRTIO`. C3 bare metal needs IDPF (private notes).

### Hetzner dedicated

There is no image upload. Two ways:

- **Rescue system and `dd`.** Activate the rescue system in Robot, reboot,
  SSH in and write the disk: `xz -dc fenice.raw.xz | dd of=/dev/nvme0n1
  bs=4M`. The rescue runs from RAM [third party: Hetzner community
  tutorial, https://community.hetzner.com/tutorials/custom-os-images-with-packer/].
  `installimage` takes only a tar of a Linux root file system, so it does
  not fit (private notes).
- **KVM console with an ISO.** The KVM console is "free for 3 hours" and
  must be ordered through a support request; ISO files are mounted over SMB
  or with a "Connect ISO" button [docs:
  https://docs.hetzner.com/robot/dedicated-server/maintainance/kvm-console/].

Boot mode: "We now deploy our new server models by default with UEFI boot.
The models no longer have Legacy/BIOS support (CSM)" [docs:
https://docs.hetzner.com/robot/dedicated-server/operating-systems/uefi/].
The KVM console page adds that UEFI PXE boot "is required for the Rescue
system, Hardware checks, Recovery/Maintenance/Backup", and that on a UEFI
install "you either need to maintain the boot order through the installed
OS (efibootmgr) or ... restore it with this KVM console" [docs: the console's
login page, https://fsn1-kvm48.hetzner.com/, quoted by search; not read
directly].

### OVHcloud dedicated

- **Bring Your Own Image (BYOI).** `POST /dedicated/server/{serviceName}/reinstall`
  with `"operatingSystem": "byoi_64"`. Only `imageURL`, `imageType` (`qcow2`
  or `raw`) and `efiBootloaderPath` are required. The image "must be smaller
  than the server RAM minus 3GiB", must contain a partition table, and is
  written to the first disk only. The page also says the image "needs
  cloud-init or a compatible alternative"; a config drive partition is added
  only if a customization is set [docs:
  https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/bring-your-own-image].
  For fenice: `"efiBootloaderPath": "\\EFI\\A\\fenice.efi"` (the path is an
  example).
- **Custom iPXE script.** `PUT /dedicated/server/{serviceName}` with a
  `bootScript` field [docs:
  https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/ipxe-scripts].
  This could boot `fenice.efi` over HTTPS with no disk write. The page has
  no example that chains an EFI file, and a custom script "skip[s] the
  automatic microcode loading" (boot-process page, section 3).

### OVH Public Cloud

OpenStack images with `hw_firmware_type=uefi` [docs: OpenStack,
https://docs.openstack.org/glance/latest/admin/useful-image-properties.html;
third party for OVH: https://fossil.nours.eu/notes/doc/trunk/freebsd-at-ovhcloud.md].
Not needed, because nested KVM there is not stable.

## 3. UEFI variables and the A/B rollback (decision 20)

Decision 20 boots a new slot once with `BootNext`, and makes it the default
only after `fenice host confirm`. That needs the firmware to keep variables
that the Host writes.

| Provider | Variables kept? | Source |
|---|---|---|
| AWS virtual | Yes, for instances launched on or after 2022-05-11: "UEFI variables that are marked as non-volatile are persisted on reboot and stop/start" | https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/uefi-variables.html |
| AWS bare metal | No across stop and start: "Bare metal instances don't preserve UEFI non-volatile variables across instance stop/start operations" | same page |
| Google Cloud | Not documented. Google says only that "Compute Engine virtualizes these variables" and asks not to store secrets there | https://docs.cloud.google.com/compute/docs/images/create-custom |
| Hetzner dedicated | Real firmware NVRAM. The boot order must keep UEFI PXE reachable for the rescue system | Hetzner UEFI page and KVM console page above |
| OVH dedicated | Real firmware NVRAM, but "Do not change the boot order in your server's BIOS/UEFI settings or via tools like `efibootmgr`. PXE (network boot) must remain the first boot option." OVH's iPXE then loads "the EFI bootloader path (`efiBootloaderPath`)" with sanboot, and falls back to rEFInd | https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/boot-process |

AWS also lets anyone with the right IAM permission read the store:
`aws ec2 get-instance-uefi-data --instance-id i-...` returns it as base64 of
zlib data, and `python-uefivars` decodes it [docs:
https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_GetInstanceUefiData.html].
That is a useful test tool: the Mac can check `BootNext` and `BootOrder`
after an update.

What this means for fenice [inference]:

- **AWS virtual:** decision 20 works as designed.
- **AWS bare metal and Google Cloud:** a stop and start may lose `BootOrder`
  and the Boot#### entries. The firmware then boots the fallback path
  `\EFI\BOOT\BOOTX64.EFI` of the first EFI partition it finds. So each slot
  should hold its image at the fallback path too, and "which slot is the
  default" must also be readable from the disk, not only from NVRAM. This
  needs a test on each provider before it is supported.
- **Hetzner dedicated:** the try-boot can use `BootNext` (it is used once,
  then the firmware deletes it). The default must stay in a `BootOrder` that
  still reaches UEFI PXE, or the rescue system stops working.
- **OVH dedicated:** `BootOrder` belongs to OVH. A one-time `BootNext` to the
  new slot should still work, because the UEFI spec makes `BootNext` win
  over `BootOrder` (not tested on OVH hardware). But the default slot is
  OVH's `efiBootloaderPath`, which only the OVH API changes. So
  `fenice host confirm` on OVH means one more call, `PUT
  /dedicated/server/{serviceName}` with the new path. The OVH API key should
  stay on the Mac, not on the Host, so the CLI makes this call.
- On OVH every normal boot goes through OVH's network boot service first.
  OVH chooses what runs before `fenice.efi`. That is no worse than "the
  provider owns the hardware", but it belongs in the threat model.

## 4. Secure Boot with our own keys (decision 23)

**AWS.** Build a variable store with our PK, KEK, db and dbx, and register
the AMI with it:

```
./uefivars.py -i none -o aws -O uefi-store.bin \
    -P PK.esl -K KEK.esl --db db.esl --dbx dbx.esl
aws ec2 register-image ... --boot-mode uefi --uefi-data "$(cat uefi-store.bin)"
```

AWS: "you must sign your boot images *before* you enroll the keys, otherwise
you won't be able to boot your instance" [docs:
https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/uefi-secure-boot-optionB.html,
quoted through search; the page body did not load in the fetch tool]. The
tool is https://github.com/awslabs/python-uefivars.

**Google Cloud.** Give the keys when the image is made:

```
gcloud compute images create fenice-0-4-0 --source-uri gs://... \
    --guest-os-features=UEFI_COMPATIBLE \
    --platform-key-file=PK.der --key-exchange-key-file=KEK.der \
    --signature-database-file=db.der --forbidden-database-file=dbx.der
```

Keys are DER X.509 certificates or raw binary; "Adding your own certificates
will overwrite the default ones rather than merging them"; and "You can't add
certificates to Compute Engine UEFI variables directly" [docs:
https://docs.cloud.google.com/compute/shielded-vm/docs/creating-shielded-images].
Secure Boot is off by default even with `UEFI_COMPATIBLE`; it is turned on
per VM with `--shielded-secure-boot`.

**Hetzner.** Cloud: Secure Boot is not supported (Hetzner Cloud FAQ).
Dedicated: "You can enable it, but we do not support it. If you enable it,
the rescue system and automatic installation will not be available anymore"
[docs: Hetzner UEFI page]. Keys would be enrolled by hand in the firmware
setup through the KVM console.

**OVH dedicated.** Not documented. [inference] Every boot first runs OVH's
iPXE from the network. With only our keys in db, OVH's iPXE would not be
allowed to run, so boot-to-disk, rescue and reinstall through OVH would stop
working unless OVH's signing certificate is also in db. Could not verify.

What this means for fenice [inference]: decision 23 waits for milestone 10
because the Dell laptop may need Microsoft keys for option ROMs. A cloud VM
has no option ROMs of ours to load, so on AWS and Google Cloud the image can
carry only fenice's own keys from the first cloud release. On dedicated
servers it stays a manual and unsupported step.

## 5. vTPM

| Provider | vTPM | With nested virtualization? |
|---|---|---|
| AWS | NitroTPM, TPM 2.0 over CRB. Needs UEFI boot and an AMI with `--tpm-support v2.0`. Listed for M7i, C7i, R7i, M8i, C8i, R8i and many more virtual types; not for `.metal`. "The NitroTPM state is not included in Amazon EBS snapshots" | Not stated. Both lists contain the same Intel types, so the combination is at least offered by type [inference] |
| Google Cloud | Shielded VM vTPM, "fully compatible with the" TCG TPM 2.0 library spec; on by default with `UEFI_COMPATIBLE`. Not on bare metal except A4X and C4A | Not stated |
| Hetzner, OVH dedicated | A hardware TPM if the board has one; not documented per model | Not relevant (no nesting) |

Sources: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/enable-nitrotpm-prerequisites.html,
https://docs.cloud.google.com/compute/shielded-vm/docs/shielded-vm,
https://docs.cloud.google.com/compute/docs/images/create-custom.

For fenice: the Host kernel has no TPM driver today (`remote-attestation.md`
point 4). NitroTPM and the Google vTPM are CRB devices, so `CONFIG_TCG_CRB`
is the one to add. A vTPM is run by the provider, so a quote from it proves
which image booted to us, not that the provider cannot read the VMs
[inference, as in `remote-attestation.md`].

## 6. Confidential VMs and nesting

| Provider | Confidential VM types | Can the same VM run nested KVM? |
|---|---|---|
| AWS | AMD SEV-SNP only, on `m6a`, `c6a` and `r6a` (`.large` to `.8xlarge` or `.16xlarge`). Shared tenancy only in US East (Ohio) and Europe (Ireland); 10% extra on the on-demand price. No Intel TDX type was found | No. Nested is only on Intel types (section 1), SEV-SNP only on AMD types |
| Google Cloud | AMD SEV: C2D, N2D, C3D, C4D, G4. AMD SEV-SNP: N2D only. Intel TDX: C3, C4, A3 | SEV and SEV-SNP: no, nesting excludes AMD types except N4D, and N4D is not a confidential type. TDX: not stated by Google; the TDX architecture does not allow it (below) |
| Azure | SEV-SNP and TDX sizes exist | Not relevant: no KVM inside |
| Hetzner, OVH | No confidential VM product found | |

Sources: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/sev-snp.html,
https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/supported-configurations.

**Why TDX cannot host Firecracker.** Intel's TD Partitioning spec, the only
way a TDX guest can run VMs of its own, says: "A TD may contain up to 4
VMs. The primary VM (known as the L1 VM) may act as a virtual machine
monitor ... Up to 3 nested VMs (known as the L2 VMs)", and "VMX instructions
are not directly available to the L1 VMM. This is indicated by CR4.VMXE (bit
13) value being 0. Instead, it uses interface functions provided by the TDX
module" [spec: Intel TDX Module 1.5 TD Partitioning Architecture
Specification, 354807-001, sections 11.1 and 23.1.1,
https://cdrdv2-public.intel.com/773039/intel-tdx-module-1.5-td-partitioning-spec-354807001.pdf].
KVM needs VMX, and fenice runs more than 3 VMs. So a fenice Host cannot run
inside a TDX guest.

What this means [inference]: on every cloud in this note the provider can
read the Host's memory and so every VM. That matches the draft claim. Real
"not even the provider" needs confidential VMs made by the Host itself
(SEV-SNP on an EPYC dedicated server with a VMM that supports it), and
`remote-attestation.md` already found that Firecracker does not support
SEV-SNP or TDX, and that physical memory attacks are outside AMD's and
Intel's threat models. The provider of a dedicated server has that physical
access.

## 7. Serial console

The normal Host image has no shell, so the interactive console is only
useful for the Rescue image and the Debug build. What matters for the normal
image is a read-only log of the boot and the health line.

**AWS.** Turn it on once per account and Region, then:

```
aws ec2 enable-serial-console-access --region eu-central-1
aws ec2-instance-connect send-serial-console-ssh-public-key \
    --instance-id i-0123456789abcdef0 --serial-port 0 \
    --ssh-public-key file://my_key.pub --region eu-central-1
ssh -i my_key i-0123456789abcdef0.port0@serial-console.ec2-instance-connect.eu-central-1.aws
aws ec2 get-console-output --instance-id i-0123456789abcdef0 --latest --output text
```

- Works on "All virtualized instances built on the Nitro System" and on
  bare metal except Mac, `a1`, `g5g` and some `u-*` types; in every Region
  except the AWS European Sovereign Cloud (Germany) [docs:
  https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-serial-console-prerequisites.html].
- One session at a time, about 1 hour long; the port is `ttyS0`; "Amazon
  EC2 doesn't record the instance's console output while a serial console
  session is connected" [docs:
  https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/connect-to-serial-console.html].
- The API calls are AWS API calls and so go to CloudTrail [inference; not
  checked on the CloudTrail page]. The console bytes pass through AWS's
  service, so AWS can see them.

**Google Cloud.**

```
gcloud compute instances add-metadata VM --metadata serial-port-enable=TRUE
gcloud compute connect-to-serial-port VM --port=1
gcloud compute instances get-serial-port-output VM --port=1
```

- `get-serial-port-output` returns "the most recent 1 MB of output per
  port". With the metadata `serial-port-logging-enable=true`, the output
  goes to Cloud Logging, which "retains logs for 30 days". An organization
  can block both with `compute.disableSerialPortAccess` and
  `constraints/compute.disableSerialPortLogging` [docs:
  https://docs.cloud.google.com/compute/docs/troubleshooting/viewing-serial-port-output,
  https://docs.cloud.google.com/compute/docs/troubleshooting/troubleshooting-using-serial-console].
- Each interactive session writes `google.ssh-serialport.v1.connect` and
  `disconnect` entries to the audit log (same page).

**Hetzner.** Cloud: a VNC console only. Dedicated: no serial console is
documented; the KVM console is graphical, on request, 3 hours free (section 2).

**OVH dedicated.** IPMI Serial over LAN, in the browser or over SSH through
OVH's gateway ("Connect via SSH key (SoL)" in the OVHcloud Console). "Not
every server offers every method" [docs:
https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/ipmi;
details quoted through search].

For fenice [inference]: the Host prints its health line to the console.
On AWS and Google Cloud, `get-console-output` and `get-serial-port-output`
let the Mac read it with no SSH and no shell on the Host, which fits ADR 0008
well. On Hetzner dedicated there is nothing similar, so a Host that fails
before the network is up can only be seen through a booked KVM console.

## 8. Watchdog

| Provider | Watchdog for the guest | Source |
|---|---|---|
| AWS | None found | `nested-virtualization.md`; no device in the EC2 docs read here |
| Google Cloud | None documented. A Google engineer wrote in Debian bug #1067908 (2024-03-28): "GCE will introduce a virtual watchdog timer device, implemented to appear as an Intel 6300ESB" | [third party] https://bugs.debian.org/cgi-bin/bugreport.cgi?bug=1067908 |
| OVH Public Cloud | OpenStack's image property `hw_watchdog_action` "Enables a virtual hardware watchdog device"; whether OVH honours it was not checked | https://docs.openstack.org/glance/latest/admin/useful-image-properties.html |
| Hetzner, OVH dedicated | The chipset's own watchdog (`iTCO_wdt` on Intel boards, as on the Dell Board; on AMD probably `sp5100_tco`), per model | [fenice] `os/board/dell-precision-5540/linux.config` line 58; AMD driver not checked |

So on AWS and Google Cloud, decision 20 rests on `panic=10` alone, as
`nested-virtualization.md` already said. A hang without a panic is then
caught only from the outside (the Mac sees no health line and stops the
instance through the provider's API).

## 9. Prices

All prices without VAT, on-demand, read on 2026-12-17 unless noted.

### Virtual instances with nested KVM

| Provider | Type | Region | Per hour | Per month | Source |
|---|---|---|---|---|---|
| AWS | `m7i.xlarge` (4 vCPU, 16 GiB) | us-east-1 | USD 0.2016 | USD 147.17 | [tracker] https://ec2.shop |
| AWS | `m7i.xlarge` | eu-central-1 (Frankfurt) | USD 0.2415 | USD 176.30 | [tracker] ec2.shop |
| AWS | `m7i.xlarge` | eu-west-1 (Ireland) | USD 0.2247 | USD 164.03 | [tracker] ec2.shop |
| AWS | `m7i.2xlarge` (8 vCPU, 32 GiB) | us-east-1 | USD 0.4032 | USD 294.34 | [tracker] ec2.shop |
| AWS | `m7i.2xlarge` | eu-central-1 | USD 0.4830 | USD 352.59 | [tracker] ec2.shop |
| AWS | `m8i.xlarge` (4 vCPU, 16 GiB) | us-east-1 | USD 0.21168 | USD 154.53 | [tracker] https://instances.vantage.sh/aws/ec2/m8i.xlarge (updated 2026-12-17) |
| Google | `n2-standard-4` (4 vCPU, 16 GB) | us-central1 | USD 0.1942 | USD 141.77 (USD 113.46 with the full sustained use discount) | [tracker] https://gcloud-compute.com/n2-standard-4.html (updated 2026-12-13) |
| Google | `n2-standard-4` | europe-west1 (Belgium) | USD 0.2137 | USD 156.00 (124.81 with discount) | same |
| Google | `n2-standard-4` | europe-west3 (Frankfurt) | USD 0.2502 | USD 182.65 (146.18 with discount) | same |
| Google | `n2-standard-8` (8 vCPU, 32 GB) | us-central1 | about USD 0.388 | about USD 284 | [inference] N2 is priced per vCPU and per GB, so twice `n2-standard-4` |
| OVH Public Cloud | `b3-16` (4 vCore, 16 GB) | EU | EUR 0.1023 | EUR 74.68 (EUR 63.48 with a 12-month plan) | [docs] https://www.ovhcloud.com/en-ie/public-cloud/prices/ |
| OVH Public Cloud | `b3-32` (8 vCore, 32 GB) | EU | EUR 0.2046 | EUR 149.36 (EUR 126.95 with a 12-month plan) | same |

The AWS and Google price pages are built by script and could not be read by
the fetch tool, so the trackers were used. They should be checked in the
providers' calculators before any public number is quoted.

### Dedicated servers

| Provider | Server | CPU | RAM | Per month | Setup | Source |
|---|---|---|---|---|---|---|
| Hetzner | AX42 | AMD Ryzen 7 PRO 8700GE, 8 cores | 64 GB | EUR 99.00 | EUR 49.00 | [docs] https://www.hetzner.com/_resources/app/data/app/live_data_finder.md (generated 2026-12-17) |
| Hetzner | EX63 | Intel Core Ultra 7 265, 20 cores | 64 GB | EUR 149.00 (or EUR 0.2388 per hour) | EUR 74.00 | same, and https://www.hetzner.com/dedicated-rootserver/ex63/ |
| Hetzner | EX131 | Intel Xeon Gold 6731P, 32 cores | 128 GB ECC | EUR 559.00 | EUR 279.00 | same |
| OVH Eco | RISE-1 | Intel Xeon-E 2386G, 6 cores / 12 threads | 32 to 128 GB | EUR 56.99 | not read | [docs] https://eco.ovhcloud.com/en-ie/ |
| OVH Eco | RISE-2 | Intel Xeon-E 2388G, 8 cores / 16 threads | 32 to 128 GB | EUR 64.99 | not read | same |
| OVH | Advance-1 2024 | AMD EPYC 4244P, 6 cores | 32 to 192 GB | EUR 114.99 | not read | [docs] https://www.ovhcloud.com/en-ie/bare-metal/prices/ |
| OVH | Advance-5 2026 | Intel Xeon 6527P, 24 cores | | EUR 572.99 | not read | same |
| AWS | `c7i.metal-24xl` | Intel, 96 vCPU | 192 GiB | USD 3,127 (USD 4.284 per hour), us-east-1; USD 3,569 in eu-central-1 | | [tracker] ec2.shop |
| AWS | `m7i.metal-24xl` | Intel, 96 vCPU | 384 GiB | USD 3,532 (USD 4.8384 per hour), us-east-1; USD 4,231 in eu-central-1 | | [tracker] ec2.shop |

Notes:

- Hetzner sells its dedicated servers only in Finland and Germany (the
  "Locations" column of the list), even when priced in USD.
- The Hetzner prices are after the 2026-06-15 price change that the private
  notes describe; the AX162 is EUR 614 today, as they say.
- The Intel Core Ultra 7 265 in the EX63 has performance and efficiency
  cores and no SMT [inference from Intel's product line; not checked].
  Decision 26 assumes SMT siblings; the Board would have no sibling pairs and
  mixed core speeds.
- Whether the cheap OVH Kimsufi (KS-*) and Eco servers offer BYOI and Serial
  over LAN was not checked.

### Egress

| Provider | Price per GB out to the internet | Source |
|---|---|---|
| AWS | 100 GB per month free across all services, then USD 0.09 per GB for the first 10 TB in US and EU Regions | [tracker] https://egresscost.com/aws/data-transfer-pricing/ (says it copies aws.amazon.com/ec2/pricing/on-demand, checked 2026-09) |
| Google Cloud | Premium Tier: 1 GiB free, then USD 0.12 per GiB up to 1 TiB, USD 0.11 to 10 TiB. Standard Tier: 200 GiB free, then USD 0.085 per GiB | [docs] https://cloud.google.com/vpc/network-pricing |
| Hetzner dedicated | "Traffic usage is unlimited and free of charge" at a guaranteed 1 Gbit/s; with the 10G uplink, EUR 1.00 per TB over 20 TB | [docs] EX63 page |
| OVH Public Cloud | "Outbound public network traffic is included in the price of instances on all locations, except the Asia-Pacific region" | [docs] Public Cloud price page |
| OVH Eco dedicated | "Unlimited incoming and outgoing traffic" (with a footnote that was not read) | [docs] Eco page |

A coding VM that clones repositories and pulls packages mostly downloads.
Incoming traffic is free on every provider here. Egress matters for backups
sent off the Host (section 11).

## 10. Regions and jurisdiction

| Provider | Company | EU locations (examples) | US locations |
|---|---|---|---|
| AWS | Amazon Web Services, a US company | Frankfurt, Ireland, Paris, Stockholm, Milan, Spain, Zurich, London | Many |
| Google Cloud | Google LLC, a US company | europe-west1 (Belgium), -west3 (Frankfurt), -west4 (Netherlands), -west9 (Paris), and more | Many |
| Hetzner | Hetzner Online GmbH, Gunzenhausen, Germany (HRB 6089) | Dedicated: Germany, Finland | Cloud only (dedicated servers are not sold in the US) |
| OVHcloud | OVH SAS group, France; the US business is OVH US LLC | France, Germany, Poland, UK, and more | Through OVH US LLC |

Sources: Hetzner legal notice (https://www.hetzner.com/legal/legal-notice/),
OVH US legal page (https://us.ovhcloud.com/legal/, "Copyright 2026 OVH US
LLC and affiliated companies").

- The US CLOUD Act requires a provider to disclose data in its "possession,
  custody, or control, regardless of whether such communication, record, or
  other information is located within or outside of the United States"
  [docs: 18 U.S.C. 2713, https://www.law.cornell.edu/uscode/text/18/2713].
  So AWS and Google data in an EU Region is in reach of a US order.
- OVHcloud says its US company is ring-fenced: the CEO is quoted as "OVH US
  is subject to FISA and the Cloud Act for American data. OVH Group is not"
  [third party: press, through search]. AWS argues the opposite in its own
  compliance material [third party, through search]. Whether a US court can
  reach OVH SAS through OVH US LLC is a legal question this note does not
  answer.
- Hetzner showed no US company in its legal notice. Its US Cloud locations
  were not checked.

For the privacy claim [inference]: on AWS and Google Cloud, "the provider"
includes anyone who can lawfully compel a US company. On Hetzner and OVH
(EU servers bought from the EU company), it is the EU company and EU courts.

## 11. Terms of service

| Provider | Nested VMs | Scanning and security tools | Other rules that matter |
|---|---|---|---|
| AWS | Supported (section 1) | Testing your own resources on permitted services (EC2 is one) needs no approval. Forbidden: DoS and DDoS, port flooding, protocol and request flooding, DNS zone walking on Route 53, subdomain and bucket takeover; C2 testing needs approval | |
| Google Cloud | Supported (section 1) | The AUP forbids "to gain unauthorized access to, disrupt, or impair" the Services and testing the Services "to find limitations or vulnerabilities". Nothing on scanning third parties | |
| Hetzner dedicated | Allowed in practice (Proxmox tutorials); not written in the policy read | "The scanning of foreign networks or foreign IP addresses" is forbidden | Also forbidden: crypto mining, "manually changing the hardware address (MAC)" and fake source IPs |
| Hetzner Cloud | Not possible | Not read | |
| OVHcloud | Dedicated: not restricted in the text read. Public Cloud: "yes and no" (section 1) | "any intrusive activity or any intrusion attempts (including, but not limited to port scans, sniffing, spoofing)" forbidden; crypto mining forbidden; OVH "reserves the right to limit or deny access to certain ports" | |
| Azure | Hyper-V only | Not read | |

Sources: https://aws.amazon.com/security/penetration-testing/,
https://cloud.google.com/terms/aup,
https://www.hetzner.com/legal/dedicated-server/,
OVH US service terms (https://us.ovhcloud.com/legal/service-specific-terms/,
quoted through search) and OVH General Terms of Service 2021 (quoted through
search; may be out of date).

What this means for fenice [inference]:

- A hostile VM is the main attacker (THREAT_MODEL.md). On Hetzner and OVH,
  one VM that scans gets the provider to block or suspend the whole server,
  and every other VM with it. At home, the cost of such a VM is a log line.
  In the cloud it is an outage. So per-VM limits on new connections, and the
  egress allowlist of milestone 3b, should be ready before a cloud Board is
  offered.
- fenice's routed NAT design (decision 9) fits Hetzner's MAC rule: VM MAC
  addresses never appear on the uplink. A bridged design would break it.

## 12. Summary table and recommendation

| Item | AWS (nested, Intel 7i/8i) | AWS `.metal` | Google Cloud (nested, Intel) | Hetzner dedicated | Hetzner Cloud | OVH dedicated | OVH Public Cloud | Azure |
|---|---|---|---|---|---|---|---|---|
| 1. Runs fenice | Yes, nested | Yes, real KVM | Yes, nested | Yes, real KVM | No | Yes, real KVM | Unstable (panics on live migration) | No (Hyper-V only) |
| 2. Image path | S3 -> `import-snapshot` -> `register-image --boot-mode uefi` | same | `disk.raw` in tar.gz -> `images create --guest-os-features=UEFI_COMPATIBLE` | Rescue + `dd`, or KVM console with ISO | | BYOI raw/qcow2 + `efiBootloaderPath`, or iPXE `bootScript` | Glance image, `hw_firmware_type=uefi` | |
| 3. UEFI vars kept | Yes (reboot and stop/start) | Not across stop/start | Not documented | Yes (real NVRAM; keep PXE reachable) | | Yes, but `BootOrder` belongs to OVH; default slot = API field | Not checked | |
| 4. Own Secure Boot keys | Yes, `--uefi-data` | Not checked | Yes, at image creation | Possible, unsupported, breaks rescue | No | Not documented; likely breaks OVH's iPXE | Not checked | |
| 5. vTPM | NitroTPM | No NitroTPM | Shielded VM vTPM | Hardware, per model | | Hardware, per model | Not checked | |
| 6. Confidential + nested | No | No | No | n/a | | n/a | | |
| 7. Serial console | Yes, SSH gateway; `get-console-output` | Yes | Yes; 1 MB buffer; Cloud Logging 30 days | KVM console on request, no serial | VNC | IPMI SoL (most servers) | Not checked | |
| 8. Watchdog | None | Chipset (not checked) | None documented (i6300esb announced) | Chipset | | Chipset | `hw_watchdog_action` (not checked) | |
| 9. Price, 4 vCPU/16 GB EU | USD 176/month | from USD 3,569/month | USD 156 to 183/month | EX63 EUR 149/month (whole server) | | RISE-1 EUR 56.99/month (whole server) | EUR 75/month | |
| 9. Egress | USD 0.09/GB | USD 0.09/GB | USD 0.12/GiB | Included | | Included | Included (EU) | |
| 10. Jurisdiction | US | US | US | Germany | Germany | France (US: OVH US LLC) | France | US |
| 11. Terms | Pentest own resources OK; no DoS | same | No vulnerability testing of Google | No scanning of foreign networks; no MAC changes | | No port scans or intrusion | No port scans | |

### Recommendation

**First: Hetzner dedicated, Intel EX line.** Reasons:

- Real `/dev/kvm`, so the Host keeps its own side-channel controls, its own
  microcode and `kvm_intel.nested=0`, as on the laptop. THREAT_MODEL.md
  section 1 needs the fewest changes.
- Intel, so today's kernel with `CONFIG_KVM_INTEL` only works.
- Real UEFI NVRAM, so decision 20 works as designed, with one rule: keep UEFI
  PXE reachable for the rescue system.
- An EU company, flat monthly price, traffic included.
- Costs: no serial console (only a graphical KVM console on request), Secure
  Boot unsupported, and a strict no-scanning rule.

**Second: OVHcloud dedicated and AWS.**

- **OVHcloud dedicated** gives the cheapest Intel server (RISE-1, EUR 56.99),
  Serial over LAN and an image API (BYOI). But the boot path goes through
  OVH's iPXE, `BootOrder` must not be changed, and the default slot is an
  OVH API field. Decision 20 needs an OVH-specific step in `fenice host
  confirm`. Most OVH servers are AMD, so more choice needs
  `CONFIG_KVM_AMD`.
- **AWS** is the best documented cloud: UEFI variables kept, own Secure
  Boot keys at image time, NitroTPM, serial console and a readable console
  log. Nested on 7i/8i is cheap to start and stop; `.metal` gives real KVM
  at about USD 3,100 or more per month. It is a US company, and nested
  means the outer-hypervisor caveats of `nested-virtualization.md`. AWS is
  the natural place for people who already run there.

**Later: Google Cloud.** It works (Firecracker's own developer guide uses
it), and own Secure Boot keys and a serial log are good. But UEFI variable
persistence is not documented, so decision 20 needs a test first, and there
is no documented watchdog. Add it after AWS, when someone needs it.

**Never (for now): Hetzner Cloud, OVH Public Cloud, Azure.** Hetzner Cloud
has no VMX. OVH Public Cloud may panic the Host on any live migration, which
would kill every VM. Azure runs only Hyper-V inside.

### Which PLAN.md decisions change

- **Decision 4 (one Board per machine):** one Board per provider and
  instance family: `aws-nitro` (ENA, NVMe, CRB TPM), `gce` (gVNIC or
  virtio, NVMe), and one per dedicated server model. The Rescue image's
  Hardware report (decision 32) is the way to make them.
- **Decision 9 (network):** the uplink is the public internet, not a home
  LAN. The drop list already covers link-local (`169.254.169.254`, the
  metadata service). `feniced` listens on all addresses; in the cloud that
  means the internet, so the nftables rule "only the Mac's address" depends
  on the Mac having a fixed public address. This needs its own design.
- **Decision 10 (route on the Mac):** a route to `10.200.0.0/16` through the
  Host only works on one LAN. In the cloud the Mac needs a tunnel to the
  Host. "Access from outside the home network" is in the "Not in version
  1" list, so a cloud Host is a post-v1 feature.
- **Decision 12 (egress open):** see section 11; a scanning VM costs the
  whole server.
- **Decision 18 (backups to the NAS):** the NAS is not reachable from a
  cloud Host. Backups need another target, and egress then costs money on
  AWS and Google Cloud.
- **Decision 20 (A/B, watchdog):** per-provider rules in section 3; no
  watchdog on AWS and Google Cloud; the Mac's check becomes "read the
  console log through the provider's API".
- **Decision 23 (Secure Boot):** can come earlier on AWS and Google Cloud
  with only fenice's keys.
- **Decision 26 (core scheduling):** holds on dedicated servers; on nested
  instances it does not hold by itself. Hybrid Intel CPUs without SMT (EX63)
  need a check of the core layout.
- **Decision 27 (microcode, `nested=0`):** on nested instances microcode is
  the provider's job. On OVH dedicated, OVH's iPXE also loads microcode
  before `fenice.efi`. AMD servers need `CONFIG_KVM_AMD`.

### The privacy claim

The draft "Nobody but you and the provider can read your VMs; the provider
could, because it runs the hardware" is true on every provider in this note,
and nothing stronger can be claimed. Two details make it more exact
[inference]:

- On AWS and Google Cloud, "the provider" also means anyone who can lawfully
  compel a US company (section 10).
- On OVH dedicated, the provider also controls the network boot that runs
  before the Host on every boot.

## Could not verify

- **Whether Google Cloud keeps UEFI variables** (`BootNext`, `BootOrder`)
  across reboot and stop and start. This decides whether decision 20 works
  there unchanged. It needs a test VM.
- **Whether NitroTPM and Shielded VM vTPM work on an instance with nested
  virtualization on.** Neither provider says.
- **Whether a pure GPT image with no MBR boot code imports into Google
  Cloud** with `UEFI_COMPATIBLE`; the import page asks for MBR or hybrid GPT.
- **OVH:** whether `BootNext` set by the Host wins over OVH's PXE-first
  `BootOrder`; whether Secure Boot with our own keys can work with OVH's
  iPXE; whether Kimsufi and Eco servers offer BYOI and Serial over LAN; the
  setup fees; whether OVH Public Cloud honours `hw_watchdog_action`.
- **Hetzner:** the KVM console text about PXE and `efibootmgr` was read
  only through a search summary of its login page; whether each EX model has
  a TPM; the watchdog driver on each model; Hetzner's US Cloud entity.
- **AWS:** the snapshot import size limit; that serial console sessions
  appear in CloudTrail; the official egress price page (only a tracker was
  read); whether `.metal` instances accept our own Secure Boot keys.
- **Google Cloud and AWS on-demand prices** come from trackers, because the
  providers' price pages are built by script.
- **The AWS Secure Boot page body** did not load; the command and the
  "sign before you enroll" quote come from a search summary of that page and
  match the `register-image` CLI reference and a Red Hat article
  (https://developers.redhat.com/articles/2026/12/03/deploying-a-sealed-image-mode-system-on-aws-with-secure-boot).
- **Whether the CLOUD Act reaches OVH SAS through OVH US LLC.** A legal
  question; only press quotes were found.
- **Firecracker speed on any of these nested types.** Nothing was measured;
  `nested-virtualization.md` lists the measurements to make.
