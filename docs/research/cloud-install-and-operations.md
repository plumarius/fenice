# Installing, updating and paying for a fenice Host in the cloud

Date: 2026-12-17.

PLAN.md (section 2, decisions 7, 18 to 21, the milestones), THREAT_MODEL.md,
GLOSSARY.md, `docs/research/similar-projects.md` and
`docs/research/nested-virtualization.md` were read first. This note does not
repeat what they say about Talos, Bottlerocket and Flatcar on a laptop, or
about how the Host behaves as a guest of another hypervisor. It covers the
steps around the Host: getting it onto a cloud machine, keeping it updated
there, running it day to day, paying for it, and leaving.

## Question

For four targets (AWS and Google Cloud with nested KVM, Hetzner and OVHcloud
dedicated servers):

1. What does the install look like, from nothing to a running Host, and
   which way of driving it is best: the `fenice` CLI calling the cloud API,
   Terraform or OpenTofu modules, a written guide, or the provider's own API
   with a rescue system or BYOI? Should fenice publish public images, or
   should each user import their own build?
2. Where do the user's cloud credentials live, during the install and after
   it? What is the smallest IAM policy that works?
3. How do A/B updates work on a cloud disk, and what happens when the new
   Slot does not boot and there is no hardware watchdog?
4. How does the user read the serial console, resize, move region and
   delete everything without leaving a billed resource behind?
5. What does a typical single-user Host cost per month on each target?
6. How does a user move between targets, including back to a laptop?
7. What will users of a cloud product ask for (several Hosts, several
   users), and what in today's design would block it?

## How each claim is known

- Every command and API call was read in the provider's own documentation
  on 2026-12-17. Nothing was run: no cloud account was created and no cloud
  API was called. The commands below are examples to test, not tested
  recipes.
- AWS prices come from the JSON files that the AWS pricing pages load
  (`b0.p.awsstatic.com/pricing/2.0/meteredUnitMaps/...`), published
  2026-12-14 to 2026-12-17, region EU (Frankfurt). Google Cloud prices come
  from the price tables embedded in Google's pricing pages, region
  Frankfurt (`europe-west3`). Hetzner prices come from Hetzner's own server
  list, generated 2026-12-17. OVHcloud prices come from the Kimsufi page
  (an OVHcloud brand) and the OVHcloud Public Cloud price page.
- Claims from blogs, forums or third-party sites are marked "(third party)".
- Claims that are my own reasoning are marked "Inference".

## Result

- **Install path for version 1: `fenice host create` in the CLI, for AWS
  first and Google Cloud second, with an image that the user imports from a
  release file they checked.** No public AMI or public GCE image in v1. The
  CLI uses the cloud SDK with the user's own login on the Mac, creates only
  tagged resources, and keeps no cloud credential on the Host.
- **AWS can take the image with no S3 bucket and no `vmimport` role.** The
  EBS direct APIs (`StartSnapshot`, `PutSnapshotBlock`, `CompleteSnapshot`)
  write a disk file straight into a snapshot; Bottlerocket's `coldsnap` tool
  does this. Then `register-image --boot-mode uefi` and `run-instances
  --cpu-options NestedVirtualization=enabled` on an `m8i.xlarge`.
- **Google Cloud needs a short-lived bucket**: the image must be a
  `disk.raw` inside a `.tar.gz` in Cloud Storage, then `gcloud compute images
  create --guest-os-features=UEFI_COMPATIBLE` and `gcloud compute instances
  create --enable-nested-virtualization --no-service-account --no-scopes`.
- **Hetzner and OVHcloud are bare metal, so each server model is a new
  Board.** Hetzner: Robot API to start the rescue system, then `dd` over
  SSH. OVHcloud: one API call (`byoi_64`) writes a raw image from a URL and
  checks its SHA-512. Two traps: Hetzner's cheapest model (AX42) is AMD, and
  the Host kernel has no AMD KVM today; OVHcloud's BYOI says the image
  "must include cloud-init", which fenice does not have.
- **A/B updates work the same as on the laptop on AWS**, because AWS keeps
  non-volatile UEFI variables (such as `BootNext` and `BootOrder`) across
  reboot and stop/start for instances launched after 2022-05-11. On Google
  Cloud this is not documented. On OVHcloud the boot goes through OVHcloud's
  iPXE and `efiBootloaderPath`, so Slot switching must be tested there.
- **A cloud VM has no hardware watchdog that fenice can rely on, but AWS
  has a cloud-side one**: a CloudWatch alarm on `StatusCheckFailed_Instance`
  with the `reboot` action, set up once at install. A reboot drops
  `BootNext`, so a hung new Slot ends on the old Slot. On the other targets,
  `fenice host reset` calls the provider's reset API with the user's
  credentials.
- **Monthly cost, 4 vCPU / 16 GB, 200 GB disk, 100 GB backups, 50 GB
  egress, excluding VAT:** AWS Frankfurt about **USD 210**; Google Cloud
  Frankfurt about **USD 182** (with the automatic 20% sustained use
  discount; USD 219 without it); Hetzner about **EUR 152** for the smallest
  Intel server (EX63, 20 cores, 64 GB; plus EUR 74 setup once) or EUR 102
  for the AMD AX42; OVHcloud about **EUR 58** for a RISE-1 (Intel, 6 cores,
  32 GB). The dedicated servers are much larger than the asked size.
- **Moving between targets is already designed**: restic backups hold the
  VM disk and its Spec (decision 18), so a new Host anywhere restores them.
  The cost is egress from the old cloud (AWS USD 0.09/GB after 100 GB free
  per month; Google Cloud USD 0.12/GiB).
- **The main blockers for several Hosts or several users** are the Mac's
  single route to `10.200.0.0/16` (every Host uses the same VM prefixes),
  "only the Mac's address may reach `feniced`" when the Mac's address
  changes, and one signing key and one restic password per user. The `host`
  field on every API resource (decision 7) already helps.

## 1. Install flow, per target

### 1.1 What every target needs from the Host image

Inference, from the provider docs below: on every target the install ends
with a raw GPT disk on the machine, with the two EFI Slot partitions and the
XFS data partition (decision 20 and milestone 7). Three things differ from
the laptop:

- **The disk image is small, the disk is big.** The image the user uploads
  should be about 1 GiB (Google needs a whole number of GB). The cloud disk
  is 200 GB. So the Host must create or grow the data partition on first
  boot, the way Flatcar and Talos grow their root partition. On the laptop
  the provisioning tool of milestone 7 does this before the first boot.
- **The Mac's public key must reach the Host before the first boot.**
  Enrollment is designed in milestone 3 (THREAT_MODEL.md section 3). On a
  cloud there is no USB stick and no local network. Two ways exist:
  - write the Mac's public key as a small file into the ESP of the image
    before upload (the EFI file itself stays byte for byte the release
    file, so its hash still matches);
  - pass it as user data (AWS instance metadata, Google Cloud metadata,
    OVHcloud's `configDriveUserData`).
  Inference: the ESP file works on all four targets and lets the AWS
  instance run with the metadata service turned off. It is the better
  default.
- **The Mac must learn the Host's key.** The Host can print its key
  fingerprint on the serial console, as Talos does in maintenance mode
  (`similar-projects.md`, section 1.1). On AWS and Google Cloud the CLI reads
  the console through the cloud API, which is authenticated with the user's
  own credentials, so the fingerprint comes over a channel that a network
  attacker cannot change.

Each target also needs its own Board for the virtual or real hardware (ENA
and NVMe on AWS, virtio or gVNIC on Google Cloud, the real NIC and disk on a
dedicated server). That is covered in `docs/research/nested-virtualization.md`
("What the Host image must change").

### 1.2 AWS

Nested virtualization runs on these families: "M7i, M7i-flex, M8i, M8id,
M8i-flex, C7i, C7i-flex, C8i, C8id, C8i-flex, R7i, R7iz, R8i, R8id, R8i-flex,
X8i, I7i, I7ie", and "There is no additional cost for using nested
virtualization"
([AWS nested virtualization](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nested-virtualization.html)).
The 4 vCPU / 16 GiB size is `m8i.xlarge`.

**Step 1: put the image into a snapshot.** Two ways.

The classic way needs an S3 bucket and a service role called `vmimport`
with a trust policy for `vmie.amazonaws.com`
([VM Import permissions](https://docs.aws.amazon.com/vm-import/latest/userguide/required-permissions.html)):

```
aws s3 cp fenice-aws-0.4.0.img s3://my-fenice-import/fenice-aws-0.4.0.img
aws ec2 import-snapshot \
  --disk-container 'Format=raw,UserBucket={S3Bucket=my-fenice-import,S3Key=fenice-aws-0.4.0.img}'
aws ec2 describe-import-snapshot-tasks --import-task-ids import-snap-0123456789abcdef0
```

This is the way Talos documents for users who build their own AMI
([Talos on AWS](https://docs.siderolabs.com/talos/v1.12/platform-specific-installations/cloud-platforms/aws)).

The shorter way uses the EBS direct APIs, which write blocks straight into a
new snapshot. AWS's `coldsnap` tool "uses the Amazon EBS direct APIs to
upload and download snapshots" and needs no instance and no bucket
([coldsnap](https://github.com/awslabs/coldsnap)):

```
coldsnap upload --wait fenice-aws-0.4.0.img
# prints: snap-0123456789abcdef0
```

The permissions are only `ebs:StartSnapshot`, `ebs:PutSnapshotBlock` and
`ebs:CompleteSnapshot`
([EBS direct API permissions](https://docs.aws.amazon.com/ebs/latest/userguide/ebsapi-permissions.html)).
The Go SDK has these calls, so the `fenice` CLI can do this itself with no
cgo. The cost is tiny: "Put Requests for EBS direct APIs" is USD 0.000007
per unit in Frankfurt (AWS price file `ec2/.../ebs.json`), so a 1 GiB image
in 512 KiB blocks (2,048 puts) costs about USD 0.01.

**Step 2: register the AMI** in UEFI mode:

```
aws ec2 register-image --name fenice-0.4.0 \
  --architecture x86_64 --boot-mode uefi --ena-support \
  --virtualization-type hvm --imds-support v2.0 \
  --root-device-name /dev/xvda \
  --block-device-mappings 'DeviceName=/dev/xvda,Ebs={SnapshotId=snap-0123456789abcdef0,VolumeType=gp3,DeleteOnTermination=true}'
```

The boot modes are `uefi`, `legacy-bios` and `uefi-preferred`
([AMI boot mode](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/set-ami-boot-mode.html)).
A third-party note says a missing flag still registers but the instance
never boots, so the CLI should read the AMI back with `describe-images` and
check `BootMode`, `EnaSupport` and the snapshot ID (third party:
[aws-cli issue 8651](https://github.com/aws/aws-cli/issues/8651)).

**Step 3: a security group** that lets only the user's address reach
`feniced`. The port is not chosen yet; 7443 is an example.

```
aws ec2 create-security-group --group-name fenice-h1 --description "fenice h1" \
  --tag-specifications 'ResourceType=security-group,Tags=[{Key=fenice-host,Value=h1}]'
aws ec2 authorize-security-group-ingress --group-id sg-0123456789abcdef0 \
  --protocol tcp --port 7443 --cidr 203.0.113.7/32
```

**Step 4: start the instance**, with nested virtualization, a 200 GB disk,
no instance profile and the metadata service off:

```
aws ec2 run-instances --image-id ami-0123456789abcdef0 \
  --instance-type m8i.xlarge \
  --cpu-options NestedVirtualization=enabled \
  --block-device-mappings 'DeviceName=/dev/xvda,Ebs={VolumeSize=200,VolumeType=gp3,DeleteOnTermination=true}' \
  --security-group-ids sg-0123456789abcdef0 \
  --metadata-options HttpEndpoint=disabled \
  --tag-specifications 'ResourceType=instance,Tags=[{Key=fenice-host,Value=h1}]' \
                       'ResourceType=volume,Tags=[{Key=fenice-host,Value=h1}]'
```

The `--cpu-options "NestedVirtualization=enabled"` flag is from the AWS
page above. An existing instance can be changed only while it is stopped,
with `aws ec2 modify-instance-cpu-options ... --nested-virtualization enabled`.

**Step 5: the watchdog alarm** (section 3.3) and **step 6: read the console**
until the Health line and the key fingerprint appear (section 4.1).

### 1.3 Google Cloud

Nested virtualization is not available on "E2 VMs, ARM-based VMs, and
AMD-based VMs" (except N4D), and "The only hypervisor supported in an L1 VM
is Linux KVM"
([nested virtualization overview](https://docs.cloud.google.com/compute/docs/instances/nested-virtualization/overview)).
It is turned on with one flag on `instances create`
([enabling nested virtualization](https://docs.cloud.google.com/compute/docs/instances/nested-virtualization/enabling)).
The 4 vCPU / 16 GB size is `n2-standard-4` (Intel), which also gets the
sustained use discount (section 5).

**Step 1: package the image.** "The disk image filename must be
`disk.raw`", its size must be a whole number of GB, and the archive is made
with `tar --format=oldgnu -Sczf compressed-image.tar.gz disk.raw`
([import a disk image](https://docs.cloud.google.com/compute/docs/import/import-existing-image)).
Inference: fenice's release workflow can publish this `.tar.gz` next to the
`.efi`, so the user does not build it.

**Step 2: upload it to a bucket and make the image.** There is no direct
upload; the source must be in Cloud Storage. The guest OS feature
`UEFI_COMPATIBLE` makes the VM boot with UEFI firmware, with Secure Boot off
by default
([custom images](https://docs.cloud.google.com/compute/docs/images/create-custom)):

```
gcloud storage buckets create gs://my-fenice-import --location=europe-west3
gcloud storage cp fenice-gcp-0.4.0.tar.gz gs://my-fenice-import/
gcloud compute images create fenice-0-4-0 \
  --source-uri=gs://my-fenice-import/fenice-gcp-0.4.0.tar.gz \
  --guest-os-features=UEFI_COMPATIBLE \
  --storage-location=europe-west3
gcloud storage rm -r gs://my-fenice-import
```

Talos does the same on Google Cloud: the user downloads the image, uploads
it to their own bucket, and runs `gcloud compute images create`
([Talos on GCP](https://docs.siderolabs.com/talos/v1.12/platform-specific-installations/cloud-platforms/gcp)).

**Step 3: a firewall rule and the instance**, with no service account so
the Host has no cloud identity:

```
gcloud compute firewall-rules create fenice-h1-api \
  --allow=tcp:7443 --source-ranges=203.0.113.7/32 --target-tags=fenice-h1
gcloud compute instances create fenice-h1 --zone=europe-west3-a \
  --machine-type=n2-standard-4 --enable-nested-virtualization \
  --image=fenice-0-4-0 --boot-disk-size=200GB --boot-disk-type=pd-balanced \
  --no-service-account --no-scopes \
  --tags=fenice-h1 --labels=fenice-host=h1
```

The Google metadata server cannot be turned off like AWS's. Decision 9
already drops every link-local destination for VMs, which covers
`169.254.169.254`; the isolation test should name it.

### 1.4 Hetzner dedicated servers

Hetzner Cloud is not a target: its FAQ answers "Can I run virtual machines
on cloud servers, or rather is nested virtualization possible?" with "No,
this is not possible on cloud server"
([Hetzner Cloud FAQ](https://docs.hetzner.com/cloud/servers/faq/)). So the
target is a dedicated ("root") server, managed through the Robot web
service.

Hetzner's `installimage` takes only a `.tar.gz` of a Linux root file
system, which does not fit one EFI file
([installing custom images](https://docs.hetzner.com/robot/dedicated-server/operating-systems/installing-custom-images/)).
The way that fits is the rescue system, which runs from RAM, and `dd`. The
Robot API calls are
([Robot web service](https://robot.hetzner.com/doc/webservice/en.html)):

```
# Boot into the rescue system next time, with the Mac's SSH key
curl -u "$ROBOT_USER:$ROBOT_PASS" https://robot-ws.your-server.de/boot/321/rescue \
  -d 'os=linux&authorized_key[]=<fingerprint>'
# Hardware reset, so it boots the rescue system now
curl -u "$ROBOT_USER:$ROBOT_PASS" https://robot-ws.your-server.de/reset/321 -d type=hw
# From the Mac: stream the checked image into the first NVMe disk
xz -dc fenice-hetzner-ex63-0.4.0.img.xz | ssh root@198.51.100.20 \
  'dd of=/dev/nvme0n1 bs=4M conv=fsync'
ssh root@198.51.100.20 'reboot'
```

Notes:

- The image goes from the Mac, not from a download inside the rescue
  system, so the file the user checked is the file written. Inference: the
  CLI can then read the written bytes back over the same SSH session and
  compare their SHA-256.
- The rescue system's SSH host key is new on each activation, so the first
  connection is trust on first use. Inference: an attacker who could exploit
  that is already inside Hetzner's network or Hetzner itself, which the
  cloud threat model must accept anyway.
- Hetzner keeps PXE first in the UEFI boot order, so that the rescue system
  works; its doc for RHEL 9 says to put "First boot entry in the PXE. Second
  boot entry in the installed system" with `efibootmgr -o 1,0,2,3`
  ([change boot order](https://docs.hetzner.com/robot/dedicated-server/troubleshooting/change-boot-order/)).
  fenice must leave the PXE entry first and put its Slots after it.
- A third-party installer says some Hetzner models boot only UEFI, and that
  Secure Boot on "prevents Hetzner Robot rescue from starting" (third party:
  [proxmox-pve-installer-hetzner](https://github.com/foundata/proxmox-pve-installer-hetzner)).
  This matters for milestone 10.
- **The cheapest model is AMD.** The AX42 has an AMD Ryzen 7 PRO 8700GE.
  THREAT_MODEL.md section 1 says AMD support is not built into the Host
  kernel. The cheapest Intel model is the EX63 (Intel Core Ultra 7 265)
  ([Hetzner server list](https://www.hetzner.com/_resources/app/data/app/live_data_finder.md)).
- Ordering also has an API (`POST /order/server/transaction` in the Robot
  docs table of contents), but I could not read its parameters.

### 1.5 OVHcloud dedicated servers

OVHcloud Public Cloud instances do pass the `vmx` flag, but the FAQ warns
that "as soon we will live-migrate your instance ... your kernel may panic"
([OVHcloud Public Cloud FAQ](https://docs.ovhcloud.com/en/guides/public-cloud/cross-functional/faq-pci)).
So the target is a dedicated server.

BYOI writes an image from a URL in one call: `POST
/dedicated/server/{serviceName}/reinstall` with `operatingSystem` set to
`byoi_64`. `imageURL`, `imageType` (`raw` or `qcow2`) and
`efiBootloaderPath` are required; `imageCheckSum` with `imageCheckSumType`
(for example `sha512`) is optional and only available through the API
([OVHcloud BYOI](https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/bring-your-own-image)):

```json
{
  "operatingSystem": "byoi_64",
  "customizations": {
    "imageURL": "https://github.com/plumarius/fenice/releases/download/v0.4.0/fenice-ovh-rise1-0.4.0.img",
    "imageType": "raw",
    "efiBootloaderPath": "\\efi\\boot\\bootx64.efi",
    "imageCheckSum": "<sha512 of the file the user checked>",
    "imageCheckSumType": "sha512"
  }
}
```

Notes:

- With `imageCheckSum`, OVHcloud refuses a file that differs from the one
  the user checked, so the download by OVHcloud is safe to use.
- "The image must be smaller than the server's RAM minus 3 GiB", and BYOI
  writes to "the first disk of the target disk group" (same page).
- The page says the image "must include cloud-init or a compatible
  alternative ... to apply OVHcloud customizations at first boot". fenice
  has no cloud-init. Inference: the image probably still boots and only the
  customizations (hostname, SSH key) are skipped, but this must be tested.
- A third-party summary of the same docs says "The EFI bootloader path is
  used by iPXE to boot your operating system". If OVHcloud boots every time
  through its own iPXE and then the named path, the firmware's `BootNext`
  may never be used (section 3.1).
- OVHcloud API keys can be limited to some methods and paths (section 2.3).

### 1.6 Four ways to drive the install

| | CLI (`fenice host create`) | Terraform or OpenTofu module | Written guide (console clicks) | Provider API plus rescue or BYOI |
|---|---|---|---|---|
| Who runs the steps | the CLI, with the user's SDK login | `terraform apply` | the user | the CLI or the user, with `curl` |
| Day-2 (console, reset, resize, delete) | same tool | `apply` and `destroy` only; console and reset still need another tool | the user, by hand | the CLI |
| Enrollment (key file, reading the fingerprint) | built in | needs a step outside Terraform | by hand, easy to get wrong | built in |
| Leftover resources after delete | CLI deletes by tag and lists what is left | good, if the state file is kept | likely | CLI |
| New code in fenice | one driver per provider, in Go | one module per provider, plus the CLI anyway | docs only | one driver per provider |
| Fits | v1, one user | teams that already use Terraform | people who want to see each step | Hetzner, OVHcloud |

Inference: the CLI must exist anyway for the console, reset and update
steps that Terraform does not do, and for enrollment. Terraform modules can
come later, as an extra for teams; they should create the same tagged
resources so that `fenice host destroy` still finds them. A written guide
is worth keeping as the reference that explains each CLI step.

The Terraform providers exist: `hashicorp/aws`, `hashicorp/google` and
`ovh/ovh`. The OVHcloud provider's `ovh_dedicated_server` has a
`customizations` block with `efiBootloaderPath`, `imageCheckSum` and the
config drive fields (seen in the Pulumi bridge of that provider:
[Pulumi ovh.Dedicated.Server](https://www.pulumi.com/registry/packages/ovh/api-docs/dedicated/server/)).
Hetzner's `hcloud` CLI and Terraform provider cover Hetzner Cloud, not the
Robot dedicated servers; I did not check the community Robot providers.

### 1.7 How Talos, Bottlerocket and Flatcar ship cloud images

| Project | AWS | Google Cloud |
|---|---|---|
| Talos | Official AMIs per region, listed in `cloud-images.json` attached to each release; "The use of the official Talos AMIs are recommended". Own import with S3, `vmimport`, `import-snapshot` and `register-image` is documented too ([Talos AWS](https://docs.siderolabs.com/talos/v1.12/platform-specific-installations/cloud-platforms/aws)) | No public image. The user downloads `gcp-amd64.tar.gz` from Image Factory, uploads it to a bucket, and runs `gcloud compute images create` ([Talos GCP](https://docs.siderolabs.com/talos/v1.12/platform-specific-installations/cloud-platforms/gcp)) |
| Talos with Omni | The official AMI plus a join config in user data (`omnictl jointoken machine-config`), or an AMI made from Omni's download ([Omni on EC2](https://docs.siderolabs.com/omni/omni-cluster-setup/registering-machines/how-to-register-an-aws-ec2-instance)) | Same pattern ([Omni join](https://docs.siderolabs.com/omni/omni-cluster-setup/registering-machines/join-machines-to-omni)) |
| Bottlerocket | Public AMIs in public SSM parameters, `/aws/service/bottlerocket/<variant>/x86_64/latest/image_id` ([AWS ECS docs](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ecs-bottlerocket-retrieve-ami.html)) | Not a target |
| Flatcar | Public AMIs per region and channel, with a JSON feed; "releases will remain available as public AMIs on AWS for 9 months" ([Flatcar AWS](https://www.flatcar.org/docs/latest/deploy/cloud/aws-ec2/)) | Public image project `kinvolk-public`, family `flatcar-stable` ([Flatcar GCP](https://www.flatcar.org/docs/latest/deploy/cloud/gcp/)) |

Omni adds a second lesson: the machine joins with a token in user data, and
"Once a machine joins Omni, it is managed entirely through Omni"
([Omni join](https://docs.siderolabs.com/omni/omni-cluster-setup/registering-machines/join-machines-to-omni)).
fenice has no central service, so the Mac's key plays the part of that
token.

### 1.8 Public images or own import: what each means for trust

**A public AMI and public GCE image from the fenice project.**

- Easier for the user: no upload, a few seconds to start.
- The user trusts the fenice project's cloud account. An AMI cannot be
  hashed from outside the way a file can. Inference: a user could copy the
  snapshot and read it back with the EBS direct read APIs, but that is
  more work than checking a file, and few users would do it.
- The project pays and works per region: about 30 AWS regions, kept for
  months, as Flatcar does. A cloud account becomes part of the release
  chain of THREAT_MODEL.md section 4, with its own credentials to protect.
- Inference: it fits a later stage, when many users want one-click starts.

**Each user imports their own build (recommended for v1).**

- The CLI uploads the release file whose SHA-256 and GitHub attestation it
  already checks (decision 21). The bytes on the cloud disk are the bytes
  the user checked.
- With milestone 10 (reproducible builds), the user can rebuild the image
  and compare the hash before the upload. A public AMI gives no such check.
- It costs the user a few cents and a few minutes per new image.
- It keeps the fenice project out of every user's cloud account.
- The Mac's key can be written into the ESP before the upload (section 1.1).

Updates do not need a new cloud image at all: after the install, new Host
images arrive over the pinned TLS channel (section 3). A new cloud image is
needed only for a new Host.

## 2. Cloud credentials

### 2.1 Where they live

| When | AWS | Google Cloud | Hetzner | OVHcloud |
|---|---|---|---|---|
| During install | On the Mac, in the SDK's normal places: short-lived IAM Identity Center (`aws sso login`) or a profile. The CLI uses the SDK credential chain and never stores keys | On the Mac: `gcloud auth application-default login` | Robot web service user and password, HTTP Basic auth. Inference: store in the macOS Keychain | Application key and secret plus a consumer key, on the Mac |
| After install, on the Mac | The same, for console, reset, resize and delete | The same | The same | The same |
| On the Host | None. No instance profile; metadata service off | None. `--no-service-account --no-scopes` | None | None |

The Host still needs one credential that is not a cloud role: write access
to the backup store. Inference: this is a storage key scoped to one bucket
(or one Storage Box sub-account), made by the CLI at install and sent to the
Host over the pinned TLS channel. How to keep it append-only on S3 or Cloud
Storage, as rest-server `--append-only` does on the NAS (decision 18), is
for the backup research; I did not verify a restic mode that works with S3
Object Lock.

### 2.2 A least-privilege AWS policy for install and day-2

This is an example to test with the IAM policy simulator, not a tested
policy. It uses the EBS direct upload, so it has no S3 and no `vmimport`
role. Every resource the CLI creates carries the tag `fenice-host`, and
every change after creation requires that tag.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "UploadImage",
      "Effect": "Allow",
      "Action": ["ebs:StartSnapshot", "ebs:PutSnapshotBlock", "ebs:CompleteSnapshot"],
      "Resource": "arn:aws:ec2:eu-central-1::snapshot/*"
    },
    {
      "Sid": "Read",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeImages", "ec2:DescribeSnapshots", "ec2:DescribeInstances",
        "ec2:DescribeInstanceStatus", "ec2:DescribeVolumes",
        "ec2:DescribeSecurityGroups", "ec2:DescribeInstanceTypes",
        "ec2:DescribeVpcs", "ec2:DescribeSubnets",
        "tag:GetResources"
      ],
      "Resource": "*"
    },
    {
      "Sid": "CreateTaggedResources",
      "Effect": "Allow",
      "Action": ["ec2:RegisterImage", "ec2:CreateSecurityGroup", "ec2:RunInstances"],
      "Resource": "*",
      "Condition": {"StringEquals": {"aws:RequestedRegion": "eu-central-1"}}
    },
    {
      "Sid": "TagOnlyWhileCreating",
      "Effect": "Allow",
      "Action": "ec2:CreateTags",
      "Resource": "*",
      "Condition": {"StringEquals": {"ec2:CreateAction": ["RunInstances", "CreateSecurityGroup", "RegisterImage"]}}
    },
    {
      "Sid": "DayTwoOnFeniceResources",
      "Effect": "Allow",
      "Action": [
        "ec2:AuthorizeSecurityGroupIngress", "ec2:RevokeSecurityGroupIngress",
        "ec2:GetConsoleOutput", "ec2:GetConsoleScreenshot",
        "ec2:RebootInstances", "ec2:StopInstances", "ec2:StartInstances",
        "ec2:ModifyInstanceAttribute", "ec2:ModifyInstanceCpuOptions",
        "ec2:ModifyVolume", "ec2:TerminateInstances",
        "ec2:DeregisterImage", "ec2:DeleteSnapshot", "ec2:DeleteSecurityGroup"
      ],
      "Resource": "*",
      "Condition": {"StringLike": {"aws:ResourceTag/fenice-host": "*"}}
    },
    {
      "Sid": "WatchdogAlarm",
      "Effect": "Allow",
      "Action": ["cloudwatch:PutMetricAlarm", "cloudwatch:DeleteAlarms", "cloudwatch:DescribeAlarms"],
      "Resource": "arn:aws:cloudwatch:eu-central-1:*:alarm:fenice-*"
    }
  ]
}
```

Two more facts for this policy:

- The CloudWatch reboot action uses the service-linked role
  `AWSServiceRoleForCloudWatchEvents`; the first alarm needs
  `iam:CreateServiceLinkedRole`
  ([alarm actions](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/UsingAlarmActions.html)).
  Inference: the CLI should ask the user to create it once, or include that
  one permission for the install only.
- If the classic import is used instead, the user also needs S3 and
  `iam:PassRole` on `vmimport`, and the `vmimport` role itself
  ([VM Import permissions](https://docs.aws.amazon.com/vm-import/latest/userguide/required-permissions.html)).
  That is one more standing role in the account, which is a reason to
  prefer the EBS direct upload.

Inference: the CLI should print this policy (`fenice host policy --cloud
aws`), so a user can create a dedicated IAM user or permission set for
fenice instead of using an administrator login.

### 2.3 Google Cloud, Hetzner, OVHcloud

- **Google Cloud.** Creating a VM with nested virtualization needs
  `compute.instances.create`
  ([enabling nested virtualization](https://docs.cloud.google.com/compute/docs/instances/nested-virtualization/enabling)).
  Inference: a custom role with the `compute.images.*`, `compute.instances.*`,
  `compute.firewalls.*` and `storage.objects.*` permissions that the steps
  above use, in a project used only for fenice, keeps the blast radius to
  that project. Google also has an organization policy that can turn nested
  virtualization off; the overview page says to check it but does not name
  it.
- **Hetzner.** The Robot docs describe one web service user with HTTP Basic
  auth, made under "Settings" -> "Web service and app settings". I found no
  way to limit it to some calls or some servers. It can order and cancel
  servers, so it is a high-value secret.
- **OVHcloud.** A consumer key carries `accessRules`, each a method and a
  path, and can be limited to one server or one action, for example `POST
  /dedicated/server/*/reboot`
  ([python-ovh README](https://github.com/ovh/python-ovh)). Inference: the
  CLI should ask for exactly the paths it uses: `reinstall`, `reboot`,
  `features/ipmi/access` and `task/*` on one named server.

## 3. Updates on a cloud disk

### 3.1 The same flow as on the laptop

Decision 20 does not change: `fenice host update fenice-0.4.0.efi` sends
the file to `feniced` over the pinned TLS channel; `feniced` checks the
signature (decision 21), writes it into the Slot that is not running, sets
`BootNext`, and reboots; the new Slot becomes the default only after `fenice
host confirm` within 10 minutes. No cloud API and no cloud credential are
involved. What differs per target is whether the firmware keeps `BootNext`:

- **AWS: documented.** "For instances that are launched on or after May 11,
  2022, UEFI variables that are marked as non-volatile are persisted on
  reboot and stop/start." Bare metal instances do not keep them across
  stop/start
  ([UEFI variables](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/uefi-variables.html)).
  `BootNext` itself is used once by the firmware and then removed, which is
  what decision 20 needs.
- **Google Cloud: not documented.** Google says UEFI variables are stored
  virtually and that Linux can write Secure Boot certificates into the
  instance's NVRAM, but no page says `BootOrder` or `BootNext` survive. The
  test VM of milestone 7 must prove it on Google Cloud before Google Cloud
  is supported.
- **Hetzner: likely, per third parties.** Hetzner's own doc uses
  `efibootmgr -o` to change the order and keeps PXE first. A third-party
  installer uses `efibootmgr --bootnext` to test one disk for one boot.
  When the rescue system is not active, PXE falls through to the next entry.
- **OVHcloud: needs a test.** If OVHcloud's iPXE always chains to the
  `efiBootloaderPath` of the install, the firmware's `BootNext` is not
  used. Then the Slot choice would have to go through the OVHcloud API (a
  new `efiBootloaderPath` or a custom iPXE `bootScript`), which needs the
  user's credentials and so must happen from the Mac.

### 3.2 When the new Slot fails

| What fails | Laptop | Cloud |
|---|---|---|
| Kernel panic | Reboot after 10 s (`CONFIG_PANIC_TIMEOUT=10`), `BootNext` is gone, old Slot | The same, on every target |
| Boots, but the Mac cannot reach it (no network, bad `feniced`) | The 10-minute timer in the new image reboots into the old Slot | The same |
| Hangs without a panic | Hardware watchdog, "where it works" | No watchdog that fenice can count on: see 3.3 |
| Never starts the kernel (bad EFI file) | Firmware falls back to the next boot entry | AWS and Google: the firmware tries the next entry too, if the entries are there. Not verified |

The second row works only if the new image's 10-minute timer runs, which
needs the new kernel to run. That is the same on both.

### 3.3 Replacing the hardware watchdog

- **AWS.** A CloudWatch alarm on the instance status check with the reboot
  action: "The reboot alarm action is recommended for Instance Health Check
  failures", with "three evaluation periods of one minute each"
  ([alarm actions](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/UsingAlarmActions.html)).
  A reboot keeps the instance on the same host and keeps the UEFI
  variables, so a hung new Slot comes back on the old Slot within about 3
  to 5 minutes, with no user action. The CLI creates the alarm at install
  with the user's credentials; the Host itself gets no permission.

  ```
  aws cloudwatch put-metric-alarm --alarm-name fenice-h1-reboot \
    --namespace AWS/EC2 --metric-name StatusCheckFailed_Instance \
    --dimensions Name=InstanceId,Value=i-0123456789abcdef0 \
    --statistic Maximum --period 60 --evaluation-periods 3 \
    --threshold 1 --comparison-operator GreaterThanOrEqualToThreshold \
    --treat-missing-data missing \
    --alarm-actions arn:aws:automate:eu-central-1:ec2:reboot
  ```

  AWS also warns that status check alarms can briefly enter
  `INSUFFICIENT_DATA` and recommends treating it "as missing data instead of
  an alarm breach", which `--treat-missing-data missing` does.
- **Google Cloud.** I found no single-VM equivalent. Inference: `fenice host
  reset` runs `gcloud compute instances reset fenice-h1` from the Mac, which
  is a hard reset that keeps the disk.
- **Hetzner.** `POST /reset/{server-number}` with `type=hw` (Robot docs,
  limit 50 per hour). Inference: the AMD and Intel desktop chipsets of AX
  and EX servers usually have a TCO watchdog (`sp5100_tco`, `iTCO_wdt`);
  the Rescue image probe (ADR 0009) would show it, and the Board would then
  have a real watchdog.
- **OVHcloud.** `POST /dedicated/server/{serviceName}/reboot`. Inference:
  servers with IPMI have a BMC watchdog that the Linux `ipmi_watchdog`
  driver can arm; this needs the IPMI drivers in the Board.

Inference: a kernel that turns a soft lockup or a hung task into a panic
(the `softlockup_panic` and `hung_task_panic` settings) would make many
hangs into panics, which the 10-second reboot already handles. This would
help on every target and is worth a hardening issue.

## 4. Day-2 operations

### 4.1 Reading the serial console from the CLI

| Target | Call | Limits |
|---|---|---|
| AWS | `aws ec2 get-console-output --instance-id i-... --latest` | "Only the instance owner can access the console output". `--latest` works on Nitro instances. Output is not recorded while an interactive serial console session is open ([troubleshooting](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/troubleshoot-unreachable-instance.html), [GetConsoleOutput](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_GetConsoleOutput.html)) |
| Google Cloud | `gcloud compute instances get-serial-port-output fenice-h1 --port=1 --start=0` | "only provide the most recent 1 MB of output per port", running instances only; Cloud Logging keeps more if `serial-port-logging-enable=true`, 30 days ([serial port output](https://docs.cloud.google.com/compute/docs/troubleshooting/viewing-serial-port-output)) |
| Hetzner | No serial API found. The rescue system offers `vkvm` (Robot docs), and a remote console is ordered from support (third party) | Not usable from the CLI |
| OVHcloud | IPMI Serial over LAN, in the browser or as an SSH command with your key ([IPMI guide](https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/ipmi)); the API types `serialOverLanURL` and `serialOverLanSshKey` (third party: [netbox-ipmi-ovh](https://libraries.io/pypi/netbox-ipmi-ovh)) | "might be unavailable or limited on servers of the Eco product line" |

Inference: `fenice host console` should call these APIs and print only the
lines fenice-init writes (the Health line, the key fingerprint, the update
result). The output comes from the Host, so the CLI must print it as plain
text with control characters removed, like VM output.

### 4.2 Resizing

- **AWS instance size.** Stop, change the type, start. Nested
  virtualization must stay on, and the new type must be in the supported
  list (section 1.2). `aws ec2 modify-instance-attribute --instance-type
  Value=m8i.2xlarge`.
- **AWS disk.** `aws ec2 modify-volume --volume-id vol-... --size 400`
  grows the volume while it runs. The Host must then grow the GPT data
  partition and run the XFS grow step. Inference: the same first-boot grow
  code from section 1.1 can run on every boot, so a resize needs only a
  reboot.
- **Google Cloud.** `gcloud compute instances set-machine-type` while
  stopped, and `gcloud compute disks resize`.
- **Hetzner and OVHcloud.** A new size is a new server: a new Host, then
  restore every VM from its backup (section 6).

### 4.3 Moving to another region

Inference: the clean way is the same on every target. Create a new Host in
the new region, restore each VM from restic (`fenice restore fowl --host
h2`), check, then delete the old Host. Copying the AMI or the disk with
`copy-image` would also copy the old Host's TLS key and state, so two Hosts
would share one identity. fenice should not offer that.

### 4.4 Deleting everything

Every resource has the tag or label `fenice-host=<name>`. `fenice host
destroy h1` deletes in this order and then lists anything left:

AWS:

```
aws cloudwatch delete-alarms --alarm-names fenice-h1-reboot
aws ec2 terminate-instances --instance-ids i-0123456789abcdef0   # the volume goes too: DeleteOnTermination=true
aws ec2 deregister-image --image-id ami-0123456789abcdef0 --delete-associated-snapshots
aws ec2 delete-security-group --group-id sg-0123456789abcdef0
aws resourcegroupstaggingapi get-resources --tag-filters Key=fenice-host,Values=h1
```

`--delete-associated-snapshots` deletes the AMI's snapshots in the same
call; by default deregistering keeps them and they stay billed
([deregister-image](https://docs.aws.amazon.com/cli/latest/reference/ec2/deregister-image.html)).
Other billed items to check: an Elastic IP if one was allocated (USD 0.005
per hour even when idle,
[VPC pricing](https://aws.amazon.com/vpc/pricing/)), and the backup bucket,
which the user may want to keep.

Google Cloud: `gcloud compute instances delete` (the boot disk goes with it
by default), `gcloud compute images delete`, `gcloud compute firewall-rules
delete`, and the import bucket if the install did not remove it. A static IP
"assigned but unused" costs USD 0.01 per hour
([VPC network pricing](https://cloud.google.com/vpc/network-pricing)).

Hetzner: `POST /server/{server-number}/cancellation` with
`cancellation_date=now` or a date (Robot docs). OVHcloud: the service is
ended in the account; I did not check the API for it.

Inference: `destroy` should first show the list and ask, the backups should
be kept unless the user names them, and the command should be able to run
again after a partial failure.

## 5. Monthly cost

The size: 4 vCPU and 16 GB, 200 GB disk, 100 GB of backups, 50 GB of
egress to the internet, one public IPv4, Frankfurt. On-demand prices, no
VAT, 730 hours per month. Prices read on 2026-12-17.

### 5.1 AWS, EU (Frankfurt), `eu-central-1`

| Item | Price (source) | Month |
|---|---|---:|
| `m8i.xlarge`, 4 vCPU, 16 GiB | USD 0.25358 per hour (AWS price file `ec2-ondemand-without-sec-sel/EU (Frankfurt)/Linux`, 2026-12-17) | 0.25358 x 730 = 185.11 |
| gp3 volume, 200 GB | USD 0.0952 per GB-month (`ebs.json`) | 200 x 0.0952 = 19.04 |
| Public IPv4 | USD 0.005 per hour ([VPC pricing](https://aws.amazon.com/vpc/pricing/)) | 0.005 x 730 = 3.65 |
| S3 Standard, 100 GB backups | USD 0.0245 per GB-month, first 50 TB (`s3.json`, 2026-12-14) | 100 x 0.0245 = 2.45 |
| Egress, 50 GB | First 100 GB per month free across AWS ([EC2 on-demand pricing](https://aws.amazon.com/ec2/pricing/on-demand/)); then USD 0.09 per GB (`datatransfer.json`) | 0.00 (4.50 if the free 100 GB is used elsewhere) |
| AMI snapshot, about 1 GiB | USD 0.054 per GB-month (`ebs.json`) | about 0.05 |
| CloudWatch alarm | not read; known to be about USD 0.10 per alarm | about 0.10 |
| **Total** | | **about USD 210** |

S3 request charges for restic are left out; they are small at this size
but not zero.

### 5.2 Google Cloud, Frankfurt, `europe-west3`

| Item | Price (source) | Month |
|---|---|---:|
| `n2-standard-4`, 4 vCPU, 16 GiB | USD 0.250248 per hour ([general-purpose pricing](https://cloud.google.com/products/compute/pricing/general-purpose)) | 0.250248 x 730 = 182.68 |
| Sustained use discount | N2 gets up to 20% for a full month ([sustained use discounts](https://docs.cloud.google.com/compute/docs/sustained-use-discounts)) | 182.68 x 0.8 = 146.14 |
| pd-balanced, 200 GiB | USD 0.12 per GiB-month ([disk pricing](https://cloud.google.com/compute/disks-image-pricing)) | 200 x 0.12 = 24.00 |
| External IPv4 on a standard VM | USD 0.005 per hour ([network pricing](https://cloud.google.com/vpc/network-pricing)) | 0.005 x 730 = 3.65 |
| Cloud Storage Standard, 100 GiB | USD 0.023 per GiB-month ([storage pricing](https://cloud.google.com/storage/pricing)) | 100 x 0.023 = 2.30 |
| Egress, 50 GiB, Premium Tier to Europe | first 1 GiB free, then USD 0.12 per GiB (network pricing) | 49 x 0.12 = 5.88 |
| Image, about 1 GiB | USD 0.06 per GiB-month (disk pricing) | about 0.06 |
| **Total** | | **about USD 182** (USD 219 without the discount) |

With the Standard network tier, "First 200 GiB per month free", so the
egress line becomes 0.00 and the total about USD 176. Other 4 vCPU / 16 GB
types in Frankfurt for comparison: `c3-standard-4` USD 0.23790 per hour,
`n4-standard-4` USD 0.21405 per hour; C3 and N4 get no sustained use
discount and N4 uses Hyperdisk, not pd-balanced.

### 5.3 Hetzner dedicated, Germany

| Item | Price (source) | Month |
|---|---|---:|
| EX63: Intel Core Ultra 7 265 (20 cores), 64 GB, 2 x 1 TB NVMe | EUR 149.00, setup EUR 74.00 once ([Hetzner server list](https://www.hetzner.com/_resources/app/data/app/live_data_finder.md)) | 149.00 |
| IPv4 | included; "Ordered with IPv6 only, a server costs 1.70 EUR ... less per month" (same list) | 0.00 |
| Egress | "Unlimited", 1 Gbit/s port ([AX42 page](https://www.hetzner.com/dedicated-rootserver/ax42/)) | 0.00 |
| Storage Box BX11, 1 TB, for 100 GB of backups | EUR 3.20; lists "Restic" among its protocols ([Storage Box](https://www.hetzner.com/storage/storage-box/)) | 3.20 |
| **Total** | | **EUR 152.20**, plus EUR 74 once |

The AMD AX42 (8 cores, 64 GB) costs EUR 99.00 plus EUR 49 setup, so EUR
102.20 per month with the Storage Box, but needs AMD KVM in the Host
kernel (section 1.4).

### 5.4 OVHcloud dedicated

| Item | Price (source) | Month |
|---|---|---:|
| RISE-1: Intel Xeon-E 2386G (6 cores, 12 threads), 32 GB, 2 x 512 GB | from EUR 56.99 excluding VAT ([Kimsufi offers](https://www.kimsufi.com/en-ie/)) | 56.99 |
| Setup fee | one month's price without a 12 or 24 month term, per third parties (third party: [whatsthehost.com](https://www.whatsthehost.com/7-best-cheap-dedicated-server-hosting/)) | once |
| IPv4, egress | IPv4 included, bandwidth unmetered (third party, same) | 0.00 |
| Object Storage Standard, 100 GiB | EUR 0.0070956 per GiB-month, outgoing traffic free ([Public Cloud prices](https://www.ovhcloud.com/en-ie/public-cloud/prices/)) | 100 x 0.0070956 = 0.71 |
| **Total** | | **about EUR 57.70** |

### 5.5 Summary

| Target | Machine | Month, no VAT | Notes |
|---|---|---:|---|
| AWS Frankfurt | `m8i.xlarge` | about USD 210 | exactly the asked size; nested |
| Google Cloud Frankfurt | `n2-standard-4` | about USD 182 | exactly the asked size; nested; 20% discount only for a full month |
| Hetzner Germany | EX63 | EUR 152.20 | 5 times the CPU and 4 times the memory; bare metal; EUR 74 once |
| OVHcloud | RISE-1 | about EUR 57.70 | 1.5 times the CPU and 2 times the memory; bare metal; setup fee once |

Inference: for one user, the dedicated servers give far more machine per
euro, and they avoid nested virtualization. The clouds win on start time
(minutes, not an order), exact sizes, the console API and the cloud-side
watchdog, and they are what users with company cloud accounts already have.

## 6. Moving between targets

Decision 18 already puts each VM's Spec into its backup, and the "Restore
after host loss" test in PLAN.md section 2 is exactly this move. So moving
from AWS to Google Cloud, from a cloud to Hetzner, or from a cloud back to
the laptop is:

```
fenice host create --cloud gcp --name h2 ...      # or: the laptop, enrolled as h2
fenice restore fowl --host h2 --from 2026-12-16   # from the same restic repository
fenice host destroy h1
```

What to know:

- **Egress is paid by the old cloud.** Restoring 100 GB from S3 to a
  laptop costs 100 x USD 0.09 = USD 9.00 after the free 100 GB; from Cloud
  Storage, Premium Tier, about 100 x USD 0.12 = USD 12.00. Hetzner Storage
  Box and OVHcloud Object Storage charge nothing for it.
- **The restic repository can stay where it is.** restic reads S3, Google
  Cloud Storage and SFTP directly, so the new Host can restore from the old
  location and then switch to a new one.
- **Things that do not move:** the old Host's TLS key (the new Host is
  enrolled fresh), and decision 15's signing keys, which are registered
  again on restore. Inference: memory snapshots of milestone 3c are tied to
  one CPU model and should not be moved between targets; disk backups can.
- **The VM addresses can stay.** The `/30` subnets live inside the Host,
  so a restored VM can keep its address, but only one Host may use the
  prefix at a time while the Mac has one route (section 7).

## 7. Several Hosts and several users

What users of a cloud product will ask for, from the projects in
`similar-projects.md` and the BYOC offers they describe:

- more than one Host, in several regions or clouds, from one CLI;
- a team: several people, each with their own key, some able to create
  VMs and some only to read;
- single sign-on, and removing a person in one place;
- an audit log of who did what;
- quotas and cost per person or per project;
- Terraform modules and an API for their own automation;
- one place to see all Hosts' warnings (failed backups, expiring tokens).

What in today's design would block these later:

- **One route on the Mac to `10.200.0.0/16`** (decision 10). Every Host
  uses the same VM prefixes, so two Hosts cannot both be reached by
  address. Each Host needs its own prefix, or the Mac reaches VMs through
  a per-Host tunnel instead of a route.
- **"nftables lets only the Mac's address reach its port"**
  (THREAT_MODEL.md section 3). In a cloud, the Mac's public address changes
  with every network. The pinned key already does the real work; the address
  filter would have to become a list that the CLI updates, or go away in
  favour of a tunnel.
- **One Mac key per Host.** Enrollment is not designed yet (milestone 3).
  It should allow several client keys from the start, each with a name and a
  way to remove it; milestone 11's scoped client keys (#184) are the next
  step.
- **One image-signing key, on the Mac** (decision 21). In a team, the key
  that may sign Host images must be one person's or a release key, not
  every member's.
- **One restic password per Host, made on the Mac and kept in the
  password manager** (decision 18). A team needs a shared secret store or a
  restic key per person.
- **Per-user GitHub and Claude logins inside VMs** are already per VM, so
  they do not block a team.
- **State in SQLite on each Host** is fine for several Hosts as long as the
  CLI is the place that joins them; it blocks only a central service, which
  fenice does not plan.
- **Not a blocker:** the `host` field on every API resource (decision 7).

## Recommendation for version 1

1. **Support AWS first, through `fenice host create --cloud aws`.** It is
   the only target where every step is documented: nested KVM on M8i, image
   upload with no bucket and no service role, persistent UEFI variables for
   `BootNext`, console output through the API, and a cloud-side reboot when
   the Host hangs.
2. **Support Google Cloud second, with the same command**, after the test
   VM shows that `BootNext` survives a reboot there.
3. **No public AMI or public GCE image in v1.** The CLI uploads the release
   file that it has checked (SHA-256 and GitHub attestation), with the Mac's
   public key in the ESP. Reproducible builds in milestone 10 then let the
   user rebuild and compare before upload.
4. **The Host never holds a cloud credential.** All cloud calls run on the
   Mac with the user's own login; the CLI prints the least-privilege policy.
   The only Host credential is a scoped backup key.
5. **Hetzner and OVHcloud as "install with the CLI, per Board"**: `fenice
   host install` drives the Robot rescue system or OVHcloud BYOI, but only
   for server models that have a generated Board, and only Intel models
   until the Host kernel has AMD KVM. OVHcloud waits for a test of the
   cloud-init requirement and of Slot switching through iPXE.
6. **Terraform modules later**, creating the same tagged resources.
7. **Every cloud resource is tagged `fenice-host=<name>`**, so `destroy`
   can find and remove everything.

## New CLI commands

```
# Create a Host: upload the checked image, register it, open the API port
# to this Mac's address, start it, set the watchdog alarm, enroll.
fenice host create h1 --cloud aws --region eu-central-1 --size m8i.xlarge --disk 200G

# The same on Google Cloud.
fenice host create h2 --cloud gcp --project my-fenice --zone europe-west3-a --size n2-standard-4 --disk 200G

# Install on a dedicated server through its provider's API.
fenice host install h3 --provider hetzner --server 321 --board hetzner-ex63

# Print the smallest cloud policy the CLI needs.
fenice host policy --cloud aws > fenice-policy.json

# Read the Host's serial console through the cloud API.
fenice host console h1 --tail 50

# Hard reset through the cloud API, for a Host that does not answer.
fenice host reset h1

# Change the machine size or grow the disk (stop, change, start).
fenice host resize h1 --size m8i.2xlarge --disk 400G

# Allow the Mac's new public address to reach feniced.
fenice host allow h1 --from current

# List every billed resource that belongs to a Host.
fenice host resources h1

# Delete a Host and everything it made; backups are kept unless named.
fenice host destroy h1

# Move a VM to another Host (already planned; gains --host).
fenice restore fowl --host h2 --from 2026-12-16
```

## Could not verify

- Whether Google Cloud keeps `BootOrder` and `BootNext` across reboot and
  stop/start. Not documented.
- Whether OVHcloud BYOI boots an image with no cloud-init, and whether
  OVHcloud's iPXE uses the firmware's `BootNext` or always chains to
  `efiBootloaderPath`.
- Which OVHcloud ranges allow BYOI and which have IPMI Serial over LAN. The
  BYOI page names no ranges; the IPMI page warns only about "Eco".
- The exact OVHcloud API schema for `features/ipmi/access`; it comes from a
  third-party plugin.
- Whether AWS or Google Cloud VMs expose any watchdog device to the guest.
- Whether a public AMI's snapshot can be read back by another account with
  the EBS direct read APIs, so that a user could hash it.
- The Hetzner Robot server-order API parameters, delivery times, and any
  way to limit a Robot web service user.
- A restic setup that keeps S3 or Cloud Storage backups append-only from
  the Host's side.
- OVHcloud's setup fee and unmetered bandwidth for RISE-1 on the EU site;
  both come from third parties.
- The CloudWatch alarm price (about USD 0.10 per month); the CloudWatch
  pricing page was not read.
- Whether AWS Marketplace accepts an AMI with no shell and no SSH. Not
  researched, because v1 does not need it.
- The community Terraform providers for Hetzner Robot.

## Sources

AWS:
- [Nested virtualization on EC2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nested-virtualization.html)
- [VM Import/Export required permissions](https://docs.aws.amazon.com/vm-import/latest/userguide/required-permissions.html)
- [EBS direct API permissions](https://docs.aws.amazon.com/ebs/latest/userguide/ebsapi-permissions.html)
- [coldsnap](https://github.com/awslabs/coldsnap)
- [AMI boot mode](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/set-ami-boot-mode.html)
- [UEFI variables for EC2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/uefi-variables.html)
- [Alarm actions: stop, terminate, reboot, recover](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/UsingAlarmActions.html)
- [Troubleshoot an unreachable instance (console output)](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/troubleshoot-unreachable-instance.html)
- [GetConsoleOutput API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_GetConsoleOutput.html)
- [deregister-image](https://docs.aws.amazon.com/cli/latest/reference/ec2/deregister-image.html)
- [VPC pricing (public IPv4)](https://aws.amazon.com/vpc/pricing/)
- [EC2 on-demand pricing (free 100 GB egress)](https://aws.amazon.com/ec2/pricing/on-demand/)
- AWS price files, read 2026-12-17: `https://b0.p.awsstatic.com/pricing/2.0/meteredUnitMaps/ec2/USD/current/ec2-ondemand-without-sec-sel/EU%20(Frankfurt)/Linux/index.json`, `.../ec2/USD/current/ebs.json`, `.../s3/USD/current/s3.json`, `.../datatransfer/USD/current/datatransfer.json`
- [Bottlerocket AMI IDs in SSM (ECS guide)](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ecs-bottlerocket-retrieve-ami.html)
- (third party) [aws-cli issue 8651](https://github.com/aws/aws-cli/issues/8651)

Google Cloud:
- [Nested virtualization overview](https://docs.cloud.google.com/compute/docs/instances/nested-virtualization/overview)
- [Enabling nested virtualization](https://docs.cloud.google.com/compute/docs/instances/nested-virtualization/enabling)
- [Import an existing disk image](https://docs.cloud.google.com/compute/docs/import/import-existing-image)
- [Create custom images (guest OS features)](https://docs.cloud.google.com/compute/docs/images/create-custom)
- [Viewing serial port output](https://docs.cloud.google.com/compute/docs/troubleshooting/viewing-serial-port-output)
- [Sustained use discounts](https://docs.cloud.google.com/compute/docs/sustained-use-discounts)
- [General-purpose machine pricing](https://cloud.google.com/products/compute/pricing/general-purpose)
- [Disk and image pricing](https://cloud.google.com/compute/disks-image-pricing)
- [Network pricing](https://cloud.google.com/vpc/network-pricing)
- [Cloud Storage pricing](https://cloud.google.com/storage/pricing)

Hetzner:
- [Cloud server FAQ](https://docs.hetzner.com/cloud/servers/faq/)
- [Installing custom images](https://docs.hetzner.com/robot/dedicated-server/operating-systems/installing-custom-images/)
- [Robot web service](https://robot.hetzner.com/doc/webservice/en.html)
- [Change boot order](https://docs.hetzner.com/robot/dedicated-server/troubleshooting/change-boot-order/)
- [Dedicated server list, generated 2026-12-17](https://www.hetzner.com/_resources/app/data/app/live_data_finder.md)
- [AX42](https://www.hetzner.com/dedicated-rootserver/ax42/)
- [Storage Box](https://www.hetzner.com/storage/storage-box/)
- (third party) [proxmox-pve-installer-hetzner](https://github.com/foundata/proxmox-pve-installer-hetzner)

OVHcloud:
- [Bring Your Own Image](https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/bring-your-own-image)
- [IPMI console](https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/ipmi)
- [Public Cloud FAQ](https://docs.ovhcloud.com/en/guides/public-cloud/cross-functional/faq-pci)
- [Public Cloud prices](https://www.ovhcloud.com/en-ie/public-cloud/prices/)
- [Kimsufi offers](https://www.kimsufi.com/en-ie/)
- [python-ovh README (consumer key access rules)](https://github.com/ovh/python-ovh)
- [Pulumi ovh.Dedicated.Server](https://www.pulumi.com/registry/packages/ovh/api-docs/dedicated/server/)
- (third party) [netbox-ipmi-ovh](https://libraries.io/pypi/netbox-ipmi-ovh)
- (third party) [whatsthehost.com dedicated server prices](https://www.whatsthehost.com/7-best-cheap-dedicated-server-hosting/)

Other projects:
- [Talos on AWS](https://docs.siderolabs.com/talos/v1.12/platform-specific-installations/cloud-platforms/aws)
- [Talos on GCP](https://docs.siderolabs.com/talos/v1.12/platform-specific-installations/cloud-platforms/gcp)
- [Omni: register an EC2 instance](https://docs.siderolabs.com/omni/omni-cluster-setup/registering-machines/how-to-register-an-aws-ec2-instance)
- [Omni: join machines](https://docs.siderolabs.com/omni/omni-cluster-setup/registering-machines/join-machines-to-omni)
- [Flatcar on AWS](https://www.flatcar.org/docs/latest/deploy/cloud/aws-ec2/)
- [Flatcar on GCP](https://www.flatcar.org/docs/latest/deploy/cloud/gcp/)
