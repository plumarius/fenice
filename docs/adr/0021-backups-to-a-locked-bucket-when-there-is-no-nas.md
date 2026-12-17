# Backups go to a locked bucket when there is no NAS

PLAN.md decision 18 sends backups with restic to
`rest-server --append-only --private-repos --tls` on the NAS. The Host
can add backups but not delete them, and prune runs only on the NAS.

A cloud Host (ADR 0016) has no NAS. Running `rest-server` on the Host
itself does not help, because the Host would then hold the storage key.
The cloud research (`docs/research/cloud-design-impact.md` section 5 and
`cloud-privacy-security.md` section 6, PR #332) compared the options.
This ADR keeps the promise of decision 18, "the host can add backups but
not delete them", without a NAS.

## Decision

- **Two kinds of backup target.** The Site config names one:
  - `rest-server` with `--append-only`, as today, for a Host at home with
    a NAS.
  - An S3-compatible bucket with **versioning and Object Lock in
    compliance mode**, for every other Host: AWS S3, Hetzner Object
    Storage, OVHcloud Object Storage.
- **The bucket is made by the Mac at install**, with the user's own
  cloud login (ADR 0016), with a default retention, for example 30 days.
  In compliance mode, AWS says, "a protected object version can't be
  overwritten or deleted by any user, including the root user". A delete
  without a version id only adds a delete marker; the old version stays.
- **The Host's key may only add.** It can list, read and write objects,
  and delete only under `locks/`, because restic always writes and
  removes its lock files, even with `--no-lock`:

  ```json
  {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
     "Resource": "arn:aws:s3:::fenice-backup-fra1"},
    {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
     "Resource": "arn:aws:s3:::fenice-backup-fra1/*"},
    {"Effect": "Allow", "Action": "s3:DeleteObject",
     "Resource": "arn:aws:s3:::fenice-backup-fra1/locks/*"}]}
  ```

  A `PUT` over an existing object makes a new version, and the locked
  old version stays, so overwriting does not destroy a backup either.
- **The key lives on the encrypted data partition** (ADR 0019), so it is
  readable only while the Host is unlocked. It is a static key: the Host
  has no IAM role, and the metadata service is off (ADR 0016).
- **Prune runs only from the Mac**, with a second key that the Host never
  sees, and only with `--keep-within` rules, as decision 18 says. A
  lifecycle rule removes old versions once their retention ends.
- **The restic password does not change.** It is made on the Mac, kept
  there and in the recovery file (ADR 0019), and also stored on the
  encrypted data partition. restic encrypts before upload, so the
  storage provider sees only sizes and times.
- **The CLI checks the bucket.** At install it refuses a bucket without
  versioning or Object Lock in compliance mode. `fenice list` warns if
  the check fails later.
- **The bucket should be in another account**, or with another provider,
  than the Host. Then someone who takes over the Host's cloud account
  cannot delete the backups by closing the account. The CLI recommends
  this; it does not force it.

## Considered options

- **Delete denied on everything.** restic then fails on every backup,
  because it cannot remove its lock files.
- **Governance mode instead of compliance mode.** Anyone with
  `s3:BypassGovernanceRetention` can still delete, so it protects less.
- **Google Cloud Storage with a locked retention policy.** It blocks
  every delete of a young object, also restic's lock files, with
  `403 retentionPolicyNotMet`. No layout that works with restic was
  tested, so Google Cloud waits, as it does in ADR 0016.
- **Hetzner Storage Box.** It speaks SFTP and has snapshots, but no
  append-only mode is documented.
- **`rest-server` on a second small server.** It works, but the user then
  runs and secures one more machine.
- **Provider snapshots of the disk.** Useful as an extra layer, but they
  are kept by the same provider and account, and the data partition is
  encrypted with a key that only the Mac holds.

## Consequences

- PLAN.md decision 18 and milestone 6 name both targets. The
  restore-after-host-loss test runs against both.
- Tests, each showing the attack fails (ADR 0011):
  - With the Host's key, deleting a version under `data/` returns `403`.
  - With the Host's key, `s3:PutBucketPolicy`, `s3:PutBucketVersioning`
    and `s3:DeleteBucket` fail.
  - With the user's admin key, deleting a locked version before its
    retention ends returns `403`.
  - A restic backup with the Host's key succeeds, locks included.
- Stale lock files in older versions cost a little storage until the
  lifecycle rule removes them.
- A restore after a "delete everything" attack needs the admin key on
  the Mac, to remove the delete markers before restic can read the
  repository again. `fenice restore` does this step.
