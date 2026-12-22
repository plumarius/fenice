# The data partition is encrypted, and the Mac unlocks it

PLAN.md left disk encryption out of v1, and THREAT_MODEL.md section 6
calls it a known gap: a stolen laptop exposes every VM disk in plain
text, and with it every token and login in every VM.

The cloud research (`docs/research/cloud-privacy-security.md`,
PR #332) makes it a requirement. In a cloud, copies of the disk exist
outside the running Host: snapshots, a rescue boot, a drive the provider
reuses. The maintainer decided that disk encryption comes before cloud
support, on every Board.

The hard part is not the cipher. It is who unlocks the disk after a
reboot.

## Decision

- **The whole data partition is encrypted with dm-crypt**, AES-XTS with a
  512-bit key (`aes-xts-plain64`). It holds the VM disks, the SQLite
  database, the logs and the restic password. The kernel gets
  `CONFIG_DM_CRYPT=y` and the AES-NI driver.
- **Two keys, both random and made on the Mac at install.**
  - The **volume key** (64 bytes) is the dm-crypt key. It is used for
    nothing else.
  - The **unlock key** (32 bytes) is kept in the macOS Keychain, one item
    per Host. It is used only to wrap the volume key.

  Neither key is derived from a passphrase or from the other key.
- **No LUKS header: plain dm-crypt, plus a format version and the
  wrapped volume key.** `FENICE-META` holds two lines, outside the
  partition:

  ```
  format=fenice-data-v1
  wrapped=<hex: 12-byte nonce, 64-byte ciphertext, 16-byte tag>
  ```

  `wrapped` is the volume key encrypted with AES-256-GCM under the unlock
  key, with a random nonce and the settings line below as additional
  data. The Mac computes it at install, and the provisioning tool writes
  it; it is not a secret. `feniced` opens it on `Unlock`. A wrong unlock
  key, a changed `format=` or a changed setting all make the GCM tag
  fail, so `feniced` maps nothing and a wrong key never mounts garbage.
  With no header, there is nothing an attacker can change to weaken the
  cipher (such as a `cipher_null` header). ZFS wraps its dataset keys
  the same way, with the cipher suite and version as additional data.
- **The format version selects the dm-crypt settings, from code.**
  `feniced` has a table from version to settings, and `fenice-data-v1`
  is:

  ```
  format=fenice-data-v1 cipher=aes-xts-plain64 key_bits=512 sector_bytes=4096 iv_offset_512b=0 offset_512b=0 iv_large_sectors=0
  ```

  `feniced` refuses an unknown version. It never reads a cipher name or a
  sector size from disk. A later Host image can add a `fenice-data-v2`
  and still open `v1` partitions. Android metadata encryption
  (`options_format_version`) and ZFS (its stored, authenticated
  `version`) do the same.

  The line is ASCII with single spaces and no newline. Its fields have a
  fixed order, and the names carry their units: dm-crypt counts both
  offsets in 512-byte units, also with 4096-byte sectors. It has every
  field that changes the layout, also those at a neutral value, and
  leaves out what does not: `allow_discards` and the partition length.
  A Go test checks the exact bytes of the line, and the exact `wrapped`
  value for a fixed test key and nonce. The research is in
  `docs/research/plain-dm-crypt-settings-drift.md`.
- **4096-byte sectors.** NVMe drives and AWS EBS work in 4 KiB blocks
  inside, and XFS and the VM disks write 4 KiB at a time. With
  512-byte sectors, dm-crypt would do eight encryptions per block.
  Changing the sector size later means re-encrypting every Host, so it is
  fixed now, before any Host exists. `iv_large_sectors=0` keeps the IV in
  512-byte units, which every `cryptsetup` since 2.0.0 opens. The data
  partition starts on a 1 MiB boundary, and `feniced` refuses a partition
  whose size is not a multiple of 4096 bytes.
- **What the two keys give.** The volume key touches only AES-XTS, and
  the unlock key touches only AES-GCM, so each key has one purpose. A new
  unlock key is a new `wrapped` line, with no re-encryption. A later TPM
  unlock is a second wrapped copy of the volume key, which can be deleted
  to revoke it. Deleting a copy does not help against a holder who
  already read the volume key; changing the volume key still means
  re-encrypting the partition. A new format version always gets a new
  volume key, so an old `format=` and `wrapped=` pair written back by an
  attacker cannot open a newer partition with old settings.
- **The recovery file.** At install, `fenice` writes a recovery file and
  tells the user to store it away from the Mac:

  ```
  fenice recovery v1
  host=<host name>
  unlock_key=<64 hex digits>
  volume_key=<128 hex digits>
  restic_password=<password>
  ```

  The volume key is in it so that the partition can still be opened if
  `FENICE-META` is lost. Without the unlock key, the volume key and the
  recovery file, the VMs are lost; the backups can still be restored
  with the restic password.
- **After every boot the Host starts locked.** `feniced` runs, but serves
  only the health line, `fenice host logs`, `fenice bugreport`
  (ADR 0023) and `Unlock`. No VM starts.
  The Host's TLS key and the Host settings file (#319, ADR 0017) stay
  outside the encrypted partition, because they are needed before the
  unlock.
- **`fenice host unlock` sends the unlock key** over the pinned TLS
  connection (ADR 0006). `feniced` opens `wrapped` with it, sets up the
  mapping with the device-mapper ioctls (Go, no cgo), mounts XFS and
  starts the VMs with `autostart`. It zeroes both keys in its memory
  after the ioctl; the volume key stays only in kernel memory. With no
  udev, the mapping appears as `/dev/dm-<minor>`, and `feniced` mounts
  that node. If anything fails after the mapping is made (`mkfs.xfs`,
  the mount), `feniced` removes the mapping again. A second `Unlock`
  while one runs or after it worked changes nothing.
- **An unexpected boot needs a person.** The CLI remembers the reboots
  it asked for (`fenice host update`, `fenice host reboot`). After such a
  boot, `fenice` unlocks by itself the next time it reaches the Host. For
  any other boot (a panic, a power cut, a rollback, a reboot by the
  provider) it shows the reason from the health line and asks:

  ```
  $ fenice host unlock
  The host rebooted at 03:12 and fenice did not ask for it.
  Reason on the health line: panic
  Send the disk key? [y/N]
  ```

  `--yes` does not skip this question for an unexpected boot. #442 limits
  when the CLI unlocks without asking (a time limit, a new `boot_id`,
  only clean reasons), and #441 makes a cloud Host always ask.
- **Later, a TPM can unlock a Host whose measured boot matches**, and the
  Mac unlocks in every other case. That needs its own ADR, built on
  `docs/research/remote-attestation.md`.

## Considered options

- **A TPM unlocks every boot (now).** The VMs come back by themselves,
  but on AWS the vTPM is the provider's, it is not known whether it works
  with nesting on, and the Host kernel has no TPM driver yet.
- **LUKS2.** Standard tools could open the partition, and keys could be
  changed without re-encrypting. `feniced` could refuse a header whose
  cipher or sector size differs from its own table, so a changed header
  is not the real problem. The cost is a LUKS2 parser and keyslot code
  in Go (ADR 0004: no cgo, so no `libcryptsetup`), and Argon2 keyslots
  that add nothing for a random key. The wrapped key above gives the
  part of LUKS2 fenice needs, one keyslot per key holder, in a few lines
  of Go. The Rescue image can still open a plain mapping (see "Opening
  the partition without `feniced`" below).

- **dm-crypt with integrity (AEAD or dm-integrity).** It would detect
  changed blocks, but it costs write speed and space. The goal is that a
  copy of the disk shows nothing. Someone who can write to the disk can
  still change it; see "Known gap" under Consequences.
- **Encrypt each VM disk on its own.** More keys and more code, and the
  database and logs would stay in plain text.

## Consequences

- After any reboot the user does not ask for, the VMs are down until a
  person unlocks the Host from the Mac. "Autostart" means "start after
  unlock". On the laptop this includes a power cut.
- `discard` stays on through dm-crypt (`allow_discards`). A disk copy
  then shows which blocks are free, but not what is in them.
- **Opening the partition without `feniced`.** Plain dm-crypt maps any
  key with no error, so the Rescue path checks the key first. While the
  Rescue image is on ice (ADR 0009), a Debian live USB with the script below
  is the only path. When it exists, the Rescue
  image's static Go `fenice-probe` reads the recovery file, opens
  `wrapped` from `FENICE-META` with the unlock key, checks that it gives
  the same volume key as the file, and maps with the same Go code as
  `feniced`. On another Linux live system the fallback is a script in the
  repo. It writes `volume_key` from the recovery file into a 64-byte
  `key.bin` (and refuses any other length), then maps read-only with
  every setting spelled out, because `cryptsetup` plain mode defaults
  have changed before (2.7.0 changed the default cipher) and a
  distribution can build it with other defaults:

  ```
  cryptsetup open --type plain --cipher aes-xts-plain64 --key-size 512 \
    --sector-size 4096 --skip 0 --offset 0 --allow-discards --readonly \
    --key-file key.bin /dev/disk/by-partlabel/FENICE-DATA data
  ```

  The script checks for the XFS magic `XFSB` at the start of
  `/dev/mapper/data`. With a wrong key, the first four bytes are random,
  so the script closes the mapping and stops. With the magic found, it
  closes the mapping and opens it again without `--readonly`. The tests run this
  script, and the recovery documentation points to it, so the ADR, the
  Rescue image and the tests cannot drift apart.
- A stolen laptop or a disk snapshot no longer exposes VM disks, the
  database or the restic password. It still exposes the Host's TLS key;
  the user enrolls a new Host after a theft, as today.
- **Known gap: changes to the disk are not detected.** AES-XTS hides the
  data but does not authenticate it. Someone who can write to the disk
  cannot read anything, but can change it. XTS works on 16-byte blocks:
  a changed 16-byte block decrypts to random bytes, and the rest of the
  sector decrypts as before. The attacker chooses which blocks. They can
  also write back an older copy of a block, which decrypts cleanly. So
  the kernel's XFS code can parse damaged metadata that nobody checked,
  and a VM disk or the database can be corrupted or rolled back without
  any error from dm-crypt. Repeated snapshots also show which 16-byte
  blocks changed between them.

  Two attackers can write to the disk:
  - **Someone with the cloud account** (in scope in THREAT_MODEL.md). They
    can snapshot the disk, change it in a rescue boot, and give it back.
  - **Someone with the laptop for a while.** THREAT_MODEL.md puts long
    physical access out of scope until Secure Boot (milestone 10).

  Both have an easier path today: change the unsigned Host image, or
  copy the Host's TLS key from `FENICE-META` (#441), and catch the key
  at the next `Unlock`. So data integrity is worth adding only after the
  boot chain is protected. LUKS, BitLocker and FileVault without
  integrity have the same limit. A TPM-measured boot (the "Later" item
  above) protects the boot chain, not the data partition. Detecting
  changed blocks needs dm-integrity or an AEAD cipher, which this ADR
  declined for write speed. Even those do not detect a rollback of a
  whole sector to an older valid copy without a freshness value stored
  elsewhere, such as in the TPM.
- The provisioning tool of milestone 7 makes the data partition
  encrypted from the start, so no plain partition ever needs migration.
- **`feniced` makes the XFS filesystem on the first `Unlock`, not the
  provisioning tool (#388).** With no LUKS header, XFS can only be made
  through the mapping, and the mapping needs the key. If the tool made
  it, the key would have to reach the live USB system, most likely as a
  file on a USB stick that is easy to lose and cannot be reliably wiped.
  So the key leaves the Mac only over the pinned TLS connection, as on
  every `Unlock`. The tool writes only `format=` and `wrapped=`, which
  are not secret, and a marker file `data-unformatted` on `FENICE-META`
  (ADR 0023). On `Unlock`, after `wrapped` opens, `feniced` maps the
  partition and then:

  ```
  marker, first unlock, no XFS -> mkfs.xfs, mount, then delete the marker
  marker, any other case        -> refuse, format nothing (#440)
  no marker, XFS                -> mount
  no marker, no XFS             -> refuse ("data partition is damaged"), format nothing
  ```

  "First unlock" means the Mac says so in the `Unlock` request; it says
  so only for a Host it has never unlocked. `FENICE-META` is not
  encrypted, so a marker alone must never be enough to erase a Host
  (#440).

  The marker tells a new partition from a damaged one, so `feniced`
  never formats a partition that once held data. The marker is deleted
  only after the mount works and before any VM starts, so a crash during
  `mkfs.xfs` formats again on the next `Unlock`, and no data is lost. `mkfs.xfs` (xfsprogs, C) joins the Host image for
  this and is listed in its `legal-info` (#267); it runs once per disk.
- Tests, each showing the attack fails (ADR 0011):
  - A raw read of the data partition finds no XFS signature and no known
    file content of a VM.
  - A wrong unlock key is refused, and nothing is mapped.
  - A changed setting is refused: a partition made with 4096-byte sectors
    does not map when `feniced` is built with 512. `Unlock` fails at the
    GCM tag.
  - An unknown `format=` value, or a `format=` that differs from the one
    `wrapped` was made with, is refused, and nothing is mapped.
  - A `FENICE-META` file that is missing, larger than 4 KiB, a symlink,
    or has a duplicate, unknown or missing line is refused.
  - The dm table `feniced` loads (from `dmsetup table`, key left out) is
    exactly the table the Rescue script makes:
    `0 <sectors> crypt aes-xts-plain64 <key> 0 <maj:min> 0 2 allow_discards sector_size:4096`.
  - Data written through the `feniced` mapping reads back the same through
    the Rescue script, and the other way round, in the first MiB and in
    the last 4096 bytes of the partition. Opened with 512-byte sectors,
    the bytes differ, which shows the test can fail.
  - The Rescue script refuses a wrong key, a key file of 65 bytes (a
    trailing newline) and one of 128 bytes (the key as hex text), and
    leaves no mapping behind.
  - When the mount fails after the mapping is made, no mapping is left.
  - With no marker and no XFS inside the mapping, `Unlock` formats
    nothing and reports the partition as damaged.
  - A marker added to a Host that holds data formats nothing (#440).
  - After a boot the CLI did not ask for, `fenice host unlock --yes`
    still asks a person.
  - Before unlock, `feniced` refuses every call except health, logs,
    bugreport and `Unlock`.
  - Neither the `feniced` log nor `fenice bugreport` contains either key,
    as bytes or as hex, also on error paths.
- **Multiple people unlocking one Host (note, 2026-12-18):** each key
  holder can get its own wrapped copy of the volume key, with its own
  unlock key. Removing a copy stops that holder only for the future; a
  holder who saved the volume key keeps access until the partition is
  re-encrypted with a new volume key.
