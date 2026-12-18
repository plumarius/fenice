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
- **The key is 64 random bytes made on the Mac at install.** It is the
  volume key itself; there is no passphrase, and the volume key is not
  derived from anything.
- **No LUKS header: plain dm-crypt, plus a format version and a key
  check value.** `FENICE-META` holds two lines, outside the partition:

  ```
  format=fenice-data-v1
  check=<64 hex digits>
  ```

  `feniced` maps the partition only when the key matches the check
  value, so a wrong key never mounts garbage. With no header, there is
  nothing an attacker can change to weaken the cipher (such as a
  `cipher_null` header).
- **The format version selects the dm-crypt settings, from code.**
  `feniced` has a table from version to settings, and `fenice-data-v1`
  is:

  ```
  format=fenice-data-v1 cipher=aes-xts-plain64 key_bits=512 sector_bytes=512 iv_offset_sectors=0 offset_sectors=0 iv_large_sectors=0
  ```

  `feniced` refuses an unknown version. It never reads a cipher name or a
  sector size from disk. A later Host image can add a `fenice-data-v2`
  (for example with 4096-byte sectors) and still open `v1` partitions.
  Android metadata encryption (`options_format_version`) and ZFS (its
  stored, authenticated `version`) do the same.
- **The check value covers the key and those settings.** It is an HKDF
  output, so the volume key is used only as the dm-crypt key (one key,
  one purpose):

  ```
  check = HKDF-SHA256(key, salt = none,
                      info = "fenice data partition check" || 0x00 || settings,
                      length = 32)
  ```

  `settings` is the exact line above. With no header, the settings exist
  only as constants in `feniced` and in the Rescue command below. If a
  later Host image changed one, such as the sector size, without a new
  version, the key would still map and XFS would see garbage. With the
  settings in the check value, the changed setting fails like a wrong key
  and mounts nothing. The settings line has a fixed field order, names
  that carry their units (`offset_sectors`, not `offset`), and every
  field that changes the layout, also those at a neutral value. It leaves
  out what does not change the layout: `allow_discards` and the partition
  length. A Go test checks the exact bytes of the line and the exact
  check value for a fixed test key. The research is in
  `docs/research/plain-dm-crypt-settings-drift.md`.
- **The Mac holds the key.** It is kept in the macOS Keychain, one item
  per Host. At install, `fenice` also writes a recovery file with the key
  and the restic password, and tells the user to store it away from the
  Mac. Without the key and with no recovery file, the VMs are lost; the
  backups can still be restored with the restic password.
- **After every boot the Host starts locked.** `feniced` runs, but serves
  only the health line, `fenice host logs` and `Unlock`. No VM starts.
  The Host's TLS key and the Host settings file (#319, ADR 0017) stay
  outside the encrypted partition, because they are needed before the
  unlock.
- **`fenice host unlock` sends the key** over the pinned TLS connection
  (ADR 0006). `feniced` checks it against the key check value, sets up
  the mapping with the device-mapper ioctls (Go, no cgo), mounts XFS and
  starts the VMs with `autostart`. The key stays only in kernel memory.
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

  `--yes` does not skip this question for an unexpected boot.
- **Later, a TPM can unlock a Host whose measured boot matches**, and the
  Mac unlocks in every other case. That needs its own ADR, built on
  `docs/research/remote-attestation.md`.

## Considered options

- **A TPM unlocks every boot (now).** The VMs come back by themselves,
  but on AWS the vTPM is the provider's, it is not known whether it works
  with nesting on, and the Host kernel has no TPM driver yet.
- **LUKS2.** Standard tools could open the partition, and keys could be
  changed without re-encrypting. But `feniced` would have to parse and
  trust a header that anyone with the disk can change, and the Host has
  only one key holder. The Rescue image can still open a plain mapping
  (see "Opening the partition without `feniced`" below).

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
  key with no error, so the Rescue path checks the key first. The Rescue
  image's static Go `fenice-probe` reads the recovery file, checks it
  against `FENICE-META`, and maps with the same Go code as `feniced`. On
  another Linux live system the fallback is `cryptsetup`, with every
  setting spelled out, because its plain mode defaults have changed
  before (2.7.0 changed the default cipher) and a distribution can build
  it with other defaults:

  ```
  cryptsetup open --type plain --cipher aes-xts-plain64 --key-size 512 \
    --sector-size 512 --skip 0 --offset 0 --allow-discards \
    --key-file key.bin /dev/disk/by-partlabel/fenice-data data
  ```

  This command lives in one script in the repo. The tests run that script,
  and the recovery documentation points to it, so the ADR, the Rescue
  image and the tests cannot drift apart. The script checks the key with
  `openssl kdf ... HKDF` before it maps.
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
  every `Unlock`. The tool writes only the key check value, which is not
  a secret, and a marker file `data-unformatted` on `FENICE-META`
  (ADR 0023). On `Unlock`, after the key matches, `feniced` maps the
  partition and then:

  ```
  marker present           -> mkfs.xfs, mount, then delete the marker
  marker absent, XFS       -> mount
  marker absent, no XFS    -> refuse ("data partition is damaged"), format nothing
  ```

  The marker tells a new partition from a damaged one, so `feniced`
  never formats a partition that once held data. The marker is deleted
  only after the mount works and before any VM starts, so a crash during
  `mkfs.xfs` formats again on the next `Unlock`, and no data is lost. `mkfs.xfs` (xfsprogs, C) joins the Host image for
  this and is listed in its `legal-info` (#267); it runs once per disk.
- Tests, each showing the attack fails (ADR 0011):
  - A raw read of the data partition finds no XFS signature and no known
    file content of a VM.
  - A wrong key is refused, and nothing is mounted.
  - A changed setting is refused: a partition made with 512-byte sectors
    does not map when `feniced` is built with 4096. `Unlock` fails with
    the key check error.
  - An unknown `format=` value is refused, and nothing is mapped.
  - The dm table `feniced` loads (from `dmsetup table`, key left out) is
    exactly the table the Rescue script makes:
    `0 <sectors> crypt aes-xts-plain64 <key> 0 <maj:min> 0 1 allow_discards`.
  - Data written through the `feniced` mapping reads back the same through
    the Rescue script, and the other way round. Opened with 4096-byte
    sectors, the bytes differ, which shows the test can fail.
  - With no marker and no XFS inside the mapping, `Unlock` formats
    nothing and reports the partition as damaged.
  - After a boot the CLI did not ask for, `fenice host unlock --yes`
    still asks a person.
  - Before unlock, `feniced` refuses every call except health, logs and
    `Unlock`.
- **Multiple people unlocking one Host (note, 2026-12-18):** plain `dm-crypt`
  with the raw volume key on the Mac assumes a single owner (one Mac plus a
  recovery file). If the roadmap later adds multiple people unlocking the
  same Host who need individual revocation or key rotation without wiping
  the data partition, switch to wrapped keyslots (or LUKS2 with `feniced`
  enforcing cipher and key size) before provisioning multi-user Hosts.
