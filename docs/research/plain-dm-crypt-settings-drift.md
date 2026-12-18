# Keeping plain dm-crypt settings from drifting between writer and readers

Date: 2026-12-18. ADR 0019, PR #432, issue #347.

## Corrections after review (2026-12-18)

A design review of ADR 0019 (Gemini 4 Neon) found three errors in this
note. ADR 0019 no longer uses the check value below; it wraps the volume
key with AES-256-GCM under a separate unlock key instead.

- **Key separation (recommendation 6, section 11).** Deriving the check
  value with HKDF does not give "one key, one purpose". The volume key is
  still used directly by AES-XTS and directly as the HKDF input key.
  Real separation needs a second key, as fscrypt and ZFS have.
- **HMAC key size (section 9).** Under `HKDF-SHA256(key, salt = none)`,
  the HMAC key in the extract step is 32 zero bytes and the volume key is
  the message. The note about a 64-byte key filling one SHA-256 block
  applies only to the older `HMAC-SHA256(key, settings)` formula.
- **The `openssl kdf` example (recommendation 6).** `-kdfopt info:` takes
  a C string and cannot carry the `0x00` byte, so the separator and all
  that follows it are lost. Use `-kdfopt hexinfo:` and `-binary`. Passing
  `hexkey:` on the command line also shows the key in
  `/proc/<pid>/cmdline`.

## Question

ADR 0019 (as changed by PR #432) makes the Host's data partition plain
dm-crypt with no header: `aes-xts-plain64`, a 64-byte random key made on
the Mac. The Host stores a key check value outside the partition:

```
HMAC-SHA256(key, "fenice data partition v1 aes-xts-plain64 key=512 sector=512 iv_offset=0 offset=0")
```

`feniced` maps the partition with device-mapper ioctls from Go, and only
when the key matches. A Rescue image opens it with:

```
cryptsetup open --type plain --cipher aes-xts-plain64 --key-size 512 \
  --key-file key.bin /dev/disk/by-partlabel/fenice-data data
```

The worry is drift: a later writer or reader (a new Host image, a new
`cryptsetup`) maps the partition with other settings, and XFS sees garbage.
This note asks how other systems keep cipher, key size, sector size, IV
offset and data offset fixed between writer and readers, and how they find
a wrong key or wrong settings before a mount. It then turns the answers into
recommendations for fenice.

Sources were read from shallow clones made on 2026-12-18. No build script
was run from them.

| Repository | Commit | Version |
|---|---|---|
| `gitlab.com/cryptsetup/cryptsetup` | `6ad28441c1a1` | main, `2.9.0-git`; latest release is v2.8.9 |
| `github.com/torvalds/linux` | `6320ee84a358` | 7.4-rc7 |
| `github.com/systemd/systemd` | `972bbff988f0` | 264~devel |
| `github.com/openzfs/zfs` | `7f962804b8ce` | after zfs-2.4.99 |
| `github.com/veracrypt/VeraCrypt` | `39a1287b0f8f` | 1.27.0 |
| `android.googlesource.com/platform/system/vold` | tag `android-11.0.0_r1`, and main `5caf840c13bf` | |
| `android.googlesource.com/platform/system/core` | main `a3b721a32242` | |
| `chromium.googlesource.com/chromiumos/platform/cryptohome` | `fa10992902c7` | old repo, before platform2 |

One experiment was run: `cryptsetup` 2.8.0 (Ubuntu package
`2:2.8.0-1ubuntu2`, unpacked into a temp folder, not installed) on a
64 MiB loop file in the OrbStack machine `kernel-vm` (kernel 7.2.12). The
results are in section 2.

## Result

- **No system that keeps its settings only in code also checks them.**
  LUKS1 and LUKS2 store the settings in a header. Their key digest covers
  only the key, not the cipher or sector size. LUKS2 binds key and
  settings together only in one place: the reencryption digest added for
  CVE-2021-4122. ZFS puts the cipher suite and a format version into the
  associated data of the AEAD that wraps the master key. fenice's idea, a
  value that covers key and settings and is stored outside the data, is
  closest to those two.
- **Systems that keep settings in code pin them per device, at the time the
  device is made.** Android's metadata encryption picks a format version
  from the device's first API level and hardcodes `sector_size:4096
  iv_large_sectors` for version 2. Android's older full-disk encryption read
  its sector size from a system property, outside its footer: exactly the
  drift fenice worries about.
- **`cryptsetup` plain defaults have changed and will change again.**
  Version 2.7.0 changed the plain cipher default from
  `aes-cbc-essiv:sha256` to `aes-xts-plain64` and the hash from
  `ripemd160` to `sha256`, and since then it warns when `--cipher` or
  `--key-size` is missing. A build can also set its own defaults with
  `--with-plain-*`. The plain sector size default has been 512 since
  `--sector-size` was added in 2.0.0, and no change is announced. LUKS2's
  sector size default did change (auto-detect, 2.4.0).
- **The exact Rescue command makes the table `feniced` means, except for
  one flag.** With a key file, plain mode reads exactly 64 bytes and does
  not hash them. Sector size 512, skip 0 and offset 0 are the defaults.
  But the command has no `--allow-discards`, and ADR 0019 keeps discards
  on in `feniced`. So the two tables differ by ` 1 allow_discards`, and the
  "exactly the table" check in issue #347 fails as written.
- **The Rescue path has no check at all.** `cryptsetup` plain mode never
  rejects a key. In the experiment, a key file that held the key as hex
  text opened without any error, with the wrong key. The check value only
  protects the `feniced` path.
- **Using the raw volume key as the HMAC key has no known attack.** LUKS
  has done the same for 20 years: its key digest is PBKDF2 (that is, HMAC)
  keyed with the volume key. fscrypt, ZFS and NIST guidance prefer a
  derived key with its own label. With no Host provisioned yet, switching
  to HKDF now costs nothing.

## 1. LUKS1 and LUKS2: what the digests cover

### LUKS1

The LUKS1 header stores `cipher-name`, `cipher-mode`, `hash-spec`,
`payload-offset` (in 512-byte sectors) and `key-bytes` in clear text. There
is no sector size field; LUKS1 is always 512. The master key check is:

```
mk-digest = PBKDF2(masterKey, mk-digest-salt, mk-digest-iter, 20 bytes)
```

([LUKS1 spec 1.2.3, section 3.1, figures 1 and 3](https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/docs/on-disk-format.pdf)).
The digest covers the key only. The cipher fields are not in it.

### LUKS2

The LUKS2 spec (version 1.1.5, 2026-11-22) says the header checksum is
only against random damage:

> Metadata checksum and redundancy can prevent random metadata corruption
> only. It does not cover intentional modification. An attacker with
> physical access to the storage device can modify or corrupt part of the
> visible metadata or ciphertext data, mangle offsets, encryption
> parameters, or even replace the whole header with different metadata.

([LUKS2 spec, section 1.2](https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/docs/on-disk-format-luks2.pdf)).
The header checksum is plain SHA-256 with no key (section 2.1, `csum_alg`).

A crypt segment holds `offset` (bytes), `size`, `iv_tweak`, `encryption`
(dm-crypt notation, such as `aes-xts-plain64`) and `sector_size`
(section 3.3.2). The key digest (section 3.4) is a PBKDF2 of the volume key
with a salt. The code computes it from the key alone:
[`luks2_digest_pbkdf2.c` lines 64 and 125](https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/lib/luks2/luks2_digest_pbkdf2.c#L64).
So in LUKS2 too, a changed cipher or sector size does not change the
digest. An attacker who edits the JSON can change them; the user still
types the right passphrase and gets garbage (or worse).

Two places where LUKS2 did bind settings to the key:

- **Reencryption digest (since 2.4.3, CVE-2021-4122).** The 2.4.3 release
  notes say an attacker could edit metadata to fake a crashed decryption
  and make the next unlock write plain text to disk. "Also, some metadata
  (like encryption cipher) is not protected, and an attacker could change
  it." The fix adds "additional digest protection of reencryption
  metadata. The digest is calculated from known keys and critical
  reencryption metadata"
  ([v2.4.3-ReleaseNotes](https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/docs/v2.4.3-ReleaseNotes)).
  The input is a binary record: the two bytes `v2` or `v3`, the old and new
  keys, then each segment as `type`, `offset` (u64 big-endian), `size`,
  `iv_tweak` (u64), `encryption` (string), `sector_size` (u32 big-endian)
  (spec section 4.9.2 and figure 6;
  [`luks2_reencrypt_digest.c` lines 109 to 120 and 308 to 326](https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/lib/luks2/luks2_reencrypt_digest.c#L109-L120)).
  That record goes into the same PBKDF2 digest as a key would. This is the
  closest match to fenice's check value: a version prefix, then the key,
  then the settings in a fixed binary order.
- **CAPI cipher strings refused (2.7.0).** A `capi:` cipher string in
  LUKS2 metadata "could allow attackers to change the cipher specification
  to enforce loading some specific kernel crypto driver", for example in a
  container image in a cloud
  ([v2.7.0-ReleaseNotes](https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/docs/v2.7.0-ReleaseNotes)).
  This is the attack ADR 0019 avoids by having no header.

### Header size drift in LUKS2 (the Fly.io case)

`cryptsetup` 2.1.0 raised the default LUKS2 header from 4 MiB to 16 MiB:
"If you require to create LUKS2 header with the same size as in the 2.0.x
version, use --offset 8192"
([v2.1.0-ReleaseNotes](https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/docs/v2.1.0-ReleaseNotes)).
Fly.io's post "Making Machines Move" (2024-07-30) hit exactly that:

> two different workers, for cursed reasons, might be running different
> versions of cryptsetup [...] they default to different LUKS2 header sizes
> - 4MiB and 16MiB. Implying two different plaintext volume sizes.
>
> So now part of the migration FSM is an RPC call that carries metadata
> about the designed LUKS2 configuration for the target VM.

([fly.io/blog/machine-migrations](https://fly.io/blog/machine-migrations/)).
Note the detail: their problem was a *writer* default. Each LUKS2 volume
read its own header correctly. The trouble was that a new volume made on
the target, to receive a block-level clone, got a different data offset and
so a different size. Their fix was to send the settings explicitly instead
of trusting the target's default. ADR 0019's sentence "Fly.io hit the same
kind of drift" is fair in that sense: a default changed between tool
versions. It is not a case of a reader mapping old data with new settings.

## 2. cryptsetup plain mode

### Defaults and their history

| Version | Change | Source |
|---|---|---|
| 1.1.0-rc (2009-12) | "Switch default plain mode to aes-cbc-essiv:sha256 (default is backward incompatible!)" | `docs/ChangeLog.old` |
| 2.0.0 | `--sector-size` for plain and LUKS2. "WARNING: If you use different sector size for a plain device after data were stored, the decryption will produce garbage." | `docs/v2.0.0-ReleaseNotes` lines 130 to 146 |
| 2.1.0 | LUKS default key size doubled for XTS, but "it does not apply for the plain mode" | `docs/v2.1.0-ReleaseNotes` lines 38 to 43 |
| 2.3.3 | `--iv-large-sectors` for plain, only with sector size above 512 | `docs/v2.3.3-ReleaseNotes` lines 15 to 27 |
| 2.4.0 | LUKS2 sector size auto-detected (4096 on 4Kn and 512e disks). Plain mode not changed. "the plain format still uses RIPEMD160 for password hashing by default" | `docs/v2.4.0-ReleaseNotes` lines 167 to 181 and 223 to 225 |
| 2.6.0 | Warning: "The next version of cryptsetup will change the encryption mode and key derivation option for the PLAIN format." | `docs/v2.6.0-ReleaseNotes` lines 216 to 236 |
| 2.7.0 | Plain default cipher `aes-xts-plain64`, hash `sha256`; key size stays 256 bits (AES-128 in XTS). Warns when `--cipher`, `--key-size` (and `--hash` without key file) are missing. Old defaults with `--with-plain-hash=ripemd160 --with-plain-cipher=aes --with-plain-mode=cbc-essiv:sha256` | `docs/v2.7.0-ReleaseNotes` lines 148 to 177 |
| main (2.9.0-git) | Plain sector size may go up to 65536, with kernel 7.4 (dm-crypt 1.30.0). Default still 512. Not in any release notes up to 2.8.9 | `man/common_options.adoc` lines 968 to 978 |

All files are under
[docs/ at the commit](https://gitlab.com/cryptsetup/cryptsetup/-/tree/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/docs).
The 2.7.0 notes give the advice in plain words:

> Always specify cipher, hash, and key size for plain mode (or even
> better, use LUKS as it stores all options in its metadata on disk).

The compiled-in defaults are build options
([`meson_options.txt` lines 25 to 28](https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/meson_options.txt#L25-L28)).
So the defaults depend not only on the version but also on how the
Rescue image's Buildroot package was configured. `cryptsetup --help` prints
them:

```
plain: aes-xts-plain64, Key: 256 bits, Password hashing: sha256
```

(output of the 2.8.0 Ubuntu build used in the experiment).

### The options that matter for fenice

- **Sector size.** The CLI sets `.sector_size = ARG_UINT32(OPT_SECTOR_SIZE_ID) ?: SECTOR_SIZE`,
  that is 512 when not given
  ([`src/cryptsetup.c` line 136](https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/src/cryptsetup.c#L136)).
  The man page says "The default encryption sector size is 512 bytes" for
  plain, while LUKS2 picks it from the disk
  ([`man/common_options.adoc` lines 968 to 990](https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/man/common_options.adoc#L968-L990)).
  The library also treats 0 as 512 "For compatibility with old params
  structure"
  ([`lib/setup.c` lines 1715 to 1717](https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/lib/setup.c#L1715-L1717)).
- **Key file and hash.** "From a key file: It will be truncated to the key
  size of the used cipher or the size given by -s and directly used as a
  binary key. The --hash argument is being ignored. [...] If the key file is
  shorter than the key, cryptsetup will quit with an error."
  ([`man/cryptsetup.8.adoc` lines 475 to 504](https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/man/cryptsetup.8.adoc#L475-L504)).
  The code still calls it a "FIXME: temporary hack, no hashing for keyfiles
  in plain mode"
  ([`src/cryptsetup.c` lines 171 to 177](https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/src/cryptsetup.c#L171-L177)).
  Exception: `--key-file=-` (stdin) *is* hashed unless `--hash plain`.
- **`--offset` and `--skip`.** Both are in 512-byte sectors, whatever the
  sector size. `--offset` is where the data starts on the device. `--skip`
  is the IV start: "if --offset n, and --skip s, sector n (the first sector
  of the encrypted device) will get a sector number of s for the IV
  calculation"
  ([`man/common_options.adoc` lines 734 and 1032 to 1038](https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/man/common_options.adoc#L1032-L1038)).
  Both default to 0.
- **`--iv-large-sectors`.** Counts the IV in sector-size units instead of
  512-byte units; only for plain with sector size above 512
  ([`man/common_options.adoc` lines 432 to 437](https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/man/common_options.adoc#L432-L437)).
  The kernel doc gives the example: with 4096-byte sectors, "plain64 IV for
  the second sector will be 8 (without flag) and 1 if iv_large_sectors is
  present"
  ([`dm-crypt.rst` lines 177 to 184](https://github.com/torvalds/linux/blob/6320ee84a35854bb5d2af67975857ffad33b4b23/Documentation/admin-guide/device-mapper/dm-crypt.rst#L177-L184)).
  So sector size 4096 alone, and 4096 with `iv_large_sectors`, are two
  more incompatible layouts.
- **Discards.** Off unless `--allow-discards`.
- **Signature scan.** With `--offset 0`, `open` runs blkid on the device
  and asks before going on if it finds a signature; `--batch-mode` skips
  the question ([`src/cryptsetup.c` lines 220 to 242](https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/src/cryptsetup.c#L220-L242)).

### How the table is built

`get_dm_crypt_params` writes
`<cipher> <hexkey> <iv_offset> <device> <offset>` and then the optional
features: `allow_discards`, `same_cpu_crypt`, ..., `iv_large_sectors`, and
`sector_size:N` only when N is not 512
([`lib/libdevmapper.c` lines 605 to 700](https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/lib/libdevmapper.c#L605-L700)).
Plain activation never puts the key in the kernel keyring; the table holds
the hex key ([`lib/setup.c` lines 524 to 552](https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/lib/setup.c#L524-L552)).

The kernel prints the table back in its own form
([`dm-crypt.c` lines 3548 to 3599](https://github.com/torvalds/linux/blob/6320ee84a35854bb5d2af67975857ffad33b4b23/drivers/md/dm-crypt.c#L3548-L3599)):
the cipher string as given (so `aes-xts-plain64` and
`capi:xts(aes)-plain64` print differently even though they are the same
cipher), the device as `major:minor` (`format_dev_t`,
[`dm.c` line 771](https://github.com/torvalds/linux/blob/6320ee84a35854bb5d2af67975857ffad33b4b23/drivers/md/dm.c#L771)),
and the features in a fixed order. `dmsetup table` replaces the key with
zeros of the same length unless `--showkeys`
([`dmsetup.8_main`](https://github.com/lvmteam/lvm2/blob/main/man/dmsetup.8_main)).

### Experiment: what the Rescue command really makes

64 MiB file on `/dev/loop0` (7:0), random 64-byte `key.bin`. The key
columns below are the zeros `dmsetup` prints (128 hex digits for 512 bits,
shortened here as `<128 zeros>`).

```
# exact Rescue command from ADR 0019
$ cryptsetup open --type plain --cipher aes-xts-plain64 --key-size 512 --key-file key.bin /dev/loop0 data
$ dmsetup table data
0 131072 crypt aes-xts-plain64 <128 zeros> 0 7:0 0

# every setting spelled out, plus discards
$ cryptsetup open --type plain --cipher aes-xts-plain64 --key-size 512 \
    --sector-size 512 --skip 0 --offset 0 --allow-discards --key-file key.bin /dev/loop0 data
0 131072 crypt aes-xts-plain64 <128 zeros> 0 7:0 0 1 allow_discards

# --sector-size 4096
0 131072 crypt aes-xts-plain64 <128 zeros> 0 7:0 0 1 sector_size:4096

# --sector-size 4096 --iv-large-sectors
0 131072 crypt aes-xts-plain64 <128 zeros> 0 7:0 0 2 sector_size:4096 iv_large_sectors

# no --cipher and no --key-size
WARNING: Using default options for cipher (aes-xts-plain64, key size 256 bits) that could be incompatible with older versions.
For plain mode, always use options --cipher, --key-size and if no keyfile or keyring is used, then also --hash.
0 131072 crypt aes-xts-plain64 <64 zeros> 0 7:0 0
```

Key file tests, same command as the Rescue one:

| Key file | Result |
|---|---|
| 64 raw bytes | opens, key = file |
| 65 bytes (key plus a newline) | opens, same key as the 64-byte file (truncated) |
| 63 bytes | `Cannot read requested amount of data.`, exit 1 |
| the key as hex text (128 characters) | **opens, exit 0**, key = the first 64 ASCII characters. The table key starts `3235663536363231`, the hex of the text `25f56621` |
| 64 raw bytes plus `--hash sha512` | `WARNING: The --hash parameter is being ignored in plain mode with keyfile specified.`, same key |

So:

1. The exact Rescue command gives
   `0 <sectors> crypt aes-xts-plain64 <key> 0 <maj:min> 0`. That matches
   the settings in the check value string (cipher, 512-bit key, sector 512,
   IV offset 0, data offset 0).
2. `feniced` will add `1 allow_discards` (ADR 0019, Consequences). The
   tables then differ. Either the Rescue command gets `--allow-discards`,
   or the test compares only the fields that change the data layout.
3. Nothing in plain mode notices a wrong key. A recovery file that holds
   the key as text, used as `--key-file` as is, maps garbage with no
   warning.
4. `cryptsetup status` in 2.8.0 printed `size: 131072 [512-byte units]
   (536870912 [bytes])` for the 4096 mapping, which is wrong by a factor
   of 8. A test should parse `dmsetup table`, not `cryptsetup status`.

## 3. systemd-cryptsetup and crypttab

- **Plain is the fallback.** "When no mode is specified in the options
  field and the block device contains a LUKS signature, it is opened as a
  LUKS device; otherwise, it is assumed to be in raw dm-crypt (plain mode)
  format"
  ([`crypttab.xml` lines 48 to 53](https://github.com/systemd/systemd/blob/972bbff988f03a3b2bc3ff8b810f4556d6beef0f/man/crypttab.xml#L48-L53)).
  A damaged LUKS header therefore gets opened as plain, silently.
- **Its own defaults, not cryptsetup's.** For plain mode systemd uses
  `aes` with `cbc-essiv:sha256` when no `cipher=` is given, `ripemd160`
  when no `hash=` and no key file, and a 256-bit key when no `size=`
  ([`src/cryptsetup/cryptsetup.c` lines 2563 to 2606 and 2786 to 2787](https://github.com/systemd/systemd/blob/972bbff988f03a3b2bc3ff8b810f4556d6beef0f/src/cryptsetup/cryptsetup.c#L2563-L2606)).
  These are the cryptsetup defaults from before 2.7.0. So today the same
  crypttab line without `cipher=` and the same `cryptsetup open --type
  plain` without `--cipher` make different tables. Two tools, two defaults.
- **Key file.** Like cryptsetup, a key file is not hashed, and
  `keyfile-size=` "is ignored in plain encryption mode, where the key file
  size is determined by the key size"
  ([`crypttab.xml` lines 212 to 222](https://github.com/systemd/systemd/blob/972bbff988f03a3b2bc3ff8b810f4556d6beef0f/man/crypttab.xml#L212-L222)).
- **Sector size** defaults to 512 and is limited to 512 to 4096
  ([`cryptsetup.c` lines 55, 56 and 78](https://github.com/systemd/systemd/blob/972bbff988f03a3b2bc3ff8b810f4556d6beef0f/src/cryptsetup/cryptsetup.c#L55-L78)).
  `offset=` and `skip=` are in 512-byte sectors, as in cryptsetup
  ([`crypttab.xml` lines 370 to 457](https://github.com/systemd/systemd/blob/972bbff988f03a3b2bc3ff8b810f4556d6beef0f/man/crypttab.xml#L370-L457)).

fenice has no crypttab, but this matters if anyone documents a crypttab
line for the Rescue image or a debugging guest: it must spell out
`plain,cipher=aes-xts-plain64,size=512,sector-size=512`.

## 4. Android and ChromeOS

### Android legacy full-disk encryption (FDE)

Read at tag `android-11.0.0_r1`. The crypt footer at the end of the
partition stored `keysize`, `crypto_type_name` (the dm-crypt cipher
string), `fs_size` in 512-byte sectors, KDF parameters, and a SHA-256 of
the footer "Used when encrypting on reboot to validate structure before
doing something fatal"
([`cryptfs.cpp` lines 167 to 233](https://android.googlesource.com/platform/system/vold/+/refs/tags/android-11.0.0_r1/cryptfs.cpp#167)).
The table used the cipher from the footer and always IV offset 0 and data
offset 0, with `allow_discards`
([lines 1081 to 1094](https://android.googlesource.com/platform/system/vold/+/refs/tags/android-11.0.0_r1/cryptfs.cpp#1081)).

But the **sector size was not in the footer**. It came from the system
property `ro.crypto.fde_sector_size`, and when set, vold also turned on
`iv_large_sectors`
([lines 1050 to 1079](https://android.googlesource.com/platform/system/vold/+/refs/tags/android-11.0.0_r1/cryptfs.cpp#1050)).
That property is part of the system build. A build that changed it would
map old data with new settings. This is the drift fenice worries about, in
a shipped product. (I found no report of it going wrong in practice.)

Wrong password detection: the footer stored an scrypt of the intermediate
key. If it matched, the password was right. If not, vold still tried to
mount the filesystem, "just in case the problem's with the footer", and
counted `failed_decrypt_count` if the mount failed
([lines 1780 to 1810](https://android.googlesource.com/platform/system/vold/+/refs/tags/android-11.0.0_r1/cryptfs.cpp#1780)).
So the last line of defense was the filesystem's own superblock check.

### Android metadata encryption (dm-default-key)

Read at vold main `5caf840c13bf`. The format is chosen by
`ro.crypto.dm_default_key.options_format.version`, whose default comes
from the device's *first* API level: 1 for devices that shipped with
Android 10 or earlier, 2 after
([`MetadataCrypt.cpp` lines 317 to 339](https://android.googlesource.com/platform/system/vold/+/5caf840c13bf9939fbfa3ae12e8d8523d349ca78/MetadataCrypt.cpp#317)).
The first API level does not change with OTA updates, so a device keeps
the format it was made with. Version 1 hardcodes the cipher; version 2
takes the cipher from fstab.

The version 2 table is fixed in code
([`libdm/dm_target.cpp` lines 266 to 291](https://android.googlesource.com/platform/system/core/+/a3b721a32242006b59cb12bd62c9133632af3a2d/fs_mgr/libdm/dm_target.cpp#266)):

```
<cipher> <key> 0 <blockdev> <start> 3 allow_discards sector_size:4096 iv_large_sectors
```

and vold rounds the length down to whole 4096-byte sectors, with the
comment "TODO(paulcrowley): don't hardcode that DmTargetDefaultKey uses
4096-byte sectors"
([`MetadataCrypt.cpp` lines 155 to 161](https://android.googlesource.com/platform/system/vold/+/5caf840c13bf9939fbfa3ae12e8d8523d349ca78/MetadataCrypt.cpp#155)).
I found no check value for the metadata key in vold. The key comes from
Keystore, which authenticates the stored key blob; a wrong mapping would
show up when `fsck` and mount run. (This last point is my reading of the
code, not a documented guarantee.)

### ChromeOS encrypted stateful

The old cryptohome repo builds the table with a hardcoded cipher:

```
"0 %" PRIu64 " crypt aes-cbc-essiv:sha256 %s 0 %s 0%s"   ... discard ? " 1 allow_discards" : ""
```

([`mount-helpers.c` lines 345 to 355](https://chromium.googlesource.com/chromiumos/platform/cryptohome/+/fa10992902c76dbe5237d892dc54d99c32fb554f/mount-helpers.c#345)).
The settings live only in code, like fenice. **Not verified:** whether the
current platform2 code still does this; I did not find the current file.

## 5. dm-verity: parameters bound into a value stored elsewhere

The verity table holds `<version> <dev> <hash_dev> <data_block_size>
<hash_block_size> <num_data_blocks> <hash_start_block> <algorithm>
<digest> <salt>`. The digest is "the cryptographic hash of the root hash
block and the salt. This hash should be trusted as there is no other
authenticity beyond this point"
([`verity.rst` lines 10 to 68](https://github.com/torvalds/linux/blob/6320ee84a35854bb5d2af67975857ffad33b4b23/Documentation/admin-guide/device-mapper/verity.rst#L10-L68)).
The root hash is kept outside the data (kernel command line, signed image,
or a signature in the keyring with `root_hash_sig_key_desc`).

The parameters are bound to the root hash in an indirect way: the salt is
hashed in, and the block sizes, algorithm and format version change the
shape of the tree. Wrong parameters give a different root, and reads fail
with I/O errors instead of returning garbage. They are not checked at
setup time, only when blocks are read.

The parameters themselves can live in a superblock on the hash device,
which the root hash does not cover. Without it, the same drift problem
appears: "If --no-superblock is used, you must use the same options as in
the initial format operation"
([`veritysetup.8.adoc` lines 61 and 81](https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/man/veritysetup.8.adoc#L61)).

The lesson for fenice: dm-verity authenticates the data, so wrong settings
fail loudly. XTS does not authenticate anything, so wrong settings fail
silently. That is why fenice needs an explicit check of the settings, and
dm-verity does not.

## 6. ZFS native encryption

Each dataset's master key is random and stored wrapped by the user's
wrapping key with AES-GCM or AES-CCM. The associated data (AAD) of that
wrap is:

```
version 0: aad = guid
version 1: aad = guid || crypt || version      (each LE_64)
```

([`zio_crypt.c` lines 362 to 413 (wrap) and 418 to 436 (unwrap)](https://github.com/openzfs/zfs/blob/7f962804b8cef7f3de3688d061a1ac8e93643566/module/zfs/zio_crypt.c#L362-L436);
`ZIO_CRYPT_KEY_CURRENT_VERSION` is 1 in
[`include/sys/zio_crypt.h` line 32](https://github.com/openzfs/zfs/blob/7f962804b8cef7f3de3688d061a1ac8e93643566/include/sys/zio_crypt.h#L32)).
`crypt` is the cipher suite ID (for example AES-256-GCM). On load, a
failed unwrap is turned into `EACCES` "to indicate an authentication
failure"
([`dsl_crypt.c` lines 593 to 602](https://github.com/openzfs/zfs/blob/7f962804b8cef7f3de3688d061a1ac8e93643566/module/zfs/dsl_crypt.c#L593-L602)).

So one tag check catches a wrong key, a changed cipher suite, a changed
format version and a key moved to another dataset (guid). The version is
stored next to the wrapped key and is itself covered. Version 0 covered
only the guid; the change to version 1 came with an on-disk format errata
(OpenZFS errata #4, "An encrypted dataset contains an on-disk format
incompatibility",
[ZFS-8000-ER](https://openzfs.github.io/openzfs-docs/msg/ZFS-8000-ER/index.html)).
**Not verified:** that adding `crypt` and `version` to the AAD was the
reason for errata #4; the errata page does not say what the defect was.

The wrapping key derivation settings (`keyformat`, `pbkdf2iters`,
`pbkdf2salt`) are plain dataset properties and not in the AAD. A wrong
setting there still fails safely, because it gives a wrong wrapping key and
the tag check fails.

## 7. fscrypt v2: key identifier from HKDF

For v2 policies the master key goes into HKDF-SHA512 with no salt, and each
derived key has its own info string: `"fscrypt\0"`, a context byte, and
more data
([`fscrypt.rst` lines 231 to 262](https://github.com/torvalds/linux/blob/6320ee84a35854bb5d2af67975857ffad33b4b23/Documentation/filesystems/fscrypt.rst#L231-L262)).
"With one exception, fscrypt never uses the master key(s) for encryption
directly." The 16-byte key identifier is one such derived value, context
byte 1 with empty info, and "is stored in the clear, since it is needed to
reliably identify the key itself"
([lines 343 to 348](https://github.com/torvalds/linux/blob/6320ee84a35854bb5d2af67975857ffad33b4b23/Documentation/filesystems/fscrypt.rst#L343-L348);
[`fscrypt_private.h` lines 370 to 377](https://github.com/torvalds/linux/blob/6320ee84a35854bb5d2af67975857ffad33b4b23/fs/crypto/fscrypt_private.h#L370-L377)).

Why HKDF and not a hash of the raw key or the key itself:

- v1 policies had "no verification that the provided master key is
  correct", which allowed one user to attach a wrong key to another user's
  files. "All the above problems are fixed with v2 encryption policies"
  ([lines 171 to 192](https://github.com/torvalds/linux/blob/6320ee84a35854bb5d2af67975857ffad33b4b23/Documentation/filesystems/fscrypt.rst#L171-L192)).
  The v2 identifier is computed from the key, so it cannot be chosen freely.
- "HKDF-SHA512 is preferred to the original AES-128-ECB based KDF because
  HKDF is more flexible, is nonreversible, and evenly distributes entropy
  from the master key. HKDF is also standardized and widely used"
  (lines 258 to 262).
- On mixing uses of one key: "Users must not use the same key for both v1
  and v2 encryption policies. (No real-world attack is currently known on
  this specific case of key reuse, but its security cannot be guaranteed
  since the cryptographic proofs and analysis would no longer apply.)"
  (lines 240 to 243).
- Extract is kept even for random keys because "cipher modes other than
  AES-256-XTS take shorter keys", and no salt is used because there is no
  place to keep one from the kernel
  ([`hkdf.c` lines 36 to 42](https://github.com/torvalds/linux/blob/6320ee84a35854bb5d2af67975857ffad33b4b23/fs/crypto/hkdf.c#L36-L42)).

fscrypt's identifier covers only the key. The settings (contents mode,
filenames mode, flags, `log2_data_unit_size`) are in the policy next to
the identifier and are not bound to it.

## 8. VeraCrypt and TrueCrypt

A VeraCrypt volume looks random from its first byte, but it does have a
header: 64 bytes of salt in clear, then an encrypted area with the ASCII
magic `VERA`, the header version, the volume size, the data area offset
and size, flags, **the sector size**, a CRC-32 of bytes 64 to 251, and the
master keys with their own CRC-32
([`Volumes.c` lines 46 to 66](https://github.com/veracrypt/VeraCrypt/blob/39a1287b0f8f98f488602f1daed03920d876bbb4/src/Common/Volumes.c#L46-L66)).

The PRF and the cipher are not stored. VeraCrypt tries every PRF and
every cipher, decrypts the header with each, and accepts the first one for
which the magic matches and both CRCs match: "Now we have the correct
password, cipher, hash algorithm, and volume type"
([lines 566 to 598](https://github.com/veracrypt/VeraCrypt/blob/39a1287b0f8f98f488602f1daed03920d876bbb4/src/Common/Volumes.c#L566-L598)).

So the check is "decrypt a known plain text and compare". The CRC is not a
MAC, but under the header encryption it works as a key check. The data
layout settings (offset, size, sector size) come from inside that checked
header, never from the user or from defaults.

## 9. Tink, AEAD associated data, RFC 5869 and NIST SP 800-108

- **Tink** treats a key as key bytes plus parameters: "Tink aims to be
  different, and expects a key to always consist of both the key material
  and the metadata (the parameters)." Other libraries identify keys by
  bytes alone, and "passing the wrong parameters can have serious
  consequences". So "a full AES-EAX key and a full AES-GCM key are
  different objects in Tink"
  ([Tink design: keys](https://developers.google.com/tink/design/keys);
  [Key and Parameters objects](https://developers.google.com/tink/design/key_objects)).
  fenice's check value is a small version of this: the 64 bytes alone are
  not "the key"; the key is the bytes plus `aes-xts-plain64`, 512-byte
  sectors, IV offset 0 and data offset 0.
- **AEAD associated data** is how ZFS binds settings (section 6). It
  needs an AEAD wrap of the key, which fenice does not have, because the
  Mac holds the raw volume key.
- **RFC 5869 section 3.2**: the `info` input's "main objective is to bind
  the derived key material to application- and context-specific
  information. For example, 'info' may contain a protocol number,
  algorithm identifiers, user identities, etc. In particular, it may
  prevent the derivation of the same keying material for different
  contexts" ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869#section-3.2)).
  Section 3.3 allows skipping Extract when the input is already a strong
  random key.
- **NIST SP 800-108r1** (August 2022) defines the fixed input as
  `Label || 0x00 || Context || [L]2`. It requires that "The encoding method
  shall be designed for unambiguous conversion of the combined input
  information to a unique bit string" (section 6.4). On context binding
  (section 6.6): it "may not necessarily increase the security strength
  [...] However, the binding may provide a way to detect protocol errors
  [...] If those parties have different understandings, then they will
  derive different keying material." That is exactly the property fenice
  wants: writer and reader that disagree on settings get a different value
  ([SP 800-108r1-upd1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-108r1-upd1.pdf)).
  The same document notes that an HMAC key longer than the hash block is
  hashed first (section 6.2). fenice's 64-byte key is exactly one
  SHA-256 block, so it is used as is.

## 10. Payment key check values

AWS Payment Cryptography documents the usual KCVs: for TDES, encrypt 8
zero bytes and keep the 3 highest bytes (ANSI X9.24); for AES, CMAC of 16
zero bytes and keep 3 bytes; for HMAC keys, the hash of an empty message
with the key, 3 bytes
([CreateKey, `KeyCheckValueAlgorithm`](https://docs.aws.amazon.com/payment-cryptography/latest/APIReference/API_CreateKey.html)).
The ANSI X9.24-1 text itself is not public; I read only AWS's summary.

A KCV answers "are these the right key bytes?" and nothing more. It has no
place for the cipher, the sector size or the offsets. In payments that is
fine, because the key block format (TR-31) carries the key's usage and
algorithm in its own authenticated header. fenice has no such header, so a
KCV-style check (for example `HMAC(key, "")` or `AES(key, 0)`) would pass
for a changed sector size. That is the case PR #432 adds to the ADR. A
3-byte KCV is also short: a random wrong key matches with probability
2^-24, which is fine for typos but not as a hard gate.

## 11. Key separation: raw volume key as the HMAC key

The current formula uses the 64-byte XTS key (two AES-256 keys, K1 and K2)
directly as the HMAC-SHA256 key.

What the sources say:

- **LUKS does the same.** The LUKS1 and LUKS2 key digest is
  `PBKDF2-SHA256(volume key, salt, iterations)`, and PBKDF2 runs HMAC with
  the volume key as the HMAC key (section 1). The digest is public in the
  header. This has been in place since LUKS1 with no published attack that
  uses the digest to learn anything about the AES-XTS key.
- **NIST SP 800-57 Part 1 Rev. 5, section 5.2:** "In general, a single key
  shall be used for only one purpose (e.g., encryption, integrity
  authentication, key wrapping, random bit generation, or digital
  signatures)." The reasons given: two uses "may weaken the security
  provided by one or both", and it limits the damage of a compromise
  ([SP 800-57pt1r5](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf)).
  A key check value is close to "integrity authentication", a different
  purpose from encryption.
- **fscrypt** derives every value from the master key with HKDF and its
  own context byte, including the public identifier, and refuses to give
  security guarantees for mixed use "since the cryptographic proofs and
  analysis would no longer apply" (section 7).
- **ZFS** derives the data key from the master key with HKDF and a salt
  (`hkdf_sha512` in `zio_crypt_key_unwrap`, section 6).
- **Android FDE** has a comment on its Keymaster key: "This key should be
  used for no other purposes! We use this key to sign unpadded data, which
  is acceptable but only if the key is not reused elsewhere"
  ([`cryptfs.cpp` lines 205 to 208](https://android.googlesource.com/platform/system/vold/+/refs/tags/android-11.0.0_r1/cryptfs.cpp#205)).

Concrete attack: **none found.** HMAC-SHA256 with a secret 512-bit key is
a PRF; its output on a fixed message tells nothing usable about the key,
and AES and SHA-256 share no structure that is known to help an attacker.
The risk is the general one: the proofs for XTS and for HMAC each assume
an independent key, and reuse falls outside both. Deriving a separate check
key removes that question at no cost, and it also makes the check value
independent of how the key bytes are split into K1 and K2.

## Recommendations

Strong means: backed by the sources above, cheap, and no real downside.
Judgment means: reasonable people could choose either way.

1. **Strong: spell out every layout setting in the Rescue command.** The
   2.7.0 notes, the CLI warning and the build-time `--with-plain-*`
   options all say not to trust defaults. Proposed:

   ```
   cryptsetup open --type plain --cipher aes-xts-plain64 --key-size 512 \
     --sector-size 512 --skip 0 --offset 0 --allow-discards \
     --key-file key.bin /dev/disk/by-partlabel/fenice-data data
   ```

   Do not add `--iv-large-sectors` (it is only allowed with sector size
   above 512). `--hash` does nothing with a key file and can stay out.

2. **Strong: make the table comparison in issue #347 match the real
   tables.** As written, the test fails, because `feniced` adds
   `1 allow_discards` and the ADR's command does not. Either add
   `--allow-discards` to the Rescue command (above), or compare only the
   layout fields. Expected table on a 512 setup:

   ```
   0 <partition sectors> crypt aes-xts-plain64 <128 zeros> 0 <maj:min> 0 1 allow_discards
   ```

   `feniced` must pass the cipher as the string `aes-xts-plain64` (not
   `capi:xts(aes)-plain64`) and the key as hex (not a keyring reference),
   or the printed tables differ while the mapping is the same.

3. **Strong: test with data, not only with tables.** A table compare can
   only catch what is printed. A second test catches everything else: map
   a loop device with the `feniced` code and a fixed test key, write a
   known pattern (for example sector N filled with the number N, over the
   first and the last MiB), close, open the same device with the exact
   Rescue command, and compare the bytes. Then the reverse direction. Also
   assert that the raw device does not contain the pattern. Plus a negative
   case: open with `--sector-size 4096` and check that the bytes differ, to
   prove the test can fail.

4. **Strong: one source for the Rescue command.** Keep the command in one
   file in the repo (for example a script used by the Rescue image) that
   the test runs, and have the ADR point to it. Otherwise the ADR text, the
   Rescue image and the test can drift from each other, which is the same
   problem one level up.

5. **Strong: the Rescue path must check the key before it maps.** The
   experiment shows a hex text key file maps garbage with exit code 0. The
   Rescue tool list in `docs/research/rescue-image-and-board-gen.md` has no
   `cryptsetup` and no `openssl` today, but it has the static Go
   `fenice-probe`. A small Go command there (for example
   `fenice-probe open-data --key-file key.bin`) can read the recovery file
   in its real format, verify the check value from `FENICE-META`, and only
   then map, with the same Go code `feniced` uses. Keep the `cryptsetup`
   command as a documented fallback for a generic Linux live system, next
   to a one-line check:

   ```
   printf '%s' "fenice data partition v1 aes-xts-plain64 key=512 sector=512 iv_offset=0 offset=0" \
     | openssl dgst -sha256 -mac HMAC -macopt hexkey:$(xxd -p -c 256 key.bin)
   ```

   (tested with OpenSSL 3.5.9; it matches Python's `hmac`).

6. **Judgment, leaning yes: derive the check key with HKDF.** Using the
   raw key has 20 years of LUKS precedent and no known attack. But NIST
   SP 800-57 says one key, one purpose; fscrypt and ZFS derive everything;
   and no Host has been provisioned yet, so changing the formula is free
   now and a migration later. A simple form, which is HKDF with SP 800-108
   style `Label || 0x00 || Context` as `info`:

   ```
   check = HKDF-SHA256(IKM = volume key, salt = none,
                       info = "fenice data partition check" || 0x00 || settings, L = 32)
   ```

   Go: `hkdf.Key(sha256.New, key, nil, info, 32)` (`crypto/hkdf`, Go 1.24
   and later). Shell:

   ```
   openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt hexkey:$(xxd -p -c 256 key.bin) \
     -kdfopt info:"..." HKDF
   ```

   (tested with OpenSSL 3.5.9; a hand-written HKDF in Python gives the
   same bytes). With a binary separator in `info`, use `-kdfopt hexinfo:`.

7. **Judgment: keep a text encoding, but make it canonical and
   golden-tested.** The current string is readable, which helps a person in
   the Rescue shell. Free-form text is only risky if two different settings
   can give the same bytes, or if someone changes a constant and forgets
   the version. Fix both with rules, not with a binary format:
   - fixed field order, `name=value`, no spaces inside values;
   - units in the names: `offset` is ambiguous (512-byte sectors in
     cryptsetup, bytes in LUKS2), so write `offset_sectors=0` or
     `offset_bytes=0`;
   - include every field that changes the layout, also the ones at their
     neutral value: `iv_large_sectors=0`;
   - leave out what does not change the layout: `allow_discards`, the
     partition length (it may grow);
   - a Go test that asserts the exact bytes of the string and the exact
     check value for a fixed test key. Any change to a constant then fails
     the test and forces a new version.

   A binary record like the LUKS2 reencryption digest (`v1`, then
   big-endian integers) is also fine, but harder to type by hand.

8. **Judgment, leaning yes: store a format version next to the check
   value, but keep the settings in code.** This is what Android
   (`options_format_version`, fixed at the first API level) and ZFS
   (`version` stored and covered by the AAD) do. On `FENICE-META`, store
   for example `format=fenice-data-v1` and the check value. `feniced`
   looks up the settings for that version in a table in its code, refuses
   unknown versions, and never reads a cipher name or sector size from
   disk. This keeps ADR 0019's point (nothing on disk can weaken the
   cipher), and it lets a later Host image support a `v2` layout (for
   example sector size 4096) next to `v1` partitions instead of breaking
   them. Writing the full human-readable settings string in the same file
   is a nice help for manual recovery; `feniced` may show it but must not
   trust it, since only the version selects settings.

9. **Judgment: keep the XFS check as a second line.** Android FDE fell back
   to "try the mount". ADR 0019 already refuses when no marker and no XFS
   are found. Keep that, so that a wrong mapping that somehow passes the
   check still formats nothing.

## Claims not verified

- That the current ChromeOS platform2 code still uses the table from the
  old `mount-helpers.c`.
- What exactly OpenZFS errata #4 fixed; only the code difference between
  key version 0 and 1 was read.
- The exact ANSI X9.24-1 KCV text; only AWS's description was read.
- That Android metadata encryption has no key check beyond Keystore and
  `fsck`; this is my reading of `MetadataCrypt.cpp`, not a documented
  statement.
- Whether BusyBox in the Rescue image will have `xxd`; the shell examples
  above assume it.

## Sources

cryptsetup (`gitlab.com/cryptsetup/cryptsetup`, commit
`6ad28441c1a133f4cc1b63ebe47ac3ac2342a348`, main `2.9.0-git`):

- LUKS2 on-disk format 1.1.5 and LUKS1 on-disk format 1.2.3:
  https://gitlab.com/cryptsetup/cryptsetup/-/tree/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/docs
- Release notes 2.0.0, 2.1.0, 2.3.3, 2.4.0, 2.4.3, 2.6.0, 2.7.0, and
  `ChangeLog.old`: same folder.
- `src/cryptsetup.c` lines 126 to 260 (`action_open_plain`):
  https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/src/cryptsetup.c#L126-L260
- `lib/setup.c` lines 524 to 552 and 1685 to 1773:
  https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/lib/setup.c#L1685-L1773
- `lib/libdevmapper.c` lines 605 to 700:
  https://gitlab.com/cryptsetup/cryptsetup/-/blob/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/lib/libdevmapper.c#L605-L700
- `lib/luks2/luks2_reencrypt_digest.c` and `lib/luks2/luks2_digest_pbkdf2.c`:
  https://gitlab.com/cryptsetup/cryptsetup/-/tree/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/lib/luks2
- `man/common_options.adoc`, `man/cryptsetup.8.adoc`, `man/veritysetup.8.adoc`:
  https://gitlab.com/cryptsetup/cryptsetup/-/tree/6ad28441c1a133f4cc1b63ebe47ac3ac2342a348/man
- `meson_options.txt` lines 25 to 28.
- DMCrypt wiki: https://gitlab.com/cryptsetup/cryptsetup/-/wikis/DMCrypt

Linux (commit `6320ee84a35854bb5d2af67975857ffad33b4b23`, 7.4-rc7):

- `Documentation/admin-guide/device-mapper/dm-crypt.rst`:
  https://github.com/torvalds/linux/blob/6320ee84a35854bb5d2af67975857ffad33b4b23/Documentation/admin-guide/device-mapper/dm-crypt.rst
- `Documentation/admin-guide/device-mapper/verity.rst`:
  https://github.com/torvalds/linux/blob/6320ee84a35854bb5d2af67975857ffad33b4b23/Documentation/admin-guide/device-mapper/verity.rst
- `drivers/md/dm-crypt.c` (`crypt_status`, lines 3536 to 3599) and
  `drivers/md/dm.c` line 771.
- `Documentation/filesystems/fscrypt.rst`, `fs/crypto/hkdf.c`,
  `fs/crypto/fscrypt_private.h`, `fs/crypto/keyring.c`:
  https://github.com/torvalds/linux/tree/6320ee84a35854bb5d2af67975857ffad33b4b23/fs/crypto

lvm2 `dmsetup` man page (`--showkeys`):
https://github.com/lvmteam/lvm2/blob/main/man/dmsetup.8_main

systemd (commit `972bbff988f03a3b2bc3ff8b810f4556d6beef0f`):

- `man/crypttab.xml`:
  https://github.com/systemd/systemd/blob/972bbff988f03a3b2bc3ff8b810f4556d6beef0f/man/crypttab.xml
- `src/cryptsetup/cryptsetup.c` lines 2563 to 2606:
  https://github.com/systemd/systemd/blob/972bbff988f03a3b2bc3ff8b810f4556d6beef0f/src/cryptsetup/cryptsetup.c#L2563-L2606

Android and ChromeOS:

- vold `cryptfs.cpp` at `android-11.0.0_r1`:
  https://android.googlesource.com/platform/system/vold/+/refs/tags/android-11.0.0_r1/cryptfs.cpp
- vold `MetadataCrypt.cpp` at `5caf840c13bf9939fbfa3ae12e8d8523d349ca78`:
  https://android.googlesource.com/platform/system/vold/+/5caf840c13bf9939fbfa3ae12e8d8523d349ca78/MetadataCrypt.cpp
- libdm `dm_target.cpp` at `a3b721a32242006b59cb12bd62c9133632af3a2d`:
  https://android.googlesource.com/platform/system/core/+/a3b721a32242006b59cb12bd62c9133632af3a2d/fs_mgr/libdm/dm_target.cpp
- ChromeOS cryptohome `mount-helpers.c` at `fa10992902c76dbe5237d892dc54d99c32fb554f`:
  https://chromium.googlesource.com/chromiumos/platform/cryptohome/+/fa10992902c76dbe5237d892dc54d99c32fb554f/mount-helpers.c

OpenZFS (commit `7f962804b8cef7f3de3688d061a1ac8e93643566`):

- `module/zfs/zio_crypt.c`, `module/zfs/dsl_crypt.c`,
  `include/sys/zio_crypt.h`:
  https://github.com/openzfs/zfs/tree/7f962804b8cef7f3de3688d061a1ac8e93643566/module/zfs
- Errata page ZFS-8000-ER:
  https://openzfs.github.io/openzfs-docs/msg/ZFS-8000-ER/index.html

VeraCrypt (commit `39a1287b0f8f98f488602f1daed03920d876bbb4`, 1.27.0):
`src/Common/Volumes.c`:
https://github.com/veracrypt/VeraCrypt/blob/39a1287b0f8f98f488602f1daed03920d876bbb4/src/Common/Volumes.c

Fly.io, "Making Machines Move", 2024-07-30:
https://fly.io/blog/machine-migrations/

Tink design docs: https://developers.google.com/tink/design/keys and
https://developers.google.com/tink/design/key_objects

Standards:

- RFC 5869 (HKDF): https://www.rfc-editor.org/rfc/rfc5869
- NIST SP 800-108r1-upd1:
  https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-108r1-upd1.pdf
- NIST SP 800-57 Part 1 Rev. 5, section 5.2:
  https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf
- AWS Payment Cryptography `CreateKey` (KCV algorithms):
  https://docs.aws.amazon.com/payment-cryptography/latest/APIReference/API_CreateKey.html

fenice: ADR 0019 on branch `docs/adr-0019-check-value-settings` (PR #432),
issue #347, `docs/research/rescue-image-and-board-gen.md`.
