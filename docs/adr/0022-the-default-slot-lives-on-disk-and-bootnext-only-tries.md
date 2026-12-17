# The default slot lives on disk; BootNext only tries a new one

PLAN.md decision 20 updates the Host with one EFI partition per slot. The
new slot boots once with `BootNext`, becomes the default only after
`fenice host confirm` within 10 minutes, and a hardware watchdog catches
a hang "where it works". Both the try and the default live in UEFI
variables (`BootNext`, `BootOrder`).

The cloud research (`docs/research/cloud-providers.md`,
`cloud-boards.md` and `cloud-design-impact.md` section 1, PR #332) found
targets where UEFI variables are not under fenice's control:

- AWS `.metal`: "Bare metal instances don't preserve UEFI non-volatile
  variables across instance stop/start operations."
- OVHcloud dedicated: "OVHcloud does not create EFI boot entries", and
  PXE "must remain the first boot option". OVHcloud's iPXE always starts
  the fixed path `\efi\boot\bootx64.efi`.
- Google Cloud: not documented.
- AWS and Google virtual instances have no watchdog device.

When the variables are lost, the firmware boots the removable-media path
`\EFI\BOOT\BOOTX64.EFI` of an EFI partition it finds. Today nothing
decides what is there.

## Decision

- **The default lives on disk.** Each EFI partition holds, at
  `\EFI\BOOT\BOOTX64.EFI`, a copy of the **confirmed** image. The
  firmware boots it whenever it has no usable boot entry, on any target.
  Where fenice may set `BootOrder` (the laptop, AWS virtual instances),
  it still sets it, so both ways agree.
- **The try lives in `BootNext`.** `fenice host update` writes the new
  image only to the new slot's own path, such as
  `\EFI\fenice\fenice.efi` on that slot's partition, and sets `BootNext`
  to it. The fallback copies stay on the old image. If the variable is
  lost during the try, the Host boots the old image: the safe direction.
- **Confirm updates the copies.** After `fenice host confirm`, `feniced`
  writes the new image to the fallback path of the other partition
  first, then of its own, each to a temporary name and then renamed. A
  power cut in between leaves at least one partition with a complete
  confirmed image.
- **No new loader.** ADR 0003 keeps the boot chain to one EFI file. A
  boot-counting loader such as systemd-boot would also work without
  UEFI variables, but it adds a program before the kernel.
- **A target is supported only if a test shows its firmware honors
  `BootNext`** (ADR 0016). OVHcloud needs this test most: `BootNext`
  should win over the PXE-first `BootOrder` by the UEFI specification,
  but that is not documented by OVHcloud.
- **A watchdog chain that does not need hardware:**
  1. A panic reboots after 10 s (`CONFIG_PANIC_TIMEOUT=10`, as today).
  2. `kernel.softlockup_panic=1` turns a soft lockup into a panic.
  3. `softdog` (`CONFIG_SOFT_WATCHDOG=y`): fenice-init opens
     `/dev/watchdog` and feeds it only while its own checks pass, so a
     hung `feniced` or init reboots the Host.
  4. The hardware watchdog where the Board has one (`iTCO_wdt`,
     `sp5100_tco`, ADR 0018) is used instead of `softdog`.
  5. On AWS, a CloudWatch alarm on `StatusCheckFailed_Instance` reboots
     the instance when the whole VM stops answering. The Mac sets it up
     at install; it runs with AWS's service-linked role, so no key for it
     is stored on the Host or the Mac.

  The soft-lockup detector depends on `DEBUG_KERNEL`, which the x86_64
  default config turns on; the kernel config check must show it in each
  Board's resolved config.

## Considered options

- **Keep both try and default in UEFI variables.** It works on the
  laptop and AWS virtual instances, and fails on AWS `.metal` and
  OVHcloud.
- **systemd-boot with boot counting.** It counts tries in file names on
  the EFI partition and needs no variables, but it adds a loader that
  must be built, signed and updated.
- **OVHcloud's API (`efiBootloaderPath`) for the try.** The Host has no
  OVHcloud key, so it cannot roll itself back if the Mac is away.
- **A cloud function that resets a hung Host.** It works, but it needs a
  role with reboot rights in the user's account. The AWS alarm does the
  same with no key at all.

## Consequences

- Milestone 7's disk layout and provisioning tool write the fallback
  path on both EFI partitions from the start.
- The update tests of milestone 7 add two cases: the UEFI variables are
  cleared during a try (the Host boots the old image), and power is cut
  between the two fallback copies (the Host boots a confirmed image).
- Each new hardening item needs a Proof (ADR 0011): `softlockup_panic`
  reads `1`, and `/dev/watchdog` is open and fed.
- A Host with only `softdog` does not recover when the whole kernel stops
  with interrupts off. On AWS the alarm covers that; on a target without
  such a check, the user resets the Host from the provider's console.
