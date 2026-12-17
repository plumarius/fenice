# Remote attestation: can an invited client check that the operator cannot see its VM?

Date: 2026-12-17. Research for hosting fenice and inviting people to try
it. It touches ADR 0002 (Firecracker), ADR 0003 (one EFI file), ADR 0004
(Go without cgo), ADR 0006 (pinned keys over TLS), ADR 0013 (filters in
the root namespace), THREAT_MODEL.md sections 1, 4 and 6, PLAN.md
decisions 21 and 23 and milestone 10, and the notes
`tls-interception-proxy.md`, `egress-allowlist.md`, `snapshot-forks.md`
and `similar-projects.md`. The security review notes
`security-review.md` and `security-review-identity-updates.md` (Dive 3)
already discuss Secure Boot, TPM2 `PolicyAuthorize` and the signed update
manifest; at the time of writing they are in the main clone and not yet on
`main`, so this note names them but does not link them.

## Question

The owner wants to run a Host and invite other people to use VMs on it.
Each invited person (here: a client) asks: "How do I know the operator
cannot read what is in my VM?"

1. With TPM2 measured boot, what does the firmware measure when it starts
   one EFI file, and into which PCRs? Which PCRs should a verifier check?
2. How does a remote quote work (TPM2_Quote, the nonce, the Attestation
   Key, the EK certificate, credential activation)? What changes between a
   firmware TPM and a discrete TPM? How is the event log replayed?
3. Which tools exist, and which fit a Go host with no cgo?
4. How can a client trust a measured hash: reproducible builds, signed
   releases, a transparency log? How does the client get the quote, for
   example inside the pinned TLS connection of ADR 0006?
5. What does a quote of the Host prove, and what does it not prove? Does
   it matter at all, when the Host's code can read guest memory? Which
   Host features must not exist for the claim to hold?
6. Confidential VMs (AMD SEV-SNP, Intel TDX): which VMMs support them in
   late 2026, which hardware is needed, how does a client verify a report,
   and how does a guest get its disk key?
7. What would fenice's TLS proxy and egress allowlist have to change?
8. Which attacks are known against these technologies?
9. What is realistic for an invitation-only trial, what comes after M10,
   and which ADRs and issues would change?

## How each claim is known

- **[spec]**: a TCG, UEFI, AMD or Intel specification, at the version
  named. TCG PC Client Platform Firmware Profile (PFP) 1.06 rev 52; TPM 2.0
  Library spec version 185 (2026-03-12); TCG EK Credential Profile 2.7;
  AMD SEV-SNP ABI spec 56860 rev 1.58; AMD KDS spec 57230 rev 1.05; Intel
  TDX DCAP Quoting Library API.
- **[code]**: read in source at a pinned tag. Linux `v6.18`
  (`drivers/firmware/efi/libstub/`, `drivers/char/tpm/`,
  `include/linux/security.h`), go-attestation `v0.6.4`, go-tpm `v0.9.8`,
  go-tpm-tools `v0.4.11`, Buildroot `2026.11`.
- **[docs]**: a project's own documentation or release notes.
- **[paper]** and **[bulletin]**: a research paper, or an AMD, Intel or
  TCG security bulletin.
- **[fenice]**: this repository at `249f7dc` (`main`).
- **[inference]**: my own conclusion from the sources around it. It is
  marked where it matters.
- Nothing was built or run for this note. Every source was read on
  2026-12-17. Section 12 lists what I could not confirm.

## Result

1. **Attesting the Host proves which Host image booted. It does not prove
   that the operator cannot read a VM.** With plain KVM, the Host kernel
   and `feniced` can read every byte of guest memory and every VM disk.
   A quote only tells the client which code has that power. The claim
   "the operator cannot see my VM" then rests on three more things: that
   code has no path that reads or exports guest data, nobody can change
   it after boot, and nobody attacks the machine physically. The operator
   owns the machine, so the last point is weak by nature. Section 5.
2. **For one EFI file, the useful PCRs are 0, 2, 4 and 7, plus "PCR 9 is
   empty".** The firmware puts the Authenticode hash of `fenice.efi` into
   PCR 4. That hash covers the built-in initramfs and the built-in command
   line, because both are inside the PE file. The Linux EFI stub adds a
   PCR 9 event only for non-empty load options or an initrd it loads
   itself. fenice has neither if the boot entry's `OptionalData` is empty.
   PCR 11 stays zero, because fenice does not use systemd-stub. Section 1.
3. **The pieces exist in pure Go.** go-tpm, go-attestation and go-eventlog
   need no cgo [code]. Keylime needs its own agent on the Host and a Python
   verifier, which does not fit. Section 3.
4. **The Host kernel has no TPM driver today.** `os/kernel/` sets nothing
   for `CONFIG_TCG_TPM` [fenice]. Attestation needs `TCG_TPM`, `TCG_CRB`
   (firmware TPMs) or `TCG_TIS` (discrete TPMs), and `SECURITYFS` for the
   event log. Lockdown in confidentiality mode does not block them [code].
5. **A client can trust a hash only if it can rebuild it or look it up in
   a public log.** Buildroot's `BR2_REPRODUCIBLE` is "experimental" and
   needs the same output folder [code]. Every released `fenice.efi` hash
   should go into a transparency log (Sigstore Rekor through cosign, or
   GitHub artifact attestations, which use Sigstore for public
   repositories) [docs]. Section 4.
6. **Several planned features break the claim by design.** The TLS
   interception proxy (#112) sees plaintext and holds credentials.
   Snapshots and forks (M3c, #125) write guest memory to the data disk.
   restic backups (M6) read VM disks with a key the operator holds.
   `fenice exec` and `fenice cp` (M11, #183) run commands inside a VM.
   The Rescue image and a Debug build can read the data disk. VM disks are
   not encrypted in v1. Section 5.4.
7. **Confidential VMs are the only way to keep a curious operator out
   without trusting the Host's code, but Firecracker does not support
   them.** No Firecracker release up to v1.19 supports SEV-SNP or TDX, and
   a maintainer wrote in 2025 that SEV "is currently not on our roadmap"
   [docs]. SEV-SNP on KVM works in QEMU 9.1+ and Cloud Hypervisor v52+.
   TDX on KVM works in QEMU 10.1+ only; Cloud Hypervisor removed it in
   v55.0 [docs]. Section 6.
8. **The hardware is server-only.** SEV-SNP needs an AMD EPYC 7003
   (Milan) or newer, not EPYC 4004/4005 and not any Ryzen. TDX needs a
   5th gen Xeon Scalable or Xeon 6 (and some 4th gen SKUs), with strict
   memory population and SGX on [docs]. The current Board, a Dell
   Precision 5540 with an i7-9850H, has neither.
9. **Both vendors put physical memory attacks outside their threat
   model.** Battering RAM, WireTap and TEE.fail use memory-bus
   interposers; AMD and Intel said these are out of scope [bulletin]. The
   operator of a hosted machine is exactly the person with physical
   access. Section 8.
10. **Recommendation.** For an invitation-only trial, do not claim that
    the operator cannot see a VM. Publish a plain list of what the
    operator can see, and keep the features of point 6 off. After M10, add
    Host attestation in pure Go, bound to the TLS connection, with a public
    log of released hashes: it shows clients which code runs, which is
    useful, but it is a transparency feature, not a confidentiality
    guarantee. Real confidentiality needs SEV-SNP on an EPYC server and a
    Cloud Hypervisor driver, which reopens ADR 0002. Section 10.

## 1. What the firmware measures for one EFI file

### 1.1 The PCRs

The TCG PC Client Platform Firmware Profile (PFP) 1.06 rev 52, section
3.3.4, Table 1, assigns the PCRs [spec]:

| PCR | What goes in |
|---|---|
| 0 | SRTM, BIOS, host platform extensions, embedded option ROMs and PI drivers |
| 1 | Host platform configuration |
| 2 | UEFI driver and application code (for example option ROMs on add-in cards) |
| 3 | UEFI driver and application configuration and data |
| 4 | UEFI Boot Manager code and boot attempts |
| 5 | Boot Manager configuration and data, and the GPT |
| 6 | Host platform manufacturer specific |
| 7 | Secure Boot policy |
| 8 to 15 | "Defined for use by the Static OS" |

PCRs 0 to 15 are reset only by a platform reset (section 3.3.4) [spec].
So a running OS can extend them, but it cannot set them back.

### 1.2 PCR 4 and the EFI file

When the boot manager loads `fenice.efi`, `LoadImage` measures it in
memory, before relocations. The hash is the PE/COFF Authenticode hash
(PFP section 3.3.3.1). The event is `EV_EFI_BOOT_SERVICES_APPLICATION`
(`0x80000003`, "Used for PCR[2,4] only", section 10.4.1) with a
`UEFI_IMAGE_LOAD_EVENT` body [spec].

Before that, the firmware extends PCR 4 with `EV_EFI_ACTION` "Calling EFI
Application from Boot Option" and, for PCRs 0 to 7, an `EV_SEPARATOR`
(section 3.3.4.5) [spec]. The separator's digest is the hash of four zero
bytes. In the SHA-256 bank that is always:

```
df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119
```

fenice's Host image is one EFI-stub kernel with the initramfs and the
command line built in (ADR 0003; `CONFIG_CMDLINE_OVERRIDE=y` in
`os/board/*/linux.config`) [fenice]. Both are inside the PE file, so the
Authenticode hash in PCR 4 covers the kernel, `fenice-init`, `feniced`,
Firecracker, the guest kernel and the command line together [inference].
One number names the whole Host image. This is the main reason ADR 0003
makes attestation simple.

### 1.3 What the Linux EFI stub adds

In Linux v6.18, `drivers/firmware/efi/libstub/efi-stub-helper.c` lines 204
to 229 define two events, both into PCR 9 [code]:

- `"Linux initrd"`: an initrd that the stub itself loads, through
  `LINUX_EFI_INITRD_MEDIA_GUID` or `initrd=` (`efi_load_initrd()`, lines
  600 to 645). A built-in initramfs is not loaded this way, so it gives no
  event [code, inference].
- `"LOADED_IMAGE::LoadOptions"`: the raw UTF-16 load options, if
  `load_options_size > 0` (`efi_convert_cmdline()`, lines 329 to 342).
  `CMDLINE_OVERRIDE` only makes the kernel ignore them; the stub still
  measures them (`drivers/firmware/efi/libstub/x86-stub.c` lines 438
  and 857 to 872) [code].

The security review (Dive 3, section 3.3) already asks for empty
`OptionalData` in both `Boot####` entries. Then PCR 9 gets no event, and a
verifier can require exactly that: no event in PCR 9, and PCR 9 equal to
all zeros [inference].

The stub also copies the firmware's TCG2 event log into a
`LINUX_EFI_TPM_EVENT_LOG_GUID` table, so the kernel can show it later
(`libstub/tpm.c`; `drivers/char/tpm/eventlog/efi.c`) [code].

### 1.4 PCR 7: Secure Boot

PCR 7 holds the variables `SecureBoot`, `PK`, `KEK`, `db`, `dbx`, `dbt`
and `dbr` as `EV_EFI_VARIABLE_DRIVER_CONFIG`. For each image the firmware
checks, it logs `EV_EFI_VARIABLE_AUTHORITY` with the `db` entry (the
certificate) that allowed it (PFP section 3.3.4.8) [spec]. So PCR 7 says
"Secure Boot was on, with these keys, and `fenice.efi` was allowed by this
certificate". It does not say which image ran; PCR 4 does.

### 1.5 PCR 11 and systemd

systemd-stub measures each section of a UKI into PCR 11, and
systemd-pcrphase adds boot phases to PCR 11 (UAPI Linux TPM PCR Registry;
systemd "TPM2 PCR Measurements") [docs]. ukify (since systemd 253) and
systemd-measure (since 252) precompute the expected PCR 11 values and sign
them into a `.pcrsig` section, for use with `TPM2_PolicyAuthorize`
[docs]. systemd-pcrlock (since 255) predicts PCR values from components
and writes a policy into an NV index [docs].

fenice does not use systemd-stub (ADR 0003, ADR 0008), so nothing extends
PCR 11 and it stays all zeros [inference]. That is fine: PCR 4 already
names the whole image. fenice can copy the idea, not the tool: the Mac
signs "PCR 4 must be X" next to the update manifest, as Dive 3 section 2.3
proposes for the disk key.

### 1.6 Which PCRs a verifier should check

| PCR | Check | Why |
|---|---|---|
| 0 | Equals a value on a per-Board list | Firmware code. A changed BIOS changes it. The list must grow with each BIOS update. Without it, modified firmware passes |
| 2 | Equals a value on a per-Board list | Option ROMs and drivers from add-in devices. A new PCIe or Thunderbolt device with an option ROM changes it |
| 4 | Replay ends in exactly one `EV_EFI_BOOT_SERVICES_APPLICATION` whose digest is a released `fenice.efi` hash | This is the Host image |
| 7 | Secure Boot on, the expected `PK`/`KEK`/`db`, and the authority is fenice's own `db` key, not a Rescue image key or Microsoft's CA | Stops a signed Rescue image or a shim from passing. Dive 3 section 2.2 warns about `sbctl --microsoft` |
| 9 | All zeros | No load options and no stub-loaded initrd |
| 1, 3, 5 | Logged, not pinned | Configuration and boot variables change for harmless reasons (boot order after an update). Check the events, not the value |
| 11 to 15 | Not used | fenice does not extend them |

A client should check the events in the log, not only the final values.
For example "PCR 4 contains one application, and its digest is in the
released list" survives a firmware change; "PCR 4 equals this number" does
not, because PCR 4 also holds firmware events [inference].

## 2. How a quote works

### 2.1 TPM2_Quote

`TPM2_Quote` (TPM 2.0 Library Part 3, section 18.4) takes a signing key
handle, `qualifyingData` (a `TPM2B_DATA` from the caller), a signing
scheme and a PCR selection. It returns a `TPM2B_ATTEST` and a
`TPMT_SIGNATURE` [spec]. The `TPMS_ATTEST` structure (Part 2, section
10.11.12) holds [spec]:

```
TPMS_ATTEST {
  magic           = TPM_GENERATED_VALUE   (0xff544347, "\xffTCG")
  type            = TPM_ST_ATTEST_QUOTE
  qualifiedSigner
  extraData       = the caller's qualifyingData (the nonce)
  clockInfo       { clock, resetCount, restartCount, safe }
  firmwareVersion
  attested.quote  = TPMS_QUOTE_INFO { pcrSelect, pcrDigest }
}
```

`pcrDigest` is the hash of the selected PCR values, concatenated in order
[spec]. `resetCount` counts TPM resets since `TPM2_Clear`, which helps to
notice a reboot between two quotes [spec]. If the signing key is in the
Storage hierarchy, the TPM hides `resetCount`, `restartCount` and
`firmwareVersion`; so the Attestation Key belongs under the Endorsement
hierarchy (Part 2, Table 154) [spec].

### 2.2 The Attestation Key (AK)

The AK is a restricted signing key. A restricted key will not sign a
digest that the TPM did not compute, and it refuses to sign external data
that starts with `TPM_GENERATED_VALUE` (Part 1, section 8.4.6.1) [spec].
So a quote signed by an AK cannot be forged by software that only has the
TPM's help to sign arbitrary data.

### 2.3 The EK and its certificate

The Endorsement Key (EK) is the TPM's identity. The vendor puts an EK
certificate in NV memory: index `0x01C00002` for an RSA 2048 EK and
`0x01C0000A` for an ECC NIST P-256 EK (TCG EK Credential Profile 2.7,
section 2.2.2.4) [spec]. A verifier checks this certificate against the
TPM vendor's root CA. The profile says not to fetch the root from the
AIA field (section 3.2.13) [spec].

Firmware TPMs often keep no certificate in NV. go-attestation builds the
online URLs [code, go-attestation `attest/tpm.go` lines 275 to 300]:

```
Intel PTT: https://ekop.intel.com/ekcertservice/<base64url(sha256(N || 0x010001))>
AMD fTPM:  https://ftpm.amd.com/pki/aia/<hex of the first 16 bytes of a sha256>
```

I found no Intel or AMD document for these services (section 12).

### 2.4 Credential activation

The EK is a decryption key, not a signing key. So the verifier must learn
that the AK lives in the same TPM as the EK. The verifier runs
`TPM2_MakeCredential` (it can do this in software): it wraps a random
secret to the EK's public key and binds it to the AK's Name. The Host runs
`TPM2_ActivateCredential`, and the TPM returns the secret only if an
object with that Name is loaded next to that EK (Part 1, clause 21; Part
3, section 12.5) [spec]. The Host sends the secret back; the verifier now
trusts the AK. This proves "this AK is in the TPM that holds this EK". It
is a proof to this verifier only, not to third parties (Part 1, clause 21)
[spec].

The order for a fenice client:

```
1. Host -> client: EK certificate, AK public area
2. client: check the EK certificate chain to the TPM vendor root
3. client: MakeCredential(EK pub, AK name, secret) -> blob
4. Host: ActivateCredential(blob) -> secret; send it back
5. client: secret matches -> remember this AK for this Host
6. later, each time: client sends a nonce; Host returns Quote(AK, nonce,
   PCRs 0,1,2,3,4,5,7,9) and the event log
```

### 2.5 Replaying the event log

The kernel shows the log at
`/sys/kernel/security/tpm0/binary_bios_measurements`, mode 0440
(`drivers/char/tpm/eventlog/common.c` line 137, v6.18) [code]. Its format
is the crypto-agile `TCG_PCR_EVENT2` list; the first event is the SHA-1
format Specification ID event (PFP section 10.2 and Table 12) [spec].

The verifier replays it per bank:

```
pcr[i] = 32 zero bytes                     (SHA-256 bank)
for each event e with e.pcr == i:
    pcr[i] = SHA-256(pcr[i] || e.digest_sha256)
check SHA-256(pcr[0] || pcr[1] || ... in pcrSelect order) == quote.pcrDigest
```

Only then does it look at what the events say (section 1.6). In Go,
`attest.ParseEventLog` and `EventLog.Verify(pcrs)` in go-attestation do
the parse and replay, and `AKPublic.Verify(quote, pcrs, nonce)` checks the
signature [code, go-attestation `v0.6.4` `eventlog.go` lines 219 and 460,
`attest.go` line 360].

### 2.6 Kernel options

`drivers/char/tpm/Kconfig` (v6.18) [code]:

- `CONFIG_TCG_TPM`: the core. It implies `SECURITYFS`.
- `CONFIG_TCG_CRB`: needs ACPI. Firmware TPMs (Intel PTT, AMD fTPM) use
  it.
- `CONFIG_TCG_TIS`: discrete TPMs on LPC or SPI.
- `CONFIG_TCG_TPM2_HMAC`: HMAC and encryption of the kernel's own TPM
  traffic. Default `n`.

None of these is set in `os/kernel/*.config` today [fenice]. The enum
`lockdown_reason` in `include/linux/security.h` (v6.18, lines 127 to 156)
has no TPM or event-log reason, and the event log code has no lockdown
check, so confidentiality lockdown does not block `/dev/tpmrm0` or the log
[code, inference from the absence of a check]. Each new option needs a
rule in `rules.txt` and a Proof or an exception (ADR 0011).

### 2.7 Firmware TPM or discrete TPM

- **Discrete TPM** (a chip on LPC, SPI or I2C). The bus between the CPU
  and the chip can be sniffed or changed. TPM Genie (NCC Group, 2018) is an
  I2C interposer that changes PCR extends and reads session data [paper].
  "Not Discrete Enough" (Werling, Zahin, Seifert, arXiv 2608.14736, 2026)
  shows that with brief physical access an attacker can reset a discrete
  TPM and replay good measurements; bus encryption stops only passive
  sniffing [paper]. The kernel's own `tpm-security.rst` (v6.18) says a TPM
  reset "can only really be detected" by something that changes over a
  reset, such as `resetCount` [docs].
- **Firmware TPM** (Intel PTT in the CSME, AMD fTPM in the AMD-SP). No
  external bus. But faulTPM (Jacob et al., IEEE EuroS&P 2023) extracts the
  whole AMD fTPM state with voltage fault injection on the AMD-SP, with
  physical access to the board [paper]. TPM-FAIL (USENIX Security 2020) found
  timing leaks of ECDSA keys in Intel PTT (CVE-2019-11090) and in an
  STMicro chip (CVE-2019-16863) [paper].
- **Both** run TCG reference code, with bugs such as CVE-2023-1017 and
  CVE-2023-1018 (TCGVRT0007) and CVE-2025-2884 (TCGVRT0009, fixed in
  1.83 Errata 2.0) [bulletin].

Which kind the Dell Precision 5540 has is still open; Dive 3 section 2.3
asks `scripts/laptop-check` to read `tpm_version_major` and the TPM type.

## 3. Tools

| Tool | Version (2026-12-17) | Language, cgo | Fits fenice? |
|---|---|---|---|
| `github.com/google/go-tpm` (`tpm2`) | v0.9.8 | Go, no cgo | Yes: the TPM commands on the Host |
| `github.com/google/go-attestation` (`attest`) | v0.6.4 | Go, no cgo | Yes: AK creation, activation, quote, event log replay, Intel and AMD EK URLs |
| `github.com/google/go-eventlog` | v0.0.3 | Go, no cgo | Possibly: event log parsing (TCG, CEL, CCEL) |
| `github.com/google/go-tpm-tools` | v0.4.11 | Go; cgo only in `simulator/` and `keymanager/` | `client`, `server` and `proto` do not need cgo in non-test files; `server.VerifyAttestation` is a whole verifier |
| Keylime | 7.14.3 (verifier), rust-keylime 0.2.10 (agent) | Python and Rust | No: needs an agent on the Host and a Python service |
| tpm2-tools `tpm2_checkquote` | 5.8 | C | Only for manual checks on a client; no event log option |
| Trustee (CoCo) | v0.23.0 | Rust | Has TPM and vTPM verifiers; scope not read |
| Veraison | `v0.0.261201` | Go | No generic PC Client measured-boot scheme |

All from [code] and [docs]; go-tpm-tools' cgo use was checked by searching
for `import "C"` at the tag. go-attestation and go-tpm are Apache-2.0.

So on the Host, `feniced` would use go-tpm and go-attestation. The client
side, in the `fenice` CLI, would use go-attestation's verifier parts. Both
keep ADR 0004 (no cgo).

## 4. How a client trusts a hash

A PCR 4 value is just 32 bytes. The client needs a reason to believe that
those bytes are the Host image built from source it can read.

### 4.1 Reproducible builds

reproducible-builds.org: "A build is reproducible if given the same
source code, build environment and build instructions, any party can
recreate bit-by-bit identical copies of all specified artifacts" [docs].
Buildroot 2026.11's `BR2_REPRODUCIBLE` is labeled "(experimental)" and
"restricted to builds with the same output directory" (`Config.in` line
782) [code]. fenice already sets it and has `scripts/check-build-id`
(Dive 3 section 3.1); "two builds, same output" is in milestone 10
[fenice].

The Authenticode hash leaves out the signature, so a client can compare
its own build with the released, signed file [inference from PFP section
3.3.3.1, which follows the Authenticode rules]. Example:

```
# client side, after its own build from tag v0.5.0
$ sha256sum fenice.efi                  # file hash, for the release list
$ sbverify --list fenice-signed.efi     # shows the signature
# compare Authenticode hashes, not file hashes, for PCR 4
```

The tool that prints an Authenticode hash is not chosen (section 12).

### 4.2 Signed releases and a transparency log

- `cosign sign-blob fenice.efi --bundle fenice.efi.sigstore.json` signs a
  file and records it in Rekor (cosign v3.1.6) [docs].
- Rekor v2 (tile-based) went GA in late 2025, but sigstore.dev keeps
  Rekor v1 as the default "for the foreseeable future" [docs].
- GitHub artifact attestations use the Sigstore public instance for
  public repositories and give SLSA v1.0 Build Level 2 (Level 3 with
  reusable workflows) [docs]. `actions/attest-build-provenance` is now a
  wrapper around `actions/attest` [docs]. PLAN.md decision 21 already
  plans attestations [fenice].

A transparency log matters here because the operator holds the key that
signs Host images (THREAT_MODEL.md section 4). Without a public log, the
operator could sign a special image for one Host and nobody would know.
With a log, the client accepts only hashes that are in the log, so a
special image has to be public too. This does not stop a bad image; it
makes it visible [inference].

Others already publish measurements. Edgeless Constellation's CLI
fetches signed measurements per image (`constellation config
fetch-measurements`), signed with cosign and in Rekor [docs]. Talos builds
a UKI with a signed PCR 11 policy for disk unlock [docs].

### 4.3 Getting the quote over the pinned TLS connection

ADR 0006 pins keys on both sides. An invited client does not have the
Mac's client key, so it needs its own pinned client key (milestone 11's
scoped keys, #184, are the closest plan) [fenice].

The quote must be tied to the TLS connection; otherwise a hostile Host can
forward the challenge to an honest machine and return its quote (a relay).
Go gives the TLS exporter on both sides:

```go
// in feniced, on the server side of the connection
ekm, err := conn.ConnectionState().ExportKeyingMaterial(
    "EXPORTER-fenice-attestation", nil, 32)
nonce := sha256.Sum256(append(ekm, clientNonce...))
// TPM2_Quote(ak, qualifyingData = nonce[:], pcrs)
```

`ExportKeyingMaterial` is in `crypto/tls` since Go 1.11 and returns an
error unless the connection uses TLS 1.3 or Extended Master Secret [docs].
The client computes the same value from its own side of the connection.
A relay has two different TLS sessions, so the exporter values differ and
the quote fails [inference]. `feniced` must compute `qualifyingData`
itself from its own session, never take it from the client.

The IETF has no finished standard for this. draft-fossati-tls-attestation
was withdrawn in 2026; the SEAT working group has a use-cases draft and
related drafts (`draft-fossati-seat-expat`, using Exported Authenticators,
RFC 9261) [docs]. RFC 9334 (RATS architecture) gives the words: the Host is
the Attester, the client the Relying Party and Verifier [docs].

A stronger binding would put the Host's TLS key itself in the TPM and
certify it with the AK, so the key can be used only by the attested boot.
That changes ADR 0006 (where the key lives) and is not studied here.

## 5. What a Host quote proves, and what it does not

### 5.1 What it proves

If the checks of section 1.6 pass with a fresh nonce:

- Since the last platform reset, the firmware on the PCR 0 list started,
  with the option ROMs on the PCR 2 list, with Secure Boot in the PCR 7
  state, and it started one `fenice.efi` whose hash is in the public log.
- The quote came from a TPM whose EK chains to a known vendor, and it was
  made for this TLS session.

### 5.2 What it does not prove

| Gap | Why | Source |
|---|---|---|
| A runtime compromise after boot | Measured boot records what started. A VM escape plus a second bug (THREAT_MODEL.md section 1) gives root, and the quote stays the same. fenice measures nothing at runtime (`CONFIG_INTEGRITY` is off) | [fenice] |
| Firmware and SMM | SRTM trusts the firmware's own first code. SMM code runs while the OS runs and can read all memory. PCR 0 shows the firmware version, not that it is good. Intel Boot Guard makes the CPU check the first firmware block against a key fused by the OEM | [docs] Intel Boot Guard; the SMM point is [inference] |
| Physical memory access | Cold boot: DRAM keeps data for seconds to minutes after power off, longer when cooled (Halderman et al., USENIX Security 2008). fenice sets the MOR bit (`CONFIG_RESET_ATTACK_MITIGATION=y`), which helps only on a firmware reboot, not when DIMMs are pulled | [paper], [fenice] |
| DMA | The IOMMU is on in strict mode (THREAT_MODEL.md section 1), but Thunderclap (NDSS 2019) showed DMA attacks that get around IOMMU protection on Linux through shared mappings | [paper], [fenice] |
| TPM bus and reset attacks | Discrete TPM: interposer and reset (section 2.7). S3 sleep: "A Bad Dream" (USENIX Security 2018) reset PCRs through sleep, CVE-2018-6622 | [paper] |
| Firmware TPM extraction | faulTPM on AMD | [paper] |
| The update channel | The operator signs Host images. A new image is a new hash; the client sees it only if it checks again after each reboot. The log (section 4.2) makes it public, not harmless | [inference] |
| Configuration on the data partition | `bootstrap.json`, the SQLite Specs and the update keys are on the data partition, which is not measured (Dive 3 section 2.1). If a setting can turn on a feature that reads guest data, the quote says nothing about it | [inference] |
| Time between quote and use | A quote is for one moment. A reboot into another image after the quote is visible only by quoting again (`resetCount` changes) | [spec] |

### 5.3 Does attesting the Host matter at all?

With plain KVM, yes and no.

- **No**, as a guarantee against the operator. The Host kernel maps all
  guest RAM, and `feniced` runs as root. The operator also has physical
  access, can change firmware, and signs updates. A quote cannot turn
  this into "the operator cannot read your VM".
- **Yes**, as transparency. A quote lets a client check that the Host runs
  a public, reviewable image with no shell, no SSH and no memory dump
  path, and that the operator did not swap it silently. That moves the
  attack from "log in and look" to "build, sign and publish a special
  image, or attack the hardware". For a trial among people who already
  know the owner, that difference can be worth having.

### 5.4 Host features that must not exist for the claim to hold

The claim is "the attested image has no path that gives the operator
guest data". These planned or existing features are such paths:

| Feature | Why it breaks the claim | Where |
|---|---|---|
| TLS interception proxy | Ends the VM's TLS and sees every request and response in plaintext; holds credentials | #112, `tls-interception-proxy.md` |
| Snapshots and forks | Write the whole guest memory to a file on the data partition | M3c, #125, `snapshot-forks.md` |
| restic backups | Read VM disks; the operator holds the restic password | M6, decision 18 |
| `fenice exec`, `fenice cp` | Run commands and copy files inside a VM on the operator's request | M11, #183 |
| Unencrypted VM disks | Anyone who boots another image, or removes the disk, reads them | THREAT_MODEL.md section 6 |
| The Rescue image | Has a shell and can mount the data disk (ADR 0009) | ADR 0009 |
| Debug builds | Shell on the serial console | GLOSSARY.md |
| Host-side DNS and connection logs | Not content, but metadata: every name the VM looks up and every address it connects to | decision 11, `egress-allowlist.md` |
| A serial console log | Shows the guest's console output | M2, M3 |

A Host quote can show the absence of a feature only if the feature is
absent from the binary, not just turned off in a setting (section 5.2,
configuration). So a hosted Host would need its own build where these
features are not compiled in, with its own released hash [inference].
The Rescue image and Debug builds are already separate files; PCR 4 and
PCR 7 (a separate signing key, as #284 discusses) tell them apart.

Disks need a key that only the attested image can use. Dive 3 proposes
LUKS2 with a key sealed to `PolicyAuthorize` over PCRs 0, 2, 4 and 7. For
invited clients that is still a key the Host holds. A per-VM key from the
client, sent only after a good quote, is closer to the claim, but the Host
still sees it once it is unlocked [inference].

## 6. Confidential VMs: SEV-SNP and TDX

### 6.1 What they change

In SEV-SNP and TDX the CPU encrypts guest memory with a key the host does
not have, and protects its integrity against the hypervisor (AMD RMP;
Intel SEAM and the TDX module). The guest gets a signed report from the
CPU's security processor that includes a measurement of the initial guest
memory [spec]. The host kernel, the VMM and the operator leave the trusted
set. Firmware, microcode and the CPU vendor stay in it.

The Linux kernel's own threat model page says the host "retains full
control of the CoCo guest's data in-transit" between the guest and
host-managed devices, and lists shared memory as attack surface; denial of
service is out of scope [docs, `Documentation/security/snp-tdx-threat-model.rst`].
So disks and network must be encrypted inside the guest.

### 6.2 Linux KVM

- SEV-SNP host support: Linux 6.11 (2024-09-15) [docs, kernelnewbies
  6.11; AMDESE/AMDSEV README].
- TDX host (KVM) support: Linux 6.16 (2025-07-27) [docs, kernelnewbies
  6.16]. TDX guest support: Linux 5.19 [docs].
- SNP Secure TSC on the host was in the "SVM changes for 6.18" pull
  request [docs, LKML]; I did not read the mainline merge (section 12).
- PCI TSM core (device assignment into a confidential VM): 6.19. TDX
  Connect and guest_memfd in-place conversion were still patch series in
  2026 [docs, LKML].
- fenice's Host kernel is 6.18.67, so the kernel version is not the
  problem. But `CONFIG_KVM_AMD` is off and has a rule against it
  (`os/kernel/kvm.config`, `rules.txt` line 91), and THREAT_MODEL.md
  section 1 lists "AMD support" as not built in [fenice].

### 6.3 VMMs

| VMM | SEV-SNP on KVM | TDX on KVM | Source |
|---|---|---|---|
| Firecracker (v1.18.0 2026-11-09, v1.19.0 tag 2026-12-16) | No | No | CHANGELOG; issue #2332: SEV "is currently not on our roadmap" (2025-06-05); PR #5625 turns `CONFIG_KVM_AMD_SEV` off in its CI kernels |
| Cloud Hypervisor (v55.0, 2026-11-19) | Yes, since v52.0 (PR #7942, IGVM firmware); v54.0 refuses memory hotplug, huge pages and a virtual IOMMU for SNP | Removed in v55.0 (PR #9112), "pending a new implementation" (#9528) | release notes |
| QEMU (11.1.4 stable) | Yes, since 9.1.0 | Yes, since 10.1.0 | qemu.org release posts |
| Kata Containers 4.4.0 | Only with QEMU | Only with QEMU | `docs/hypervisors.md` |

Firecracker v1.18.0 added "Nitro Sandboxes", which use AWS Nitro hardware,
not SNP or TDX [docs]. Firecracker also has a `feature/secret-hiding`
branch: guest memory in guest_memfd, removed from the host kernel's direct
map. That protects against speculative reads by the host kernel; it is
not encryption, and a malicious host is still trusted [docs]. It is not
in a release.

I could not confirm a 2023 Firecracker SEV-SNP branch. The only SEV work
on Firecracker I found is the academic fork SEVeriFast (ASPLOS 2024, based
on Firecracker 0.26) [paper].

Snapshots conflict with SEV (Firecracker issue #2332) [docs]. So a
confidential VM in fenice could not use M3c's snapshots and forks.

### 6.4 Hardware

- **AMD SEV-SNP**: EPYC 7003 (Milan) and newer: 9004 (Genoa), 8004
  (Siena), 9005 (Turin), and Venice in the key service [docs, AMDSEV
  README; KDS spec 57230]. AMD says SEV "is not available on 4004 and 4005
  series AMD EPYC Server CPUs or AMD Ryzen CPUs" [docs]. So no desktop or
  laptop. BIOS: SMEE, SEV control, SNP memory (RMP) coverage, SEV-SNP
  support in NBIO, and the IOMMU on. `snphost ok` checks a host [docs].
- **Intel TDX**: select 4th gen Xeon Scalable SKUs, 5th gen Xeon Scalable
  (Emerald Rapids), Xeon 6 (Sierra Forest, Granite Rapids). Server only.
  On 4th and 5th gen, slot 0 of every memory channel must be filled (at
  least 8 DIMMs per socket). BIOS: TME, TME-MT, TDX, the SEAM loader, and
  SGX with a PRMRR size [docs, Intel TDX enabling guide].
- The Dell Precision 5540 (i7-9850H) has neither [fenice, inference].

### 6.5 Verifying an SEV-SNP report

The `ATTESTATION_REPORT` (ABI spec 56860, Table 23, version 5) has, among
others [spec]:

```
0x008  POLICY
0x040  PLATFORM_INFO      (SMT_EN, TSME_EN, ALIAS_CHECK_COMPLETE, ...)
0x048  SIGNING_KEY        (0 = VCEK, 1 = VLEK)
0x050  REPORT_DATA        64 bytes, chosen by the guest
0x090  MEASUREMENT        48 bytes, the launch digest
0x0C0  HOST_DATA          32 bytes, chosen by the host at launch
0x180  REPORTED_TCB
0x1A0  CHIP_ID            64 bytes
0x2A0  SIGNATURE          ECDSA P-384 with SHA-384 over 0x000..0x29F
```

The chain is ARK -> ASK -> VCEK (or ARK -> ASVK -> VLEK). AMD's Key
Distribution Service gives them (KDS spec 57230) [spec]:

```
https://kdsintf.amd.com/vcek/v1/Milan/cert_chain                     ARK and ASK, PEM
https://kdsintf.amd.com/vcek/v1/Milan/<chip_id_hex>?blSPL=03&teeSPL=00&snpSPL=08&ucodeSPL=115
https://kdsintf.amd.com/vcek/v1/Milan/crl
```

Turin and later use a shorter hardware id and add `fmcSPL` [spec].

`MEASUREMENT` covers the initial guest memory: the firmware, the VMSA of
each vCPU, and, when the VMM boots a kernel directly, a table of hashes of
the kernel, initrd and command line [docs]. `sev-snp-measure` (v0.0.13)
computes the expected value:

```
sev-snp-measure --mode snp --vcpus=2 --vcpu-type=EPYC-v4 \
  --ovmf=OVMF.fd --kernel=vmlinux --initrd=initrd.img \
  --append="console=ttyS0"
```

Whether it computes the measurement for Cloud Hypervisor's IGVM boot is
not confirmed (section 12).

Tools: virtee/sev (Rust, v9.0.0), virtee/snpguest (v0.11.0, with `fetch
ca`, `fetch vcek`, `fetch crl`, `certificates` and `verify`),
google/go-sev-guest (v0.15.0, Go, `verify` package) [docs]. For fenice's
Go code, go-sev-guest is the fit; I did not check it for cgo beyond a code
search (section 12).

`REPORT_DATA` is how a guest binds its own key to the report. Example for
a client that SSHs into its VM [inference]:

```
REPORT_DATA = SHA-512("fenice-ssh-hostkey-v1" || ssh_host_ed25519_key.pub || client_nonce)
```

The client then knows that the SSH host key it pins (THREAT_MODEL.md
section 2) belongs to a guest with the expected measurement. `HOST_DATA`
could carry the hash of the VM's Spec, so the client also sees the
settings it was started with [inference].

COCONUT-SVSM can give an SNP guest a vTPM, but it still needs a patched
host kernel, EDK2 and QEMU (tag `v2026.11-devel`) [docs].

### 6.6 Verifying a TDX quote

The TD quote body holds `MRTD` (48 bytes, the initial TD contents),
`RTMR0` to `RTMR3` (extended at runtime by firmware and kernel),
`MRCONFIGID`, `MROWNER`, `MROWNERCONFIG` and `REPORTDATA` (64 bytes)
[spec, Intel TDX DCAP Quoting Library API, Appendix A.3.2]. The quote is
signed by the TD Quoting Enclave, an SGX enclave that runs in the Quote
Generation Service (QGS) on the host or in a helper VM. SGX must be on in
the BIOS "because TDX uses SGX for remote attestation" [docs, Intel TDX
enabling guide]. A verifier checks the quote with collateral from Intel's
PCS, often through a PCCS cache (DCAP 1.28, 2026-12-02) [docs]. In Go,
google/go-tdx-guest has a `verify` package, but its last tag is v0.3.1 from
2024 [docs].

For fenice, TDX means running Intel's QGS (C++) and SGX on a Host that has
no other services in C, which fits ADR 0004 and ADR 0008 badly
[inference].

### 6.7 Disk key release after attestation

Confidential Containers' Trustee (v0.23.0) has three parts: the Key
Broker Service (KBS), the Attestation Service and the Reference Value
Provider Service [docs]. The KBS protocol [docs]:

```
POST /kbs/v0/auth      -> nonce
POST /kbs/v0/attest    evidence; REPORT_DATA = hash(nonce, tee-pubkey)
GET  /kbs/v0/resource/<repo>/<type>/<tag>  -> JWE wrapped to tee-pubkey
```

The guest's Confidential Data Hub can open a LUKS2 disk with a key from
the KBS; this works end to end for peer pods, while bare-metal Kata still
passes only ephemeral keys [docs]. A Dstack advisory shows a trap: a
malicious host can supply a LUKS2 header with the `crypto_null` cipher,
so the guest must check the header's cipher before it uses the disk
(GHSA-jxq2-hpw3-m5wf) [bulletin].

For fenice the KBS must not run on the Host, or the operator holds the
keys again. The client runs it, or the client's own machine answers the
key request after checking the report itself [inference].

## 7. What the TLS proxy and the egress allowlist would have to change

- **TLS interception proxy (#112).** It cannot see plaintext without the
  guest trusting its CA, and a confidential guest has no reason to. So for
  a confidential VM (and for any VM where the claim must hold) the proxy
  is off. Credential injection would have to move inside the guest, which
  undoes the main gain of `similar-projects.md` summary item 1 [inference].
- **Egress allowlist.** It still works: it acts on addresses, and dnsmasq
  fills nftables sets from DNS answers (`egress-allowlist.md`). It needs
  no plaintext. But the Host sees every DNS name and every connection, so
  the client must accept that the operator sees metadata. A guest that uses
  DNS over HTTPS hides names from the operator but then can reach only
  listed addresses anyway [inference from `egress-allowlist.md` item 4].
- **Network and disk in general.** All virtio I/O goes through shared
  memory that the host reads [docs]. Guests must use TLS or SSH end to end
  and encrypt their disks inside the guest.
- **Backups, snapshots, `exec`.** Backups would see only encrypted disk
  blocks; snapshots do not work with SEV (section 6.3); `exec` would need a
  guest agent that the client controls.

## 8. Known attacks on confidential VMs

Software attacks by a malicious host or hypervisor:

| Attack | Target | Summary | Source |
|---|---|---|---|
| CacheWarp (USENIX Security 2024) | SEV-ES, SEV-SNP | `INVD` reverts guest cache lines | AMD-SB-3005, CVE-2023-20592 |
| WeSee (IEEE S&P 2024) | SEV-SNP | Malicious `#VC` injection | CVE-2024-25742, arXiv 2404.03526 |
| Heckler (USENIX Security 2024) | SEV-SNP, TDX | Malicious interrupts (`int 0x80`, signals) | CVE-2024-25743, CVE-2024-25744, arXiv 2404.03387 |
| TDXdown (CCS 2024) | TDX | Single-stepping, instruction counting | CVE-2024-27457, INTEL-2024-10-08-001, fixed in TDX module 1.5.06 |
| TDXploit (USENIX Security 2025) | TDX | Gets around the 1.5.06 single-step fix | usenix.org |
| CounterSEVeillance (NDSS 2025) | SEV-SNP | Performance counters plus single-stepping; recovered an RSA-4096 key | paper |
| Relocate+Vote (USENIX Security 2025) | SEV-SNP | Ciphertext side channel with page moves | usenix.org |
| Heracles (CCS 2025) | SEV-SNP | Chosen-plaintext oracle from page moves | heracles-attack.github.io, AMD-SB-3021 |
| RMPocalypse (CCS 2025) | SEV-SNP | Race in RMP setup; one write breaks SNP | AMD-SB-3020, CVE-2025-0033 |
| Microcode signature bug (Google) | SEV | Unsigned microcode loads, "loss of SEV-based protection" | AMD-SB-3019, CVE-2024-56161 |
| Fabricked (USENIX Security 2026) | SEV-SNP | Infinity Fabric setup drops RMP writes | AMD-SB-3034, CVE-2025-54510 |
| "Insecure Despite Proven Updated" (2026) | SEV-SNP Milan | Software extraction of the VCEK seed, so reports can be forged | arXiv 2605.12990; AMD-SB-3033 |
| TDXRay (2026) | TDX | Cache and timing side channels; Intel says to fix them in guest software | INTEL-2026-04-02-001 |
| ASP non-coherent memory (2026) | SEV-SNP | | AMD-SB-3039 |
| Mior (2026) | SEV-SNP | MMIO routing | AMD-SB-3059, CVE-2026-0462 |
| Skyfall (2026) | SEV-SNP | Guest registers leak after a `VMRUN` error | AMD-SB-3061, CVE-2026-40671 |

Physical attacks, the ones that matter most against an operator:

| Attack | Summary | Vendor position |
|---|---|---|
| BadRAM (2024) | A changed SPD chip makes a DIMM report more memory, creating aliases | Fixed by AMD (AMD-SB-3015, CVE-2024-21944); a report shows it in `PLATFORM_INFO.ALIAS_CHECK_COMPLETE` |
| Battering RAM (IEEE S&P 2026) | A cheap DDR4 interposer makes aliases at run time; breaks SGX and SNP | AMD-SB-3024: "outside the scope of the published threat model for SEV-SNP" |
| WireTap (CCS 2025) | Passive DDR4 interposer against SGX | Intel: "outside the protection boundary" of AES-XTS memory encryption |
| TEE.fail (2025) | DDR5 interposer; extracted TDX and SGX attestation keys, also targets SNP on Zen 5 | AMD-SB-3040: "out of scope"; INTEL-2025-10-28-001 keeps the out-of-scope statement. Intel refreshed the PCK CRL, so a verifier needs a CRL from after 2025-11-09 |
| DDR5 fault injection | | AMD-SB-3048: out of scope |

The lesson for a client: a confidential VM keeps out an operator who uses
software, and it raises the cost of a physical attack a lot. It does not
keep out an operator with a memory interposer and time. The client must
also check the TCB versions in each report against the latest bulletins,
because many fixes above are microcode or firmware updates that show up
only as higher SVNs [inference].

## 9. Comparison

| | Host attestation (plain KVM) | SEV-SNP guest attestation |
|---|---|---|
| What the client trusts | Firmware, TPM, the fenice code, the operator's update discipline, no physical attack | AMD firmware and CPU, the guest image it measured, no physical interposer |
| Operator reads memory with software | Possible with a special image (visible in the log) or after a runtime compromise | Not possible, within the vendor threat model |
| Fits Firecracker | Yes | No |
| Hardware | Any TPM 2.0 machine, the Dell included | EPYC 7003 or newer server |
| Go, no cgo | Yes (go-tpm, go-attestation) | Yes on the verifier side (go-sev-guest); the VMM is Rust (Cloud Hypervisor) |
| Effort for fenice | One milestone after M10 | A new Board, a new VMM driver, guest images, a key broker |

## 10. Recommendation for fenice

### 10.1 For an invitation-only trial (now)

1. **Do not promise that the operator cannot see a VM.** With the
   current design that is not true, and no attestation can make it true.
   Say plainly: "the operator can technically read your VM's memory and
   disk, sees your DNS lookups and connection addresses, and has physical
   access to the machine".
2. **Publish what the Host does instead.** The Host image is public, has
   no shell and no SSH, and every change goes through a reviewed pull
   request. Give each client the hash of the running image and the
   release it came from. Without a TPM driver this is only the
   operator's word, but it is honest.
3. **Keep the features of section 5.4 off for invited VMs:** no TLS proxy,
   no snapshots or forks, no backups of their disks (or backups the client
   encrypts itself), no `exec` or `cp`. Tell clients to keep secrets they
   cannot lose out of the VM, and to use end-to-end TLS and SSH.
4. **Give invited clients their own client keys** in the ADR 0006 style,
   which is the scoped-key work of milestone 11 (#184).

### 10.2 After M10

1. **Add the TPM to the Host kernel**: `CONFIG_TCG_TPM`, `CONFIG_TCG_CRB`
   and/or `CONFIG_TCG_TIS`, with rules and Proofs. Find the Dell's TPM type
   first (Dive 3, item 5).
2. **An attestation call in `feniced`** with go-attestation: create an AK
   under the Endorsement hierarchy once, answer `ActivateCredential`, and
   return `Quote(AK, H(exporter || nonce), PCRs 0,1,2,3,4,5,7,9)` with the
   event log. A `fenice host attest` command on the client replays the log
   and checks the policy of section 1.6.
3. **Publish every released `fenice.efi`** with its Authenticode hash in a
   transparency log (cosign to Rekor, or GitHub attestations, which
   decision 21 already plans), and make the reproducible build of M10 a
   release gate.
4. **A hosted build** of the Host image, without the features of section
   5.4 compiled in, with its own hash. Then a quote can show their absence.
5. **Per-VM disk encryption** with the disk key ADR of M10 in mind: decide
   whether the key comes from the client after a good quote.

### 10.3 If real confidentiality is the goal

This is a separate project, not a milestone:

- An EPYC 7003 or newer server as a new Board (Rescue image probe, ADR
  0009).
- `CONFIG_KVM_AMD` and `CONFIG_KVM_AMD_SEV` in that Board's kernel, which
  changes the rule in `rules.txt` and the "AMD support is not built in"
  line in THREAT_MODEL.md section 1.
- A Cloud Hypervisor driver (ADR 0002 already plans one for Windows).
  QEMU would also work, but ADR 0002 chose against its device model.
- A guest image with IGVM firmware, a known measurement, disk encryption
  inside the guest, and a key broker that the client controls.
- No snapshots, forks, proxy or host-side backups for those VMs.
- Clients check TCB versions against AMD bulletins on every attestation.

TDX is a worse fit: it needs SGX and Intel's QGS on the Host, and only
QEMU supports it on KVM today.

### 10.4 ADRs and issues that would change

| Document | Change |
|---|---|
| ADR 0002 | Firecracker cannot run confidential VMs; a Cloud Hypervisor driver would be needed for them, not only for Windows |
| ADR 0003 | Unchanged, but worth a line: one EFI file gives one PCR 4 value, which makes attestation simple. The empty `OptionalData` rule becomes an attestation rule (PCR 9 empty) |
| ADR 0004 | Unchanged: go-tpm, go-attestation and go-sev-guest are pure Go |
| ADR 0006 | Invited clients need their own pinned keys; a quote is bound with the TLS exporter; maybe the Host's TLS key moves into the TPM |
| THREAT_MODEL.md | A new attacker: the operator, as seen by an invited client. Section 1's "AMD support is not built in" changes for an SNP Board. Section 6 (stolen laptop) gets a disk key story |
| PLAN.md decision 21 | Release hashes go to a public log that clients check |
| PLAN.md decision 23 and #284 | The Rescue image must use a different Secure Boot key, so PCR 7 tells it apart from the Host image |
| #112 (TLS proxy) | Off for invited and confidential VMs |
| #125 (snapshots and forks) | Off for invited VMs; impossible for SEV VMs |
| #183, #184 (M11) | `exec` and `cp` break the claim; scoped keys are the base for invited clients |
| M10 "an ADR for disk encryption" | Should decide who holds a VM's disk key |

## 11. Open questions

- Does the Dell Precision 5540 have Intel PTT or a discrete TPM, and does
  its firmware log the expected events? Needs `laptop-check` (Dive 3).
- Will the Dell's firmware give stable PCR 0 and PCR 2 values across
  boots? Needs two boots and a compare.
- Which tool prints the Authenticode hash of `fenice.efi` so a client can
  compare it with PCR 4? go-attestation or a small Go helper; not chosen.
- Should the Host's TLS key live in the TPM and be certified by the AK?
- Who runs the key broker for a confidential VM, and how does a client
  without its own server get its disk key?
- Is there demand among invited clients for confidentiality, or is
  transparency (section 5.3) enough for a trial?

## 12. Could not confirm

- An Intel or AMD primary document for the PTT and fTPM EK certificate
  services; the URLs come from go-attestation's code only.
- The root CA URLs of TPM vendors (Infineon, STMicro, Nuvoton).
- A primary source for the claim that SMM can read all memory at run time
  and is not covered by PCR 0 checks; written here as an inference.
- Microsoft's primary page for bitpixie (CVE-2023-21563); left out of the
  attack tables.
- That LINUX_EFI_INITRD_MEDIA_GUID loading first shipped in v5.7; only
  the commit date is known.
- That SNP Secure TSC is in mainline 6.18; only the pull request was read.
- That TDX Connect or guest_memfd in-place conversion is in any released
  kernel.
- A 2023 Firecracker SEV-SNP feature branch. None was found.
- That `sev-snp-measure` supports Cloud Hypervisor's IGVM boot.
- That go-sev-guest has no cgo; only a code search was done.
- The current status of Intel Trust Authority.
- The scope of Trustee's TPM verifier.
- Flatcar and ParticleOS publishing expected PCR values.
- The exact size limit of `qualifyingData` (`TPM2B_DATA`); the example
  uses 32 bytes, which is safe for any limit I know of, but I did not read
  it in Part 2.
- The exact command line arguments of `snpguest` v0.11.0.

## Sources

Specifications:

- TCG PC Client Platform Firmware Profile 1.06 rev 52 (2023-12-04),
  sections 3.3.3.1, 3.3.4 (Table 1), 3.3.4.5, 3.3.4.8, 10.2.3, 10.4.1,
  Table 12:
  https://cdn.trustedcomputinggroup.org/production/TCG_PC_Client_Platform_Firmware_Profile_Version_1_06_Revision_52_pub_3_1184065dfc.pdf
- TPM 2.0 Library, version 185 (2026-03-12),
  https://trustedcomputinggroup.org/resource/tpm-library-specification/ :
  Part 1 sections 8.4.6.1 and clause 21,
  https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf ;
  Part 2 sections 10.10.1, 10.11.4, 10.11.12 (Tables 142, 146, 154),
  https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_2_Structures_Version_185_pub_c0a962a931.pdf ;
  Part 3 sections 12.5 and 18.4,
  https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf
- TCG EK Credential Profile 2.7, sections 2.2.2.4 and 3.2.13:
  https://medias.cdn.trustedcomputinggroup.org/production/TCG_EK_Credential_Profile_for_TPM_Family_2_0_Level_0_Version_2_7_Pub_cafa3d55b0.pdf
- AMD SEV-SNP ABI spec 56860 rev 1.58, Table 23:
  https://www.amd.com/content/dam/amd/en/documents/developer/56860.pdf
- AMD KDS spec 57230 rev 1.05:
  https://docs.amd.com/api/khub/documents/U5H~LHvkigTowyppBkpyrA/content ;
  AMD guide 58217:
  https://www.amd.com/content/dam/amd/en/documents/developer/58217-epyc-9004-ug-platform-attestation-using-virtee-snp.pdf
- Intel TDX DCAP Quoting Library API, Appendix A.3.2:
  https://download.01.org/intel-sgx/latest/dcap-latest/linux/docs/Intel_TDX_DCAP_Quoting_Library_API.pdf
- RFC 9334 (RATS), RFC 9711 (EAT), RFC 5705, RFC 9261, RFC 9266:
  https://www.rfc-editor.org/rfc/rfc9334 ,
  https://datatracker.ietf.org/doc/rfc9711/ ,
  https://www.rfc-editor.org/rfc/rfc5705 ,
  https://www.rfc-editor.org/rfc/rfc9261 ,
  https://www.rfc-editor.org/rfc/rfc9266
- draft-fossati-tls-attestation (withdrawn):
  https://datatracker.ietf.org/doc/draft-fossati-tls-attestation/ ;
  IETF SEAT: https://datatracker.ietf.org/wg/seat/documents/

Source code:

- Linux v6.18: `drivers/firmware/efi/libstub/efi-stub-helper.c` lines
  204 to 229, 329 to 342, 600 to 645; `drivers/firmware/efi/libstub/x86-stub.c`
  lines 438, 857 to 872; `drivers/firmware/efi/libstub/tpm.c` lines 50 and
  151; `drivers/char/tpm/eventlog/efi.c`; `drivers/char/tpm/eventlog/common.c`
  line 137; `drivers/char/tpm/Kconfig`; `include/linux/security.h` lines
  127 to 156; `Documentation/security/tpm/tpm-security.rst`:
  https://github.com/torvalds/linux/tree/v6.18
- Kernel commits f046fff8bc4c (initrd measurement, 5.17), 71c7adc9fffd
  (LoadOptions measurement, 6.1), c004703ed7ae (6.13), ec93fc371f01
  (initrd media GUID).
- go-attestation v0.6.4: `attest/tpm.go` lines 275 to 300,
  `attest/eventlog.go` lines 219 and 460, `attest/attest.go` line 360,
  `attest/activation.go` line 233, `attest/tpm_linux.go` line 74:
  https://github.com/google/go-attestation/tree/v0.6.4
- go-tpm v0.9.8: https://github.com/google/go-tpm/tree/v0.9.8
- go-tpm-tools v0.4.11, `server/verify.go` line 130:
  https://github.com/google/go-tpm-tools/tree/v0.4.11
- go-eventlog v0.0.3: https://github.com/google/go-eventlog
- Buildroot 2026.11 `Config.in` line 782:
  https://gitlab.com/buildroot.org/buildroot/-/blob/2026.11/Config.in
- Go `crypto/tls` `ExportKeyingMaterial`:
  https://pkg.go.dev/crypto/tls#ConnectionState.ExportKeyingMaterial

Project documentation:

- UAPI Linux TPM PCR Registry:
  https://uapi-group.org/specifications/specs/linux_tpm_pcr_registry/
- systemd: https://systemd.io/TPM2_PCR_MEASUREMENTS/ ,
  https://www.freedesktop.org/software/systemd/man/latest/systemd-stub.html ,
  https://www.freedesktop.org/software/systemd/man/latest/systemd-measure.html ,
  https://www.freedesktop.org/software/systemd/man/latest/ukify.html ,
  https://www.freedesktop.org/software/systemd/man/latest/systemd-pcrlock.html
- Keylime: https://keylime.readthedocs.io/en/latest/design/overview.html ,
  https://keylime.readthedocs.io/en/latest/user_guide/use_measured_boot.html
- tpm2-tools 5.8: https://github.com/tpm2-software/tpm2-tools
- Veraison: https://github.com/veraison/services
- Sigstore: https://blog.sigstore.dev/rekor-v2-ga/ ,
  https://blog.sigstore.dev/rekor-evolution/ ,
  https://docs.sigstore.dev/cosign/signing/signing_with_blobs/
- GitHub artifact attestations:
  https://docs.github.com/en/actions/concepts/security/artifact-attestations ,
  https://github.com/actions/attest-build-provenance
- Reproducible Builds: https://reproducible-builds.org/docs/definition/
- Constellation: https://docs.edgeless.systems/constellation/workflows/verify-cluster
- Talos Secure Boot:
  https://docs.siderolabs.com/talos/v1.13/platform-specific-installations/bare-metal-platforms/secureboot
- Intel Boot Guard key usage:
  https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/resources/key-usage-in-integrated-firmware-images.html
- Kernel releases: https://kernelnewbies.org/Linux_6.11 ,
  https://kernelnewbies.org/Linux_6.16 , https://kernelnewbies.org/Linux_5.19 ;
  SNP Secure TSC pull: https://lkml.org/lkml/2025/9/30/1093 ;
  PCI TSM: https://lkml.org/lkml/2025/12/5/1625
- Kernel CoCo threat model: https://docs.kernel.org/security/snp-tdx-threat-model.html ;
  TDX in KVM: https://docs.kernel.org/virt/kvm/x86/intel-tdx.html
- AMDSEV: https://github.com/AMDESE/AMDSEV
- AMD EPYC confidential computing:
  https://www.amd.com/en/products/processors/server/epyc/confidential-computing.html
- Intel TDX enabling guide:
  https://cc-enabling.trustedservices.intel.com/intel-tdx-enabling-guide/03/hardware_selection/ ,
  https://cc-enabling.trustedservices.intel.com/intel-tdx-enabling-guide/05/host_os_setup/
- Intel DCAP releases: https://github.com/intel/SGXDataCenterAttestationPrimitives/releases
- Firecracker: https://github.com/firecracker-microvm/firecracker/blob/main/CHANGELOG.md ,
  https://github.com/firecracker-microvm/firecracker/issues/2332 ,
  https://github.com/firecracker-microvm/firecracker/pull/5625 ,
  https://github.com/firecracker-microvm/firecracker/tree/feature/secret-hiding
- Cloud Hypervisor: https://github.com/cloud-hypervisor/cloud-hypervisor/pull/7942 ,
  https://github.com/cloud-hypervisor/cloud-hypervisor/pull/9112 ,
  https://www.cloudhypervisor.org/blog/cloud-hypervisor-v55.0-released/
- QEMU: https://www.qemu.org/2024/09/03/qemu-9-1-0/ ,
  https://www.qemu.org/2025/08/26/qemu-10-1-0/ ,
  https://www.qemu.org/docs/master/system/i386/tdx.html
- Kata Containers: https://github.com/kata-containers/kata-containers/blob/main/docs/hypervisors.md
- virtee: https://github.com/virtee/sev , https://github.com/virtee/snpguest ,
  https://github.com/virtee/sev-snp-measure ; Google:
  https://github.com/google/go-sev-guest , https://github.com/google/go-tdx-guest
- COCONUT-SVSM: https://github.com/coconut-svsm/svsm
- Trustee: https://confidentialcontainers.org/docs/attestation/ ,
  https://github.com/confidential-containers/trustee/blob/main/kbs/docs/kbs_attestation_protocol.md ,
  https://confidentialcontainers.org/blog/2026/08/14/encrypted-persistent-storage-for-peer-pods-with-the-caa-csi-block-driver/

Papers:

- faulTPM: https://arxiv.org/abs/2304.14717
- TPM-FAIL: https://tpm.fail/tpmfail.pdf
- A Bad Dream: https://www.usenix.org/conference/usenixsecurity18/presentation/han
- TPM Genie: https://www.nccgroup.com/research/tpm-genie-interposer-attacks-against-the-trusted-platform-module-serial-bus/
- Not Discrete Enough: https://arxiv.org/abs/2608.14736
- Lest We Remember (cold boot):
  https://www.usenix.org/legacy/event/sec08/tech/full_papers/halderman/halderman.pdf
- Thunderclap:
  https://www.ndss-symposium.org/wp-content/uploads/2019/02/ndss2019_05A-1_Markettos_paper.pdf
- SEVeriFast: https://people.cs.vt.edu/djwillia/papers/asplos24-severifast.pdf
- CacheWarp: https://www.usenix.org/conference/usenixsecurity24/presentation/zhang-ruiyi
- WeSee: https://arxiv.org/abs/2404.03526 ; Heckler:
  https://arxiv.org/abs/2404.03387 ; Ahoi: https://ahoi-attacks.github.io/
- TDXdown: https://uzl-its.github.io/tdxdown/
- TDXploit: https://www.usenix.org/conference/usenixsecurity25/presentation/rauscher
- CounterSEVeillance:
  https://tugraz.elsevierpure.com/en/publications/counterseveillance-performance-counter-attacks-on-amd-sev-snp/
- Relocate+Vote: https://www.usenix.org/conference/usenixsecurity25/presentation/yan-yuqin
- Heracles: https://heracles-attack.github.io/
- RMPocalypse: https://rmpocalypse.github.io/
- Fabricked: https://fabricked-attack.github.io/
- Insecure Despite Proven Updated: https://arxiv.org/abs/2605.12990
- Mior: https://xca-attacks.github.io/mior/
- Battering RAM: https://batteringram.eu/ ; WireTap: https://wiretap.fail ;
  TEE.fail: https://tee.fail/files/paper.pdf

Security bulletins:

- TCG: TCGVRT0007 (CVE-2023-1017, CVE-2023-1018),
  https://trustedcomputinggroup.org/wp-content/uploads/TCGVRT0007-Advisory-FINAL.pdf ;
  TCGVRT0009 (CVE-2025-2884),
  https://cdn.trustedcomputinggroup.org/production/VRT_0009_Advisory_FINAL_3e1be0abaa.pdf
- AMD: https://www.amd.com/en/resources/product-security/bulletin/amd-sb-NNNN.html
  for NNNN = 3005, 3015, 3019, 3020, 3024, 3033, 3039, 3040, 3048, 3059,
  3061, 7033.
- Intel: INTEL-2024-10-08-001,
  https://www.intel.com/content/www/us/en/security-center/announcement/intel-security-announcement-2024-10-08-001.html ;
  INTEL-2025-10-28-001,
  https://www.intel.com/content/www/us/en/security-center/announcement/intel-security-announcement-2025-10-28-001.html ;
  INTEL-2026-04-02-001,
  https://www.intel.com/content/www/us/en/security-center/announcement/security-announcement-2026-04-02-001.html ;
  memory encryption statement,
  https://www.intel.com/content/www/us/en/developer/articles/news/more-information-encrypted-memory-frameworks.html ;
  PCK CRL refresh,
  https://community.intel.com/t5/Intel-Confidential-Computing/Intel-operational-update-recommendation-to-refresh-Intel-SGX-TDX/td-p/1726386
- Dstack LUKS2 header advisory:
  https://github.com/Dstack-TEE/dstack/security/advisories/GHSA-jxq2-hpw3-m5wf

fenice (this repository, `main` at `249f7dc`): ADRs 0002, 0003, 0004,
0006, 0008, 0009, 0011; THREAT_MODEL.md sections 1, 4 and 6; PLAN.md
decisions 11, 18, 21, 23 and the milestone table; `os/kernel/kvm.config`,
`os/kernel/rules.txt` lines 91, 234 to 236 and 349 to 350,
`os/kernel/hardening.config`, `os/board/*/linux.config`;
`docs/research/laptop-hardware-check.md` line 20.
