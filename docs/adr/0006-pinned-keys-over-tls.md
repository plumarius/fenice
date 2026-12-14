# feniced and the CLI authenticate with pinned keys over TLS 1.3

`feniced` runs as root and listens on the network, so only the Mac may talk
to it. Each side has a key pair in a self-signed certificate, and each side
keeps the hash of the other side's public key (a pin), like SSH known hosts.
The connection uses TLS 1.3 with client certificates. There is no CA and
nothing expires, so the Mac is never locked out by an expired certificate.
An unknown client is refused in the TLS handshake, before any HTTP request.

The pin is checked in `tls.Config.VerifyConnection`, never in
`VerifyPeerCertificate`. Go's documentation says `VerifyPeerCertificate` "is
not invoked on resumed connections", and we tested it: a client whose pin was
removed came back through a resumed session with `VerifyPeerCertificate`, and
was refused with `VerifyConnection`
(`docs/research/connect-buf-api.md`, section 7).

## Key type and quantum computers

NIST IR 8547 (final, October 2026) deprecates every quantum-vulnerable
signature algorithm, EdDSA (Ed25519) included, after 2030, and disallows it
after 2035. It also explains why authentication is less urgent than key
exchange (section 3.1.2): a key that authenticates is safe as long as it
cannot be broken at the moment it is used, so there is no "harvest now,
decrypt later" risk. Recorded traffic is protected by the key exchange
instead, and Go's TLS uses the hybrid post-quantum `X25519MLKEM768` key
exchange by default since Go 1.24.

So:

- The key type is chosen in milestone 3: ML-DSA-65 (FIPS 204; `crypto/mldsa`
  and ML-DSA in TLS 1.3 since Go 1.27) if the module's Go line is 1.27 by
  then, otherwise Ed25519 with a planned switch to ML-DSA before 2030.
- `CurvePreferences` is never set to classical curves only, so the hybrid
  post-quantum key exchange stays on. A test checks the key exchange that a
  connection used.
- The pin is the SHA-256 of the whole public key (the certificate's
  SubjectPublicKeyInfo), so a new key type needs no new design.

## Considered options

- **Our own CA that signs the keys**: the CA key would sit on the Mac beside
  the client key, so it adds no protection, and it brings expiry and renewal.
- **Short-lived certificates**: an expired certificate can lock the Mac out
  of a Host that nobody can log in to.
- **SSH to the Host**: the Host has no SSH server on purpose.

## Consequences

- Only the leaf certificate is pinned; extra certificates from the peer are
  ignored.
- Certificates use the "no expiry" date 9999-12-31 23:59:59 UTC (RFC 5280),
  because Go's server skips session tickets of expired client certificates.
- An ML-DSA-65 signature is 3,309 bytes, against 64 for Ed25519. With one
  client and few connections the size does not matter.
- How a new Mac or a new Host learns the other side's key (enrollment) is
  designed in milestone 3.
- Losing the Mac's key means enrolling again. Keys are replaced by hand.
