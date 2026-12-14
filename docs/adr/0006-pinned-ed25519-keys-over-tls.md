# feniced and the CLI authenticate with pinned Ed25519 keys over TLS 1.3

`feniced` runs as root and listens on the network, so only the Mac may talk
to it. Each side has an Ed25519 key in a self-signed certificate, and each
side keeps the hash of the other side's public key (a pin), like SSH known
hosts. The connection uses TLS 1.3 with client certificates. There is no CA
and nothing expires, so the Mac is never locked out by an expired
certificate. An unknown client is refused in the TLS handshake, before any
HTTP request.

The pin is checked in `tls.Config.VerifyConnection`, never in
`VerifyPeerCertificate`. Go's documentation says `VerifyPeerCertificate` "is
not invoked on resumed connections", and we tested it: a client whose pin was
removed came back through a resumed session with `VerifyPeerCertificate`, and
was refused with `VerifyConnection`
(`docs/research/connect-buf-api.md`, section 7).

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
- How a new Mac or a new Host learns the other side's key (enrollment) is
  designed in milestone 3.
- Losing the Mac's key means enrolling again. Keys are replaced by hand.
