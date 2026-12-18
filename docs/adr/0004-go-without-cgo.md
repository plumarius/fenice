# Go without cgo for feniced and fenice

`feniced` (on the Host) and `fenice` (on the Mac) are written in Go, in one
module, and always built with `CGO_ENABLED=0`. Go has pure-Go libraries for
what the Host needs (netlink and SQLite through `modernc.org/sqlite`), so
both programs are static binaries with no C libraries. The one exception
is the nftables ruleset: `feniced` loads it by running the `nft` binary
from the Host image, not through a Go library (ADR 0024, #374). They cross-build from the Mac for linux/amd64 and darwin/arm64, and
a static `feniced` drops into the Buildroot image as one file.

## Considered options

- **Rust**: Firecracker itself is written in Rust, and Rust would also give
  static binaries. The plan chose Go for its pure-Go netlink, nftables and
  SQLite libraries and its simple cross-builds; Rust's common SQLite library
  wraps the C one.
- **Go with cgo** (for example the C SQLite library): faster in places, but
  it needs a C toolchain for every target and breaks simple cross-builds.

## Consequences

- A library that needs cgo cannot be used. `make check` and CI build with
  `CGO_ENABLED=0`, so such a library fails the build.
- `modernc.org/sqlite` is slower than the C library, which is fine for one
  Host's state. Use v1.58.0 or later, which has the fix for an SQLite
  data-corruption bug in journal rollback. Our `go.mod` must pin the same
  `modernc.org/libc` version that `modernc.org/sqlite` pins, so a Dependabot
  update of `libc` alone must not be merged.
- The CLI and the agent share one module, so a test checks the package
  layers (`tests/layers`), to keep host-only code out of the CLI.
