# The VM prefixes are a setting, with a default that avoids common networks

ADR 0013 gives fenice two fixed prefixes: `10.200.0.0/16` for the VMs
(one `/30` each) and `10.201.0.0/16` for the links from the root namespace
to each VM namespace (one `/31` each). They live in
`internal/vmnet/vmnet.go`.

The cloud research (`docs/research/cloud-summary.md`, PR #332) found two
problems with fixed prefixes:

- Google Cloud's default subnet for `europe-west9` is `10.200.0.0/20`.
  Since PR #321 the Host refuses that lease, so it gets no address.
- In the cloud, the Mac reaches the VMs through a tunnel and routes the
  VM prefix into it. The Mac moves between networks (home, office, a
  cafe). A VM prefix that overlaps the Mac's current network breaks one
  of the two.

No prefix is safe everywhere, so the prefixes become a setting. The
default should still work for almost everyone.

## Decision

- **One setting, a `/15`.** Its first `/16` holds the VMs and its second
  `/16` holds the namespace links, as ADR 0013 lays them out today. One
  value keeps the two together and cannot make them overlap.

  ```toml
  [network]
  vm_prefixes = "10.122.0.0/15"   # VMs 10.122.0.0/16, links 10.123.0.0/16
  ```

- **The default is `10.122.0.0/15`.** It is in the lower half of
  `10.0.0.0/8` and outside every default range we know of:

  | Range | Used by |
  |---|---|
  | `10.0.0.0/16` and the low `10.x` | AWS VPC wizard, many routers, Docker Swarm pools, OpenVPN (`10.8.0.0/24`) |
  | `10.88.0.0/16`, `10.89.0.0/16` | Podman |
  | `10.96.0.0/12`, `10.244.0.0/16` | Kubernetes services and pods |
  | `10.128.0.0/9` | Google Cloud auto-mode subnets |
  | `172.16.0.0/12` | Docker, AWS default VPC (`172.31.0.0/16`) |
  | `192.168.0.0/16` | Home networks |
  | `100.64.0.0/10` | Tailscale, carrier-grade NAT |
  | `198.18.0.0/15` | OrbStack (`198.19.249.0/24`), some VPN tools |

- **The Host reads the setting before it has a network**, because the
  DHCP client (PR #321) and the static address (#319) check against it.
  It lives in the same Host-side settings file as #319's static address.
  The CLI writes it at install, from the Site config. With no file, the
  Host uses the default.
- **A valid value** is a `/15` inside `10.0.0.0/8`, `172.16.0.0/12` or
  `192.168.0.0/16`, aligned to its mask. Anything else is refused at boot
  with a clear message on the console, and the Host stays without VMs.
- **The value changes only while no VM runs.** A VM's address comes from
  the prefix and its short id (ADR 0013, ADR 0014) and reaches the guest
  on its kernel command line, so after a change every VM starts with its
  new address.
- **The Mac checks too.** Before `fenice` adds the route to the VM prefix,
  it reads the Mac's routing table and refuses a route that overlaps a
  network the Mac is on, and says which one. The user then picks another
  prefix.
- **Nothing outside Go hard-codes the prefixes.** The nftables ruleset
  (#134) and the start script (#315) get them from `feniced`, which
  renders them from the setting.

## Considered options

- **Keep `10.200.0.0/16` fixed.** Simple, but it fails on Google Cloud's
  `europe-west9` today and on any Mac network in that range, with no way
  out for the user.
- **A setting with no default.** Every install would need a choice that
  most users cannot make well.
- **Pick a prefix at install by looking at the networks.** The Host sees
  only its own network, not the Mac's future ones. A fixed default plus
  the two checks is easier to explain and to test.
- **`198.18.0.0/15` (the benchmark range, RFC 2544).** Not routed on the
  internet, but OrbStack, which fenice's own build uses, takes
  `198.19.249.0/24`, and some proxy tools use the whole range.

## Consequences

- `internal/vmnet` gets its prefixes from the setting at startup instead
  of from constants. The tests that use `10.200` and `10.201` change to
  the new default.
- ADR 0013's examples keep their addresses; a note there points to this
  ADR.
- #319 and this ADR share the Host-side settings file, so that file's
  location is decided once, in #319.
- A test on the Mac: with a fake routing table that has
  `10.122.5.0/24`, `fenice` refuses to add the route and names the
  overlap.
- A boot test: a setting of `10.122.0.0/16` (not a `/15`) is refused, and
  the console says why.
