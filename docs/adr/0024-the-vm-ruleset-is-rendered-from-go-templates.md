# The VM ruleset is rendered from Go templates

ADR 0013 gives the layout of the nftables ruleset: one root table, one
chain and one set per VM, one small table per VM namespace. Much of the
text changes per VM and per Host: the uplink's name, `feniced`'s port,
the VM prefixes (ADR 0017), the VM's short id, its veth and its
addresses. #134 had to decide how this text is made.

The id appears where nft takes only a literal:

```
set conns_3 { ... }
chain vm_3 { ... }
ct state new ct mark set 3
ct state new log group 103 snaplen 128
```

## Decision

The rules are Go `text/template` files in `internal/network/nft/`,
embedded in the binary. `internal/network/render.go` fills them, and only
from typed values that it checks first:

```go
out, err := network.RenderVMAdd(network.VM{
    ID:       3,
    Veth:     "vf-3",
    Guest:    netip.MustParseAddr("10.122.0.14"),
    Resolver: netip.MustParseAddr("10.123.0.7"),
})
// then: nft -f - with out on stdin, one transaction
```

The renderer refuses, before any text exists:

- an interface name that does not match `^[a-z][a-z0-9-]{0,14}$`;
- an id outside 1..16383;
- an address that is not plain IPv4;
- a prefix that is not a private `/16` without host bits, or a VM prefix
  equal to the link prefix;
- port 0, or a forward range in the wrong order.

Values the rules derive, such as the NFLOG group `100 + id`, are computed
in Go, not in the template. Templates run with `missingkey=error`.

`feniced` loads the rendered text with the `nft` binary, `nft -f -` with
the text on stdin, so the text that tests and reviewers read is the text
the kernel gets (#374). The Host image carries `nft` and libnftables for
this. Everything else that talks netlink, such as conntrack deletion
(ADR 0014) and reading the connection log, stays pure Go (ADR 0004).

## Considered options

- **`nft -D NAME=value` with `define` in the file.** nft's own variables.
  They fail at the first need: nft takes no variable inside a name
  (`chain vm_$ID`) or where it wants a number (`log group $GROUP`,
  `ct count over`, `limit rate`). The id would still need text
  substitution, and then there are two ways of filling one file.
- **`nft -D` plus `sed` placeholders** for the names and numbers. Two
  mechanisms, and `sed` checks nothing: a value such as
  `eth0" accept` would become rule text.
- **Building rules with `google/nftables`** (netlink, no `nft` binary).
  No text, so no injection, but the rules are Go structs of expressions
  that nobody can read next to the ADR, and a test cannot load them with
  `nft -c`. The rules would also exist twice, as structs and as the text
  reviewers read, and the two can drift without an error. For example, a
  4-byte compare against `meta nfproto`, which is one byte, never
  matches, so `meta nfproto != ipv4 drop` would drop nothing.
- **Go templates from checked values** (chosen). What Incus and moby do
  (`text/template`, piped to `nft -f -`); kube-proxy's `knftables` also
  pipes text. One mechanism, the rules read like the ADR, and every value
  passes a check before it reaches the text.

## Consequences

- **A bug elsewhere cannot inject rule text.** The only way in is a typed
  value, and each type has a check with a test
  (`TestRenderRefusesBadValues`).
- **Each rule has a named test** (`TestRuleset`), which fails when the
  rule is removed or moved after the rule it must beat.
  `TestEveryLogHasAGroup` fails on a `log` with no `group`, and
  `TestNoVMPrefixInTemplates` on a VM prefix written into a template
  (ADR 0017).
- **CI loads the rendered files into a real kernel.** `go run
  ./tests/nft/render DIR` writes examples, and `tests/nft/run.sh` loads
  them as root in new network namespaces: the root table, VM 3 and VM 4
  added, VM 3 removed twice. It compares the result with
  `tests/nft/root.golden` and `tests/nft/vm.golden`. A changed rule
  changes a golden file, so the diff shows the kernel's view of it.
- **Removing a VM can be retried.** `vm-del.nft.tmpl` uses `destroy`,
  which needs Linux 6.3 or later, and is one transaction like
  `vm-add.nft.tmpl`.
- **The Host image runs C code to load the rules.** `nft` and
  libnftables (GPL-2.0) are added to the Host image and listed in its
  license list (`legal-info`, #267). `feniced` gives them only text it
  rendered from checked values.
- **Each load starts a process**, a few milliseconds. Paths that change
  rules often, such as adding allowlist addresses after DNS lookups
  (milestone 3b), collect their changes and run one `nft -f -` per batch.
- **The text depends on the nft version** for its golden files. They come
  from nft 1.0.9 (Ubuntu 24.04, the CI runner). A newer nft may print a
  rule differently, for example `{ 10.122.0.0/16, 10.123.0.0/16 }` as
  `{ 10.122.0.0/15 }`; the golden files then change, not the templates.
