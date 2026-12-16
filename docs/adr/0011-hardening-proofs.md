# Every hardening item needs a proof

The Host kernel is hardened in three places: kernel options
(`os/kernel/rules.txt` and `os/kernel/hardening.config`), sysctls that
fenice-init writes (`internal/boot/sysctl.go`), and parameters on each
Board's built-in command line. The config check shows that a setting is
there. It does not show that the setting stops anything. Now every hardening
item needs a **Proof**: code that tries the dangerous thing on the running
kernel and must see it fail. An item with no proof needs an exception with a
reason. A coverage test fails when an item has neither, so a change cannot
add hardening without a proof, and cannot remove hardening and leave its
proof behind.

```go
// internal/hardening/proofs.go
var Proofs = []Proof{
    {Name: "finit_module -> ENOSYS", Covers: []string{"CONFIG_MODULES"}},
}
var Exceptions = map[string]Exception{
    "CONFIG_KVM":   NotHardening("Firecracker needs /dev/kvm"),
    "kernel.sysrq": NoProof("root can still write /proc/sysrq-trigger; fenice-init reads the value back"),
}
```

## Considered options

- **The table in Go, next to the proof code** (chosen). Each proof names the
  items it covers in the same package that holds its code, so the claim and
  the code change together. The table builds on every OS, so the coverage
  test runs on the Mac; the code in `run_linux.go` builds only on Linux, and
  a test there checks that both have the same names.
- **A text table next to `rules.txt`.** Easier to read without Go, but it is
  a second place that must agree with the code, and nothing would check that
  it does.
- **Only the hardening part of `rules.txt` counts.** Fewer entries, but rules
  above that heading are hardening too, such as `# CONFIG_KVM_SMM is not
  set`, and a new hardening rule in the wrong place would need no proof. So
  all of `rules.txt` counts, and the few rules the Host needs to work are
  marked `NotHardening`.
- **The command line as one item, or none.** `kvm_intel.nested=0`,
  `noinitrd` and `ipv6.disable_ipv6=1` are hardening, but they sit in one
  string per Board. Each parameter is its own item, such as
  `cmdline:noinitrd`.
- **The rules of `scripts/check-rootfs` as items too.** They already open the
  real image on every build, and `tests/rootfs/run.sh` tests each one, so a
  rule with its test is a proof. Listing them again would add entries, not
  safety.

## Consequences

- An item is a name, such as `CONFIG_MODULES` or `kernel.sysrq`. If its
  value flips, the coverage test does not notice; the proof does, at boot,
  because the dangerous thing now works.
- A pull request that adds or changes hardening adds the proof or the
  exception in the same change (CONTRIBUTING.md).
- Until #87 added the proofs, hardening items were `Pending(87)`. #87
  removed `Pending`: every hardening item now has a proof or a `NoProof`
  reason.
- The other lines of a Board fragment describe hardware and are not items. A
  hardening option in a Board fragment needs a rule in `rules.txt`, and the
  rule makes it an item.
